// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package batching

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"
	"unsafe"

	"github.com/sagernet/tailscale/control/controlknobs"
	"github.com/sagernet/tailscale/net/neterror"
	"github.com/sagernet/tailscale/net/packet"
	"golang.org/x/sys/windows"
)

func makePayload(size int, tag byte) []byte {
	b := make([]byte, packet.GeneveFixedHeaderLength+size)
	for i := range size {
		b[packet.GeneveFixedHeaderLength+i] = byte(int(tag) + i)
	}
	return b
}

func TestWindowsCmsgRoundTripAndAlignment(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) == 8 {
		if wsaCmsgDataOffset != 16 || wsaCmsgLen(4) != 20 || wsaCmsgSpace(4) != 24 {
			t.Fatalf("unexpected 64-bit WSACMSGHDR layout: off=%d len=%d space=%d",
				wsaCmsgDataOffset, wsaCmsgLen(4), wsaCmsgSpace(4))
		}
	} else {
		if wsaCmsgDataOffset != 12 || wsaCmsgLen(4) != 16 || wsaCmsgSpace(4) != 16 {
			t.Fatalf("unexpected 32-bit WSACMSGHDR layout: off=%d len=%d space=%d",
				wsaCmsgDataOffset, wsaCmsgLen(4), wsaCmsgSpace(4))
		}
	}

	var backing [4]uint64
	buf := unsafe.Slice((*byte)(unsafe.Pointer(&backing[0])), unsafe.Sizeof(backing))
	oob := setUSOSizeInControl(buf, 1312)
	if uintptr(len(oob)) != wsaCmsgSpace(4) {
		t.Fatalf("len(oob) = %d, want %d", len(oob), wsaCmsgSpace(4))
	}

	// Build a multi-cmsg buffer with a dummy cmsg before UDP_COALESCED_INFO.
	var rx [16]uint64
	rxBuf := unsafe.Slice((*byte)(unsafe.Pointer(&rx[0])), unsafe.Sizeof(rx))
	firstSpace := wsaCmsgSpace(4)
	hdr1 := (*windows.WSACMSGHDR)(unsafe.Pointer(&rxBuf[0]))
	hdr1.Len = wsaCmsgLen(4)
	hdr1.Level = windows.SOL_SOCKET
	hdr1.Type = 999
	hdr2 := (*windows.WSACMSGHDR)(unsafe.Pointer(&rxBuf[firstSpace]))
	hdr2.Len = wsaCmsgLen(4)
	hdr2.Level = windows.IPPROTO_UDP
	hdr2.Type = windows.UDP_COALESCED_INFO
	binary.NativeEndian.PutUint32(rxBuf[firstSpace+wsaCmsgDataOffset:], 1440)

	got, ok := parseUROCmsg(rxBuf[:firstSpace+wsaCmsgSpace(4)])
	if !ok || got != 1440 {
		t.Fatalf("parseUROCmsg = (%d, %v), want (1440, true)", got, ok)
	}
	if got, ok := parseUROCmsg(rxBuf[:4]); ok || got != 0 {
		t.Fatalf("short cmsg parseUROCmsg = (%d, %v), want (0, false)", got, ok)
	}
}

func TestWindowsUSOCoalescingMixedLengthsAndGeneve(t *testing.T) {
	type sentCall struct {
		uso     bool
		segSize int
		data    []byte
	}
	var calls []sentCall
	c := newWindowsBatchingConn(nil, true, false)
	c.writeMsgHook = func(b, oob []byte, _ netip.AddrPort) (int, int, error) {
		// Mirror Go 1.27 Windows stdlib returning n == 0 on sync WSASendMsg completion.
		var hdr windows.WSACMSGHDR
		copy(unsafe.Slice((*byte)(unsafe.Pointer(&hdr)), wsaCmsgHdrSize), oob)
		if hdr.Level != windows.IPPROTO_UDP || hdr.Type != windows.UDP_SEND_MSG_SIZE {
			t.Fatalf("unexpected USO cmsg header: %+v", hdr)
		}
		seg := int(binary.NativeEndian.Uint32(oob[wsaCmsgDataOffset : wsaCmsgDataOffset+4]))
		calls = append(calls, sentCall{uso: true, segSize: seg, data: append([]byte(nil), b...)})
		return 0, len(oob), nil
	}
	c.writeToHook = func(b []byte, _ netip.AddrPort) (int, error) {
		calls = append(calls, sentCall{uso: false, segSize: len(b), data: append([]byte(nil), b...)})
		return len(b), nil
	}

	// Sequence of payload lengths:
	// [100, 100, 60] -> USO run 1 (seg=100, 3 pkts, smaller tail ends run)
	// [80]           -> single WriteTo (next pkt 120 > 80)
	// [120, 120]     -> USO run 2 (seg=120, 2 pkts)
	lens := []int{100, 100, 60, 80, 120, 120}
	buffs := make([][]byte, len(lens))
	for i, l := range lens {
		buffs[i] = makePayload(l, byte(i+1))
	}
	dst := netip.MustParseAddrPort("127.0.0.1:41641")

	if err := c.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, packet.GeneveFixedHeaderLength); err != nil {
		t.Fatalf("WriteBatchTo: %v", err)
	}
	if len(calls) != 3 {
		t.Fatalf("got %d send calls, want 3", len(calls))
	}
	if !calls[0].uso || calls[0].segSize != 100 || len(calls[0].data) != 260 {
		t.Fatalf("call[0] = (uso=%v seg=%d len=%d), want (true, 100, 260)", calls[0].uso, calls[0].segSize, len(calls[0].data))
	}
	if calls[1].uso || calls[1].segSize != 80 {
		t.Fatalf("call[1] = (uso=%v seg=%d), want (false, 80)", calls[1].uso, calls[1].segSize)
	}
	if !calls[2].uso || calls[2].segSize != 120 || len(calls[2].data) != 240 {
		t.Fatalf("call[2] = (uso=%v seg=%d len=%d), want (true, 120, 240)", calls[2].uso, calls[2].segSize, len(calls[2].data))
	}

	// Verify Geneve encapsulation prepends 8-byte header to every coalesced segment.
	calls = nil
	var gh packet.GeneveHeader
	gh.Protocol = packet.GeneveProtocolWireGuard
	gh.VNI.Set(0x123456)
	gBuffs := [][]byte{makePayload(100, 0x10), makePayload(100, 0x20)}
	if err := c.WriteBatchTo(gBuffs, dst, gh, packet.GeneveFixedHeaderLength); err != nil {
		t.Fatalf("WriteBatchTo geneve: %v", err)
	}
	if len(calls) != 1 || !calls[0].uso || calls[0].segSize != 108 || len(calls[0].data) != 216 {
		t.Fatalf("geneve call = %+v, want 1 USO call seg=108 len=216", calls)
	}
	for segIdx := range 2 {
		seg := calls[0].data[segIdx*108 : (segIdx+1)*108]
		var dec packet.GeneveHeader
		if err := dec.Decode(seg); err != nil {
			t.Fatalf("seg %d Geneve Decode: %v", segIdx, err)
		}
		if dec.Protocol != packet.GeneveProtocolWireGuard || dec.VNI.Get() != 0x123456 {
			t.Fatalf("seg %d decoded Geneve = %+v", segIdx, dec)
		}
	}
}

func TestWindowsUSOMaxPayloadAndSegmentCaps(t *testing.T) {
	var segCounts []int
	c := newWindowsBatchingConn(nil, true, false)
	c.writeMsgHook = func(b, oob []byte, _ netip.AddrPort) (int, int, error) {
		seg := int(binary.NativeEndian.Uint32(oob[wsaCmsgDataOffset : wsaCmsgDataOffset+4]))
		if len(b) > maxIPv4PayloadLen {
			t.Fatalf("USO payload %d > maxIPv4PayloadLen %d", len(b), maxIPv4PayloadLen)
		}
		cnt := (len(b) + seg - 1) / seg
		if cnt > winUSOMaxSegments {
			t.Fatalf("USO segments %d > %d", cnt, winUSOMaxSegments)
		}
		segCounts = append(segCounts, cnt)
		return 0, len(oob), nil
	}
	c.writeToHook = func(b []byte, _ netip.AddrPort) (int, error) {
		segCounts = append(segCounts, 1)
		return len(b), nil
	}

	// 128 packets of 1312 B (MTU 1280 WG frame): floor(65507/1312) = 49 -> 49 + 49 + 30.
	buffs := make([][]byte, 128)
	for i := range buffs {
		buffs[i] = makePayload(1312, byte(i))
	}
	dst := netip.MustParseAddrPort("127.0.0.1:41641")
	if err := c.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, packet.GeneveFixedHeaderLength); err != nil {
		t.Fatalf("WriteBatchTo 128x1312: %v", err)
	}
	want := []int{49, 49, 30}
	if len(segCounts) != len(want) || segCounts[0] != 49 || segCounts[1] != 49 || segCounts[2] != 30 {
		t.Fatalf("128x1312 USO split = %v, want %v", segCounts, want)
	}

	// 128 small packets of 64 B: segment cap 64 binds -> 64 + 64.
	segCounts = nil
	small := make([][]byte, 128)
	for i := range small {
		small[i] = makePayload(64, byte(i))
	}
	if err := c.WriteBatchTo(small, dst, packet.GeneveHeader{}, packet.GeneveFixedHeaderLength); err != nil {
		t.Fatalf("WriteBatchTo 128x64: %v", err)
	}
	if len(segCounts) != 2 || segCounts[0] != 64 || segCounts[1] != 64 {
		t.Fatalf("128x64 USO split = %v, want [64 64]", segCounts)
	}
}

func TestWindowsUSORuntimeErrorFallbackExactOnce(t *testing.T) {
	var sent [][]byte
	usoCalls := 0
	c := newWindowsBatchingConn(nil, true, false)
	c.writeMsgHook = func(b, oob []byte, _ netip.AddrPort) (int, int, error) {
		usoCalls++
		if usoCalls == 1 {
			// First run (2x100 B) succeeds.
			sent = append(sent, append([]byte(nil), b[:100]...), append([]byte(nil), b[100:200]...))
			return 0, len(oob), nil
		}
		// Second run fails with WSAEINVAL -> must disable USO and complete failed run + tail via writeTo.
		return 0, 0, windows.WSAEINVAL
	}
	c.writeToHook = func(b []byte, _ netip.AddrPort) (int, error) {
		sent = append(sent, append([]byte(nil), b...))
		return len(b), nil
	}

	// Run 1: [100, 100]; Run 2 (fails USO): [200, 200]; Run 3: [150, 150].
	lens := []int{100, 100, 200, 200, 150, 150}
	buffs := make([][]byte, len(lens))
	for i, l := range lens {
		buffs[i] = makePayload(l, byte(i+1))
	}
	dst := netip.MustParseAddrPort("127.0.0.1:41641")

	err := c.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, packet.GeneveFixedHeaderLength)
	var errGSO neterror.ErrUDPGSODisabled
	if !errors.As(err, &errGSO) {
		t.Fatalf("err = %v, want ErrUDPGSODisabled", err)
	}
	if errGSO.RetryErr != nil {
		t.Fatalf("RetryErr = %v, want nil", errGSO.RetryErr)
	}
	if c.txOffload.Load() {
		t.Fatal("txOffload still true after USO fallback")
	}
	if len(sent) != len(buffs) {
		t.Fatalf("delivered %d packets, want %d (exact-once)", len(sent), len(buffs))
	}
	for i, got := range sent {
		want := buffs[i][packet.GeneveFixedHeaderLength:]
		if !bytes.Equal(got, want) {
			t.Fatalf("packet %d mismatch after fallback", i)
		}
	}
}

func TestWindowsUROSplitOverflowAndTruncGuard(t *testing.T) {
	// Simulate 200 tiny 64-byte coalesced packets + 17-byte tail = 12,817 B in one URO read,
	// with a prior MSG_CTRUNC read that must be dropped silently before returning the valid batch.
	const gsoSize = 64
	const totalSegs = 201 // 200 * 64 + 17 = 12817 > 128 packets slice!
	const tailSize = 17
	payload := make([]byte, 200*gsoSize+tailSize)
	for i := range totalSegs {
		off := i * gsoSize
		sz := gsoSize
		if i == totalSegs-1 {
			sz = tailSize
		}
		for j := range sz {
			payload[off+j] = byte((i*31 + j) & 0xff)
		}
	}
	src := netip.MustParseAddrPort("198.51.100.10:51820")

	readCalls := 0
	c := newWindowsBatchingConn(nil, false, true)
	c.readMsgHook = func(b, oob []byte) (int, int, int, netip.AddrPort, error) {
		readCalls++
		if readCalls == 1 {
			// Truncated control message with no UDP_COALESCED_INFO must be dropped.
			copy(b, payload[:256])
			return 256, 0, windows.MSG_CTRUNC, src, nil
		}
		if readCalls == 2 {
			copy(b, payload)
			hdr := (*windows.WSACMSGHDR)(unsafe.Pointer(&oob[0]))
			hdr.Len = wsaCmsgLen(4)
			hdr.Level = windows.IPPROTO_UDP
			hdr.Type = windows.UDP_COALESCED_INFO
			binary.NativeEndian.PutUint32(oob[wsaCmsgDataOffset:wsaCmsgDataOffset+4], gsoSize)
			return len(payload), int(wsaCmsgSpace(4)), 0, src, nil
		}
		t.Fatal("unexpected third readMsg before pending tail drained")
		return 0, 0, 0, netip.AddrPort{}, net.ErrClosed
	}

	slab := make([]byte, 2*ReadSlabMultiple)
	packets := make([]ReceivedPacket, 128)

	n1, err := c.ReadBatch(slab, packets)
	if err != nil {
		t.Fatalf("first ReadBatch: %v", err)
	}
	if n1 != 128 || readCalls != 2 {
		t.Fatalf("first ReadBatch = (%d, calls=%d), want (128, 2)", n1, readCalls)
	}
	var gotAll [][]byte
	for i := range n1 {
		p := packets[i]
		if p.Source != src {
			t.Fatalf("pkt %d src = %v, want %v", i, p.Source, src)
		}
		gotAll = append(gotAll, append([]byte(nil), slab[p.Offset:p.Offset+p.Size]...))
	}

	// Second ReadBatch must drain remaining 73 segments purely from pending tail (readCalls stays 2).
	n2, err := c.ReadBatch(slab, packets)
	if err != nil {
		t.Fatalf("second ReadBatch: %v", err)
	}
	if n2 != totalSegs-128 || readCalls != 2 {
		t.Fatalf("second ReadBatch = (%d, calls=%d), want (%d, 2)", n2, readCalls, totalSegs-128)
	}
	for i := range n2 {
		p := packets[i]
		if p.Source != src {
			t.Fatalf("tail pkt %d src = %v, want %v", i, p.Source, src)
		}
		gotAll = append(gotAll, append([]byte(nil), slab[p.Offset:p.Offset+p.Size]...))
	}

	for i, pkt := range gotAll {
		off := i * gsoSize
		wantEnd := min(off+gsoSize, len(payload))
		if !bytes.Equal(pkt, payload[off:wantEnd]) {
			t.Fatalf("reconstructed segment %d mismatch (len=%d, want=%d)", i, len(pkt), wantEnd-off)
		}
	}
}

func TestWindowsLoopbackTryUpgradeAndUSO(t *testing.T) {
	if !winSupportsUDPOffload() {
		t.Skip("Windows build < 19041 does not support USO/URO")
	}

	for _, tc := range []struct {
		network string
		addr    string
	}{
		{"udp4", "127.0.0.1:0"},
		{"udp6", "[::1]:0"},
	} {
		t.Run(tc.network, func(t *testing.T) {
			rawTx, err := net.ListenPacket(tc.network, tc.addr)
			if err != nil {
				t.Skipf("listen %s: %v", tc.network, err)
			}
			defer rawTx.Close()
			rawRx, err := net.ListenPacket(tc.network, tc.addr)
			if err != nil {
				t.Fatalf("listen rx %s: %v", tc.network, err)
			}
			defer rawRx.Close()

			txUDP := rawTx.(*net.UDPConn)
			rxUDP := rawRx.(*net.UDPConn)
			_ = txUDP.SetWriteBuffer(1 << 20)
			_ = rxUDP.SetReadBuffer(1 << 20)

			// Verify knobs disable upgrade cleanly.
			var knobs controlknobs.Knobs
			knobs.DisableUDPGSO.Store(true)
			knobs.DisableUDPGRO.Store(true)
			if got := TryUpgradeToConn(txUDP, tc.network, "", &knobs); got != txUDP {
				t.Fatal("TryUpgradeToConn upgraded despite both knobs disabled")
			}

			upTx := TryUpgradeToConn(txUDP, tc.network, "", nil)
			txConn, ok := upTx.(Conn)
			if !ok {
				t.Fatalf("TryUpgradeToConn(%s) did not upgrade to batching.Conn", tc.network)
			}
			upRx := TryUpgradeToConn(rxUDP, tc.network, "", nil)
			rxConn, ok := upRx.(Conn)
			if !ok {
				t.Fatalf("TryUpgradeToConn rx (%s) did not upgrade to batching.Conn", tc.network)
			}
			if _, _, err := rxConn.ReadFromUDPAddrPort(make([]byte, 64)); err == nil {
				t.Fatal("ReadFromUDPAddrPort unexpectedly succeeded on batching.Conn")
			}

			// Send 48 full MTU-1280 WG-sized packets (1312 B) + 1 smaller tail (600 B) in one batch.
			const nFull = 48
			buffs := make([][]byte, nFull+1)
			for i := range nFull {
				buffs[i] = makePayload(1312, byte(i))
				binary.BigEndian.PutUint32(buffs[i][packet.GeneveFixedHeaderLength:], uint32(i))
			}
			buffs[nFull] = makePayload(600, 0xee)
			binary.BigEndian.PutUint32(buffs[nFull][packet.GeneveFixedHeaderLength:], uint32(nFull))

			dst := rxUDP.LocalAddr().(*net.UDPAddr).AddrPort()
			if err := txConn.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, packet.GeneveFixedHeaderLength); err != nil {
				t.Fatalf("WriteBatchTo(%s): %v", tc.network, err)
			}

			_ = rxConn.SetReadDeadline(time.Now().Add(3 * time.Second))
			slab := make([]byte, 2*ReadSlabMultiple)
			pkts := make([]ReceivedPacket, 128)
			seen := make(map[uint32]int, len(buffs))
			for len(seen) < len(buffs) {
				n, err := rxConn.ReadBatch(slab, pkts)
				if err != nil {
					t.Fatalf("ReadBatch(%s) after %d/%d pkts: %v", tc.network, len(seen), len(buffs), err)
				}
				for i := range n {
					p := pkts[i]
					data := slab[p.Offset : p.Offset+p.Size]
					if len(data) < 4 {
						t.Fatalf("short packet %d bytes", len(data))
					}
					seq := binary.BigEndian.Uint32(data[:4])
					want := buffs[seq][packet.GeneveFixedHeaderLength:]
					if !bytes.Equal(data, want) {
						t.Fatalf("seq %d payload mismatch (got %d B, want %d B)", seq, len(data), len(want))
					}
					seen[seq] = len(data)
				}
			}
		})
	}
}

func TestWindowsHotPathZeroAllocs(t *testing.T) {
	if !winSupportsUDPOffload() {
		t.Skip("Windows build < 19041 does not support USO/URO")
	}
	rawTx, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawTx.Close()
	rawRx, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawRx.Close()
	txUDP := rawTx.(*net.UDPConn)
	rxUDP := rawRx.(*net.UDPConn)
	_ = txUDP.SetWriteBuffer(1 << 20)
	_ = rxUDP.SetReadBuffer(1 << 20)

	txConn := TryUpgradeToConn(txUDP, "udp4", "", nil).(Conn)
	rxConn := TryUpgradeToConn(rxUDP, "udp4", "", nil).(Conn)
	dst := rxUDP.LocalAddr().(*net.UDPAddr).AddrPort()

	buffs := make([][]byte, 16)
	for i := range buffs {
		buffs[i] = makePayload(1312, byte(i))
	}
	slab := make([]byte, 2*ReadSlabMultiple)
	pkts := make([]ReceivedPacket, 128)
	var gh packet.GeneveHeader

	// Drain in background while measuring TX allocs.
	stopDrain := make(chan struct{})
	doneDrain := make(chan struct{})
	go func() {
		defer close(doneDrain)
		for {
			_ = rxConn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			_, err := rxConn.ReadBatch(slab, pkts)
			if err != nil {
				select {
				case <-stopDrain:
					return
				default:
				}
			}
		}
	}()

	// Warm up pool.
	if err := txConn.WriteBatchTo(buffs, dst, gh, packet.GeneveFixedHeaderLength); err != nil {
		t.Fatal(err)
	}
	allocs := testing.AllocsPerRun(50, func() {
		if err := txConn.WriteBatchTo(buffs, dst, gh, packet.GeneveFixedHeaderLength); err != nil {
			t.Fatal(err)
		}
	})
	close(stopDrain)
	_ = rxConn.SetReadDeadline(time.Now())
	<-doneDrain
	if !winRaceEnabled && allocs > 0 {
		t.Fatalf("WriteBatchTo USO allocs/op = %.1f, want 0", allocs)
	}
}

func TestWindowsUSOTransientEMSGSIZEPreservesOffload(t *testing.T) {
	var sent [][]byte
	usoCalls := 0
	c := newWindowsBatchingConn(nil, true, false)
	c.writeMsgHook = func(b, oob []byte, _ netip.AddrPort) (int, int, error) {
		usoCalls++
		if usoCalls == 1 {
			// Run 1 [200, 200] hits transient WSAEMSGSIZE -> must retry run 1 uncoalesced
			// WITHOUT disabling txOffload, and still coalesce Run 2 [300, 300]!
			return 0, 0, windows.WSAEMSGSIZE
		}
		if len(b) != 600 {
			t.Fatalf("run 2 USO len = %d, want 600", len(b))
		}
		sent = append(sent, append([]byte(nil), b[:300]...), append([]byte(nil), b[300:600]...))
		return 0, len(oob), nil
	}
	c.writeToHook = func(b []byte, _ netip.AddrPort) (int, error) {
		sent = append(sent, append([]byte(nil), b...))
		return len(b), nil
	}

	lens := []int{200, 200, 300, 300}
	buffs := make([][]byte, len(lens))
	for i, l := range lens {
		buffs[i] = makePayload(l, byte(i+1))
	}
	dst := netip.MustParseAddrPort("127.0.0.1:41641")

	if err := c.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, packet.GeneveFixedHeaderLength); err != nil {
		t.Fatalf("WriteBatchTo transient WSAEMSGSIZE = %v, want nil", err)
	}
	if !c.txOffload.Load() {
		t.Fatal("txOffload was permanently disabled on transient WSAEMSGSIZE")
	}
	if usoCalls != 2 {
		t.Fatalf("usoCalls = %d, want 2 (second run must still use USO)", usoCalls)
	}
	if len(sent) != len(buffs) {
		t.Fatalf("delivered %d packets, want %d", len(sent), len(buffs))
	}
	for i, got := range sent {
		want := buffs[i][packet.GeneveFixedHeaderLength:]
		if !bytes.Equal(got, want) {
			t.Fatalf("packet %d mismatch", i)
		}
	}
}

func TestWindowsPlainPacketErrorPreservesUSO(t *testing.T) {
	c := newWindowsBatchingConn(nil, true, false)
	c.writeToHook = func(_ []byte, _ netip.AddrPort) (int, error) {
		return 0, windows.WSAEINVAL
	}
	c.writeMsgHook = func(_, _ []byte, _ netip.AddrPort) (int, int, error) {
		t.Fatal("unexpected USO call after plain packet 0 failed")
		return 0, 0, nil
	}

	// Mixed batch [100, 1000, 1000]: pkt 0 is a single-packet plain run (100 < 1000).
	buffs := [][]byte{makePayload(100, 1), makePayload(1000, 2), makePayload(1000, 3)}
	dst := netip.MustParseAddrPort("127.0.0.1:41641")
	err := c.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, packet.GeneveFixedHeaderLength)
	if !errors.Is(err, windows.WSAEINVAL) {
		t.Fatalf("err = %v, want WSAEINVAL", err)
	}
	var errGSO neterror.ErrUDPGSODisabled
	if errors.As(err, &errGSO) {
		t.Fatalf("plain packet error must not return ErrUDPGSODisabled: %v", err)
	}
	if !c.txOffload.Load() {
		t.Fatal("plain packet WSAEINVAL must not disable txOffload")
	}
}

func TestWindowsPingPongLatencyDiagnostic(t *testing.T) {
	if !winSupportsUDPOffload() {
		t.Skip("Windows build < 19041")
	}
	measure := func(name string, upgrade bool, disableGRO bool) {
		rawA, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer rawA.Close()
		rawB, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer rawB.Close()
		udpA, udpB := rawA.(*net.UDPConn), rawB.(*net.UDPConn)
		addrA := udpA.LocalAddr().(*net.UDPAddr).AddrPort()
		addrB := udpB.LocalAddr().(*net.UDPAddr).AddrPort()

		var knobs controlknobs.Knobs
		knobs.DisableUDPGRO.Store(disableGRO)

		var bcA, bcB Conn
		if upgrade {
			bcA = TryUpgradeToConn(udpA, "udp4", "", &knobs).(Conn)
			bcB = TryUpgradeToConn(udpB, "udp4", "", &knobs).(Conn)
		}

		const iters = 500
		const warm = 100
		doneEcho := make(chan struct{})
		go func() {
			defer close(doneEcho)
			slab := make([]byte, 2*ReadSlabMultiple)
			pkts := make([]ReceivedPacket, 128)
			buf := make([]byte, packet.GeneveFixedHeaderLength+64)
			buffs := [][]byte{buf}
			var gh packet.GeneveHeader
			for range warm + iters {
				if upgrade {
					n, err := bcB.ReadBatch(slab, pkts)
					if err != nil || n == 0 {
						return
					}
					copy(buf[packet.GeneveFixedHeaderLength:], slab[pkts[0].Offset:pkts[0].Offset+pkts[0].Size])
					if err := bcB.WriteBatchTo(buffs, addrA, gh, packet.GeneveFixedHeaderLength); err != nil {
						return
					}
				} else {
					n, _, err := udpB.ReadFromUDPAddrPort(slab[:ReadSlabMultiple])
					if err != nil || n == 0 {
						return
					}
					if _, err := udpB.WriteToUDPAddrPort(slab[:n], addrA); err != nil {
						return
					}
				}
			}
		}()

		kernel32 := windows.NewLazySystemDLL("kernel32.dll")
		qpcProc := kernel32.NewProc("QueryPerformanceCounter")
		qpfProc := kernel32.NewProc("QueryPerformanceFrequency")
		var freq int64
		qpfProc.Call(uintptr(unsafe.Pointer(&freq)))
		qpc := func() int64 {
			var v int64
			qpcProc.Call(uintptr(unsafe.Pointer(&v)))
			return v
		}

		slab := make([]byte, 2*ReadSlabMultiple)
		pkts := make([]ReceivedPacket, 128)
		buf := makePayload(64, 0x42)
		buffs := [][]byte{buf}
		var gh packet.GeneveHeader
		rtts := make([]time.Duration, 0, iters)
		for i := range warm + iters {
			t0 := qpc()
			if upgrade {
				if err := bcA.WriteBatchTo(buffs, addrB, gh, packet.GeneveFixedHeaderLength); err != nil {
					t.Fatal(err)
				}
				if _, err := bcA.ReadBatch(slab, pkts); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := udpA.WriteToUDPAddrPort(buf[packet.GeneveFixedHeaderLength:], addrB); err != nil {
					t.Fatal(err)
				}
				if _, _, err := udpA.ReadFromUDPAddrPort(slab[:ReadSlabMultiple]); err != nil {
					t.Fatal(err)
				}
			}
			dt := time.Duration((qpc() - t0) * int64(time.Second) / freq)
			if i >= warm {
				rtts = append(rtts, dt)
			}
		}
		<-doneEcho
		slices.Sort(rtts)
		t.Logf("%-22s p50=%v p95=%v p99=%v", name, rtts[iters*50/100], rtts[iters*95/100], rtts[iters*99/100])
	}
	measure("raw-UDPConn", false, false)
	measure("winBatch-USO+URO", true, false)
	measure("winBatch-USO-only", true, true)
}

func TestWindowsUSOPartialWriteProgress(t *testing.T) {
	dst := netip.MustParseAddrPort("127.0.0.1:41641")

	makeBuffs := func(lens []int) [][]byte {
		out := make([][]byte, len(lens))
		for i, l := range lens {
			out[i] = makePayload(l, byte(i+1))
		}
		return out
	}

	assertDeliveredPrefix := func(t *testing.T, got [][]byte, buffs [][]byte, wantCount int) {
		t.Helper()
		if len(got) != wantCount {
			t.Fatalf("delivered %d packets, want %d", len(got), wantCount)
		}
		for i := range wantCount {
			want := buffs[i][packet.GeneveFixedHeaderLength:]
			if !bytes.Equal(got[i], want) {
				t.Fatalf("packet %d mismatch", i)
			}
		}
	}

	t.Run("multi_run_ordinary_error", func(t *testing.T) {
		var sent [][]byte
		usoCalls := 0
		c := newWindowsBatchingConn(nil, true, false)
		c.writeMsgHook = func(b, oob []byte, _ netip.AddrPort) (int, int, error) {
			usoCalls++
			if usoCalls == 1 {
				sent = append(sent, append([]byte(nil), b[:200]...), append([]byte(nil), b[200:400]...))
				return 0, len(oob), nil
			}
			return 0, 0, net.ErrClosed
		}
		buffs := makeBuffs([]int{200, 200, 300, 300})
		err := c.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, packet.GeneveFixedHeaderLength)
		pwe, ok := errors.AsType[*neterror.PartialWriteError](err)
		if !ok {
			t.Fatalf("err = %T (%v), want *neterror.PartialWriteError", err, err)
		}
		if pwe.Sent != 2 || !errors.Is(err, net.ErrClosed) {
			t.Fatalf("PartialWriteError = {Sent:%d, Err:%v}, want {Sent:2, Err:net.ErrClosed}", pwe.Sent, pwe.Err)
		}
		if !c.txOffload.Load() {
			t.Fatal("ordinary error must preserve txOffload")
		}
		assertDeliveredPrefix(t, sent, buffs, 2)
	})

	t.Run("transient_WSAEMSGSIZE_partial_fallback_error", func(t *testing.T) {
		var sent [][]byte
		usoCalls := 0
		plainCalls := 0
		c := newWindowsBatchingConn(nil, true, false)
		c.writeMsgHook = func(b, oob []byte, _ netip.AddrPort) (int, int, error) {
			usoCalls++
			if usoCalls == 1 {
				sent = append(sent, append([]byte(nil), b[:200]...), append([]byte(nil), b[200:400]...))
				return 0, len(oob), nil
			}
			return 0, 0, windows.WSAEMSGSIZE
		}
		c.writeToHook = func(b []byte, _ netip.AddrPort) (int, error) {
			plainCalls++
			if plainCalls == 1 {
				sent = append(sent, append([]byte(nil), b...))
				return len(b), nil
			}
			return 0, net.ErrClosed
		}
		buffs := makeBuffs([]int{200, 200, 300, 300, 300})
		err := c.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, packet.GeneveFixedHeaderLength)
		pwe, ok := errors.AsType[*neterror.PartialWriteError](err)
		if !ok {
			t.Fatalf("err = %T (%v), want *neterror.PartialWriteError", err, err)
		}
		if pwe.Sent != 3 || !errors.Is(err, net.ErrClosed) {
			t.Fatalf("PartialWriteError = {Sent:%d, Err:%v}, want {Sent:3, Err:net.ErrClosed}", pwe.Sent, pwe.Err)
		}
		if !c.txOffload.Load() {
			t.Fatal("transient WSAEMSGSIZE must preserve txOffload")
		}
		assertDeliveredPrefix(t, sent, buffs, 3)
	})

	t.Run("concurrent_disable_race_partial_fallback_error", func(t *testing.T) {
		var sent [][]byte
		usoCalls := 0
		plainCalls := 0
		c := newWindowsBatchingConn(nil, true, false)
		c.writeMsgHook = func(b, oob []byte, _ netip.AddrPort) (int, int, error) {
			usoCalls++
			if usoCalls == 1 {
				sent = append(sent, append([]byte(nil), b[:200]...), append([]byte(nil), b[200:400]...))
				return 0, len(oob), nil
			}
			// Simulate concurrent goroutine winning txOffload.Swap(false) first.
			c.txOffload.Store(false)
			return 0, 0, windows.WSAEOPNOTSUPP
		}
		c.writeToHook = func(b []byte, _ netip.AddrPort) (int, error) {
			plainCalls++
			if plainCalls == 1 {
				sent = append(sent, append([]byte(nil), b...))
				return len(b), nil
			}
			return 0, net.ErrClosed
		}
		buffs := makeBuffs([]int{200, 200, 300, 300, 300})
		err := c.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, packet.GeneveFixedHeaderLength)
		if _, isGSO := errors.AsType[neterror.ErrUDPGSODisabled](err); isGSO {
			t.Fatalf("concurrent disable loser must not return duplicate ErrUDPGSODisabled: %v", err)
		}
		pwe, ok := errors.AsType[*neterror.PartialWriteError](err)
		if !ok {
			t.Fatalf("err = %T (%v), want *neterror.PartialWriteError", err, err)
		}
		if pwe.Sent != 3 || !errors.Is(err, net.ErrClosed) {
			t.Fatalf("PartialWriteError = {Sent:%d, Err:%v}, want {Sent:3, Err:net.ErrClosed}", pwe.Sent, pwe.Err)
		}
		if c.txOffload.Load() {
			t.Fatal("txOffload must remain false")
		}
		assertDeliveredPrefix(t, sent, buffs, 3)
	})

	t.Run("concurrent_disable_race_suffix_succeeds", func(t *testing.T) {
		var sent [][]byte
		usoCalls := 0
		c := newWindowsBatchingConn(nil, true, false)
		c.writeMsgHook = func(b, oob []byte, _ netip.AddrPort) (int, int, error) {
			usoCalls++
			if usoCalls == 1 {
				sent = append(sent, append([]byte(nil), b[:200]...), append([]byte(nil), b[200:400]...))
				return 0, len(oob), nil
			}
			c.txOffload.Store(false)
			return 0, 0, windows.WSAEOPNOTSUPP
		}
		c.writeToHook = func(b []byte, _ netip.AddrPort) (int, error) {
			sent = append(sent, append([]byte(nil), b...))
			return len(b), nil
		}
		buffs := makeBuffs([]int{200, 200, 300, 300, 300})
		if err := c.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, packet.GeneveFixedHeaderLength); err != nil {
			t.Fatalf("concurrent disable loser with clean suffix = %v, want nil", err)
		}
		assertDeliveredPrefix(t, sent, buffs, 5)
	})

	t.Run("winner_disable_partial_fallback_error", func(t *testing.T) {
		var sent [][]byte
		usoCalls := 0
		plainCalls := 0
		c := newWindowsBatchingConn(nil, true, false)
		c.writeMsgHook = func(b, oob []byte, _ netip.AddrPort) (int, int, error) {
			usoCalls++
			if usoCalls == 1 {
				sent = append(sent, append([]byte(nil), b[:200]...), append([]byte(nil), b[200:400]...))
				return 0, len(oob), nil
			}
			return 0, 0, windows.WSAEOPNOTSUPP
		}
		c.writeToHook = func(b []byte, _ netip.AddrPort) (int, error) {
			plainCalls++
			if plainCalls == 1 {
				sent = append(sent, append([]byte(nil), b...))
				return len(b), nil
			}
			return 0, net.ErrClosed
		}
		buffs := makeBuffs([]int{200, 200, 300, 300, 300})
		err := c.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, packet.GeneveFixedHeaderLength)
		errGSO, ok := errors.AsType[neterror.ErrUDPGSODisabled](err)
		if !ok {
			t.Fatalf("err = %T (%v), want ErrUDPGSODisabled", err, err)
		}
		pwe, ok := errors.AsType[*neterror.PartialWriteError](errGSO.RetryErr)
		if !ok || pwe.Sent != 3 || !errors.Is(err, net.ErrClosed) {
			t.Fatalf("RetryErr = %T (%v), want *PartialWriteError{Sent:3, Err:net.ErrClosed}", errGSO.RetryErr, errGSO.RetryErr)
		}
		assertDeliveredPrefix(t, sent, buffs, 3)
	})

	t.Run("uncoalesced_partial_error", func(t *testing.T) {
		plainCalls := 0
		c := newWindowsBatchingConn(nil, false, false)
		c.writeToHook = func(b []byte, _ netip.AddrPort) (int, error) {
			plainCalls++
			if plainCalls <= 2 {
				return len(b), nil
			}
			return 0, net.ErrClosed
		}
		buffs := makeBuffs([]int{100, 200, 300, 400})
		err := c.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, packet.GeneveFixedHeaderLength)
		pwe, ok := errors.AsType[*neterror.PartialWriteError](err)
		if !ok || pwe.Sent != 2 || !errors.Is(err, net.ErrClosed) {
			t.Fatalf("err = %T (%v), want *PartialWriteError{Sent:2, Err:net.ErrClosed}", err, err)
		}
	})
}

func TestWindowsUROOverflowMinimumReadBatchSize64(t *testing.T) {
	// 65,535 B coalesced at gsoSize=1000 produces 66 segments (65*1000 + 535),
	// overflowing len(packets) == MinimumReadBatchSize (64) even with gsoSize > 511.
	const totalBytes = 65535
	const gsoSize = 1000
	src := netip.MustParseAddrPort("198.51.100.7:51820")

	raw := make([]byte, totalBytes)
	for i := range raw {
		raw[i] = byte((i*31 + 17) & 0xff)
	}

	readCalls := 0
	c := newWindowsBatchingConn(nil, false, true)
	c.readMsgHook = func(b, oob []byte) (int, int, int, netip.AddrPort, error) {
		readCalls++
		if readCalls > 1 {
			t.Fatalf("unexpected second doReadMsg before pending URO overflow drained")
		}
		n := copy(b, raw)
		hdr := (*windows.WSACMSGHDR)(unsafe.Pointer(&oob[0]))
		hdr.Len = wsaCmsgLen(4)
		hdr.Level = windows.IPPROTO_UDP
		hdr.Type = windows.UDP_COALESCED_INFO
		binary.NativeEndian.PutUint32(oob[wsaCmsgDataOffset:wsaCmsgDataOffset+4], gsoSize)
		return n, int(wsaCmsgSpace(4)), 0, src, nil
	}

	slab := make([]byte, ReadSlabMultiple)
	pkts := make([]ReceivedPacket, MinimumReadBatchSize)

	n1, err := c.ReadBatch(slab, pkts)
	if err != nil {
		t.Fatalf("ReadBatch #1 error = %v", err)
	}
	if n1 != 64 {
		t.Fatalf("ReadBatch #1 count = %d, want 64", n1)
	}
	var reconstructed []byte
	for i := range n1 {
		if pkts[i].Size != gsoSize || pkts[i].Source != src {
			t.Fatalf("pkt %d = {Size:%d, Source:%v}, want {Size:%d, Source:%v}", i, pkts[i].Size, pkts[i].Source, gsoSize, src)
		}
		reconstructed = append(reconstructed, slab[pkts[i].Offset:pkts[i].Offset+pkts[i].Size]...)
	}

	n2, err := c.ReadBatch(slab, pkts)
	if err != nil {
		t.Fatalf("ReadBatch #2 error = %v", err)
	}
	if n2 != 2 {
		t.Fatalf("ReadBatch #2 count = %d, want 2", n2)
	}
	if pkts[0].Size != 1000 || pkts[1].Size != 535 {
		t.Fatalf("tail sizes = [%d, %d], want [1000, 535]", pkts[0].Size, pkts[1].Size)
	}
	for i := range n2 {
		if pkts[i].Source != src {
			t.Fatalf("tail pkt %d source = %v, want %v", i, pkts[i].Source, src)
		}
		reconstructed = append(reconstructed, slab[pkts[i].Offset:pkts[i].Offset+pkts[i].Size]...)
	}
	if readCalls != 1 {
		t.Fatalf("readCalls = %d, want 1", readCalls)
	}
	if !bytes.Equal(reconstructed, raw) {
		t.Fatalf("reconstructed payload mismatch (got %d bytes, want %d)", len(reconstructed), len(raw))
	}
}
