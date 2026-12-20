// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package batching

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/sagernet/tailscale/control/controlknobs"
	"github.com/sagernet/tailscale/feature/buildfeatures"
	"github.com/sagernet/tailscale/net/neterror"
	"github.com/sagernet/tailscale/net/packet"
	"golang.org/x/sys/unix"
)

func TestParseKernelRelease(t *testing.T) {
	tests := []struct {
		release  string
		wantMaj  int
		wantMin  int
		wantPat  int
		wantOK   bool
		wantMmsg bool
		wantGRO  bool
	}{
		{"2.6.32-754.el6.x86_64", 2, 6, 32, true, false, false},
		{"2.6.33", 2, 6, 33, true, true, false},
		{"3.0.0", 3, 0, 0, true, true, false},
		{"4.19.157-android11-2-00001", 4, 19, 157, true, true, false},
		{"5.4.210-android11-2", 5, 4, 210, true, true, false},
		{"5.10.198-android12-9-00050", 5, 10, 198, true, true, false},
		{"5.11.22", 5, 11, 22, true, true, false},
		{"5.12.0", 5, 12, 0, true, true, true},
		{"5.15.104-android13", 5, 15, 104, true, true, true},
		{"6.1.75-android14-11", 6, 1, 75, true, true, true},
		{"6.6-rc1", 6, 6, 0, true, true, true},
		{"6.18.58.1-microsoft-standard-WSL2", 6, 18, 58, true, true, true},
		{"", 0, 0, 0, false, false, false},
		{"bogus", 0, 0, 0, false, false, false},
		{"5", 0, 0, 0, false, false, false},
		{"5.", 0, 0, 0, false, false, false},
	}
	for _, tc := range tests {
		maj, min, pat, ok := parseKernelRelease(tc.release)
		if ok != tc.wantOK || maj != tc.wantMaj || min != tc.wantMin || pat != tc.wantPat {
			t.Errorf("parseKernelRelease(%q) = (%d,%d,%d,%v), want (%d,%d,%d,%v)",
				tc.release, maj, min, pat, ok, tc.wantMaj, tc.wantMin, tc.wantPat, tc.wantOK)
			continue
		}
		if !ok {
			continue
		}
		if got := kernelVersionAtLeast(maj, min, pat, 2, 6, 33); got != tc.wantMmsg {
			t.Errorf("release %q >= 2.6.33 = %v, want %v", tc.release, got, tc.wantMmsg)
		}
		if got := kernelVersionAtLeast(maj, min, pat, 5, 12, 0); got != tc.wantGRO {
			t.Errorf("release %q >= 5.12.0 = %v, want %v", tc.release, got, tc.wantGRO)
		}
	}

	maj, min, pat, ok := kernelVersion()
	if !ok || maj < 2 {
		t.Fatalf("live kernelVersion() = (%d,%d,%d,%v), expected valid Linux kernel", maj, min, pat, ok)
	}
	t.Logf("running kernel version: %d.%d.%d", maj, min, pat)
}

func TestStructLayoutsAndSockaddrRoundTrip(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) == 8 {
		if got := unsafe.Sizeof(unix.Iovec{}); got != 16 {
			t.Fatalf("64-bit sizeof(unix.Iovec) = %d, want 16", got)
		}
		if got := unsafe.Sizeof(unix.Msghdr{}); got != 56 {
			t.Fatalf("64-bit sizeof(unix.Msghdr) = %d, want 56", got)
		}
		if got := unsafe.Sizeof(unix.Mmsghdr{}); got != 64 {
			t.Fatalf("64-bit sizeof(unix.Mmsghdr) = %d, want 64", got)
		}
	} else {
		if got := unsafe.Sizeof(unix.Iovec{}); got != 8 {
			t.Fatalf("32-bit sizeof(unix.Iovec) = %d, want 8", got)
		}
		if got := unsafe.Sizeof(unix.Msghdr{}); got != 28 {
			t.Fatalf("32-bit sizeof(unix.Msghdr) = %d, want 28", got)
		}
		if got := unsafe.Sizeof(unix.Mmsghdr{}); got != 32 {
			t.Fatalf("32-bit sizeof(unix.Mmsghdr) = %d, want 32", got)
		}
	}

	var sa rawSockaddr
	// IPv4 round-trip on udp4
	v4 := netip.MustParseAddrPort("192.0.2.42:51820")
	nlen, isV6Wire, err := encodeSockaddr(&sa, v4, false)
	if err != nil || nlen != unix.SizeofSockaddrInet4 || isV6Wire {
		t.Fatalf("encodeSockaddr(v4, udp4) = (%d, %v, %v)", nlen, isV6Wire, err)
	}
	got, err := decodeSockaddr(&sa, nlen)
	if err != nil || got != v4 {
		t.Fatalf("decodeSockaddr(v4) = (%v, %v), want %v", got, err, v4)
	}

	// IPv4-in-IPv6 unmapped on udp4
	v4in6 := netip.AddrPortFrom(netip.AddrFrom16(v4.Addr().As16()), 51820)
	nlen, isV6Wire, err = encodeSockaddr(&sa, v4in6, false)
	if err != nil || nlen != unix.SizeofSockaddrInet4 || isV6Wire {
		t.Fatalf("encodeSockaddr(v4in6, udp4) = (%d, %v, %v)", nlen, isV6Wire, err)
	}
	got, err = decodeSockaddr(&sa, nlen)
	if err != nil || got != v4 {
		t.Fatalf("decodeSockaddr(v4in6->v4) = (%v, %v), want %v", got, err, v4)
	}

	// IPv6 round-trip on udp6
	v6 := netip.MustParseAddrPort("[2001:db8::1]:65535")
	nlen, isV6Wire, err = encodeSockaddr(&sa, v6, true)
	if err != nil || nlen != unix.SizeofSockaddrInet6 || !isV6Wire {
		t.Fatalf("encodeSockaddr(v6, udp6) = (%d, %v, %v)", nlen, isV6Wire, err)
	}
	got, err = decodeSockaddr(&sa, nlen)
	if err != nil || got != v6 {
		t.Fatalf("decodeSockaddr(v6) = (%v, %v), want %v", got, err, v6)
	}

	// IPv4 mapped on udp6 dual-stack socket -> isIPv6Wire must be false
	nlen, isV6Wire, err = encodeSockaddr(&sa, v4, true)
	if err != nil || nlen != unix.SizeofSockaddrInet6 || isV6Wire {
		t.Fatalf("encodeSockaddr(v4, udp6) = (%d, %v, %v)", nlen, isV6Wire, err)
	}
	got, err = decodeSockaddr(&sa, nlen)
	if err != nil || !got.Addr().Is4In6() || got.Addr().Unmap() != v4.Addr() || got.Port() != v4.Port() {
		t.Fatalf("decodeSockaddr(v4-on-v6) = (%v, %v)", got, err)
	}

	// Zero-allocation guarantee for common IPv4 & IPv6 encode/decode.
	if allocs := testing.AllocsPerRun(100, func() {
		l, _, _ := encodeSockaddr(&sa, v4, false)
		_, _ = decodeSockaddr(&sa, l)
		l, _, _ = encodeSockaddr(&sa, v6, true)
		_, _ = decodeSockaddr(&sa, l)
	}); allocs != 0 {
		t.Fatalf("encode/decodeSockaddr allocated %.1f times/op, want 0", allocs)
	}
}

func TestNeterrorClassifications(t *testing.T) {
	for _, errno := range []unix.Errno{unix.EIO, unix.EINVAL, unix.ENOPROTOOPT, unix.EOPNOTSUPP} {
		if !neterror.ShouldDisableUDPGSO(os.NewSyscallError("sendmmsg", errno)) {
			t.Errorf("ShouldDisableUDPGSO(SyscallError(%v)) = false, want true", errno)
		}
		if !neterror.ShouldDisableUDPGSO(errno) {
			t.Errorf("ShouldDisableUDPGSO(%v) = false, want true", errno)
		}
	}
	for _, errno := range []unix.Errno{unix.EMSGSIZE, unix.EPERM, unix.EAGAIN, unix.ENOSYS} {
		if neterror.ShouldDisableUDPGSO(os.NewSyscallError("sendmmsg", errno)) {
			t.Errorf("ShouldDisableUDPGSO(SyscallError(%v)) = true, want false", errno)
		}
	}
	if !neterror.TreatAsLostUDP(os.NewSyscallError("sendmmsg", unix.EPERM)) {
		t.Errorf("TreatAsLostUDP(EPERM) = false, want true on %s", runtime.GOOS)
	}
}

func newLoopbackPair(t *testing.T, network, addr string, knobs *controlknobs.Knobs) (*linuxBatchingConn, *linuxBatchingConn, netip.AddrPort) {
	t.Helper()
	udpAddr, err := net.ResolveUDPAddr(network, addr)
	if err != nil {
		t.Fatalf("ResolveUDPAddr(%s, %s): %v", network, addr, err)
	}
	c1Raw, err := net.ListenUDP(network, udpAddr)
	if err != nil {
		t.Skipf("ListenUDP(%s, %s) unavailable: %v", network, addr, err)
	}
	c2Raw, err := net.ListenUDP(network, udpAddr)
	if err != nil {
		c1Raw.Close()
		t.Skipf("ListenUDP(%s, %s) unavailable: %v", network, addr, err)
	}
	u1 := TryUpgradeToConn(c1Raw, network, "", knobs)
	u2 := TryUpgradeToConn(c2Raw, network, "", knobs)
	lc1, ok1 := u1.(*linuxBatchingConn)
	lc2, ok2 := u2.(*linuxBatchingConn)
	if !ok1 || !ok2 {
		c1Raw.Close()
		c2Raw.Close()
		t.Fatalf("TryUpgradeToConn did not upgrade *net.UDPConn (ok1=%v ok2=%v)", ok1, ok2)
	}
	t.Cleanup(func() {
		lc1.Close()
		lc2.Close()
	})
	dst := lc2.LocalAddr().(*net.UDPAddr).AddrPort()
	return lc1, lc2, dst
}

func makeTestPayloads(offset int, sizes []int) [][]byte {
	buffs := make([][]byte, len(sizes))
	for i, sz := range sizes {
		b := make([]byte, offset+sz)
		for j := range sz {
			b[offset+j] = byte((i*31 + j*7 + 13) & 0xff)
		}
		if sz >= 4 {
			binary.BigEndian.PutUint32(b[offset:], uint32(i))
		}
		buffs[i] = b
	}
	return buffs
}

func readAllPackets(t *testing.T, c *linuxBatchingConn, wantCount int, timeout time.Duration) (payloads [][]byte, sources []netip.AddrPort, readCalls int) {
	t.Helper()
	slab := make([]byte, 2*ReadSlabMultiple)
	pkts := make([]ReceivedPacket, MaximumWriteBatchSize)
	deadline := time.Now().Add(timeout)
	_ = c.SetReadDeadline(deadline)
	for len(payloads) < wantCount {
		n, err := c.ReadBatch(slab, pkts)
		readCalls++
		if err != nil {
			t.Fatalf("ReadBatch after %d/%d packets: %v", len(payloads), wantCount, err)
		}
		for i := range n {
			p := pkts[i]
			if p.Offset < 0 || p.Size < 0 || p.Offset+p.Size > len(slab) {
				t.Fatalf("packet %d out of slab bounds: offset=%d size=%d slab=%d", i, p.Offset, p.Size, len(slab))
			}
			cp := make([]byte, p.Size)
			copy(cp, slab[p.Offset:p.Offset+p.Size])
			payloads = append(payloads, cp)
			sources = append(sources, p.Source)
		}
	}
	return payloads, sources, readCalls
}

func TestLiveLoopbackGSOAndGRO(t *testing.T) {
	tx, rx, dst := newLoopbackPair(t, "udp4", "127.0.0.1:0", nil)
	t.Logf("txOffload=%v rxOffload=%v", tx.txOffload.Load(), rx.rxOffload)

	const offset = 16
	// Mix of equal-length GSO runs + smaller tails + varied lengths (100 packets total).
	sizes := make([]int, 0, 100)
	for range 48 {
		sizes = append(sizes, 1280)
	}
	sizes = append(sizes, 500) // smaller tail ends first GSO run
	for range 48 {
		sizes = append(sizes, 1280)
	}
	sizes = append(sizes, 100, 900, 400) // ascending then descending

	buffs := makeTestPayloads(offset, sizes)
	if err := tx.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, offset); err != nil {
		t.Fatalf("WriteBatchTo: %v", err)
	}

	got, srcs, calls := readAllPackets(t, rx, len(sizes), 3*time.Second)
	t.Logf("received %d packets in %d ReadBatch call(s)", len(got), calls)
	txAddr := tx.LocalAddr().(*net.UDPAddr).AddrPort()
	// Verify exact-once, bit-for-bit delivery of all 100 packets. Under Linux
	// UDP_GRO, napi_gro_receive can occasionally deliver a GRO_NORMAL packet
	// ahead of a held GRO bucket on loopback, so match packets by their
	// embedded 4-byte sequence ID rather than requiring strict FIFO order.
	seen := make([]bool, len(sizes))
	for k, pkt := range got {
		if len(pkt) < 4 {
			t.Fatalf("received packet %d too short: len=%d", k, len(pkt))
		}
		id := int(binary.BigEndian.Uint32(pkt[:4]))
		if id < 0 || id >= len(sizes) {
			t.Fatalf("received packet %d has out-of-range id=%d (len=%d)", k, id, len(pkt))
		}
		if seen[id] {
			t.Fatalf("duplicate packet id=%d received", id)
		}
		seen[id] = true
		if len(pkt) != sizes[id] {
			t.Fatalf("packet id=%d len = %d, want %d", id, len(pkt), sizes[id])
		}
		if !bytes.Equal(pkt, buffs[id][offset:]) {
			t.Fatalf("packet id=%d payload mismatch", id)
		}
		if srcs[k] != txAddr {
			t.Fatalf("packet id=%d source = %v, want %v", id, srcs[k], txAddr)
		}
	}
}

func TestLiveLoopbackIPv6AndGeneve(t *testing.T) {
	tx, rx, dst := newLoopbackPair(t, "udp6", "[::1]:0", nil)

	const offset = packet.GeneveFixedHeaderLength
	var gh packet.GeneveHeader
	gh.Protocol = packet.GeneveProtocolWireGuard
	gh.VNI.Set(0x123456)

	sizes := make([]int, 16)
	for i := range sizes {
		sizes[i] = 1200
	}
	buffs := makeTestPayloads(offset, sizes)
	if err := tx.WriteBatchTo(buffs, dst, gh, offset); err != nil {
		t.Fatalf("WriteBatchTo IPv6+Geneve: %v", err)
	}

	got, _, _ := readAllPackets(t, rx, len(sizes), 3*time.Second)
	var wantHdr [packet.GeneveFixedHeaderLength]byte
	if err := gh.Encode(wantHdr[:]); err != nil {
		t.Fatalf("GeneveHeader.Encode: %v", err)
	}
	for i := range sizes {
		if len(got[i]) != offset+sizes[i] {
			t.Fatalf("packet %d len = %d, want %d", i, len(got[i]), offset+sizes[i])
		}
		if !bytes.Equal(got[i][:offset], wantHdr[:]) {
			t.Fatalf("packet %d Geneve header mismatch: got %x want %x", i, got[i][:offset], wantHdr[:])
		}
		if !bytes.Equal(got[i][offset:], buffs[i][offset:]) {
			t.Fatalf("packet %d payload mismatch", i)
		}
	}
}

func TestNeverGSOEqualTailSentinel(t *testing.T) {
	knobs := &controlknobs.Knobs{}
	knobs.NeverGSOEqualTail.Store(true)
	tx, rx, dst := newLoopbackPair(t, "udp4", "127.0.0.1:0", knobs)
	if !tx.txOffload.Load() {
		t.Skip("kernel does not support UDP_SEGMENT")
	}

	const offset = 8
	// Batch of 10 equal-length packets >= threshold (8): should append 1 sentinel byte (0x07).
	sizes := make([]int, 10)
	for i := range sizes {
		sizes[i] = 256
	}
	buffs := makeTestPayloads(offset, sizes)
	if err := tx.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, offset); err != nil {
		t.Fatalf("WriteBatchTo: %v", err)
	}

	got, _, _ := readAllPackets(t, rx, len(sizes)+1, 3*time.Second)
	for i := range sizes {
		if !bytes.Equal(got[i], buffs[i][offset:]) {
			t.Fatalf("packet %d payload mismatch", i)
		}
	}
	if !bytes.Equal(got[len(sizes)], neverGSOEqualTailSentinelPayload) {
		t.Fatalf("sentinel packet = %x, want %x", got[len(sizes)], neverGSOEqualTailSentinelPayload)
	}
}

func TestLiveNonGROBatchingAndEmptyPacket(t *testing.T) {
	knobs := &controlknobs.Knobs{}
	knobs.DisableUDPGRO.Store(true)
	knobs.DisableUDPGSO.Store(true)
	tx, rx, dst := newLoopbackPair(t, "udp4", "127.0.0.1:0", knobs)
	if tx.txOffload.Load() || rx.rxOffload {
		t.Fatalf("expected GSO/GRO disabled via knobs, got tx=%v rx=%v", tx.txOffload.Load(), rx.rxOffload)
	}

	const offset = 0
	sizes := []int{0, 64, 128, 256, 512, 1024, 1280, 1408}
	buffs := makeTestPayloads(offset, sizes)
	if err := tx.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, offset); err != nil {
		t.Fatalf("WriteBatchTo non-GSO: %v", err)
	}

	got, _, calls := readAllPackets(t, rx, len(sizes), 3*time.Second)
	t.Logf("non-GRO received %d packets in %d ReadBatch call(s)", len(got), calls)
	for i, wantSize := range sizes {
		if len(got[i]) != wantSize || !bytes.Equal(got[i], buffs[i]) {
			t.Fatalf("packet %d mismatch: got len %d want %d", i, len(got[i]), wantSize)
		}
	}
}

func TestMmsgFallbackENOSYSAndEPERM(t *testing.T) {
	t.Run("recvmmsg_ENOSYS", func(t *testing.T) {
		tx, rx, dst := newLoopbackPair(t, "udp4", "127.0.0.1:0", nil)
		var recvmmsgCalls atomic.Int32
		rx.testHooks = &mmsgTestHooks{
			recvmmsg: func(fd uintptr, hs []unix.Mmsghdr) (int, error) {
				recvmmsgCalls.Add(1)
				return 0, unix.ENOSYS
			},
		}
		buffs := makeTestPayloads(0, []int{128, 128, 128, 128})
		if err := tx.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, 0); err != nil {
			t.Fatalf("WriteBatchTo: %v", err)
		}
		got, _, _ := readAllPackets(t, rx, len(buffs), 3*time.Second)
		if !rx.mmsgDisabled.Load() {
			t.Fatal("expected rx.mmsgDisabled == true after ENOSYS")
		}
		if len(got) != len(buffs) {
			t.Fatalf("got %d packets, want %d", len(got), len(buffs))
		}
		// Second batch should not call recvmmsg at all.
		if err := tx.WriteBatchTo(buffs[:2], dst, packet.GeneveHeader{}, 0); err != nil {
			t.Fatalf("WriteBatchTo #2: %v", err)
		}
		_, _, _ = readAllPackets(t, rx, 2, 3*time.Second)
		if calls := recvmmsgCalls.Load(); calls != 1 {
			t.Fatalf("recvmmsg called %d times, want exactly 1", calls)
		}
	})

	t.Run("recvmmsg_EPERM", func(t *testing.T) {
		tx, rx, dst := newLoopbackPair(t, "udp4", "127.0.0.1:0", nil)
		rx.testHooks = &mmsgTestHooks{
			recvmmsg: func(fd uintptr, hs []unix.Mmsghdr) (int, error) {
				return 0, unix.EPERM
			},
		}
		buffs := makeTestPayloads(0, []int{200, 200})
		if err := tx.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, 0); err != nil {
			t.Fatalf("WriteBatchTo: %v", err)
		}
		got, _, _ := readAllPackets(t, rx, 2, 3*time.Second)
		if !rx.mmsgDisabled.Load() || len(got) != 2 {
			t.Fatalf("expected fallback to recvmsg: mmsgDisabled=%v got=%d", rx.mmsgDisabled.Load(), len(got))
		}
	})

	t.Run("sendmmsg_ENOSYS", func(t *testing.T) {
		tx, rx, dst := newLoopbackPair(t, "udp4", "127.0.0.1:0", nil)
		var sendmmsgCalls atomic.Int32
		tx.testHooks = &mmsgTestHooks{
			sendmmsg: func(fd uintptr, hs []unix.Mmsghdr) (int, error) {
				sendmmsgCalls.Add(1)
				return 0, unix.ENOSYS
			},
		}
		buffs := makeTestPayloads(0, []int{256, 256, 128, 256})
		if err := tx.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, 0); err != nil {
			t.Fatalf("WriteBatchTo: %v", err)
		}
		if !tx.mmsgDisabled.Load() {
			t.Fatal("expected tx.mmsgDisabled == true after ENOSYS")
		}
		got, _, _ := readAllPackets(t, rx, len(buffs), 3*time.Second)
		for i := range buffs {
			if !bytes.Equal(got[i], buffs[i]) {
				t.Fatalf("packet %d mismatch", i)
			}
		}
		if err := tx.WriteBatchTo(buffs[:1], dst, packet.GeneveHeader{}, 0); err != nil {
			t.Fatalf("WriteBatchTo #2: %v", err)
		}
		_, _, _ = readAllPackets(t, rx, 1, 3*time.Second)
		if calls := sendmmsgCalls.Load(); calls != 1 {
			t.Fatalf("sendmmsg called %d times, want 1", calls)
		}
	})

	t.Run("sendmmsg_seccomp_EPERM_vs_firewall_EPERM", func(t *testing.T) {
		// Case 1: seccomp blocks sendmmsg with EPERM, sendmsg succeeds -> disables mmsg permanently.
		tx, rx, dst := newLoopbackPair(t, "udp4", "127.0.0.1:0", nil)
		tx.testHooks = &mmsgTestHooks{
			sendmmsg: func(fd uintptr, hs []unix.Mmsghdr) (int, error) {
				return 0, unix.EPERM
			},
		}
		buffs := makeTestPayloads(0, []int{100, 100})
		if err := tx.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, 0); err != nil {
			t.Fatalf("WriteBatchTo seccomp EPERM: %v", err)
		}
		if !tx.mmsgDisabled.Load() {
			t.Fatal("expected mmsgDisabled == true when sendmmsg EPERM fell back to working sendmsg")
		}
		_, _, _ = readAllPackets(t, rx, 2, 3*time.Second)

		// Case 2: firewall returns EPERM on BOTH sendmmsg and sendmsg -> preserves mmsgDisabled == false!
		tx2, _, dst2 := newLoopbackPair(t, "udp4", "127.0.0.1:0", nil)
		tx2.testHooks = &mmsgTestHooks{
			sendmmsg: func(fd uintptr, hs []unix.Mmsghdr) (int, error) {
				return 0, unix.EPERM
			},
			sendmsg: func(fd uintptr, hdr *unix.Msghdr) (int, error) {
				return 0, unix.EPERM
			},
		}
		err := tx2.WriteBatchTo(buffs, dst2, packet.GeneveHeader{}, 0)
		if !errors.Is(err, unix.EPERM) || !neterror.TreatAsLostUDP(err) {
			t.Fatalf("expected EPERM/TreatAsLostUDP, got %v", err)
		}
		if tx2.mmsgDisabled.Load() {
			t.Fatal("firewall EPERM must NOT permanently disable mmsg")
		}
	})
}

func TestTransientEMSGSIZEAndPermanentGSODisable(t *testing.T) {
	t.Run("transient_EMSGSIZE_keeps_txOffload_and_no_duplicates", func(t *testing.T) {
		tx, rx, dst := newLoopbackPair(t, "udp4", "127.0.0.1:0", nil)
		tx.txOffload.Store(true)

		// Batch produces 2 GSO messages: [1000, 1000, 500] and [1000, 1000].
		// Simulate first GSO message succeeding (return 1), then second failing with EMSGSIZE.
		var calls atomic.Int32
		tx.testHooks = &mmsgTestHooks{
			sendmmsg: func(fd uintptr, hs []unix.Mmsghdr) (int, error) {
				c := calls.Add(1)
				if c == 1 && len(hs) == 2 {
					// Send only hs[0] for real.
					return rawSendmmsg(fd, hs[:1])
				}
				if c == 2 && len(hs) == 1 && hs[0].Hdr.Controllen > 0 {
					return 0, unix.EMSGSIZE
				}
				return rawSendmmsg(fd, hs)
			},
		}

		buffs := makeTestPayloads(0, []int{1000, 1000, 500, 1000, 1000})
		if err := tx.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, 0); err != nil {
			t.Fatalf("WriteBatchTo transient EMSGSIZE: %v", err)
		}
		if !tx.txOffload.Load() {
			t.Fatal("transient EMSGSIZE must NOT permanently disable txOffload")
		}
		got, _, _ := readAllPackets(t, rx, len(buffs), 3*time.Second)
		for i := range buffs {
			if !bytes.Equal(got[i], buffs[i]) {
				t.Fatalf("packet %d mismatch (len got=%d want=%d)", i, len(got[i]), len(buffs[i]))
			}
		}
		// Ensure no extra duplicate packets arrived.
		_ = rx.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		slab := make([]byte, ReadSlabMultiple)
		pkts := make([]ReceivedPacket, MinimumReadBatchSize)
		if n, err := rx.ReadBatch(slab, pkts); err == nil || n != 0 {
			t.Fatalf("unexpected duplicate packets: n=%d err=%v", n, err)
		}
	})

	for _, errno := range []unix.Errno{unix.EIO, unix.EINVAL, unix.ENOPROTOOPT, unix.EOPNOTSUPP} {
		t.Run("permanent_disable_"+errno.Error(), func(t *testing.T) {
			tx, rx, dst := newLoopbackPair(t, "udp4", "127.0.0.1:0", nil)
			tx.txOffload.Store(true)
			tx.testHooks = &mmsgTestHooks{
				sendmmsg: func(fd uintptr, hs []unix.Mmsghdr) (int, error) {
					if hs[0].Hdr.Controllen > 0 {
						return 0, errno
					}
					return rawSendmmsg(fd, hs)
				},
			}
			buffs := makeTestPayloads(0, []int{300, 300, 300})
			err := tx.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, 0)
			errGSO, ok := errors.AsType[neterror.ErrUDPGSODisabled](err)
			if !ok {
				t.Fatalf("expected ErrUDPGSODisabled, got %T: %v", err, err)
			}
			if errGSO.RetryErr != nil {
				t.Fatalf("expected nil RetryErr, got %v", errGSO.RetryErr)
			}
			if tx.txOffload.Load() {
				t.Fatalf("expected txOffload == false after %v", errno)
			}
			got, _, _ := readAllPackets(t, rx, len(buffs), 3*time.Second)
			for i := range buffs {
				if !bytes.Equal(got[i], buffs[i]) {
					t.Fatalf("packet %d mismatch", i)
				}
			}
		})
	}

	t.Run("non_GSO_EINVAL_does_not_disable_txOffload", func(t *testing.T) {
		tx, _, dst := newLoopbackPair(t, "udp4", "127.0.0.1:0", nil)
		tx.txOffload.Store(true)
		tx.testHooks = &mmsgTestHooks{
			sendmmsg: func(fd uintptr, hs []unix.Mmsghdr) (int, error) {
				return 0, unix.EINVAL
			},
		}
		// Single packet -> hasGSO == false.
		buffs := makeTestPayloads(0, []int{200})
		err := tx.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, 0)
		if !errors.Is(err, unix.EINVAL) {
			t.Fatalf("expected EINVAL, got %v", err)
		}
		if !tx.txOffload.Load() {
			t.Fatal("non-GSO EINVAL must not disable txOffload")
		}
	})
}

func TestReadBatchDeadlineCloseAndValidation(t *testing.T) {
	_, rx, _ := newLoopbackPair(t, "udp4", "127.0.0.1:0", nil)

	// Precondition validation.
	if _, err := rx.ReadBatch(make([]byte, ReadSlabMultiple-1), make([]ReceivedPacket, MinimumReadBatchSize)); err == nil {
		t.Fatal("expected error for short slab")
	}
	if _, err := rx.ReadBatch(make([]byte, ReadSlabMultiple), make([]ReceivedPacket, MinimumReadBatchSize-1)); err == nil {
		t.Fatal("expected error for short packets slice")
	}

	slab := make([]byte, 2*ReadSlabMultiple)
	pkts := make([]ReceivedPacket, MaximumWriteBatchSize)

	// SetReadDeadline must unblock ReadBatch cleanly via netpoller.
	_ = rx.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	start := time.Now()
	_, err := rx.ReadBatch(slab, pkts)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected ErrDeadlineExceeded, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("SetReadDeadline took too long: %v", elapsed)
	}

	// Close() from another goroutine must unblock ReadBatch cleanly.
	_ = rx.SetReadDeadline(time.Time{})
	done := make(chan error, 1)
	go func() {
		_, rerr := rx.ReadBatch(slab, pkts)
		done <- rerr
	}()
	time.Sleep(25 * time.Millisecond)
	_ = rx.Close()
	select {
	case rerr := <-done:
		if !errors.Is(rerr, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed after Close(), got %v", rerr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadBatch did not unblock after Close()")
	}
}

func TestSteadyStateZeroAllocs(t *testing.T) {
	tx, rx, dst := newLoopbackPair(t, "udp4", "127.0.0.1:0", nil)
	buffs := makeTestPayloads(0, []int{512, 512, 512, 512})
	slab := make([]byte, 2*ReadSlabMultiple)
	pkts := make([]ReceivedPacket, MaximumWriteBatchSize)
	_ = rx.SetReadDeadline(time.Now().Add(5 * time.Second))

	// Warm up sync.Pool.
	if err := tx.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, 0); err != nil {
		t.Fatalf("warmup write: %v", err)
	}
	for got := 0; got < len(buffs); {
		n, err := rx.ReadBatch(slab, pkts)
		if err != nil {
			t.Fatalf("warmup read: %v", err)
		}
		got += n
	}

	allocs := testing.AllocsPerRun(50, func() {
		if err := tx.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, 0); err != nil {
			t.Fatalf("write: %v", err)
		}
		for got := 0; got < len(buffs); {
			n, err := rx.ReadBatch(slab, pkts)
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			got += n
		}
	})
	if allocs != 0 {
		t.Fatalf("steady-state WriteBatchTo+ReadBatch allocated %.1f allocs/op, want 0", allocs)
	}
}

func TestRXQOverflowsMetricGating(t *testing.T) {
	udpAddr, err := net.ResolveUDPAddr("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ResolveUDPAddr: %v", err)
	}
	raw, err := net.ListenUDP("udp4", udpAddr)
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	u := TryUpgradeToConn(raw, "udp4", "test_batching_rxq_overflows", nil)
	lc, ok := u.(*linuxBatchingConn)
	if !ok {
		raw.Close()
		t.Fatal("TryUpgradeToConn did not upgrade *net.UDPConn")
	}
	t.Cleanup(func() { lc.Close() })

	var sockVal int
	var sockErr error
	if err := lc.rc.Control(func(fd uintptr) {
		sockVal, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RXQ_OVFL)
	}); err != nil {
		t.Fatalf("Control: %v", err)
	}
	if sockErr != nil {
		t.Fatalf("GetsockoptInt(SO_RXQ_OVFL): %v", sockErr)
	}
	if buildfeatures.HasClientMetrics {
		if lc.rxqOverflowsMetric == nil || sockVal == 0 {
			t.Fatalf("HasClientMetrics=true: expected rxqOverflowsMetric!=nil and SO_RXQ_OVFL!=0, got metric=%v sockVal=%d", lc.rxqOverflowsMetric, sockVal)
		}
	} else {
		if lc.rxqOverflowsMetric != nil || sockVal != 0 {
			t.Fatalf("HasClientMetrics=false: expected rxqOverflowsMetric==nil and SO_RXQ_OVFL==0, got metric=%v sockVal=%d", lc.rxqOverflowsMetric, sockVal)
		}
	}
}

func setGROSizeInControl(control *[]byte, gsoSize uint16) {
	*control = (*control)[:0]
	space := unix.CmsgSpace(2)
	if cap(*control) < int(unsafe.Sizeof(unix.Cmsghdr{})) || cap(*control) < space {
		return
	}
	*control = (*control)[:space]
	clear(*control)
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&(*control)[0]))
	hdr.Level = unix.SOL_UDP
	hdr.Type = unix.UDP_GRO
	hdr.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16((*control)[unix.SizeofCmsghdr:], gsoSize)
}

func TestFillReceivedPacketsTruncationAndCtrunc(t *testing.T) {
	addrA := netip.MustParseAddrPort("192.0.2.1:51820")
	addrBad := netip.MustParseAddrPort("192.0.2.99:51820")
	addrB := netip.MustParseAddrPort("192.0.2.2:51820")

	setSlot := func(b *msgsBatch, idx int, src netip.AddrPort, msgLen uint32, flags int32) {
		nlen, _, err := encodeSockaddr(&b.rxAddrs[idx], src, false)
		if err != nil {
			t.Fatalf("encodeSockaddr: %v", err)
		}
		b.hs[idx] = unix.Mmsghdr{
			Hdr: unix.Msghdr{
				Name:    (*byte)(unsafe.Pointer(&b.rxAddrs[idx])),
				Namelen: nlen,
				Flags:   flags,
			},
			Len: msgLen,
		}
	}

	t.Run("mixed_batch_MSG_TRUNC_preserves_neighbors", func(t *testing.T) {
		for _, rxOffload := range []bool{false, true} {
			const slotSize = 4096
			b := newMsgsBatch(nil)
			setSlot(b, 0, addrA, 128, 0)
			setSlot(b, 1, addrBad, 4096, unix.MSG_TRUNC)
			setSlot(b, 2, addrB, 256, 0)

			pkts := make([]ReceivedPacket, MinimumReadBatchSize)
			n, err := fillReceivedPackets(b, 3, slotSize, pkts, rxOffload)
			if err != nil {
				t.Fatalf("rxOffload=%v: unexpected err: %v", rxOffload, err)
			}
			if n != 2 {
				t.Fatalf("rxOffload=%v: got n=%d, want 2 (only valid_A and valid_B)", rxOffload, n)
			}
			want0 := ReceivedPacket{Offset: 0, Size: 128, Source: addrA}
			want1 := ReceivedPacket{Offset: 2 * slotSize, Size: 256, Source: addrB}
			if pkts[0] != want0 {
				t.Fatalf("rxOffload=%v: pkts[0] = %+v, want %+v", rxOffload, pkts[0], want0)
			}
			if pkts[1] != want1 {
				t.Fatalf("rxOffload=%v: pkts[1] = %+v, want %+v", rxOffload, pkts[1], want1)
			}
		}
	})

	t.Run("mixed_batch_MSG_CTRUNC_missing_GRO_metadata_preserves_neighbors", func(t *testing.T) {
		const slotSize = groEnabledSlotSize
		b := newMsgsBatch(nil)
		setSlot(b, 0, addrA, 128, 0)
		// Missing UDP_GRO metadata (Controllen == 0) with MSG_CTRUNC set on GRO socket.
		setSlot(b, 1, addrBad, 4096, unix.MSG_CTRUNC)
		setSlot(b, 2, addrB, 256, 0)

		pkts := make([]ReceivedPacket, MinimumReadBatchSize)
		n, err := fillReceivedPackets(b, 3, slotSize, pkts, true)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if n != 2 {
			t.Fatalf("got n=%d, want 2 (only valid_A and valid_B)", n)
		}
		want0 := ReceivedPacket{Offset: 0, Size: 128, Source: addrA}
		want1 := ReceivedPacket{Offset: 2 * slotSize, Size: 256, Source: addrB}
		if pkts[0] != want0 {
			t.Fatalf("pkts[0] = %+v, want %+v", pkts[0], want0)
		}
		if pkts[1] != want1 {
			t.Fatalf("pkts[1] = %+v, want %+v", pkts[1], want1)
		}
	})

	t.Run("mixed_batch_MSG_CTRUNC_truncated_oob_preserves_neighbors", func(t *testing.T) {
		const slotSize = groEnabledSlotSize
		b := newMsgsBatch(nil)
		setSlot(b, 0, addrA, 128, 0)
		setSlot(b, 1, addrBad, 4096, unix.MSG_CTRUNC)
		// Construct a truncated cmsg header whose declared Len exceeds Controllen.
		oob := b.oobSlot(1)
		clear(oob)
		hdr := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
		hdr.Level = unix.SOL_SOCKET
		hdr.Type = unix.SO_RXQ_OVFL
		hdr.SetLen(unix.CmsgLen(4) + 16)
		b.hs[1].Hdr.Control = &oob[0]
		b.hs[1].Hdr.SetControllen(unix.SizeofCmsghdr + 2)
		setSlot(b, 2, addrB, 256, 0)

		pkts := make([]ReceivedPacket, MinimumReadBatchSize)
		n, err := fillReceivedPackets(b, 3, slotSize, pkts, true)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if n != 2 {
			t.Fatalf("got n=%d, want 2", n)
		}
		if pkts[0].Source != addrA || pkts[0].Size != 128 || pkts[1].Source != addrB || pkts[1].Size != 256 {
			t.Fatalf("unexpected packets: %+v", pkts[:n])
		}
	})

	t.Run("MSG_CTRUNC_with_present_UDP_GRO_splits_cleanly", func(t *testing.T) {
		const slotSize = groEnabledSlotSize
		b := newMsgsBatch(nil)
		setSlot(b, 0, addrA, 2500, unix.MSG_CTRUNC)
		oob := b.oobSlot(0)
		setGROSizeInControl(&oob, 1000)
		b.hs[0].Hdr.Control = &oob[0]
		b.hs[0].Hdr.SetControllen(len(oob))

		pkts := make([]ReceivedPacket, MinimumReadBatchSize)
		n, err := fillReceivedPackets(b, 1, slotSize, pkts, true)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if n != 3 {
			t.Fatalf("got n=%d, want 3", n)
		}
		want := []ReceivedPacket{
			{Offset: 0, Size: 1000, Source: addrA},
			{Offset: 1000, Size: 1000, Source: addrA},
			{Offset: 2000, Size: 500, Source: addrA},
		}
		for i, w := range want {
			if pkts[i] != w {
				t.Fatalf("pkts[%d] = %+v, want %+v", i, pkts[i], w)
			}
		}
	})

	t.Run("MSG_TRUNC_overrides_present_UDP_GRO", func(t *testing.T) {
		b := newMsgsBatch(nil)
		setSlot(b, 0, addrBad, 2500, unix.MSG_TRUNC|unix.MSG_CTRUNC)
		oob := b.oobSlot(0)
		setGROSizeInControl(&oob, 1000)
		b.hs[0].Hdr.Control = &oob[0]
		b.hs[0].Hdr.SetControllen(len(oob))

		pkts := make([]ReceivedPacket, MinimumReadBatchSize)
		n, err := fillReceivedPackets(b, 1, groEnabledSlotSize, pkts, true)
		if err != nil || n != 0 {
			t.Fatalf("got (%d, %v), want (0, nil)", n, err)
		}
	})

	t.Run("MSG_CTRUNC_non_GRO_socket_accepted", func(t *testing.T) {
		b := newMsgsBatch(nil)
		setSlot(b, 0, addrA, 256, unix.MSG_CTRUNC)

		pkts := make([]ReceivedPacket, MinimumReadBatchSize)
		n, err := fillReceivedPackets(b, 1, 4096, pkts, false)
		if err != nil || n != 1 {
			t.Fatalf("got (%d, %v), want (1, nil)", n, err)
		}
		if pkts[0].Size != 256 || pkts[0].Source != addrA {
			t.Fatalf("pkts[0] = %+v, want size=256 src=%v", pkts[0], addrA)
		}
	})
}

func TestReadBatchMixedTruncationAndAllDiscardedLoop(t *testing.T) {
	fillHookMsg := func(t *testing.T, msg *unix.Mmsghdr, src netip.AddrPort, payload []byte, flags int32) {
		t.Helper()
		dstBuf := unsafe.Slice(msg.Hdr.Iov.Base, int(msg.Hdr.Iov.Len))
		if len(payload) > len(dstBuf) {
			t.Fatalf("payload len %d exceeds slot len %d", len(payload), len(dstBuf))
		}
		copy(dstBuf, payload)
		nlen, _, err := encodeSockaddr((*rawSockaddr)(unsafe.Pointer(msg.Hdr.Name)), src, false)
		if err != nil {
			t.Fatalf("encodeSockaddr: %v", err)
		}
		msg.Hdr.Namelen = nlen
		msg.Hdr.Flags = flags
		msg.Hdr.SetControllen(0)
		msg.Len = uint32(len(payload))
	}

	t.Run("ReadBatch_mixed_MSG_TRUNC_preserves_neighbors", func(t *testing.T) {
		knobs := &controlknobs.Knobs{}
		knobs.DisableUDPGRO.Store(true)
		tx, rx, dst := newLoopbackPair(t, "udp4", "127.0.0.1:0", knobs)

		validA := bytes.Repeat([]byte{0xAA}, 128)
		truncMid := bytes.Repeat([]byte{0x55}, 4096)
		validB := bytes.Repeat([]byte{0xBB}, 256)
		srcA := netip.MustParseAddrPort("198.51.100.1:40001")
		srcBad := netip.MustParseAddrPort("198.51.100.2:40002")
		srcB := netip.MustParseAddrPort("198.51.100.3:40003")

		var calls atomic.Int32
		rx.testHooks = &mmsgTestHooks{
			recvmmsg: func(fd uintptr, hs []unix.Mmsghdr) (int, error) {
				if calls.Add(1) > 1 {
					return 0, unix.EAGAIN
				}
				if len(hs) < 3 {
					t.Errorf("expected at least 3 recvmmsg slots, got %d", len(hs))
					return 0, unix.EINVAL
				}
				fillHookMsg(t, &hs[0], srcA, validA, 0)
				fillHookMsg(t, &hs[1], srcBad, truncMid, unix.MSG_TRUNC)
				fillHookMsg(t, &hs[2], srcB, validB, 0)
				return 3, nil
			},
		}
		// Trigger netpoller readability with a tiny wakeup packet.
		if _, err := tx.WriteToUDPAddrPort([]byte{1}, dst); err != nil {
			t.Fatalf("wakeup write: %v", err)
		}

		slab := make([]byte, 2*ReadSlabMultiple)
		pkts := make([]ReceivedPacket, MaximumWriteBatchSize)
		_ = rx.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := rx.ReadBatch(slab, pkts)
		if err != nil {
			t.Fatalf("ReadBatch: %v", err)
		}
		if n != 2 {
			t.Fatalf("ReadBatch got n=%d, want 2", n)
		}
		got0 := slab[pkts[0].Offset : pkts[0].Offset+pkts[0].Size]
		got1 := slab[pkts[1].Offset : pkts[1].Offset+pkts[1].Size]
		if !bytes.Equal(got0, validA) || pkts[0].Source != srcA {
			t.Fatalf("pkt 0 mismatch: len=%d src=%v", len(got0), pkts[0].Source)
		}
		if !bytes.Equal(got1, validB) || pkts[1].Source != srcB {
			t.Fatalf("pkt 1 mismatch: len=%d src=%v", len(got1), pkts[1].Source)
		}
	})

	t.Run("ReadBatch_mixed_MSG_CTRUNC_preserves_neighbors", func(t *testing.T) {
		tx, rx, dst := newLoopbackPair(t, "udp4", "127.0.0.1:0", nil)
		rx.rxOffload = true

		validA := bytes.Repeat([]byte{0x11}, 128)
		ctruncMid := bytes.Repeat([]byte{0x22}, 4096)
		validB := bytes.Repeat([]byte{0x33}, 256)
		srcA := netip.MustParseAddrPort("198.51.100.10:41001")
		srcBad := netip.MustParseAddrPort("198.51.100.11:41002")
		srcB := netip.MustParseAddrPort("198.51.100.12:41003")

		// Use 3*ReadSlabMultiple slab and 3*MinimumReadBatchSize pkts so maxMsgCount == 3 with GRO enabled.
		var calls atomic.Int32
		rx.testHooks = &mmsgTestHooks{
			recvmmsg: func(fd uintptr, hs []unix.Mmsghdr) (int, error) {
				if calls.Add(1) > 1 {
					return 0, unix.EAGAIN
				}
				if len(hs) < 3 {
					t.Errorf("expected at least 3 recvmmsg slots, got %d", len(hs))
					return 0, unix.EINVAL
				}
				fillHookMsg(t, &hs[0], srcA, validA, 0)
				fillHookMsg(t, &hs[1], srcBad, ctruncMid, unix.MSG_CTRUNC)
				fillHookMsg(t, &hs[2], srcB, validB, 0)
				return 3, nil
			},
		}
		if _, err := tx.WriteToUDPAddrPort([]byte{1}, dst); err != nil {
			t.Fatalf("wakeup write: %v", err)
		}

		slab := make([]byte, 3*ReadSlabMultiple)
		pkts := make([]ReceivedPacket, 3*MinimumReadBatchSize)
		_ = rx.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := rx.ReadBatch(slab, pkts)
		if err != nil {
			t.Fatalf("ReadBatch: %v", err)
		}
		if n != 2 {
			t.Fatalf("ReadBatch got n=%d, want 2", n)
		}
		got0 := slab[pkts[0].Offset : pkts[0].Offset+pkts[0].Size]
		got1 := slab[pkts[1].Offset : pkts[1].Offset+pkts[1].Size]
		if !bytes.Equal(got0, validA) || pkts[0].Source != srcA {
			t.Fatalf("pkt 0 mismatch: len=%d src=%v", len(got0), pkts[0].Source)
		}
		if !bytes.Equal(got1, validB) || pkts[1].Source != srcB {
			t.Fatalf("pkt 1 mismatch: len=%d src=%v", len(got1), pkts[1].Source)
		}
	})

	t.Run("ReadBatch_loops_when_entire_batch_discarded", func(t *testing.T) {
		tx, rx, dst := newLoopbackPair(t, "udp4", "127.0.0.1:0", nil)
		validC := bytes.Repeat([]byte{0xCC}, 192)
		srcBad := netip.MustParseAddrPort("198.51.100.20:42001")
		srcC := netip.MustParseAddrPort("198.51.100.21:42002")

		var calls atomic.Int32
		rx.testHooks = &mmsgTestHooks{
			recvmmsg: func(fd uintptr, hs []unix.Mmsghdr) (int, error) {
				switch calls.Add(1) {
				case 1:
					fillHookMsg(t, &hs[0], srcBad, bytes.Repeat([]byte{0xEE}, 512), unix.MSG_TRUNC)
					return 1, nil
				case 2:
					fillHookMsg(t, &hs[0], srcC, validC, 0)
					return 1, nil
				default:
					return 0, unix.EAGAIN
				}
			},
		}
		if _, err := tx.WriteToUDPAddrPort([]byte{1}, dst); err != nil {
			t.Fatalf("wakeup write: %v", err)
		}

		slab := make([]byte, 2*ReadSlabMultiple)
		pkts := make([]ReceivedPacket, MaximumWriteBatchSize)
		_ = rx.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := rx.ReadBatch(slab, pkts)
		if err != nil {
			t.Fatalf("ReadBatch: %v", err)
		}
		if n != 1 {
			t.Fatalf("ReadBatch got n=%d, want 1", n)
		}
		if gotCalls := calls.Load(); gotCalls != 2 {
			t.Fatalf("recvmmsg called %d times, want 2 (discarded batch + next valid batch)", gotCalls)
		}
		got := slab[pkts[0].Offset : pkts[0].Offset+pkts[0].Size]
		if !bytes.Equal(got, validC) || pkts[0].Source != srcC {
			t.Fatalf("pkt 0 mismatch: len=%d src=%v", len(got), pkts[0].Source)
		}
	})

	t.Run("live_loopback_nonGRO_MSG_TRUNC_discards_oversized_preserves_neighbors", func(t *testing.T) {
		knobs := &controlknobs.Knobs{}
		knobs.DisableUDPGRO.Store(true)
		knobs.DisableUDPGSO.Store(true)
		tx, rx, dst := newLoopbackPair(t, "udp4", "127.0.0.1:0", knobs)

		validA := makeTestPayloads(0, []int{200})[0]
		oversized := bytes.Repeat([]byte{0x77}, groDisabledSlotSizeForOS()+512)
		validB := makeTestPayloads(0, []int{300})[0]
		validB[0] = 0xFE

		if _, err := tx.WriteToUDPAddrPort(validA, dst); err != nil {
			t.Fatalf("send validA: %v", err)
		}
		if _, err := tx.WriteToUDPAddrPort(oversized, dst); err != nil {
			if errors.Is(err, unix.EMSGSIZE) {
				t.Skipf("loopback MTU rejected %d-byte datagram: %v", len(oversized), err)
			}
			t.Fatalf("send oversized: %v", err)
		}
		if _, err := tx.WriteToUDPAddrPort(validB, dst); err != nil {
			t.Fatalf("send validB: %v", err)
		}

		got, _, _ := readAllPackets(t, rx, 2, 3*time.Second)
		if !bytes.Equal(got[0], validA) {
			t.Fatalf("pkt 0 mismatch: got len %d want %d", len(got[0]), len(validA))
		}
		if !bytes.Equal(got[1], validB) {
			t.Fatalf("pkt 1 mismatch: got len %d want %d", len(got[1]), len(validB))
		}
		// Ensure the truncated oversized packet was discarded and nothing else remains.
		_ = rx.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		slab := make([]byte, ReadSlabMultiple)
		pkts := make([]ReceivedPacket, MinimumReadBatchSize)
		if n, err := rx.ReadBatch(slab, pkts); err == nil || n != 0 {
			t.Fatalf("expected no extra packets after discarding oversized datagram, got n=%d err=%v", n, err)
		}
	})
}

func TestMixedBatchPlainErrorIsolation(t *testing.T) {
	t.Run("plain_msg0_EINVAL_before_GSO_msg1_preserves_txOffload", func(t *testing.T) {
		tx, _, dst := newLoopbackPair(t, "udp4", "127.0.0.1:0", nil)
		tx.txOffload.Store(true)

		var calls atomic.Int32
		tx.testHooks = &mmsgTestHooks{
			sendmmsg: func(fd uintptr, hs []unix.Mmsghdr) (int, error) {
				calls.Add(1)
				if len(hs) != 2 {
					t.Errorf("expected 2 coalesced messages ([100] plain, [1000,1000] GSO), got %d", len(hs))
				} else {
					if hs[0].Hdr.Controllen != 0 {
						t.Errorf("expected hs[0] plain (Controllen==0), got %d", hs[0].Hdr.Controllen)
					}
					if hs[1].Hdr.Controllen == 0 {
						t.Errorf("expected hs[1] GSO (Controllen>0), got 0")
					}
				}
				return 0, unix.EINVAL
			},
		}

		// Exact Codex P1-2 case: [100, 1000, 1000] -> msg 0 plain, msg 1 GSO.
		buffs := makeTestPayloads(0, []int{100, 1000, 1000})
		err := tx.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, 0)
		if !errors.Is(err, unix.EINVAL) {
			t.Fatalf("expected EINVAL, got %T: %v", err, err)
		}
		if _, isDisabled := errors.AsType[neterror.ErrUDPGSODisabled](err); isDisabled {
			t.Fatalf("plain msg 0 EINVAL must NOT return ErrUDPGSODisabled, got %v", err)
		}
		if !tx.txOffload.Load() {
			t.Fatal("plain msg 0 EINVAL must NOT disable txOffload")
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("sendmmsg called %d times, want 1 (no fallback retry)", got)
		}
	})

	t.Run("plain_msg0_EMSGSIZE_before_GSO_msg1_no_retry_preserves_txOffload", func(t *testing.T) {
		tx, _, dst := newLoopbackPair(t, "udp4", "127.0.0.1:0", nil)
		tx.txOffload.Store(true)

		var calls atomic.Int32
		tx.testHooks = &mmsgTestHooks{
			sendmmsg: func(fd uintptr, hs []unix.Mmsghdr) (int, error) {
				calls.Add(1)
				if len(hs) != 2 || hs[0].Hdr.Controllen != 0 || hs[1].Hdr.Controllen == 0 {
					t.Errorf("unexpected mixed batch layout: len=%d ctrl0=%d ctrl1=%d", len(hs), hs[0].Hdr.Controllen, hs[len(hs)-1].Hdr.Controllen)
				}
				return 0, unix.EMSGSIZE
			},
		}

		buffs := makeTestPayloads(0, []int{100, 1000, 1000})
		err := tx.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, 0)
		if !errors.Is(err, unix.EMSGSIZE) {
			t.Fatalf("expected EMSGSIZE, got %T: %v", err, err)
		}
		if !tx.txOffload.Load() {
			t.Fatal("plain msg 0 EMSGSIZE must NOT disable txOffload")
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("sendmmsg called %d times, want 1 (no uncoalesced retry for plain EMSGSIZE)", got)
		}
	})

	t.Run("plain_msg0_succeeds_GSO_msg1_EINVAL_disables_and_retries_suffix_exact_once", func(t *testing.T) {
		tx, rx, dst := newLoopbackPair(t, "udp4", "127.0.0.1:0", nil)
		tx.txOffload.Store(true)

		var calls atomic.Int32
		tx.testHooks = &mmsgTestHooks{
			sendmmsg: func(fd uintptr, hs []unix.Mmsghdr) (int, error) {
				switch calls.Add(1) {
				case 1:
					if len(hs) != 2 || hs[0].Hdr.Controllen != 0 || hs[1].Hdr.Controllen == 0 {
						t.Errorf("call 1: unexpected layout len=%d", len(hs))
					}
					// Send plain msg 0 for real.
					return rawSendmmsg(fd, hs[:1])
				case 2:
					if len(hs) != 1 || hs[0].Hdr.Controllen == 0 {
						t.Errorf("call 2: expected 1 GSO msg, got len=%d ctrl=%d", len(hs), hs[0].Hdr.Controllen)
					}
					return 0, unix.EINVAL
				case 3:
					// Suffix retry must contain ONLY the 2 unsent 1000-byte packets, uncoalesced.
					if len(hs) != 2 || hs[0].Hdr.Controllen != 0 || hs[1].Hdr.Controllen != 0 {
						t.Errorf("call 3: expected 2 plain suffix messages, got len=%d", len(hs))
					}
					return rawSendmmsg(fd, hs)
				default:
					t.Errorf("unexpected extra sendmmsg call")
					return 0, unix.EIO
				}
			},
		}

		buffs := makeTestPayloads(0, []int{100, 1000, 1000})
		err := tx.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, 0)
		errGSO, ok := errors.AsType[neterror.ErrUDPGSODisabled](err)
		if !ok {
			t.Fatalf("expected ErrUDPGSODisabled, got %T: %v", err, err)
		}
		if errGSO.RetryErr != nil {
			t.Fatalf("expected nil RetryErr, got %v", errGSO.RetryErr)
		}
		if tx.txOffload.Load() {
			t.Fatal("expected txOffload == false after GSO msg 1 EINVAL")
		}
		if gotCalls := calls.Load(); gotCalls != 3 {
			t.Fatalf("sendmmsg called %d times, want 3", gotCalls)
		}

		got, _, _ := readAllPackets(t, rx, len(buffs), 3*time.Second)
		for i := range buffs {
			if !bytes.Equal(got[i], buffs[i]) {
				t.Fatalf("packet %d mismatch: got len %d want %d", i, len(got[i]), len(buffs[i]))
			}
		}
		// Ensure no duplicate of packet 0 was sent.
		_ = rx.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		slab := make([]byte, ReadSlabMultiple)
		pkts := make([]ReceivedPacket, MinimumReadBatchSize)
		if n, err := rx.ReadBatch(slab, pkts); err == nil || n != 0 {
			t.Fatalf("unexpected duplicate packets: n=%d err=%v", n, err)
		}
	})

	for _, errno := range []unix.Errno{unix.EINVAL, unix.EMSGSIZE} {
		t.Run("GSO_msg0_succeeds_plain_msg1_"+errno.Error()+"_preserves_txOffload", func(t *testing.T) {
			tx, rx, dst := newLoopbackPair(t, "udp4", "127.0.0.1:0", nil)
			tx.txOffload.Store(true)

			var calls atomic.Int32
			tx.testHooks = &mmsgTestHooks{
				sendmmsg: func(fd uintptr, hs []unix.Mmsghdr) (int, error) {
					switch calls.Add(1) {
					case 1:
						if len(hs) != 2 || hs[0].Hdr.Controllen == 0 || hs[1].Hdr.Controllen != 0 {
							t.Errorf("call 1: expected [GSO, plain], got len=%d", len(hs))
						}
						return rawSendmmsg(fd, hs[:1])
					case 2:
						if len(hs) != 1 || hs[0].Hdr.Controllen != 0 {
							t.Errorf("call 2: expected 1 plain msg, got len=%d ctrl=%d", len(hs), hs[0].Hdr.Controllen)
						}
						return 0, errno
					default:
						t.Errorf("unexpected retry call after plain msg 1 %v", errno)
						return 0, unix.EIO
					}
				},
			}

			// [1000, 1000, 500] coalesces into GSO msg 0; [1200] is plain msg 1.
			buffs := makeTestPayloads(0, []int{1000, 1000, 500, 1200})
			err := tx.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, 0)
			if !errors.Is(err, errno) {
				t.Fatalf("expected %v, got %T: %v", errno, err, err)
			}
			if _, isDisabled := errors.AsType[neterror.ErrUDPGSODisabled](err); isDisabled {
				t.Fatalf("plain msg 1 %v must NOT return ErrUDPGSODisabled", errno)
			}
			if !tx.txOffload.Load() {
				t.Fatalf("plain msg 1 %v must NOT disable txOffload", errno)
			}
			if gotCalls := calls.Load(); gotCalls != 2 {
				t.Fatalf("sendmmsg called %d times, want 2 (no retry)", gotCalls)
			}
			got, _, _ := readAllPackets(t, rx, 3, 3*time.Second)
			for i := range 3 {
				if !bytes.Equal(got[i], buffs[i]) {
					t.Fatalf("prefix packet %d mismatch", i)
				}
			}
		})
	}
}

func TestLinuxPartialWriteProgress(t *testing.T) {
	t.Run("mixed_GSO_plain_partial_error", func(t *testing.T) {
		tx, rx, dst := newLoopbackPair(t, "udp4", "127.0.0.1:0", nil)
		tx.txOffload.Store(true)

		var calls atomic.Int32
		tx.testHooks = &mmsgTestHooks{
			sendmmsg: func(fd uintptr, hs []unix.Mmsghdr) (int, error) {
				switch calls.Add(1) {
				case 1:
					if len(hs) != 2 {
						t.Errorf("call 1: len(hs) = %d, want 2", len(hs))
					}
					return rawSendmmsg(fd, hs[:1])
				case 2:
					return 0, unix.ENETUNREACH
				default:
					t.Errorf("unexpected extra sendmmsg call")
					return 0, unix.EIO
				}
			},
		}

		// [1000, 1000, 500] coalesces into hs[0] (3 orig datagrams); [1200, 1200] into hs[1].
		buffs := makeTestPayloads(0, []int{1000, 1000, 500, 1200, 1200})
		err := tx.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, 0)
		pwe, ok := errors.AsType[*neterror.PartialWriteError](err)
		if !ok {
			t.Fatalf("err = %T (%v), want *neterror.PartialWriteError", err, err)
		}
		if pwe.Sent != 3 || !errors.Is(err, unix.ENETUNREACH) {
			t.Fatalf("PartialWriteError = {Sent:%d, Err:%v}, want {Sent:3, Err:ENETUNREACH}", pwe.Sent, pwe.Err)
		}
		if !tx.txOffload.Load() {
			t.Fatal("ordinary ENETUNREACH must preserve txOffload")
		}
		got, _, _ := readAllPackets(t, rx, 3, 3*time.Second)
		for i := range 3 {
			if !bytes.Equal(got[i], buffs[i]) {
				t.Fatalf("prefix packet %d mismatch", i)
			}
		}
	})

	t.Run("transient_EMSGSIZE_partial_fallback_error", func(t *testing.T) {
		tx, rx, dst := newLoopbackPair(t, "udp4", "127.0.0.1:0", nil)
		tx.txOffload.Store(true)

		var calls atomic.Int32
		tx.testHooks = &mmsgTestHooks{
			sendmmsg: func(fd uintptr, hs []unix.Mmsghdr) (int, error) {
				switch calls.Add(1) {
				case 1:
					// Send hs[0] = GSO [1000, 1000, 500] (3 orig datagrams).
					return rawSendmmsg(fd, hs[:1])
				case 2:
					// hs[1] = GSO [1000, 1000, 1000] hits transient EMSGSIZE.
					if len(hs) != 1 || hs[0].Hdr.Controllen == 0 {
						t.Errorf("call 2: expected 1 GSO msg, got len=%d", len(hs))
					}
					return 0, unix.EMSGSIZE
				case 3:
					// Uncoalesced retry of remaining 3 datagrams: send only 1.
					if len(hs) != 3 || hs[0].Hdr.Controllen != 0 {
						t.Errorf("call 3: expected 3 plain msgs, got len=%d", len(hs))
					}
					return rawSendmmsg(fd, hs[:1])
				case 4:
					return 0, unix.ENETUNREACH
				default:
					t.Errorf("unexpected extra sendmmsg call")
					return 0, unix.EIO
				}
			},
		}

		buffs := makeTestPayloads(0, []int{1000, 1000, 500, 1000, 1000, 1000})
		err := tx.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, 0)
		pwe, ok := errors.AsType[*neterror.PartialWriteError](err)
		if !ok {
			t.Fatalf("err = %T (%v), want *neterror.PartialWriteError", err, err)
		}
		if pwe.Sent != 4 || !errors.Is(err, unix.ENETUNREACH) {
			t.Fatalf("PartialWriteError = {Sent:%d, Err:%v}, want {Sent:4, Err:ENETUNREACH}", pwe.Sent, pwe.Err)
		}
		if !tx.txOffload.Load() {
			t.Fatal("transient EMSGSIZE must preserve txOffload")
		}
		got, _, _ := readAllPackets(t, rx, 4, 3*time.Second)
		for i := range 4 {
			if !bytes.Equal(got[i], buffs[i]) {
				t.Fatalf("packet %d mismatch", i)
			}
		}
	})

	t.Run("concurrent_GSO_disable_race_partial_fallback_error", func(t *testing.T) {
		tx, rx, dst := newLoopbackPair(t, "udp4", "127.0.0.1:0", nil)
		tx.txOffload.Store(true)

		var calls atomic.Int32
		tx.testHooks = &mmsgTestHooks{
			sendmmsg: func(fd uintptr, hs []unix.Mmsghdr) (int, error) {
				switch calls.Add(1) {
				case 1:
					return rawSendmmsg(fd, hs[:1])
				case 2:
					// Simulate another goroutine winning txOffload.Swap(false) first.
					tx.txOffload.Store(false)
					return 0, unix.EIO
				case 3:
					if len(hs) != 3 || hs[0].Hdr.Controllen != 0 {
						t.Errorf("call 3: expected 3 plain suffix msgs, got len=%d", len(hs))
					}
					return rawSendmmsg(fd, hs[:1])
				case 4:
					return 0, unix.ENETUNREACH
				default:
					t.Errorf("unexpected extra sendmmsg call")
					return 0, unix.EIO
				}
			},
		}

		buffs := makeTestPayloads(0, []int{1000, 1000, 500, 1000, 1000, 1000})
		err := tx.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, 0)
		if _, isGSO := errors.AsType[neterror.ErrUDPGSODisabled](err); isGSO {
			t.Fatalf("concurrent disable loser must not return duplicate ErrUDPGSODisabled: %v", err)
		}
		pwe, ok := errors.AsType[*neterror.PartialWriteError](err)
		if !ok {
			t.Fatalf("err = %T (%v), want *neterror.PartialWriteError", err, err)
		}
		if pwe.Sent != 4 || !errors.Is(err, unix.ENETUNREACH) {
			t.Fatalf("PartialWriteError = {Sent:%d, Err:%v}, want {Sent:4, Err:ENETUNREACH}", pwe.Sent, pwe.Err)
		}
		if tx.txOffload.Load() {
			t.Fatal("txOffload must remain false")
		}
		got, _, _ := readAllPackets(t, rx, 4, 3*time.Second)
		for i := range 4 {
			if !bytes.Equal(got[i], buffs[i]) {
				t.Fatalf("packet %d mismatch", i)
			}
		}
	})

	t.Run("concurrent_GSO_disable_race_suffix_succeeds", func(t *testing.T) {
		tx, rx, dst := newLoopbackPair(t, "udp4", "127.0.0.1:0", nil)
		tx.txOffload.Store(true)

		var calls atomic.Int32
		tx.testHooks = &mmsgTestHooks{
			sendmmsg: func(fd uintptr, hs []unix.Mmsghdr) (int, error) {
				switch calls.Add(1) {
				case 1:
					return rawSendmmsg(fd, hs[:1])
				case 2:
					tx.txOffload.Store(false)
					return 0, unix.EIO
				case 3:
					return rawSendmmsg(fd, hs)
				default:
					t.Errorf("unexpected extra sendmmsg call")
					return 0, unix.EIO
				}
			},
		}

		buffs := makeTestPayloads(0, []int{1000, 1000, 500, 1000, 1000, 1000})
		if err := tx.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, 0); err != nil {
			t.Fatalf("concurrent disable loser with clean suffix = %v, want nil", err)
		}
		got, _, _ := readAllPackets(t, rx, len(buffs), 3*time.Second)
		for i := range buffs {
			if !bytes.Equal(got[i], buffs[i]) {
				t.Fatalf("packet %d mismatch", i)
			}
		}
	})

	t.Run("winner_GSO_disable_partial_fallback_error", func(t *testing.T) {
		tx, rx, dst := newLoopbackPair(t, "udp4", "127.0.0.1:0", nil)
		tx.txOffload.Store(true)

		var calls atomic.Int32
		tx.testHooks = &mmsgTestHooks{
			sendmmsg: func(fd uintptr, hs []unix.Mmsghdr) (int, error) {
				switch calls.Add(1) {
				case 1:
					return rawSendmmsg(fd, hs[:1])
				case 2:
					return 0, unix.EIO
				case 3:
					return rawSendmmsg(fd, hs[:1])
				case 4:
					return 0, unix.ENETUNREACH
				default:
					t.Errorf("unexpected extra sendmmsg call")
					return 0, unix.EIO
				}
			},
		}

		buffs := makeTestPayloads(0, []int{1000, 1000, 500, 1000, 1000, 1000})
		err := tx.WriteBatchTo(buffs, dst, packet.GeneveHeader{}, 0)
		errGSO, ok := errors.AsType[neterror.ErrUDPGSODisabled](err)
		if !ok {
			t.Fatalf("err = %T (%v), want ErrUDPGSODisabled", err, err)
		}
		pwe, ok := errors.AsType[*neterror.PartialWriteError](errGSO.RetryErr)
		if !ok || pwe.Sent != 4 || !errors.Is(err, unix.ENETUNREACH) {
			t.Fatalf("RetryErr = %T (%v), want *PartialWriteError{Sent:4, Err:ENETUNREACH}", errGSO.RetryErr, errGSO.RetryErr)
		}
		got, _, _ := readAllPackets(t, rx, 4, 3*time.Second)
		for i := range 4 {
			if !bytes.Equal(got[i], buffs[i]) {
				t.Fatalf("packet %d mismatch", i)
			}
		}
	})
}
