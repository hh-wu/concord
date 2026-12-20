// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package batching

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/sagernet/tailscale/control/controlknobs"
	"github.com/sagernet/tailscale/envknob"
	"github.com/sagernet/tailscale/net/netaddr"
	"github.com/sagernet/tailscale/net/neterror"
	"github.com/sagernet/tailscale/net/packet"
	"github.com/sagernet/tailscale/types/nettype"
	"golang.org/x/sys/windows"
)

const (
	// minWin10USOBuild is Windows 10 version 2004 (build 19041), the minimum
	// Windows build supporting UDP_SEND_MSG_SIZE (USO) and
	// UDP_RECV_MAX_COALESCED_SIZE / UDP_COALESCED_INFO (URO).
	minWin10USOBuild = 19041

	// winUSOMaxSegments caps the number of datagrams coalesced into a single
	// WSASendMsg UDP_SEND_MSG_SIZE call, matching Linux's UDP_MAX_SEGMENTS.
	winUSOMaxSegments = 64

	// Maximum UDP payload lengths above which the kernel returns WSAEMSGSIZE.
	maxIPv4PayloadLen = 1<<16 - 1 - 20 - 8 // 65507
	maxIPv6PayloadLen = 1<<16 - 1 - 8      // 65527
)

// Windows WSACMSGHDR alignment helpers matching ws2def.h macros:
//   - WSA_CMSGHDR_ALIGN aligns to unsafe.Alignof(windows.WSACMSGHDR{})
//   - WSA_CMSGDATA_ALIGN aligns to MAX_NATURAL_ALIGNMENT (unsafe.Sizeof(uintptr(0)))
const (
	wsaCmsgHdrSize    = unsafe.Sizeof(windows.WSACMSGHDR{})
	wsaCmsgHdrAlign   = unsafe.Alignof(windows.WSACMSGHDR{})
	wsaCmsgDataAlign  = unsafe.Sizeof(uintptr(0))
	wsaCmsgDataOffset = (wsaCmsgHdrSize + wsaCmsgDataAlign - 1) &^ (wsaCmsgDataAlign - 1)
)

// Compile-time assertions verifying WSACMSGHDR + uint32 fits in our aligned
// stack buffers (32 B TX, 128 B RX).
const (
	_ = uint(32 - (wsaCmsgDataOffset + 4))
	_ = uint(128 - (wsaCmsgDataOffset + 4))
)

func wsaCmsgAlignUp(n, align uintptr) uintptr {
	return (n + align - 1) &^ (align - 1)
}

func wsaCmsgLen(dataLen uintptr) uintptr {
	return wsaCmsgDataOffset + dataLen
}

func wsaCmsgSpace(dataLen uintptr) uintptr {
	return wsaCmsgAlignUp(wsaCmsgHdrSize+wsaCmsgAlignUp(dataLen, wsaCmsgHdrAlign), wsaCmsgDataAlign)
}

func setUSOSizeInControl(oob []byte, segSize uint32) []byte {
	space := wsaCmsgSpace(4)
	out := oob[:space]
	clear(out)
	hdr := (*windows.WSACMSGHDR)(unsafe.Pointer(&out[0]))
	hdr.Len = wsaCmsgLen(4)
	hdr.Level = windows.IPPROTO_UDP
	hdr.Type = windows.UDP_SEND_MSG_SIZE
	binary.NativeEndian.PutUint32(out[wsaCmsgDataOffset:wsaCmsgDataOffset+4], segSize)
	return out
}

func parseUROCmsg(ctrl []byte) (segSize int, ok bool) {
	off := uintptr(0)
	limit := uintptr(len(ctrl))
	for off+wsaCmsgHdrSize <= limit {
		var hdr windows.WSACMSGHDR
		copy(unsafe.Slice((*byte)(unsafe.Pointer(&hdr)), wsaCmsgHdrSize), ctrl[off:])
		if hdr.Len < wsaCmsgHdrSize || hdr.Len > limit-off {
			break
		}
		if hdr.Level == windows.IPPROTO_UDP && hdr.Type == windows.UDP_COALESCED_INFO && hdr.Len >= wsaCmsgDataOffset+4 {
			val := binary.NativeEndian.Uint32(ctrl[off+wsaCmsgDataOffset : off+wsaCmsgDataOffset+4])
			return int(val), true
		}
		step := wsaCmsgAlignUp(hdr.Len, wsaCmsgHdrAlign)
		if step == 0 || step > limit-off {
			break
		}
		off += step
	}
	return 0, false
}

// Compile-time interface assertions.
var (
	_ Conn         = (*windowsBatchingConn)(nil)
	_ syscall.Conn = (*windowsBatchingConn)(nil)
)

// windowsBatchingConn wraps a *net.UDPConn on Windows 10 v2004+ / Windows 11
// to accelerate batched TX via UDP Segmentation Offload (UDP_SEND_MSG_SIZE)
// and batched RX via UDP Receive Segment Coalescing Offload
// (UDP_RECV_MAX_COALESCED_SIZE / UDP_COALESCED_INFO) using Go's async IOCP
// ReadMsgUDPAddrPort / WriteMsgUDPAddrPort netpoller methods.
type windowsBatchingConn struct {
	pc        *net.UDPConn
	rxOffload bool
	txOffload atomic.Bool
	txPool    sync.Pool // *winTxScratch

	// Optional test hooks; nil in production so hot-path calls invoke c.pc directly
	// with zero method-value closure overhead.
	writeMsgHook func(b, oob []byte, addr netip.AddrPort) (int, int, error)
	writeToHook  func(b []byte, addr netip.AddrPort) (int, error)
	readMsgHook  func(b, oob []byte) (int, int, int, netip.AddrPort, error)
	readFromHook func(b []byte) (int, netip.AddrPort, error)

	readOpMu       sync.Mutex
	rxOOB          [16]uint64 // 128-byte, 8-byte-aligned RX control message buffer
	pendingBuf     []byte     // lazily allocated on URO overflow when ceil(rn/gsoSize) > len(packets) (any len(packets) >= MinimumReadBatchSize)
	pendingOff     int
	pendingEnd     int
	pendingGSOSize int
	pendingSource  netip.AddrPort
}

type winTxScratch struct {
	buf [ReadSlabMultiple]byte
	oob [4]uint64 // 32-byte, 8-byte-aligned TX control message buffer
}

func newWindowsBatchingConn(uc *net.UDPConn, hasTX, hasRX bool) *windowsBatchingConn {
	c := &windowsBatchingConn{
		pc:        uc,
		rxOffload: hasRX,
		txPool: sync.Pool{
			New: func() any {
				return new(winTxScratch)
			},
		},
	}
	c.txOffload.Store(hasTX)
	return c
}

func (c *windowsBatchingConn) doWriteMsg(b, oob []byte, addr netip.AddrPort) (int, int, error) {
	if c.writeMsgHook != nil {
		return c.writeMsgHook(b, oob, addr)
	}
	return c.pc.WriteMsgUDPAddrPort(b, oob, addr)
}

func (c *windowsBatchingConn) doWriteTo(b []byte, addr netip.AddrPort) (int, error) {
	if c.writeToHook != nil {
		return c.writeToHook(b, addr)
	}
	return c.pc.WriteToUDPAddrPort(b, addr)
}

func (c *windowsBatchingConn) doReadMsg(b, oob []byte) (int, int, int, netip.AddrPort, error) {
	if c.readMsgHook != nil {
		return c.readMsgHook(b, oob)
	}
	return c.pc.ReadMsgUDPAddrPort(b, oob)
}

func (c *windowsBatchingConn) doReadFrom(b []byte) (int, netip.AddrPort, error) {
	if c.readFromHook != nil {
		return c.readFromHook(b)
	}
	return c.pc.ReadFromUDPAddrPort(b)
}

func (c *windowsBatchingConn) ReadFromUDPAddrPort(p []byte) (int, netip.AddrPort, error) {
	return 0, netip.AddrPort{}, errors.New("single packet reads are unsupported")
}

func (c *windowsBatchingConn) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	return c.pc.WriteToUDPAddrPort(b, addr)
}

func (c *windowsBatchingConn) LocalAddr() net.Addr {
	return c.pc.LocalAddr().(*net.UDPAddr)
}

func (c *windowsBatchingConn) Close() error {
	return c.pc.Close()
}

func (c *windowsBatchingConn) SetDeadline(t time.Time) error {
	return c.pc.SetDeadline(t)
}

func (c *windowsBatchingConn) SetReadDeadline(t time.Time) error {
	return c.pc.SetReadDeadline(t)
}

func (c *windowsBatchingConn) SetWriteDeadline(t time.Time) error {
	return c.pc.SetWriteDeadline(t)
}

func (c *windowsBatchingConn) SyscallConn() (syscall.RawConn, error) {
	return c.pc.SyscallConn()
}

func (c *windowsBatchingConn) localAddrString() string {
	if c.pc == nil {
		return "<test>"
	}
	return c.pc.LocalAddr().String()
}

func slicePacket(buff []byte, geneve packet.GeneveHeader, vniIsSet bool, offset int) ([]byte, error) {
	if vniIsSet {
		start := offset - packet.GeneveFixedHeaderLength
		if start < 0 || start+packet.GeneveFixedHeaderLength > len(buff) {
			return nil, io.ErrShortBuffer
		}
		if err := geneve.Encode(buff[start:]); err != nil {
			return nil, err
		}
		return buff[start:], nil
	}
	if offset < 0 || offset > len(buff) {
		return nil, io.ErrShortBuffer
	}
	return buff[offset:], nil
}

func (c *windowsBatchingConn) writeUncoalesced(buffs [][]byte, addr netip.AddrPort, geneve packet.GeneveHeader, vniIsSet bool, offset int) (int, error) {
	for i, buff := range buffs {
		pkt, err := slicePacket(buff, geneve, vniIsSet, offset)
		if err != nil {
			return i, err
		}
		if _, err := c.doWriteTo(pkt, addr); err != nil {
			return i, err
		}
	}
	return len(buffs), nil
}

// WriteBatchTo writes buffs to addr, coalescing maximal uniform-size runs (with
// an optional smaller final tail datagram) via Windows UDP Segmentation Offload
// (WSASendMsg + UDP_SEND_MSG_SIZE) when TX offload is enabled.
//
// Concord: every non-ErrUDPGSODisabled error is wrapped in *neterror.PartialWriteError
// with the exact count of leading original datagrams handed off so rebinds retry
// only the provably unsent suffix.
func (c *windowsBatchingConn) WriteBatchTo(buffs [][]byte, addr netip.AddrPort, geneve packet.GeneveHeader, offset int) error {
	if len(buffs) == 0 {
		return nil
	}
	vniIsSet := geneve.VNI.IsSet()
	if len(buffs) == 1 && !vniIsSet {
		if offset < 0 || offset > len(buffs[0]) {
			return &neterror.PartialWriteError{Sent: 0, Err: io.ErrShortBuffer}
		}
		if _, err := c.doWriteTo(buffs[0][offset:], addr); err != nil {
			return &neterror.PartialWriteError{Sent: 0, Err: err}
		}
		return nil
	}
	if !c.txOffload.Load() || len(buffs) == 1 {
		if sent, err := c.writeUncoalesced(buffs, addr, geneve, vniIsSet, offset); err != nil {
			return &neterror.PartialWriteError{Sent: sent, Err: err}
		}
		return nil
	}

	maxPayloadLen := maxIPv4PayloadLen
	if addr.Addr().Unmap().Is6() {
		maxPayloadLen = maxIPv6PayloadLen
	}

	var scratch *winTxScratch
	defer func() {
		if scratch != nil {
			c.txPool.Put(scratch)
		}
	}()

	for i := 0; i < len(buffs); {
		first, err := slicePacket(buffs[i], geneve, vniIsSet, offset)
		if err != nil {
			return &neterror.PartialWriteError{Sent: i, Err: err}
		}
		segSize := len(first)
		if segSize == 0 || segSize > maxPayloadLen {
			if _, err := c.doWriteTo(first, addr); err != nil {
				return &neterror.PartialWriteError{Sent: i, Err: err}
			}
			i++
			continue
		}

		// Scan maximal valid USO run [i, runEnd):
		//   L_0 = segSize > 0
		//   forall j in [i, runEnd-2], L_j == segSize
		//   0 < L_{runEnd-1} <= segSize
		//   sum(L_j) <= maxPayloadLen, runEnd - i <= winUSOMaxSegments.
		runEnd := i + 1
		runBytes := segSize
		smallerTail := false
		for runEnd < len(buffs) && (runEnd-i) < winUSOMaxSegments && !smallerTail {
			next, err := slicePacket(buffs[runEnd], geneve, vniIsSet, offset)
			if err != nil {
				return &neterror.PartialWriteError{Sent: i, Err: err}
			}
			nextLen := len(next)
			if nextLen == 0 || nextLen > segSize || runBytes+nextLen > maxPayloadLen {
				break
			}
			runBytes += nextLen
			if nextLen < segSize {
				smallerTail = true
			}
			runEnd++
		}

		if runEnd-i == 1 {
			if _, err := c.doWriteTo(first, addr); err != nil {
				return &neterror.PartialWriteError{Sent: i, Err: err}
			}
			i = runEnd
			continue
		}

		if scratch == nil {
			scratch = c.txPool.Get().(*winTxScratch)
		}
		off := copy(scratch.buf[:], first)
		for j := i + 1; j < runEnd; j++ {
			pkt, err := slicePacket(buffs[j], geneve, vniIsSet, offset)
			if err != nil {
				return &neterror.PartialWriteError{Sent: i, Err: err}
			}
			off += copy(scratch.buf[off:], pkt)
		}
		oobSlice := unsafe.Slice((*byte)(unsafe.Pointer(&scratch.oob[0])), unsafe.Sizeof(scratch.oob))
		oob := setUSOSizeInControl(oobSlice, uint32(segSize))

		// Note: Go's Windows net.UDPConn.WriteMsgUDPAddrPort passes
		// lpNumberOfBytesSent=nil to WSASendMsg and may return n==0 with
		// err==nil on synchronous completion even though all coalesced
		// segments were sent. Check err != nil, never n != off.
		if _, _, err := c.doWriteMsg(scratch.buf[:off], oob, addr); err != nil {
			if errors.Is(err, windows.WSAEMSGSIZE) {
				// Transient size error on a coalesced USO run: retry only this
				// run uncoalesced without permanently disabling txOffload, then
				// continue remaining runs with USO enabled.
				if retrySent, retryErr := c.writeUncoalesced(buffs[i:runEnd], addr, geneve, vniIsSet, offset); retryErr != nil {
					return &neterror.PartialWriteError{Sent: i + retrySent, Err: retryErr}
				}
				i = runEnd
				continue
			}
			if neterror.ShouldDisableUDPGSO(err) {
				wasEnabled := c.txOffload.Swap(false)
				retrySent, retryErr := c.writeUncoalesced(buffs[i:], addr, geneve, vniIsSet, offset)
				if retryErr != nil {
					retryErr = &neterror.PartialWriteError{Sent: i + retrySent, Err: retryErr}
				}
				if wasEnabled {
					return neterror.ErrUDPGSODisabled{
						OnLaddr:  c.localAddrString(),
						RetryErr: retryErr,
					}
				}
				return retryErr
			}
			return &neterror.PartialWriteError{Sent: i, Err: err}
		}
		i = runEnd
	}
	return nil
}

func (c *windowsBatchingConn) drainPending(slab []byte, packets []ReceivedPacket) int {
	remBytes := c.pendingEnd - c.pendingOff
	gsoSize := c.pendingGSOSize
	totalSegs := (remBytes + gsoSize - 1) / gsoSize
	take := min(totalSegs, len(packets))
	copyBytes := min(remBytes, take*gsoSize)
	copy(slab[:copyBytes], c.pendingBuf[c.pendingOff:c.pendingOff+copyBytes])

	start := 0
	for j := range take {
		end := min(start+gsoSize, copyBytes)
		packets[j] = ReceivedPacket{
			Offset: start,
			Size:   end - start,
			Source: c.pendingSource,
		}
		start = end
	}
	c.pendingOff += copyBytes
	if c.pendingOff >= c.pendingEnd {
		c.pendingOff = 0
		c.pendingEnd = 0
	}
	return take
}

func (c *windowsBatchingConn) splitURO(slab []byte, rn, gsoSize int, src netip.AddrPort, packets []ReceivedPacket) int {
	if gsoSize <= 0 || gsoSize >= rn {
		packets[0] = ReceivedPacket{
			Offset: 0,
			Size:   rn,
			Source: src,
		}
		return 1
	}
	numToSplit := (rn + gsoSize - 1) / gsoSize
	take := min(numToSplit, len(packets))
	start := 0
	for j := range take {
		end := min(start+gsoSize, rn)
		packets[j] = ReceivedPacket{
			Offset: start,
			Size:   end - start,
			Source: src,
		}
		start = end
	}
	// Overflow tail (reachable whenever ceil(rn/gsoSize) > len(packets) for any
	// caller buffer >= MinimumReadBatchSize, e.g. 65535 B / gsoSize=1000 -> 66 > 64
	// or gsoSize <= 511 with len(packets) == 128):
	// stash remaining coalesced bytes so the next ReadBatch drains them cleanly
	// without dropping packets or returning io.ErrShortBuffer.
	if start < rn {
		tailLen := rn - start
		if cap(c.pendingBuf) < tailLen {
			c.pendingBuf = make([]byte, max(ReadSlabMultiple, tailLen))
		}
		c.pendingBuf = c.pendingBuf[:tailLen]
		copy(c.pendingBuf, slab[start:rn])
		c.pendingOff = 0
		c.pendingEnd = tailLen
		c.pendingGSOSize = gsoSize
		c.pendingSource = src
	}
	return take
}

// ReadBatch reads one or more datagrams into slab and populates packets.
// When URO is active, a single WSARecvMsg call may deliver up to ReadSlabMultiple
// coalesced bytes split into segment descriptors using UDP_COALESCED_INFO.
func (c *windowsBatchingConn) ReadBatch(slab []byte, packets []ReceivedPacket) (int, error) {
	if len(slab) < ReadSlabMultiple {
		return 0, fmt.Errorf("len(slab): %d < ReadSlabMultiple(%d)", len(slab), ReadSlabMultiple)
	}
	if len(packets) < MinimumReadBatchSize {
		return 0, fmt.Errorf("len(packets): %d < MinimumReadBatchSize(%d)", len(packets), MinimumReadBatchSize)
	}
	if !c.rxOffload {
		rn, ap, err := c.doReadFrom(slab[:ReadSlabMultiple])
		if err != nil {
			return 0, err
		}
		packets[0] = ReceivedPacket{
			Offset: 0,
			Size:   rn,
			Source: netaddr.Unmap(ap),
		}
		return 1, nil
	}

	c.readOpMu.Lock()
	defer c.readOpMu.Unlock()

	if c.pendingOff < c.pendingEnd {
		return c.drainPending(slab, packets), nil
	}

	oob := unsafe.Slice((*byte)(unsafe.Pointer(&c.rxOOB[0])), unsafe.Sizeof(c.rxOOB))
	for {
		rn, oobn, flags, ap, err := c.doReadMsg(slab[:ReadSlabMultiple], oob)
		if err != nil {
			return 0, err
		}
		if oobn == 0 {
			if flags&windows.MSG_CTRUNC != 0 {
				// Control buffer truncated without UDP_COALESCED_INFO; never treat
				// a potentially coalesced payload as one datagram.
				continue
			}
			packets[0] = ReceivedPacket{
				Offset: 0,
				Size:   rn,
				Source: netaddr.Unmap(ap),
			}
			return 1, nil
		}
		if oobn > len(oob) {
			oobn = len(oob)
		}
		gsoSize, hasURO := parseUROCmsg(oob[:oobn])
		if flags&windows.MSG_CTRUNC != 0 && !hasURO {
			// Control buffer truncated without UDP_COALESCED_INFO; never treat
			// a potentially coalesced payload as one datagram.
			continue
		}
		return c.splitURO(slab, rn, gsoSize, netaddr.Unmap(ap), packets), nil
	}
}

func winSupportsUDPOffload() bool {
	major, _, build := windows.RtlGetNtVersionNumbers()
	return major > 10 || (major == 10 && build >= minWin10USOBuild)
}

func tryEnableWindowsUDPOffload(uc *net.UDPConn, knobs *controlknobs.Knobs) (hasTX, hasRX bool) {
	disableGSO := envknob.Bool("TS_DEBUG_DISABLE_UDP_GSO") ||
		(knobs != nil && knobs.DisableUDPGSO.Load())
	disableGRO := envknob.Bool("TS_DEBUG_DISABLE_UDP_GRO") ||
		(knobs != nil && knobs.DisableUDPGRO.Load())
	// Guard against known Windows-on-ARM64 missing UDP_COALESCED_INFO quirk.
	if runtime.GOARCH == "arm64" && !envknob.Bool("TS_DEBUG_FORCE_WIN_ARM64_URO") {
		disableGRO = true
	}
	if disableGSO && disableGRO {
		return false, false
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return false, false
	}
	err = rc.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		if !disableGSO {
			// Read-only probe: never set a non-zero socket-wide UDP_SEND_MSG_SIZE
			// because magicsock also sends single datagrams via WriteToUDPAddrPort.
			_, errSock := windows.GetsockoptInt(h, windows.IPPROTO_UDP, windows.UDP_SEND_MSG_SIZE)
			hasTX = errSock == nil
		}
		if !disableGRO {
			errSock := windows.SetsockoptInt(h, windows.IPPROTO_UDP, windows.UDP_RECV_MAX_COALESCED_SIZE, ReadSlabMultiple)
			hasRX = errSock == nil
		}
	})
	if err != nil {
		return false, false
	}
	return hasTX, hasRX
}

// TryUpgradeToConn probes Windows USO/URO capabilities on pconn and upgrades it
// to a [Conn] when supported (Windows 10 v2004+ / Windows 11). If neither TX
// nor RX offload is available or enabled, pconn is returned unchanged.
func TryUpgradeToConn(pconn nettype.PacketConn, network string, _ string, knobs *controlknobs.Knobs) nettype.PacketConn {
	if network != "udp4" && network != "udp6" {
		return pconn
	}
	if !winSupportsUDPOffload() {
		return pconn
	}
	uc, ok := pconn.(*net.UDPConn)
	if !ok {
		return pconn
	}
	hasTX, hasRX := tryEnableWindowsUDPOffload(uc, knobs)
	if !hasTX && !hasRX {
		return pconn
	}
	return newWindowsBatchingConn(uc, hasTX, hasRX)
}
