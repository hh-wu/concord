// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package batching

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

// rawSockaddr is a 4-byte aligned buffer large enough to hold either
// [unix.RawSockaddrInet4] (16 B) or [unix.RawSockaddrInet6] (28 B).
type rawSockaddr struct {
	words [unix.SizeofSockaddrInet6 / 4]uint32
}

// Compile-time layout assertions for rawSockaddr across 32-bit and 64-bit Linux.
var (
	_ [unsafe.Sizeof(rawSockaddr{}) - unix.SizeofSockaddrInet6]byte
	_ [unix.SizeofSockaddrInet6 - unsafe.Sizeof(rawSockaddr{})]byte
	_ [unix.SizeofSockaddrInet6 - unsafe.Sizeof(unix.RawSockaddrInet4{})]byte
	_ [unix.SizeofSockaddrInet6 - unsafe.Sizeof(unix.RawSockaddrInet6{})]byte
	_ [unsafe.Alignof(rawSockaddr{}) - unsafe.Alignof(unix.RawSockaddrInet6{})]byte
	_ [unsafe.Alignof(rawSockaddr{}) - unsafe.Alignof(unix.RawSockaddrInet4{})]byte
)

// kernelVersion returns the running Linux kernel (major, minor, patch) version
// parsed from uname(2). Using unix.Uname works identically on Linux and Android,
// unlike hostinfo.GetOSVersion() which returns "" on Android.
func kernelVersion() (major, minor, patch int, ok bool) {
	var uname unix.Utsname
	if err := unix.Uname(&uname); err != nil {
		return 0, 0, 0, false
	}
	n := 0
	for n < len(uname.Release) && uname.Release[n] != 0 {
		n++
	}
	return parseKernelRelease(string(uname.Release[:n]))
}

// parseKernelRelease extracts (major, minor, patch) from a Linux uname release
// string such as "6.18.58.1-microsoft-standard-WSL2", "5.10.198-android12",
// "2.6.33", or "6.6-rc1".
func parseKernelRelease(release string) (major, minor, patch int, ok bool) {
	var vals [3]int
	var hasDigits [3]bool
	vi := 0
	for i := 0; i < len(release); i++ {
		c := release[i]
		if '0' <= c && c <= '9' {
			if vals[vi] < 1<<20 {
				vals[vi] = vals[vi]*10 + int(c-'0')
			}
			hasDigits[vi] = true
			continue
		}
		if c == '.' && hasDigits[vi] && vi < 2 {
			vi++
			continue
		}
		break
	}
	if !hasDigits[0] || !hasDigits[1] {
		return 0, 0, 0, false
	}
	return vals[0], vals[1], vals[2], true
}

func kernelVersionAtLeast(major, minor, patch, reqMajor, reqMinor, reqPatch int) bool {
	if major != reqMajor {
		return major > reqMajor
	}
	if minor != reqMinor {
		return minor > reqMinor
	}
	return patch >= reqPatch
}

// ipv6ZoneCache lazily maps IPv6 link-local zone names <-> kernel scope IDs.
// It is never touched for IPv4 or global IPv6 traffic (where zone is empty /
// Scope_id == 0).
var ipv6ZoneCache struct {
	mu       sync.RWMutex
	nameToID map[string]uint32
	idToName map[uint32]string
}

func zoneToScopeID(zone string) uint32 {
	if zone == "" {
		return 0
	}
	ipv6ZoneCache.mu.RLock()
	id, ok := ipv6ZoneCache.nameToID[zone]
	ipv6ZoneCache.mu.RUnlock()
	if ok {
		return id
	}
	if ifi, err := net.InterfaceByName(zone); err == nil && ifi.Index > 0 {
		id = uint32(ifi.Index)
		ipv6ZoneCache.mu.Lock()
		if ipv6ZoneCache.nameToID == nil {
			ipv6ZoneCache.nameToID = make(map[string]uint32)
		}
		ipv6ZoneCache.nameToID[zone] = id
		ipv6ZoneCache.mu.Unlock()
		return id
	}
	if n, err := strconv.ParseUint(zone, 10, 32); err == nil {
		return uint32(n)
	}
	return 0
}

func scopeIDToZone(id uint32) string {
	if id == 0 {
		return ""
	}
	ipv6ZoneCache.mu.RLock()
	name, ok := ipv6ZoneCache.idToName[id]
	ipv6ZoneCache.mu.RUnlock()
	if ok {
		return name
	}
	if ifi, err := net.InterfaceByIndex(int(id)); err == nil && ifi.Name != "" {
		ipv6ZoneCache.mu.Lock()
		if ipv6ZoneCache.idToName == nil {
			ipv6ZoneCache.idToName = make(map[uint32]string)
		}
		ipv6ZoneCache.idToName[id] = ifi.Name
		ipv6ZoneCache.mu.Unlock()
		return ifi.Name
	}
	return strconv.FormatUint(uint64(id), 10)
}

// encodeSockaddr writes addr into dst for a udp4 (!isV6Socket) or udp6
// (isV6Socket) socket without heap allocations.
func encodeSockaddr(dst *rawSockaddr, addr netip.AddrPort, isV6Socket bool) (namelen uint32, isIPv6Wire bool, err error) {
	*dst = rawSockaddr{}
	if !addr.IsValid() {
		return 0, false, unix.EINVAL
	}
	ip := addr.Addr()
	port := addr.Port()
	if !isV6Socket {
		if ip.Is4In6() {
			ip = ip.Unmap()
		}
		if !ip.Is4() {
			return 0, false, unix.EAFNOSUPPORT
		}
		sa4 := (*unix.RawSockaddrInet4)(unsafe.Pointer(dst))
		sa4.Family = unix.AF_INET
		binary.BigEndian.PutUint16((*[2]byte)(unsafe.Pointer(&sa4.Port))[:], port)
		sa4.Addr = ip.As4()
		return unix.SizeofSockaddrInet4, false, nil
	}
	sa6 := (*unix.RawSockaddrInet6)(unsafe.Pointer(dst))
	sa6.Family = unix.AF_INET6
	binary.BigEndian.PutUint16((*[2]byte)(unsafe.Pointer(&sa6.Port))[:], port)
	sa6.Addr = ip.As16()
	if z := ip.Zone(); z != "" {
		sa6.Scope_id = zoneToScopeID(z)
	}
	return unix.SizeofSockaddrInet6, ip.Is6() && !ip.Is4In6(), nil
}

// decodeSockaddr converts a kernel-filled rawSockaddr to a [netip.AddrPort]
// without heap allocations on the common (non-link-local) path.
func decodeSockaddr(src *rawSockaddr, namelen uint32) (netip.AddrPort, error) {
	if namelen < 2 {
		return netip.AddrPort{}, unix.EINVAL
	}
	family := *(*uint16)(unsafe.Pointer(src))
	switch family {
	case unix.AF_INET:
		if namelen < unix.SizeofSockaddrInet4 {
			return netip.AddrPort{}, unix.EINVAL
		}
		sa4 := (*unix.RawSockaddrInet4)(unsafe.Pointer(src))
		port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sa4.Port))[:])
		return netip.AddrPortFrom(netip.AddrFrom4(sa4.Addr), port), nil
	case unix.AF_INET6:
		if namelen < unix.SizeofSockaddrInet6 {
			return netip.AddrPort{}, unix.EINVAL
		}
		sa6 := (*unix.RawSockaddrInet6)(unsafe.Pointer(src))
		port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sa6.Port))[:])
		ip := netip.AddrFrom16(sa6.Addr)
		if sa6.Scope_id != 0 {
			ip = ip.WithZone(scopeIDToZone(sa6.Scope_id))
		}
		return netip.AddrPortFrom(ip, port), nil
	default:
		return netip.AddrPort{}, fmt.Errorf("unsupported sockaddr family %d (len %d)", family, namelen)
	}
}

// rawRecvmmsg invokes SYS_RECVMMSG directly with a NULL timeout pointer
// (never SYS_RECVMMSG_TIME64, preserving 32-bit arm/386 compatibility across
// Linux and Android kernels >= 2.6.33).
func rawRecvmmsg(fd uintptr, hs []unix.Mmsghdr) (int, error) {
	for {
		r, _, errno := unix.Syscall6(
			unix.SYS_RECVMMSG,
			fd,
			uintptr(unsafe.Pointer(&hs[0])),
			uintptr(len(hs)),
			unix.MSG_DONTWAIT,
			0, // timeout = NULL
			0,
		)
		if errno == unix.EINTR {
			continue
		}
		if errno != 0 {
			return 0, errno
		}
		return int(r), nil
	}
}

// rawSendmmsg invokes SYS_SENDMMSG directly with MSG_DONTWAIT.
func rawSendmmsg(fd uintptr, hs []unix.Mmsghdr) (int, error) {
	for {
		r, _, errno := unix.Syscall6(
			unix.SYS_SENDMMSG,
			fd,
			uintptr(unsafe.Pointer(&hs[0])),
			uintptr(len(hs)),
			unix.MSG_DONTWAIT,
			0,
			0,
		)
		if errno == unix.EINTR {
			continue
		}
		if errno != 0 {
			return 0, errno
		}
		return int(r), nil
	}
}

// rawRecvmsg invokes SYS_RECVMSG directly with MSG_DONTWAIT (fallback when
// recvmmsg is blocked by seccomp or unavailable).
func rawRecvmsg(fd uintptr, hdr *unix.Msghdr) (int, error) {
	for {
		r, _, errno := unix.Syscall(
			unix.SYS_RECVMSG,
			fd,
			uintptr(unsafe.Pointer(hdr)),
			unix.MSG_DONTWAIT,
		)
		if errno == unix.EINTR {
			continue
		}
		if errno != 0 {
			return 0, errno
		}
		return int(r), nil
	}
}

// rawSendmsg invokes SYS_SENDMSG directly with MSG_DONTWAIT (fallback when
// sendmmsg is blocked by seccomp or unavailable).
func rawSendmsg(fd uintptr, hdr *unix.Msghdr) (int, error) {
	for {
		r, _, errno := unix.Syscall(
			unix.SYS_SENDMSG,
			fd,
			uintptr(unsafe.Pointer(hdr)),
			unix.MSG_DONTWAIT,
		)
		if errno == unix.EINTR {
			continue
		}
		if errno != 0 {
			return 0, errno
		}
		return int(r), nil
	}
}

// mmsgTestHooks allows unit tests to simulate kernel syscall responses
// (ENOSYS, EPERM, EMSGSIZE, GSO errors, partial writes) deterministically.
// It is always nil in production.
type mmsgTestHooks struct {
	recvmmsg func(fd uintptr, hs []unix.Mmsghdr) (int, error)
	sendmmsg func(fd uintptr, hs []unix.Mmsghdr) (int, error)
	recvmsg  func(fd uintptr, hdr *unix.Msghdr) (int, error)
	sendmsg  func(fd uintptr, hdr *unix.Msghdr) (int, error)
}

// msgsBatch contains recyclable (via [linuxBatchingConn.msgsPool]) syscall
// buffers and pre-bound [syscall.RawConn] callbacks used across
// [linuxBatchingConn.ReadBatch] and [linuxBatchingConn.WriteBatchTo].
type msgsBatch struct {
	conn *linuxBatchingConn

	hs         []unix.Mmsghdr
	iovs       []unix.Iovec
	rxAddrs    []rawSockaddr
	txAddr     rawSockaddr
	msgEndBuff []int

	// oobBacking guarantees 8-byte alignment for unix.Cmsghdr accesses in oobBuf.
	oobBacking []uint64
	oobBuf     []byte
	oobStride  int

	// Per-operation state for the pre-bound RawConn callbacks below (avoids
	// closure allocations per ReadBatch/WriteBatchTo).
	hsSlice []unix.Mmsghdr
	n       int
	operr   error

	boundRecvmmsgF func(uintptr) bool
	boundRecvmsgF  func(uintptr) bool
	boundSendmmsgF func(uintptr) bool
	boundSendmsgF  func(uintptr) bool
}

func newMsgsBatch(c *linuxBatchingConn) *msgsBatch {
	b := &msgsBatch{
		conn:      c,
		oobStride: (controlMessageSize + 7) &^ 7,
	}
	b.allocCapacity(MaximumWriteBatchSize)
	b.boundRecvmmsgF = b.recvmmsgF
	b.boundRecvmsgF = b.recvmsgF
	b.boundSendmmsgF = b.sendmmsgF
	b.boundSendmsgF = b.sendmsgF
	return b
}

func (b *msgsBatch) allocCapacity(maxMsgs int) {
	b.hs = make([]unix.Mmsghdr, maxMsgs)
	// Worst case TX iovec count: maxMsgs datagrams + up to maxMsgs/2 sentinel
	// tail iovecs when neverGSOEqualTail is enabled.
	b.iovs = make([]unix.Iovec, maxMsgs*2)
	b.rxAddrs = make([]rawSockaddr, maxMsgs)
	b.msgEndBuff = make([]int, maxMsgs)
	wordsPerSlot := b.oobStride / 8
	b.oobBacking = make([]uint64, maxMsgs*wordsPerSlot)
	b.oobBuf = unsafe.Slice((*byte)(unsafe.Pointer(&b.oobBacking[0])), len(b.oobBacking)*8)
}

func (b *msgsBatch) ensureCapacity(maxMsgs int) {
	if maxMsgs <= len(b.hs) {
		return
	}
	b.allocCapacity(maxMsgs)
}

func (b *msgsBatch) oobSlot(i int) []byte {
	start := i * b.oobStride
	return b.oobBuf[start : start+controlMessageSize]
}

func (b *msgsBatch) recvmmsgF(fd uintptr) bool {
	var n int
	var err error
	if h := b.conn.testHooks; h != nil && h.recvmmsg != nil {
		n, err = h.recvmmsg(fd, b.hsSlice)
	} else {
		n, err = rawRecvmmsg(fd, b.hsSlice)
	}
	if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
		return false
	}
	b.n = n
	b.operr = err
	return true
}

func (b *msgsBatch) recvmsgF(fd uintptr) bool {
	recvOne := rawRecvmsg
	if h := b.conn.testHooks; h != nil && h.recvmsg != nil {
		recvOne = h.recvmsg
	}
	n, err := recvOne(fd, &b.hsSlice[0].Hdr)
	if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
		return false
	}
	if err != nil {
		b.operr = err
		return true
	}
	b.hsSlice[0].Len = uint32(n)
	got := 1
	for got < len(b.hsSlice) {
		n, err = recvOne(fd, &b.hsSlice[got].Hdr)
		if err != nil {
			break
		}
		b.hsSlice[got].Len = uint32(n)
		got++
	}
	b.n = got
	return true
}

func (b *msgsBatch) sendmmsgF(fd uintptr) bool {
	var n int
	var err error
	if h := b.conn.testHooks; h != nil && h.sendmmsg != nil {
		n, err = h.sendmmsg(fd, b.hsSlice)
	} else {
		n, err = rawSendmmsg(fd, b.hsSlice)
	}
	if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
		return false
	}
	b.n = n
	b.operr = err
	return true
}

func (b *msgsBatch) sendmsgF(fd uintptr) bool {
	sendOne := rawSendmsg
	if h := b.conn.testHooks; h != nil && h.sendmsg != nil {
		sendOne = h.sendmsg
	}
	for b.n < len(b.hsSlice) {
		_, err := sendOne(fd, &b.hsSlice[b.n].Hdr)
		if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
			return false
		}
		if err != nil {
			b.operr = err
			return true
		}
		b.n++
	}
	return true
}

func (c *linuxBatchingConn) readBatch(batch *msgsBatch, maxMsgCount int) (int, error) {
	if maxMsgCount == 0 {
		return 0, nil
	}
	if !c.mmsgDisabled.Load() {
		batch.hsSlice = batch.hs[:maxMsgCount]
		batch.n = 0
		batch.operr = nil
		if err := c.rc.Read(batch.boundRecvmmsgF); err != nil {
			return 0, err
		}
		if batch.operr == nil {
			return batch.n, nil
		}
		if batch.operr == unix.ENOSYS || batch.operr == unix.EPERM {
			c.mmsgDisabled.Store(true)
			return c.readBatchRecvmsg(batch, maxMsgCount)
		}
		return 0, os.NewSyscallError("recvmmsg", batch.operr)
	}
	return c.readBatchRecvmsg(batch, maxMsgCount)
}

func (c *linuxBatchingConn) readBatchRecvmsg(batch *msgsBatch, maxMsgCount int) (int, error) {
	batch.hsSlice = batch.hs[:maxMsgCount]
	batch.n = 0
	batch.operr = nil
	if err := c.rc.Read(batch.boundRecvmsgF); err != nil {
		return 0, err
	}
	if batch.operr != nil {
		return 0, os.NewSyscallError("recvmsg", batch.operr)
	}
	return batch.n, nil
}

func (c *linuxBatchingConn) writeBatch(batch *msgsBatch, numMsgs int) (sent int, err error) {
	if numMsgs == 0 {
		return 0, nil
	}
	if c.mmsgDisabled.Load() {
		return c.writeBatchSendmsg(batch, 0, numMsgs)
	}
	for sent < numMsgs {
		batch.hsSlice = batch.hs[sent:numMsgs]
		batch.n = 0
		batch.operr = nil
		if err := c.rc.Write(batch.boundSendmmsgF); err != nil {
			return sent, err
		}
		if batch.n > 0 {
			sent += batch.n
			if sent > numMsgs {
				sent = numMsgs
			}
		}
		if batch.operr != nil {
			if batch.operr == unix.ENOSYS {
				c.mmsgDisabled.Store(true)
				return c.writeBatchSendmsg(batch, sent, numMsgs)
			}
			if batch.operr == unix.EPERM {
				// EPERM may come from seccomp blocking SYS_SENDMMSG OR from an
				// outbound netfilter/iptables DROP/REJECT rule. Retry with
				// sendmsg; only disable mmsg permanently if sendmsg does NOT
				// also fail with EPERM.
				sentAfter, fallbackErr := c.writeBatchSendmsg(batch, sent, numMsgs)
				if fallbackErr == nil || !errors.Is(fallbackErr, unix.EPERM) {
					c.mmsgDisabled.Store(true)
				}
				return sentAfter, fallbackErr
			}
			return sent, os.NewSyscallError("sendmmsg", batch.operr)
		}
		if batch.n <= 0 {
			return sent, os.NewSyscallError("sendmmsg", unix.EIO)
		}
	}
	return sent, nil
}

func (c *linuxBatchingConn) writeBatchSendmsg(batch *msgsBatch, sent, numMsgs int) (int, error) {
	batch.hsSlice = batch.hs[sent:numMsgs]
	batch.n = 0
	batch.operr = nil
	if err := c.rc.Write(batch.boundSendmsgF); err != nil {
		return sent + batch.n, err
	}
	sent += batch.n
	if batch.operr != nil {
		return sent, os.NewSyscallError("sendmsg", batch.operr)
	}
	return sent, nil
}
