// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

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
	"github.com/sagernet/tailscale/feature/buildfeatures"
	"github.com/sagernet/tailscale/net/neterror"
	"github.com/sagernet/tailscale/net/packet"
	"github.com/sagernet/tailscale/types/nettype"
	"github.com/sagernet/tailscale/util/clientmetric"
	"golang.org/x/sys/unix"
)

// [linuxBatchingConn] implements [Conn].
var _ Conn = (*linuxBatchingConn)(nil)

// linuxBatchingConn is a UDP socket that provides batched i/o using direct
// SYS_RECVMMSG / SYS_SENDMMSG syscalls via [syscall.RawConn] on Linux and
// Android (with automatic one-way fallback to recvmsg/sendmsg on ENOSYS/EPERM).
// It implements [Conn].
type linuxBatchingConn struct {
	pc                 *net.UDPConn
	rc                 syscall.RawConn
	isV6               bool
	rxOffload          bool        // supports UDP GRO or similar
	txOffload          atomic.Bool // supports UDP GSO or similar
	mmsgDisabled       atomic.Bool // set on ENOSYS or seccomp EPERM from recvmmsg/sendmmsg
	msgsPool           sync.Pool
	rxqOverflowsMetric *clientmetric.Metric
	// neverGSOEqualTail, when non-nil and true, enables a sentinel-tail
	// workaround in the UDP GSO TX path. It points at a
	// [controlknobs.Knobs.NeverGSOEqualTail] field so the value can be
	// toggled live via the control plane without requiring a socket rebind.
	// It is read once per write at the top of [linuxBatchingConn.WriteBatchTo].
	neverGSOEqualTail *atomic.Bool

	// readOpMu guards read operations that must perform accounting against
	// rxqOverflows in single-threaded fashion. There are no concurrent usages
	// of read operations at the time of writing (2026-03-09), but it would be
	// unidiomatic to push this responsibility onto callers.
	readOpMu     sync.Mutex
	rxqOverflows uint32 // kernel pumps a cumulative counter, which we track to push a clientmetric delta value

	testHooks *mmsgTestHooks // non-nil only in unit tests
}

func (c *linuxBatchingConn) ReadFromUDPAddrPort(p []byte) (n int, addr netip.AddrPort, err error) {
	return 0, netip.AddrPort{}, errors.New("single packet reads are unsupported")
}

func (c *linuxBatchingConn) SetDeadline(t time.Time) error {
	return c.pc.SetDeadline(t)
}

func (c *linuxBatchingConn) SetReadDeadline(t time.Time) error {
	return c.pc.SetReadDeadline(t)
}

func (c *linuxBatchingConn) SetWriteDeadline(t time.Time) error {
	return c.pc.SetWriteDeadline(t)
}

const (
	// This was initially established for Linux, but may split out to
	// GOOS-specific values later. It originates as UDP_MAX_SEGMENTS in the
	// kernel's TX path, and UDP_GRO_CNT_MAX for RX.
	//
	// As long as we use one fragment per datagram, this also serves as a
	// limit for the number of fragments we can coalesce during scatter-gather writes.
	//
	// 64 is below the 1024 of IOV_MAX (Linux) or UIO_MAXIOV (BSD),
	// and the 256 of WSABUF_MAX_COUNT (Windows).
	//
	// (2026-04) If we begin shipping datagrams in more than one fragment,
	// an independent fragment count limit needs to be implemented.
	udpSegmentMaxDatagrams = 64
)

const (
	// Exceeding these values results in EMSGSIZE.
	maxIPv4PayloadLen = 1<<16 - 1 - 20 - 8
	maxIPv6PayloadLen = 1<<16 - 1 - 8
)

// neverGSOEqualTailSentinelPayload is appended to UDP GSO packet batches under
// certain conditions in order to workaround Linux kernel UDP GSO bugs. In the
// case of magicsock, 0x07 is handled as WireGuard, and wireguard-go silently
// drops the packet as it's less than [device.MinMessageSize].
var neverGSOEqualTailSentinelPayload = []byte{0x07}

// coalesceMessages iterates 'buffs', setting and coalescing them into
// batch.hs / batch.iovs where possible while maintaining datagram order.
//
// It aggregates message components as scatter-gather iovecs without copying,
// and writes the ending buffs index for each message into batch.msgEndBuff.
//
// All buffs are preceded by a Geneve header (geneve) if geneve.VNI.IsSet().
//
// neverGSOEqualTail, when true, enables the sentinel-tail workaround. It is
// loaded by the caller and passed in so a single coalesceMessages call sees a
// consistent value even if the underlying control knob flips concurrently.
//
// TODO(illotum) explore MSG_ZEROCOPY for large writes (>10KB).
func (c *linuxBatchingConn) coalesceMessages(
	batch *msgsBatch,
	addrPtr *byte,
	addrLen uint32,
	isIPv6Wire bool,
	geneve packet.GeneveHeader,
	buffs [][]byte,
	offset int,
	neverGSOEqualTail bool,
) (numMsgs, numIovs int) {
	var (
		base                     = -1 // index of batch.hs we are currently coalescing into
		gsoSize                  int  // segmentation size of batch.hs[base]
		dgramCnt                 int  // number of dgrams coalesced into batch.hs[base]
		iovIdx                   int  // next free index in batch.iovs
		iovCount                 int  // iovecs in batch.hs[base] (includes sentinel if appended)
		endBatchDueToSmallerTail bool // tracking flag to start a new batch on next iteration of buffs
		coalescedLen             int  // bytes coalesced into batch.hs[base]
	)
	maxPayloadLen := maxIPv4PayloadLen
	if isIPv6Wire {
		maxPayloadLen = maxIPv6PayloadLen
	}
	maxDatagramsPerGSOBatch := udpSegmentMaxDatagrams
	if neverGSOEqualTail {
		// If neverGSOEqualTail is set we might end up appending a sentinel 1-byte
		// payload, so we must leave space in our accounting.
		maxDatagramsPerGSOBatch -= 1
		maxPayloadLen -= len(neverGSOEqualTailSentinelPayload)
	}
	vniIsSet := geneve.VNI.IsSet()
	mutableOffset := offset
	if vniIsSet {
		mutableOffset -= packet.GeneveFixedHeaderLength
	}

	finalizeCurrent := func() {
		if base < 0 {
			return
		}
		if dgramCnt > 1 {
			if neverGSOEqualTail && !endBatchDueToSmallerTail {
				// Append a 1-byte sentinel tail to avoid kernel UDP GSO bugs
				// that trigger when all segments are equal in length.
				batch.iovs[iovIdx].Base = &neverGSOEqualTailSentinelPayload[0]
				batch.iovs[iovIdx].SetLen(len(neverGSOEqualTailSentinelPayload))
				iovIdx++
				iovCount++
			}
			oob := batch.oobSlot(base)
			setGSOSizeInControl(&oob, uint16(gsoSize))
			if len(oob) > 0 {
				batch.hs[base].Hdr.Control = &oob[0]
				batch.hs[base].Hdr.SetControllen(len(oob))
			}
		}
		batch.hs[base].Hdr.SetIovlen(iovCount)
	}

	for i, buff := range buffs {
		buff = buff[mutableOffset:]
		if vniIsSet {
			geneve.Encode(buff)
		}
		msgLen := len(buff)
		if i > 0 {
			// okToCoalesceWithSentinel ensures we never coalesce if a sentinel
			// 1-byte payload might be required, but gsoSize (or more specifically
			// UDP payload length) is also 1. The whole point of appending a sentinel
			// 1-byte payload is to append a smaller-than-GSO tail.
			//
			// This is defensive as a 1-byte payload, at the time of writing
			// (2026-05-28), is unlikely to occur. The smallest WireGuard
			// message size is 32 bytes ([device.MinMessageSize]), and the
			// [disco.Message] header is 62 bytes.
			//
			// It's also overly conservative as it checks for msgLen == 1, but a
			// msgLen of 1 on the tail where gsoSize is greater would also be fine.
			okToCoalesceWithSentinel := !neverGSOEqualTail || msgLen > len(neverGSOEqualTailSentinelPayload)
			if msgLen > 0 &&
				gsoSize > 0 &&
				msgLen+coalescedLen <= maxPayloadLen &&
				msgLen <= gsoSize &&
				dgramCnt < maxDatagramsPerGSOBatch &&
				!endBatchDueToSmallerTail &&
				okToCoalesceWithSentinel {
				// Append another struct iovec element to the current scatter-gather msghdr.
				batch.iovs[iovIdx].Base = &buff[0]
				batch.iovs[iovIdx].SetLen(msgLen)
				iovIdx++
				iovCount++
				dgramCnt++
				coalescedLen += msgLen
				batch.msgEndBuff[base] = i + 1
				if msgLen < gsoSize {
					// A smaller than gsoSize packet on the tail is legal, but
					// it must end the batch.
					endBatchDueToSmallerTail = true
				}
				continue
			}
		}
		finalizeCurrent()
		// Reset prior to incrementing base since we are preparing to start a
		// new potential batch.
		endBatchDueToSmallerTail = false
		base++
		gsoSize = msgLen
		iovStart := iovIdx
		if msgLen > 0 {
			batch.iovs[iovIdx].Base = &buff[0]
		} else {
			batch.iovs[iovIdx].Base = nil
		}
		batch.iovs[iovIdx].SetLen(msgLen)
		iovIdx++
		iovCount = 1
		dgramCnt = 1
		coalescedLen = msgLen
		batch.hs[base] = unix.Mmsghdr{
			Hdr: unix.Msghdr{
				Name:    addrPtr,
				Namelen: addrLen,
				Iov:     &batch.iovs[iovStart],
			},
		}
		batch.msgEndBuff[base] = i + 1
	}
	finalizeCurrent()
	return base + 1, iovIdx
}

func (c *linuxBatchingConn) getMsgsBatch() *msgsBatch {
	return c.msgsPool.Get().(*msgsBatch)
}

// putMsgsBatch clears references to caller packet buffers in batch.hs[:usedMsgs]
// and batch.iovs[:usedIovs], then returns batch to its [sync.Pool].
func (c *linuxBatchingConn) putMsgsBatch(batch *msgsBatch, usedMsgs, usedIovs int) {
	// Clear references to previously used packet buffers, otherwise they
	// may never be GC'd.
	clear(batch.hs[:usedMsgs])
	clear(batch.iovs[:usedIovs])
	batch.hsSlice = nil
	batch.operr = nil
	batch.n = 0
	c.msgsPool.Put(batch)
}

// appendSentinelTailBatchSizeThreshold represents the minimum batch size
// required to enter [linuxBatchingConn.coalesceMessages] when
// [linuxBatchingConn.neverGSOEqualTail] is set. If the batch of packets is less
// than this value, and neverGSOEqualTail is set, we avoid UDP GSO altogether.
// Appending a sentinel packet, regardless of size, is still overhead on sender,
// middle network, and receiver.
//
// Coalescing (UDP GSO) greatly improves performance for sender (and receiver if
// they support UDP GRO), but there are diminishing returns if batches are small.
// We attempt to balance these diminishing returns against the introduction of
// dead-weight sentinel packets.
//
// The initial value of 8 is a power of 2, and in the worst case leads to 6%
// payload overhead if the batch is made up of minimum-sized WireGuard transport
// messages (empty payload keepalives). Worst case is unlikely.
//
// 8 * (20 bytes IPv4 header + 8 byte UDP header + 32 byte WG message) = 480 bytes
// sentinel tail is 20 byte IPv4 header + 8 byte UDP header + 1 byte payload = 29 bytes
// 29/480 = 0.060...
const appendSentinelTailBatchSizeThreshold = 8

func (c *linuxBatchingConn) WriteBatchTo(buffs [][]byte, addr netip.AddrPort, geneve packet.GeneveHeader, offset int) error {
	if len(buffs) == 0 {
		return nil
	}
	batch := c.getMsgsBatch()
	batch.ensureCapacity(len(buffs))
	var (
		maxUsedMsgs int
		maxUsedIovs int
	)
	defer func() {
		c.putMsgsBatch(batch, maxUsedMsgs, maxUsedIovs)
	}()

	addrLen, isIPv6Wire, err := encodeSockaddr(&batch.txAddr, addr, c.isV6)
	if err != nil {
		return &neterror.PartialWriteError{Sent: 0, Err: err}
	}
	addrPtr := (*byte)(unsafe.Pointer(&batch.txAddr))

	// Load the control knob once per write so a single call sees a consistent
	// value even if the knob flips concurrently.
	neverGSOEqualTail := c.neverGSOEqualTail != nil && c.neverGSOEqualTail.Load()
	var (
		origSent          int
		activeBuffs       = buffs
		tryCoalesce       = true
		retriedDisableGSO bool
	)
retry:
	var (
		numMsgs int
		numIovs int
	)
	if tryCoalesce && c.txOffload.Load() && (!neverGSOEqualTail || len(activeBuffs) >= appendSentinelTailBatchSizeThreshold) {
		numMsgs, numIovs = c.coalesceMessages(batch, addrPtr, addrLen, isIPv6Wire, geneve, activeBuffs, offset, neverGSOEqualTail)
	} else {
		mutableOffset := offset // don't mutate offset across retries
		vniIsSet := geneve.VNI.IsSet()
		if vniIsSet {
			mutableOffset -= packet.GeneveFixedHeaderLength
		}
		for i := range activeBuffs {
			b := activeBuffs[i][mutableOffset:]
			if vniIsSet {
				geneve.Encode(b)
			}
			if len(b) > 0 {
				batch.iovs[i].Base = &b[0]
			} else {
				batch.iovs[i].Base = nil
			}
			batch.iovs[i].SetLen(len(b))
			batch.hs[i] = unix.Mmsghdr{
				Hdr: unix.Msghdr{
					Name:    addrPtr,
					Namelen: addrLen,
					Iov:     &batch.iovs[i],
				},
			}
			batch.hs[i].Hdr.SetIovlen(1)
			batch.msgEndBuff[i] = i + 1
		}
		numMsgs = len(activeBuffs)
		numIovs = len(activeBuffs)
	}
	if numMsgs > maxUsedMsgs {
		maxUsedMsgs = numMsgs
	}
	if numIovs > maxUsedIovs {
		maxUsedIovs = numIovs
	}

	sentMsgs, err := c.writeBatch(batch, numMsgs)
	runtime.KeepAlive(buffs)
	// Concord: preserve exact original-datagram progress across partial writes,
	// mixed GSO/plain batches, transient EMSGSIZE fallback, and concurrent
	// txOffload disable races.
	if sentMsgs > 0 {
		if sentMsgs > numMsgs {
			sentMsgs = numMsgs
		}
		origSent += batch.msgEndBuff[sentMsgs-1]
		activeBuffs = buffs[origSent:]
	}
	// Classify send failures using the first unsent message's actual control
	// data rather than batch-wide GSO presence: a plain-message error in a
	// mixed batch must never disable txOffload or trigger an uncoalesced retry.
	if err != nil && sentMsgs >= 0 && sentMsgs < numMsgs && batch.hs[sentMsgs].Hdr.Controllen > 0 {
		if neterror.ShouldDisableUDPGSO(err) {
			wasEnabled := c.txOffload.Swap(false)
			retriedDisableGSO = wasEnabled
			tryCoalesce = false
			if len(activeBuffs) > 0 {
				goto retry
			}
			err = nil
		} else if errors.Is(err, unix.EMSGSIZE) {
			// Transient EMSGSIZE on a coalesced GSO write (e.g., temporary PMTU
			// change): retry the unsent suffix uncoalesced for this batch
			// without permanently disabling UDP GSO.
			tryCoalesce = false
			if len(activeBuffs) > 0 {
				goto retry
			}
			err = nil
		}
	}
	if err != nil && sentMsgs >= 0 {
		err = &neterror.PartialWriteError{Sent: origSent, Err: err}
	}
	if retriedDisableGSO {
		return neterror.ErrUDPGSODisabled{OnLaddr: c.pc.LocalAddr().String(), RetryErr: err}
	}
	return err
}

func (c *linuxBatchingConn) SyscallConn() (syscall.RawConn, error) {
	return c.pc.SyscallConn()
}

// getDataFromControl returns the data portion of the first control msg with
// matching cmsgLevel, matching cmsgType, and min data len of minDataLen, in
// control. If no matching cmsg is found or the len(control) < unix.SizeofCmsghdr,
// this function returns nil data. A non-nil error will be returned if
// len(control) > unix.SizeofCmsghdr but its contents cannot be parsed as a
// socket control message.
func getDataFromControl(control []byte, cmsgLevel, cmsgType int32, minDataLen int) ([]byte, error) {
	var (
		hdr  unix.Cmsghdr
		data []byte
		rem  = control
		err  error
	)

	for len(rem) > unix.SizeofCmsghdr {
		hdr, data, rem, err = unix.ParseOneSocketControlMessage(rem)
		if err != nil {
			return nil, fmt.Errorf("error parsing socket control message: %w", err)
		}
		if hdr.Level == cmsgLevel && hdr.Type == cmsgType && len(data) >= minDataLen {
			return data, nil
		}
	}
	return nil, nil
}

// getRXQOverflowsFromControl returns the rxq overflows cumulative counter found
// in control. If no rxq counter is found or the len(control) < unix.SizeofCmsghdr,
// this function returns 0. A non-nil error will be returned if control is
// malformed.
func getRXQOverflowsFromControl(control []byte) (uint32, error) {
	data, err := getDataFromControl(control, unix.SOL_SOCKET, unix.SO_RXQ_OVFL, 4)
	if err != nil {
		return 0, err
	}
	if len(data) >= 4 {
		return binary.NativeEndian.Uint32(data), nil
	}
	return 0, nil
}

// handleRXQOverflowCounter handles any rx queue overflow counter contained in
// the tail of batch.hs[:numRead].
func (c *linuxBatchingConn) handleRXQOverflowCounter(batch *msgsBatch, numRead int) {
	if !buildfeatures.HasClientMetrics || numRead == 0 || c.rxqOverflowsMetric == nil {
		return
	}
	tailMsg := &batch.hs[numRead-1] // we only care about the latest value as it's a cumulative counter
	oobn := int(tailMsg.Hdr.Controllen)
	if oobn == 0 {
		return
	}
	oob := batch.oobSlot(numRead - 1)
	if oobn > len(oob) {
		oobn = len(oob)
	}
	rxqOverflows, err := getRXQOverflowsFromControl(oob[:oobn])
	if err != nil {
		return
	}
	// The counter is always present once nonzero on the kernel side. Compare it
	// with our previous view, push the delta to the clientmetric, and update
	// our view.
	if rxqOverflows == c.rxqOverflows {
		return
	}
	delta := int64(rxqOverflows - c.rxqOverflows)
	c.rxqOverflowsMetric.Add(delta)
	c.rxqOverflows = rxqOverflows
}

const (
	// groEnabledSlotSize is the size to supply per recvmmsg() slot when GRO is
	// enabled. If we supply less than this, coalesced datagrams may be silently
	// truncated by the kernel.
	groEnabledSlotSize = 1<<16 - 1
	// groDisabledSlotSize is the size to supply per recvmmsg() slot on Linux
	// when GRO is disabled. It's ~twice the size of max Ethernet jumbo MTU
	// (9000 B), preserving zero truncation on Linux LANs while reading 8
	// packets per recvmmsg into a 2*65535 slab.
	groDisabledSlotSize = groEnabledSlotSize / 4
	// groDisabledSlotSizeAndroid is the recvmmsg() slot size on Android when
	// GRO is disabled (e.g., kernels < 5.12). Android links do not carry
	// Ethernet jumbo frames (>4096 B); 4096 B slots fit 31 packets per recvmmsg
	// into the 2*65535 wireguard-go slab (31 * 4096 = 126976 <= 131070).
	groDisabledSlotSizeAndroid = 4096
)

func groDisabledSlotSizeForOS() int {
	if runtime.GOOS == "android" {
		return groDisabledSlotSizeAndroid
	}
	return groDisabledSlotSize
}

func (c *linuxBatchingConn) ReadBatch(slab []byte, packets []ReceivedPacket) (n int, err error) {
	if len(slab) < ReadSlabMultiple {
		return 0, fmt.Errorf("len(slab): %d < ReadSlabMultiple(%d)", len(slab), ReadSlabMultiple)
	}
	if len(packets) < MinimumReadBatchSize {
		return 0, fmt.Errorf("len(packets): %d < MinimumReadBatchSize(%d)", len(packets), MinimumReadBatchSize)
	}
	c.readOpMu.Lock()
	defer c.readOpMu.Unlock()
	batch := c.getMsgsBatch()
	recvmmsgSlotSize := groEnabledSlotSize
	maxMsgsPerRecvmmsgSlot := udpGROCountMax
	if !c.rxOffload {
		recvmmsgSlotSize = groDisabledSlotSizeForOS()
		maxMsgsPerRecvmmsgSlot = 1
	}
	maxMsgCount := min(
		len(slab)/recvmmsgSlotSize,          // how many slots fit in slab
		len(packets)/maxMsgsPerRecvmmsgSlot, // how many datagrams fit in packets
		len(batch.hs),                       // how many mmsghdrs we have
	)
	defer c.putMsgsBatch(batch, maxMsgCount, maxMsgCount)

	wantOOB := c.rxOffload || (buildfeatures.HasClientMetrics && c.rxqOverflowsMetric != nil)
	for {
		for i := range maxMsgCount {
			slotStart := i * recvmmsgSlotSize
			batch.iovs[i].Base = &slab[slotStart]
			batch.iovs[i].SetLen(recvmmsgSlotSize)
			hdr := &batch.hs[i].Hdr
			hdr.Name = (*byte)(unsafe.Pointer(&batch.rxAddrs[i]))
			hdr.Namelen = unix.SizeofSockaddrInet6
			hdr.Iov = &batch.iovs[i]
			hdr.SetIovlen(1)
			if wantOOB {
				oob := batch.oobSlot(i)
				hdr.Control = &oob[0]
				hdr.SetControllen(len(oob))
			} else {
				hdr.Control = nil
				hdr.SetControllen(0)
			}
			hdr.Flags = 0
			batch.hs[i].Len = 0
		}

		numRead, err := c.readBatch(batch, maxMsgCount)
		runtime.KeepAlive(slab)
		if err != nil {
			return 0, err
		}
		c.handleRXQOverflowCounter(batch, numRead)
		n, err = fillReceivedPackets(batch, numRead, recvmmsgSlotSize, packets, c.rxOffload)
		if err != nil || n > 0 || numRead == 0 {
			return n, err
		}
		// All messages in this batch were discarded (e.g., MSG_TRUNC or
		// ambiguous MSG_CTRUNC); read again so callers do not observe spurious
		// (0, nil) reads.
	}
}

func fillReceivedPackets(batch *msgsBatch, numRead int, slabOffset int, packets []ReceivedPacket, rxOffload bool) (n int, err error) {
	for i := range numRead {
		flags := batch.hs[i].Hdr.Flags
		if flags&unix.MSG_TRUNC != 0 {
			// Discard truncated datagram payloads while preserving valid
			// neighboring messages in the same recvmmsg batch.
			continue
		}
		msgLen := int(batch.hs[i].Len)
		var (
			gsoSize    int
			start      int
			numToSplit = 1
		)
		if rxOffload {
			ctrunc := flags&unix.MSG_CTRUNC != 0
			oobn := int(batch.hs[i].Hdr.Controllen)
			if oobn > 0 {
				oob := batch.oobSlot(i)
				if oobn > len(oob) {
					oobn = len(oob)
				}
				var gsoErr error
				gsoSize, gsoErr = getGSOSizeFromControl(oob[:oobn])
				if gsoErr != nil {
					if ctrunc {
						// Control data was truncated before/within UDP_GRO
						// metadata; discard this ambiguous message without
						// failing neighboring messages.
						continue
					}
					return n, gsoErr
				}
				if gsoSize > 0 {
					numToSplit = (msgLen + gsoSize - 1) / gsoSize
				}
			}
			if ctrunc && gsoSize == 0 {
				// Control buffer overflowed and UDP_GRO segment metadata is
				// missing; discard rather than misdelivering coalesced
				// datagrams as a single packet.
				continue
			}
		}
		addrPort, err := decodeSockaddr(&batch.rxAddrs[i], batch.hs[i].Hdr.Namelen)
		if err != nil {
			return n, err
		}
		regionOffset := i * slabOffset // region may contain multiple coalesced packets
		for j := 0; j < numToSplit; j++ {
			if n >= len(packets) {
				return n, fmt.Errorf("%w: filling received packet metadata resulted in overflow", io.ErrShortBuffer)
			}
			end := msgLen
			if gsoSize > 0 && start+gsoSize < end {
				end = start + gsoSize
			}
			packets[n] = ReceivedPacket{
				Offset: regionOffset + start,
				Size:   end - start,
				Source: addrPort,
			}
			n++
			start = end
		}
	}
	return n, nil
}

func (c *linuxBatchingConn) LocalAddr() net.Addr {
	return c.pc.LocalAddr().(*net.UDPAddr)
}

func (c *linuxBatchingConn) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	return c.pc.WriteToUDPAddrPort(b, addr)
}

func (c *linuxBatchingConn) Close() error {
	return c.pc.Close()
}

// tryEnableRXQOverflowsCounter attempts to enable the SO_RXQ_OVFL socket option
// on pconn, and returns the result. SO_RXQ_OVFL was added in Linux v2.6.33.
func tryEnableRXQOverflowsCounter(pconn nettype.PacketConn) (enabled bool) {
	if c, ok := pconn.(*net.UDPConn); ok {
		rc, err := c.SyscallConn()
		if err != nil {
			return
		}
		rc.Control(func(fd uintptr) {
			enabled = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RXQ_OVFL, 1) == nil
		})
	}
	return enabled
}

// tryEnableUDPOffload attempts to enable the UDP_GRO socket option on pconn
// (when allowGRO is true), probes UDP_SEGMENT (GSO), and returns two booleans
// indicating TX and RX UDP offload support. If knobs is non-nil, UDP GSO and/or
// UDP GRO may be disabled via control-plane node attributes.
func tryEnableUDPOffload(pconn nettype.PacketConn, knobs *controlknobs.Knobs, allowGRO bool) (hasTX bool, hasRX bool) {
	disableGSO := envknob.Bool("TS_DEBUG_DISABLE_UDP_GSO") ||
		(knobs != nil && knobs.DisableUDPGSO.Load())
	disableGRO := !allowGRO ||
		envknob.Bool("TS_DEBUG_DISABLE_UDP_GRO") ||
		(knobs != nil && knobs.DisableUDPGRO.Load())
	if c, ok := pconn.(*net.UDPConn); ok {
		rc, err := c.SyscallConn()
		if err != nil {
			return
		}
		err = rc.Control(func(fd uintptr) {
			var errSyscall error
			if !disableGSO {
				_, errSyscall = unix.GetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_SEGMENT)
				hasTX = errSyscall == nil
			}
			if !disableGRO {
				errSyscall = unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 1)
				hasRX = errSyscall == nil
			}
		})
		if err != nil {
			return false, false
		}
	}
	return hasTX, hasRX
}

// getGSOSizeFromControl returns the GSO size found in control associated with a
// cmsg type of UDP_GRO, which the kernel populates in the read direction. If no
// GSO size is found or the len(control) < unix.SizeofCmsghdr, this function
// returns 0. A non-nil error will be returned if control is malformed.
func getGSOSizeFromControl(control []byte) (int, error) {
	data, err := getDataFromControl(control, unix.SOL_UDP, unix.UDP_GRO, 2)
	if err != nil {
		return 0, err
	}
	if len(data) >= 2 {
		return int(binary.NativeEndian.Uint16(data)), nil
	}
	return 0, nil
}

// setGSOSizeInControl sets a socket control message in control containing
// gsoSize with an associated cmsg type of UDP_SEGMENT, which we are responsible
// for populating prior to writing towards the kernel. If cap(control) <
// unix.CmsgSpace(2), control's len will be set to 0.
func setGSOSizeInControl(control *[]byte, gsoSize uint16) {
	*control = (*control)[:0]
	space := unix.CmsgSpace(2)
	if cap(*control) < int(unsafe.Sizeof(unix.Cmsghdr{})) || cap(*control) < space {
		return
	}
	*control = (*control)[:space]
	clear(*control)
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&(*control)[0]))
	hdr.Level = unix.SOL_UDP
	hdr.Type = unix.UDP_SEGMENT
	hdr.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16((*control)[unix.SizeofCmsghdr:], gsoSize)
}

var (
	rxqOverflowsMetricsMu     sync.Mutex
	rxqOverflowsMetricsByName map[string]*clientmetric.Metric
)

// getRXQOverflowsMetric returns a counter-based [*clientmetric.Metric] for the
// provided name in a thread-safe manner. Callers may pass the same metric name
// multiple times, which is common across rebinds of the underlying, associated
// [Conn].
func getRXQOverflowsMetric(name string) *clientmetric.Metric {
	if len(name) == 0 {
		return nil
	}
	rxqOverflowsMetricsMu.Lock()
	defer rxqOverflowsMetricsMu.Unlock()
	m, ok := rxqOverflowsMetricsByName[name]
	if ok {
		return m
	}
	if rxqOverflowsMetricsByName == nil {
		rxqOverflowsMetricsByName = make(map[string]*clientmetric.Metric)
	}
	m = clientmetric.NewCounter(name)
	rxqOverflowsMetricsByName[name] = m
	return m
}

// TryUpgradeToConn probes the capabilities of the OS and pconn, and upgrades
// pconn to a [Conn] if appropriate. If len(rxqOverflowsMetricName) is
// nonzero and client metrics are compiled in, then read ops will propagate the
// SO_RXQ_OVFL control message counter to a clientmetric with the supplied name.
// If knobs is non-nil, UDP GSO and/or UDP GRO may be disabled via control-plane
// node attributes.
func TryUpgradeToConn(pconn nettype.PacketConn, network string, rxqOverflowsMetricName string, knobs *controlknobs.Knobs) nettype.PacketConn {
	if runtime.GOOS != "linux" && runtime.GOOS != "android" {
		return pconn
	}
	if network != "udp4" && network != "udp6" {
		return pconn
	}
	major, minor, patch, ok := kernelVersion()
	if !ok || !kernelVersionAtLeast(major, minor, patch, 2, 6, 33) {
		// recvmmsg was added in Linux 2.6.33 (sendmmsg in 3.0; if sendmmsg
		// returns ENOSYS/EPERM at runtime we transparently fall back to
		// sendmsg). Fall back safely to pconn on older kernels or if uname fails.
		return pconn
	}
	uc, ok := pconn.(*net.UDPConn)
	if !ok {
		return pconn
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return pconn
	}
	b := &linuxBatchingConn{
		pc:   uc,
		rc:   rc,
		isV6: network == "udp6",
	}
	b.msgsPool = sync.Pool{
		New: func() any {
			return newMsgsBatch(b)
		},
	}
	// Gate UDP_GRO to kernel >= 5.12 (matching wireguard-go/conn/controlfns_linux.go)
	// to avoid early 5.0-5.11 kernel GRO bugs on Android 11 / Linux 5.4 & 5.10.
	// UDP_SEGMENT (GSO) is still probed via GetsockoptInt(UDP_SEGMENT).
	allowGRO := kernelVersionAtLeast(major, minor, patch, 5, 12, 0)
	txOffload, rxOffload := tryEnableUDPOffload(uc, knobs, allowGRO)
	b.txOffload.Store(txOffload)
	b.rxOffload = rxOffload
	if knobs != nil {
		b.neverGSOEqualTail = &knobs.NeverGSOEqualTail
	}
	if buildfeatures.HasClientMetrics && len(rxqOverflowsMetricName) > 0 && tryEnableRXQOverflowsCounter(uc) {
		// Don't register the metric unless the socket option has been
		// successfully set, otherwise we will report a misleading zero value
		// counter on the wire. This is one reason why we prefer to handle
		// clientmetric instantiation internally, vs letting callers pass them
		// to TryUpgradeToConn.
		b.rxqOverflowsMetric = getRXQOverflowsMetric(rxqOverflowsMetricName)
	}
	return b
}

var controlMessageSize = -1 // bomb if used for allocation before init

func init() {
	controlMessageSize =
		unix.CmsgSpace(2) + // UDP_GRO or UDP_SEGMENT gsoSize (uint16)
			unix.CmsgSpace(4) // SO_RXQ_OVFL counter (uint32)
}
