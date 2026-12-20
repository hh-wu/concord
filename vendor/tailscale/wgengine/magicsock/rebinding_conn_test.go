// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/tailscale/net/batching"
	"github.com/sagernet/tailscale/net/neterror"
	"github.com/sagernet/tailscale/net/packet"
	"github.com/sagernet/tailscale/types/nettype"
)

type fakeBatchingConn struct {
	localAddr    *net.UDPAddr
	writeBatchFn func(buffs [][]byte, addr netip.AddrPort, geneve packet.GeneveHeader, offset int) error
}

var _ batching.Conn = (*fakeBatchingConn)(nil)

func (f *fakeBatchingConn) WriteToUDPAddrPort([]byte, netip.AddrPort) (int, error) { return 0, nil }
func (f *fakeBatchingConn) ReadFromUDPAddrPort([]byte) (int, netip.AddrPort, error) {
	return 0, netip.AddrPort{}, errors.New("unsupported")
}
func (f *fakeBatchingConn) Close() error                     { return nil }
func (f *fakeBatchingConn) LocalAddr() net.Addr              { return f.localAddr }
func (f *fakeBatchingConn) SetDeadline(time.Time) error      { return nil }
func (f *fakeBatchingConn) SetReadDeadline(time.Time) error  { return nil }
func (f *fakeBatchingConn) SetWriteDeadline(time.Time) error { return nil }
func (f *fakeBatchingConn) ReadBatch([]byte, []batching.ReceivedPacket) (int, error) {
	return 0, net.ErrClosed
}
func (f *fakeBatchingConn) WriteBatchTo(buffs [][]byte, addr netip.AddrPort, geneve packet.GeneveHeader, offset int) error {
	return f.writeBatchFn(buffs, addr, geneve, offset)
}

func TestRebindingUDPConnNoReplayOnErrUDPGSODisabled(t *testing.T) {
	for _, retryErr := range []error{nil, &neterror.PartialWriteError{Sent: 1, Err: net.ErrClosed}} {
		name := "nil_retry_err"
		if retryErr != nil {
			name = "partial_retry_err"
		}
		t.Run(name, func(t *testing.T) {
			var ruc RebindingUDPConn
			var oldCalls, newCalls atomic.Int32

			addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41641}
			newConn := &fakeBatchingConn{
				localAddr: addr,
				writeBatchFn: func(buffs [][]byte, _ netip.AddrPort, _ packet.GeneveHeader, _ int) error {
					newCalls.Add(1)
					return nil
				},
			}
			oldConn := &fakeBatchingConn{
				localAddr: addr,
				writeBatchFn: func(buffs [][]byte, _ netip.AddrPort, _ packet.GeneveHeader, _ int) error {
					oldCalls.Add(1)
					// Simulate concurrent socket rebind finishing before WriteBatchTo returns
					// ErrUDPGSODisabled after its suffix fallback.
					ruc.mu.Lock()
					ruc.setConnLocked([]nettype.PacketConn{newConn}, 1, "udp4", nil)
					ruc.mu.Unlock()
					return neterror.ErrUDPGSODisabled{OnLaddr: addr.String(), RetryErr: retryErr}
				},
			}

			ruc.mu.Lock()
			ruc.setConnLocked([]nettype.PacketConn{oldConn}, 1, "udp4", nil)
			ruc.mu.Unlock()

			buffs := [][]byte{
				make([]byte, packet.GeneveFixedHeaderLength+64),
				make([]byte, packet.GeneveFixedHeaderLength+64),
			}
			dst := epAddr{ap: netip.MustParseAddrPort("127.0.0.1:51820")}
			err := ruc.WriteWireGuardBatchTo(0, buffs, dst, packet.GeneveFixedHeaderLength)
			var errGSO neterror.ErrUDPGSODisabled
			if !errors.As(err, &errGSO) {
				t.Fatalf("err = %v, want ErrUDPGSODisabled", err)
			}
			if (errGSO.RetryErr == nil) != (retryErr == nil) {
				t.Fatalf("RetryErr = %v, want %v", errGSO.RetryErr, retryErr)
			}
			if oldCalls.Load() != 1 || newCalls.Load() != 0 {
				t.Fatalf("calls old=%d new=%d, want old=1 new=0 (no duplicate replay across rebind)", oldCalls.Load(), newCalls.Load())
			}
		})
	}
}

func TestRebindingUDPConnRetriesOnZeroProgressRebindError(t *testing.T) {
	var ruc RebindingUDPConn
	var oldCalls, newCalls atomic.Int32

	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41642}
	newConn := &fakeBatchingConn{
		localAddr: addr,
		writeBatchFn: func(buffs [][]byte, _ netip.AddrPort, _ packet.GeneveHeader, _ int) error {
			newCalls.Add(1)
			return nil
		},
	}
	oldConn := &fakeBatchingConn{
		localAddr: addr,
		writeBatchFn: func(buffs [][]byte, _ netip.AddrPort, _ packet.GeneveHeader, _ int) error {
			oldCalls.Add(1)
			ruc.mu.Lock()
			ruc.setConnLocked([]nettype.PacketConn{newConn}, 1, "udp4", nil)
			ruc.mu.Unlock()
			return &neterror.PartialWriteError{Sent: 0, Err: net.ErrClosed}
		},
	}

	ruc.mu.Lock()
	ruc.setConnLocked([]nettype.PacketConn{oldConn}, 1, "udp4", nil)
	ruc.mu.Unlock()

	buffs := [][]byte{make([]byte, packet.GeneveFixedHeaderLength+64)}
	dst := epAddr{ap: netip.MustParseAddrPort("127.0.0.1:51820")}
	if err := ruc.WriteWireGuardBatchTo(0, buffs, dst, packet.GeneveFixedHeaderLength); err != nil {
		t.Fatalf("WriteWireGuardBatchTo across rebind failed: %v", err)
	}
	if oldCalls.Load() != 1 || newCalls.Load() != 1 {
		t.Fatalf("calls old=%d new=%d, want old=1 new=1", oldCalls.Load(), newCalls.Load())
	}
}

func TestRebindingUDPConnPartialProgressAcrossRebindExactOnce(t *testing.T) {
	makePkt := func(id byte) []byte {
		b := make([]byte, packet.GeneveFixedHeaderLength+32)
		for i := packet.GeneveFixedHeaderLength; i < len(b); i++ {
			b[i] = id
		}
		return b
	}

	t.Run("multi_rebind_suffix_only_exact_once", func(t *testing.T) {
		var ruc RebindingUDPConn
		addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41643}
		var delivered [][]byte

		conn3 := &fakeBatchingConn{
			localAddr: addr,
			writeBatchFn: func(buffs [][]byte, _ netip.AddrPort, _ packet.GeneveHeader, offset int) error {
				if len(buffs) != 1 {
					t.Errorf("conn3 got %d packets, want 1", len(buffs))
				}
				for _, b := range buffs {
					delivered = append(delivered, append([]byte(nil), b[offset:]...))
				}
				return nil
			},
		}
		conn2 := &fakeBatchingConn{
			localAddr: addr,
			writeBatchFn: func(buffs [][]byte, _ netip.AddrPort, _ packet.GeneveHeader, offset int) error {
				if len(buffs) != 2 {
					t.Errorf("conn2 got %d packets, want 2", len(buffs))
				}
				delivered = append(delivered, append([]byte(nil), buffs[0][offset:]...))
				ruc.mu.Lock()
				ruc.setConnLocked([]nettype.PacketConn{conn3}, 1, "udp4", nil)
				ruc.mu.Unlock()
				return &neterror.PartialWriteError{Sent: 1, Err: net.ErrClosed}
			},
		}
		conn1 := &fakeBatchingConn{
			localAddr: addr,
			writeBatchFn: func(buffs [][]byte, _ netip.AddrPort, _ packet.GeneveHeader, offset int) error {
				if len(buffs) != 4 {
					t.Errorf("conn1 got %d packets, want 4", len(buffs))
				}
				delivered = append(delivered,
					append([]byte(nil), buffs[0][offset:]...),
					append([]byte(nil), buffs[1][offset:]...),
				)
				ruc.mu.Lock()
				ruc.setConnLocked([]nettype.PacketConn{conn2}, 1, "udp4", nil)
				ruc.mu.Unlock()
				return &neterror.PartialWriteError{Sent: 2, Err: net.ErrClosed}
			},
		}

		ruc.mu.Lock()
		ruc.setConnLocked([]nettype.PacketConn{conn1}, 1, "udp4", nil)
		ruc.mu.Unlock()

		buffs := [][]byte{makePkt(1), makePkt(2), makePkt(3), makePkt(4)}
		dst := epAddr{ap: netip.MustParseAddrPort("127.0.0.1:51820")}
		if err := ruc.WriteWireGuardBatchTo(0, buffs, dst, packet.GeneveFixedHeaderLength); err != nil {
			t.Fatalf("WriteWireGuardBatchTo = %v, want nil", err)
		}
		if len(delivered) != len(buffs) {
			t.Fatalf("delivered %d packets, want %d", len(delivered), len(buffs))
		}
		for i := range buffs {
			if !bytes.Equal(delivered[i], buffs[i][packet.GeneveFixedHeaderLength:]) {
				t.Fatalf("delivered[%d] mismatch", i)
			}
		}
	})

	t.Run("partial_rebind_then_terminal_error_accumulates_sent", func(t *testing.T) {
		var ruc RebindingUDPConn
		addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41644}
		sentinel := errors.New("destination unreachable")

		conn2 := &fakeBatchingConn{
			localAddr: addr,
			writeBatchFn: func(buffs [][]byte, _ netip.AddrPort, _ packet.GeneveHeader, _ int) error {
				if len(buffs) != 2 {
					t.Errorf("conn2 got %d packets, want 2", len(buffs))
				}
				return &neterror.PartialWriteError{Sent: 1, Err: sentinel}
			},
		}
		conn1 := &fakeBatchingConn{
			localAddr: addr,
			writeBatchFn: func(buffs [][]byte, _ netip.AddrPort, _ packet.GeneveHeader, _ int) error {
				ruc.mu.Lock()
				ruc.setConnLocked([]nettype.PacketConn{conn2}, 1, "udp4", nil)
				ruc.mu.Unlock()
				return &neterror.PartialWriteError{Sent: 2, Err: net.ErrClosed}
			},
		}

		ruc.mu.Lock()
		ruc.setConnLocked([]nettype.PacketConn{conn1}, 1, "udp4", nil)
		ruc.mu.Unlock()

		buffs := [][]byte{makePkt(1), makePkt(2), makePkt(3), makePkt(4)}
		dst := epAddr{ap: netip.MustParseAddrPort("127.0.0.1:51820")}
		err := ruc.WriteWireGuardBatchTo(0, buffs, dst, packet.GeneveFixedHeaderLength)
		pwe, ok := errors.AsType[*neterror.PartialWriteError](err)
		if !ok || pwe.Sent != 3 || !errors.Is(err, sentinel) {
			t.Fatalf("err = %T (%v), want *PartialWriteError{Sent:3, Err:sentinel}", err, err)
		}
	})

	t.Run("sent_ge_len_returns_nil_without_rebind_call", func(t *testing.T) {
		var ruc RebindingUDPConn
		var newCalls atomic.Int32
		addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41645}

		conn2 := &fakeBatchingConn{
			localAddr: addr,
			writeBatchFn: func(_ [][]byte, _ netip.AddrPort, _ packet.GeneveHeader, _ int) error {
				newCalls.Add(1)
				return nil
			},
		}
		conn1 := &fakeBatchingConn{
			localAddr: addr,
			writeBatchFn: func(buffs [][]byte, _ netip.AddrPort, _ packet.GeneveHeader, _ int) error {
				ruc.mu.Lock()
				ruc.setConnLocked([]nettype.PacketConn{conn2}, 1, "udp4", nil)
				ruc.mu.Unlock()
				return &neterror.PartialWriteError{Sent: len(buffs), Err: net.ErrClosed}
			},
		}

		ruc.mu.Lock()
		ruc.setConnLocked([]nettype.PacketConn{conn1}, 1, "udp4", nil)
		ruc.mu.Unlock()

		buffs := [][]byte{makePkt(1), makePkt(2)}
		dst := epAddr{ap: netip.MustParseAddrPort("127.0.0.1:51820")}
		if err := ruc.WriteWireGuardBatchTo(0, buffs, dst, packet.GeneveFixedHeaderLength); err != nil {
			t.Fatalf("WriteWireGuardBatchTo = %v, want nil", err)
		}
		if newCalls.Load() != 0 {
			t.Fatalf("newCalls = %d, want 0", newCalls.Load())
		}
	})
}

func TestRebindingUDPConnNoReplayOnUnknownProgress(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{name: "raw_error", err: net.ErrClosed},
		{name: "negative_sent", err: &neterror.PartialWriteError{Sent: -1, Err: net.ErrClosed}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var ruc RebindingUDPConn
			var oldCalls, newCalls atomic.Int32
			addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41646}

			newConn := &fakeBatchingConn{
				localAddr: addr,
				writeBatchFn: func(_ [][]byte, _ netip.AddrPort, _ packet.GeneveHeader, _ int) error {
					newCalls.Add(1)
					return nil
				},
			}
			oldConn := &fakeBatchingConn{
				localAddr: addr,
				writeBatchFn: func(_ [][]byte, _ netip.AddrPort, _ packet.GeneveHeader, _ int) error {
					oldCalls.Add(1)
					ruc.mu.Lock()
					ruc.setConnLocked([]nettype.PacketConn{newConn}, 1, "udp4", nil)
					ruc.mu.Unlock()
					return tc.err
				},
			}

			ruc.mu.Lock()
			ruc.setConnLocked([]nettype.PacketConn{oldConn}, 1, "udp4", nil)
			ruc.mu.Unlock()

			buffs := [][]byte{
				make([]byte, packet.GeneveFixedHeaderLength+64),
				make([]byte, packet.GeneveFixedHeaderLength+64),
			}
			dst := epAddr{ap: netip.MustParseAddrPort("127.0.0.1:51820")}
			err := ruc.WriteWireGuardBatchTo(0, buffs, dst, packet.GeneveFixedHeaderLength)
			if !errors.Is(err, net.ErrClosed) {
				t.Fatalf("err = %v, want net.ErrClosed", err)
			}
			if oldCalls.Load() != 1 || newCalls.Load() != 0 {
				t.Fatalf("calls old=%d new=%d, want old=1 new=0 (no replay on unknown progress)", oldCalls.Load(), newCalls.Load())
			}
		})
	}
}

func TestRebindingUDPConnPartialRebindThenGSODisableTranslatesProgress(t *testing.T) {
	makePkt := func(id byte) []byte {
		b := make([]byte, packet.GeneveFixedHeaderLength+32)
		for i := packet.GeneveFixedHeaderLength; i < len(b); i++ {
			b[i] = id
		}
		return b
	}

	t.Run("two_rebinds_partial_terminal_gso_fallback", func(t *testing.T) {
		var ruc RebindingUDPConn
		var connCCalls atomic.Int32
		addrA := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41650}
		addrB := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41651}
		addrC := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41652}
		sentinel := errors.New("fallback send error")
		var delivered [][]byte

		connC := &fakeBatchingConn{
			localAddr: addrC,
			writeBatchFn: func(_ [][]byte, _ netip.AddrPort, _ packet.GeneveHeader, _ int) error {
				connCCalls.Add(1)
				return nil
			},
		}
		connB := &fakeBatchingConn{
			localAddr: addrB,
			writeBatchFn: func(buffs [][]byte, _ netip.AddrPort, _ packet.GeneveHeader, offset int) error {
				if len(buffs) != 3 {
					t.Errorf("connB got %d packets, want 3", len(buffs))
				}
				// Fallback sends 1 of the 3 remaining packets, then encounters
				// a concurrent second rebind + terminal fallback error.
				delivered = append(delivered, append([]byte(nil), buffs[0][offset:]...))
				ruc.mu.Lock()
				ruc.setConnLocked([]nettype.PacketConn{connC}, 1, "udp4", nil)
				ruc.mu.Unlock()
				return neterror.ErrUDPGSODisabled{
					OnLaddr:  addrB.String(),
					RetryErr: &neterror.PartialWriteError{Sent: 1, Err: sentinel},
				}
			},
		}
		connA := &fakeBatchingConn{
			localAddr: addrA,
			writeBatchFn: func(buffs [][]byte, _ netip.AddrPort, _ packet.GeneveHeader, offset int) error {
				if len(buffs) != 5 {
					t.Errorf("connA got %d packets, want 5", len(buffs))
				}
				delivered = append(delivered,
					append([]byte(nil), buffs[0][offset:]...),
					append([]byte(nil), buffs[1][offset:]...),
				)
				ruc.mu.Lock()
				ruc.setConnLocked([]nettype.PacketConn{connB}, 1, "udp4", nil)
				ruc.mu.Unlock()
				return &neterror.PartialWriteError{Sent: 2, Err: net.ErrClosed}
			},
		}

		ruc.mu.Lock()
		ruc.setConnLocked([]nettype.PacketConn{connA}, 1, "udp4", nil)
		ruc.mu.Unlock()

		buffs := [][]byte{makePkt(1), makePkt(2), makePkt(3), makePkt(4), makePkt(5)}
		dst := epAddr{ap: netip.MustParseAddrPort("127.0.0.1:51820")}
		err := ruc.WriteWireGuardBatchTo(0, buffs, dst, packet.GeneveFixedHeaderLength)

		errGSO, ok := errors.AsType[neterror.ErrUDPGSODisabled](err)
		if !ok {
			t.Fatalf("err = %T (%v), want ErrUDPGSODisabled", err, err)
		}
		if errGSO.OnLaddr != addrB.String() {
			t.Fatalf("OnLaddr = %q, want %q", errGSO.OnLaddr, addrB.String())
		}
		var progress interface{ BatchProgress() (int, bool) }
		if !errors.As(errGSO.RetryErr, &progress) {
			t.Fatalf("RetryErr = %T (%v), want BatchProgress implementer", errGSO.RetryErr, errGSO.RetryErr)
		}
		sent, known := progress.BatchProgress()
		if !known || sent != 3 {
			t.Fatalf("RetryErr BatchProgress() = (%d, %v), want (3, true)", sent, known)
		}
		pwe, ok := errors.AsType[*neterror.PartialWriteError](err)
		if !ok || pwe.Sent != 3 {
			t.Fatalf("outer PartialWriteError = %+v (ok=%v), want Sent=3", pwe, ok)
		}
		if !errors.Is(err, sentinel) || !errors.Is(errGSO.RetryErr, sentinel) {
			t.Fatalf("expected wrapped sentinel error, got err=%v RetryErr=%v", err, errGSO.RetryErr)
		}
		if connCCalls.Load() != 0 {
			t.Fatalf("connC calls = %d, want 0 (terminal ErrUDPGSODisabled must not replay)", connCCalls.Load())
		}
		if len(delivered) != 3 {
			t.Fatalf("delivered %d packets, want 3", len(delivered))
		}
		for i := range 3 {
			if !bytes.Equal(delivered[i], buffs[i][packet.GeneveFixedHeaderLength:]) {
				t.Fatalf("delivered[%d] mismatch", i)
			}
		}
	})

	t.Run("partial_rebind_then_gso_disable_clean_suffix_keeps_nil_retry_err", func(t *testing.T) {
		var ruc RebindingUDPConn
		addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41653}
		var delivered [][]byte

		connB := &fakeBatchingConn{
			localAddr: addr,
			writeBatchFn: func(buffs [][]byte, _ netip.AddrPort, _ packet.GeneveHeader, offset int) error {
				for _, b := range buffs {
					delivered = append(delivered, append([]byte(nil), b[offset:]...))
				}
				return neterror.ErrUDPGSODisabled{OnLaddr: addr.String(), RetryErr: nil}
			},
		}
		connA := &fakeBatchingConn{
			localAddr: addr,
			writeBatchFn: func(buffs [][]byte, _ netip.AddrPort, _ packet.GeneveHeader, offset int) error {
				delivered = append(delivered,
					append([]byte(nil), buffs[0][offset:]...),
					append([]byte(nil), buffs[1][offset:]...),
				)
				ruc.mu.Lock()
				ruc.setConnLocked([]nettype.PacketConn{connB}, 1, "udp4", nil)
				ruc.mu.Unlock()
				return &neterror.PartialWriteError{Sent: 2, Err: net.ErrClosed}
			},
		}

		ruc.mu.Lock()
		ruc.setConnLocked([]nettype.PacketConn{connA}, 1, "udp4", nil)
		ruc.mu.Unlock()

		buffs := [][]byte{makePkt(1), makePkt(2), makePkt(3), makePkt(4), makePkt(5)}
		dst := epAddr{ap: netip.MustParseAddrPort("127.0.0.1:51820")}
		err := ruc.WriteWireGuardBatchTo(0, buffs, dst, packet.GeneveFixedHeaderLength)

		errGSO, ok := errors.AsType[neterror.ErrUDPGSODisabled](err)
		if !ok || errGSO.RetryErr != nil {
			t.Fatalf("err = %T (%v), want ErrUDPGSODisabled with nil RetryErr", err, err)
		}
		if len(delivered) != len(buffs) {
			t.Fatalf("delivered %d packets, want %d", len(delivered), len(buffs))
		}
		for i := range buffs {
			if !bytes.Equal(delivered[i], buffs[i][packet.GeneveFixedHeaderLength:]) {
				t.Fatalf("delivered[%d] mismatch", i)
			}
		}
	})

	t.Run("partial_rebind_then_gso_disable_unknown_retry_err_preserved", func(t *testing.T) {
		var ruc RebindingUDPConn
		addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41654}
		sentinel := errors.New("opaque fallback error")

		connB := &fakeBatchingConn{
			localAddr: addr,
			writeBatchFn: func(_ [][]byte, _ netip.AddrPort, _ packet.GeneveHeader, _ int) error {
				return neterror.ErrUDPGSODisabled{OnLaddr: addr.String(), RetryErr: sentinel}
			},
		}
		connA := &fakeBatchingConn{
			localAddr: addr,
			writeBatchFn: func(_ [][]byte, _ netip.AddrPort, _ packet.GeneveHeader, _ int) error {
				ruc.mu.Lock()
				ruc.setConnLocked([]nettype.PacketConn{connB}, 1, "udp4", nil)
				ruc.mu.Unlock()
				return &neterror.PartialWriteError{Sent: 2, Err: net.ErrClosed}
			},
		}

		ruc.mu.Lock()
		ruc.setConnLocked([]nettype.PacketConn{connA}, 1, "udp4", nil)
		ruc.mu.Unlock()

		buffs := [][]byte{makePkt(1), makePkt(2), makePkt(3), makePkt(4), makePkt(5)}
		dst := epAddr{ap: netip.MustParseAddrPort("127.0.0.1:51820")}
		err := ruc.WriteWireGuardBatchTo(0, buffs, dst, packet.GeneveFixedHeaderLength)

		errGSO, ok := errors.AsType[neterror.ErrUDPGSODisabled](err)
		if !ok || !errors.Is(errGSO.RetryErr, sentinel) {
			t.Fatalf("err = %T (%v), want ErrUDPGSODisabled wrapping sentinel", err, err)
		}
		if _, hasPWE := errors.AsType[*neterror.PartialWriteError](errGSO.RetryErr); hasPWE {
			t.Fatalf("unknown RetryErr must not fabricate PartialWriteError: %v", errGSO.RetryErr)
		}
	})
}
