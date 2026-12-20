// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package neterror classifies network errors.
package neterror

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
)

var errEPERM error = syscall.EPERM // box it into interface just once

// TreatAsLostUDP reports whether err is an error from a UDP send
// operation that should be treated as a UDP packet that just got
// lost.
//
// Notably, on Linux this reports true for EPERM errors (from outbound
// firewall blocks) which aren't really send errors; they're just
// sends that are never going to make it because the local OS blocked
// it.
func TreatAsLostUDP(err error) bool {
	if err == nil {
		return false
	}
	switch runtime.GOOS {
	case "linux", "android":
		// Linux/Android, while not documented in the man page,
		// return EPERM when there's an OUTPUT rule with -j
		// DROP or -j REJECT (or Android netd firewall rules). We use this
		// very specific Linux/Android+EPERM check rather than something super
		// broad like net.Error.Temporary which could be anything.
		//
		// For now we only do this on Linux and Android, as such outgoing
		// firewall violations mapping to syscall errors
		// hasn't yet been observed on other OSes.
		return errors.Is(err, errEPERM)
	}
	return false
}

var packetWasTruncated func(error) bool // non-nil on Windows at least

// PacketWasTruncated reports whether err indicates truncation but the RecvFrom
// that generated err was otherwise successful. On Windows, Go's UDP RecvFrom
// calls WSARecvFrom which returns the WSAEMSGSIZE error code when the received
// datagram is larger than the provided buffer. When that happens, both a valid
// size and an error are returned (as per the partial fix for golang/go#14074).
// If the WSAEMSGSIZE error is returned, then we ignore the error to get
// semantics similar to the POSIX operating systems. One caveat is that it
// appears that the source address is not returned when WSAEMSGSIZE occurs, so
// a caller can't check where a truncated datagram came from.
func PacketWasTruncated(err error) bool {
	if packetWasTruncated == nil {
		return false
	}
	return packetWasTruncated(err)
}

var shouldDisableUDPGSO func(error) bool // non-nil on Linux

func ShouldDisableUDPGSO(err error) bool {
	if shouldDisableUDPGSO == nil {
		return false
	}
	return shouldDisableUDPGSO(err)
}

type ErrUDPGSODisabled struct {
	OnLaddr  string
	RetryErr error
}

func (e ErrUDPGSODisabled) Error() string {
	return fmt.Sprintf("disabled UDP GSO on %s, NIC(s) may not support checksum offload", e.OnLaddr)
}

func (e ErrUDPGSODisabled) Unwrap() error {
	return e.RetryErr
}

// Concord: structured batch-send progress so socket rebind retries only the
// provably unsent suffix and never replays already-sent or unknown-progress
// datagrams.

// PartialWriteError wraps an error from a batched UDP send together with the
// exact number of leading original datagrams already handed off to the OS on
// the attempted socket.
//
// Callers retrying across a socket rebind may advance past Sent datagrams and
// retry only the unsent suffix. Errors that do not report a known Sent count
// must not trigger a whole-batch replay across a rebind.
type PartialWriteError struct {
	Sent int
	Err  error
}

func (e *PartialWriteError) Error() string {
	if e == nil || e.Err == nil {
		return ""
	}
	return e.Err.Error()
}

func (e *PartialWriteError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// BatchProgress returns the exact number of leading original datagrams already
// handed off before Err occurred, and whether that progress count is valid.
func (e *PartialWriteError) BatchProgress() (sent int, known bool) {
	if e == nil || e.Sent < 0 {
		return 0, false
	}
	return e.Sent, true
}
