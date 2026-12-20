// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package neterror

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func init() {
	shouldDisableUDPGSO = func(err error) bool {
		var errno syscall.Errno
		if serr, ok := errors.AsType[*os.SyscallError](err); ok {
			if e, ok := serr.Err.(syscall.Errno); ok {
				errno = e
			} else {
				return false
			}
		} else if e, ok := errors.AsType[syscall.Errno](err); ok {
			errno = e
		} else {
			return false
		}
		// EIO is returned by udp_send_skb() if the device driver does not
		// have tx checksumming enabled, which is a hard requirement of
		// UDP_SEGMENT. See:
		// https://git.kernel.org/pub/scm/docs/man-pages/man-pages.git/tree/man7/udp.7?id=806eabd74910447f21005160e90957bde4db0183#n228
		// https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/ipv4/udp.c?h=v6.2&id=c9c3395d5e3dcc6daee66c6908354d47bf98cb0c#n942
		// EINVAL, ENOPROTOOPT, and EOPNOTSUPP are returned by older kernels
		// or cellular/Wi-Fi drivers (notably on Android) when UDP_SEGMENT is
		// rejected at send time.
		switch errno {
		case unix.EIO, unix.EINVAL, unix.ENOPROTOOPT, unix.EOPNOTSUPP:
			return true
		}
		return false
	}
}
