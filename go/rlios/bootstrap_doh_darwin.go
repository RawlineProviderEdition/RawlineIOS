//go:build darwin

package rlios

import (
	"errors"
	"net"
	"strings"
	"syscall"
)

const (
	darwinIPBoundIf   = 0x19
	darwinIPv6BoundIf = 0x7d
)

func isVirtualOrTunnelInterface(name string) bool {
	lower := strings.ToLower(name)
	for _, prefix := range []string{"lo", "utun", "ipsec", "ppp", "llw", "awdl", "anpi", "bridge", "ap"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func interfaceHasRoutableIP(iface *net.Interface) bool {
	if iface == nil {
		return false
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() {
			return true
		}
	}
	return false
}

func activePhysicalInterface(preferred string) *net.Interface {
	if preferred != "" && !isVirtualOrTunnelInterface(preferred) {
		if iface, err := net.InterfaceByName(preferred); err == nil && iface.Flags&net.FlagUp != 0 && interfaceHasRoutableIP(iface) {
			return iface
		}
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for i := range ifaces {
		iface := &ifaces[i]
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isVirtualOrTunnelInterface(iface.Name) {
			continue
		}
		if interfaceHasRoutableIP(iface) {
			return iface
		}
	}
	return nil
}

// bindSocketFDToPhysicalInterface pins an unbound socket fd to the active physical
// network interface via IP_BOUND_IF / IPV6_BOUND_IF so app-process carrier probes
// (such as olcRTC) bypass any active VPN utun interface.
func bindSocketFDToPhysicalInterface(fd int, preferred string) bool {
	iface := activePhysicalInterface(preferred)
	if iface == nil {
		return true
	}
	idx := iface.Index
	if sa, err := syscall.Getsockname(fd); err == nil {
		switch sa.(type) {
		case *syscall.SockaddrInet4:
			return syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, darwinIPBoundIf, idx) == nil
		case *syscall.SockaddrInet6:
			return syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, darwinIPv6BoundIf, idx) == nil
		}
	}
	if syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, darwinIPBoundIf, idx) == nil {
		return true
	}
	return syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, darwinIPv6BoundIf, idx) == nil
}

// bootstrapDialControl binds pre-tunnel DoH sockets directly to the physical interface via
// IP_BOUND_IF / IPV6_BOUND_IF before connect() so resolution bypasses any active utun VPN tunnel.
func bootstrapDialControl(ifaceName string) func(network, address string, c syscall.RawConn) error {
	iface := activePhysicalInterface(ifaceName)
	if iface == nil {
		return nil
	}
	idx := iface.Index
	return func(network, _ string, conn syscall.RawConn) error {
		var sockErr error
		ctrlErr := conn.Control(func(fd uintptr) {
			if network == "tcp6" || network == "udp6" {
				sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, darwinIPv6BoundIf, idx)
			} else {
				sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, darwinIPBoundIf, idx)
			}
		})
		return errors.Join(ctrlErr, sockErr)
	}
}

func interfaceHasGlobalUnicastIPv6(ifaceName string) bool {
	iface := activePhysicalInterface(ifaceName)
	if iface == nil {
		return false
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if isGlobalUnicastIPv6(ip) {
			return true
		}
	}
	return false
}
