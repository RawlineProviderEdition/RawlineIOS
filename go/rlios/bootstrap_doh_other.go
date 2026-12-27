//go:build !darwin

package rlios

import (
	"net"
	"syscall"
)

func bootstrapDialControl(_ string) func(network, address string, c syscall.RawConn) error {
	return nil
}

func interfaceHasGlobalUnicastIPv6(ifaceName string) bool {
	if ifaceName != "" {
		iface, err := net.InterfaceByName(ifaceName)
		if err != nil {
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
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for i := range ifaces {
		iface := &ifaces[i]
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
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
	}
	return false
}
