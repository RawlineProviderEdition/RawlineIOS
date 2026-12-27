package main

import "github.com/openlibrecommunity/olcrtc/internal/protect"

// SetSocketProtector configures olcRTC's process-wide socket protector callback.
func SetSocketProtector(fn func(int) bool) {
	protect.SetProtector(fn)
}
