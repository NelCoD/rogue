//go:build !linux

package main

import "net"

// Only the Linux verifier supports the required peer credentials.
func trustedPanel(net.Conn) bool { return false }
