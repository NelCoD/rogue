package main

import (
	"net"
	"os/user"
	"strconv"
	"syscall"
)

func trustedPanel(conn net.Conn) bool {
	account, err := user.Lookup("betty-control")
	if err != nil {
		return false
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	return err == nil && uid != 0 && panelUID(conn, uint32(uid))
}

func panelUID(conn net.Conn, uid uint32) bool {
	c, ok := conn.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	match := false
	err = raw.Control(func(fd uintptr) {
		peer, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		match = err == nil && peer != nil && peer.Uid == uid
	})
	return err == nil && match
}
