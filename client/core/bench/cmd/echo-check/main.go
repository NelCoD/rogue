// Independent socket application for tests/vps_server/fixture.py serve.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"time"
)

func check(network, addr string, n int, nat netip.Addr) error {
	payload := make([]byte, n)
	if _, err := rand.Read(payload); err != nil {
		return err
	}
	start := time.Now()
	c, err := net.DialTimeout(network, addr, 6*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if network == "tcp4" {
		if err := binary.Write(c, binary.BigEndian, uint32(n)); err != nil {
			return err
		}
	}
	if _, err := c.Write(payload); err != nil {
		return err
	}
	want := append(nat.AsSlice(), payload...)
	reply := make([]byte, len(want)+1)
	if network == "tcp4" {
		reply = reply[:len(want)]
		_, err = io.ReadFull(c, reply)
	} else {
		var got int
		got, err = c.Read(reply)
		reply = reply[:got]
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(reply, want) {
		if len(reply) >= 4 && !bytes.Equal(reply[:4], want[:4]) {
			return fmt.Errorf("%s from %s: echo observed %s, expected %s",
				network, c.LocalAddr(), net.IP(reply[:4]), nat)
		}
		return errors.New("echo or observed NAT address mismatch")
	}
	if os.Getenv("ROGUE_TIMED_ECHO") == "1" {
		fmt.Printf("echo_ns %s %d %d\n", network, n, time.Since(start).Nanoseconds())
	}
	fmt.Printf("%s verified bytes=%d source=%s\n", network, n, nat)
	return nil
}

func run(args []string) error {
	if len(args) != 2 {
		return errors.New("echo-check ECHO_IPV4 EXPECTED_NAT_IPV4")
	}
	target, err := netip.ParseAddr(args[0])
	if err != nil || !target.Is4() {
		return errors.New("invalid IPv4 target")
	}
	nat, err := netip.ParseAddr(args[1])
	if err != nil || !nat.Is4() {
		return errors.New("invalid IPv4 NAT address")
	}
	addr := net.JoinHostPort(target.String(), "16000")
	if os.Getenv("ROGUE_TIMED_ECHO") == "1" {
		if err = check("tcp4", addr, 24, nat); err != nil {
			return err
		}
	}
	if err = check("tcp4", addr, 262144, nat); err != nil {
		return err
	}
	for _, n := range []int{1, 1200, 4000} {
		if err = check("udp4", addr, n, nat); err != nil {
			return err
		}
	}
	return nil
}
func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
