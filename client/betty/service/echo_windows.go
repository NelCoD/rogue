package main

import (
	"bytes"
	"encoding/binary"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"

	"rogue.local/core"
)

var (
	iphlp     = windows.NewLazySystemDLL("iphlpapi.dll")
	icmpOpen  = iphlp.NewProc("IcmpCreateFile")
	icmpSend  = iphlp.NewProc("IcmpSendEcho2Ex")
	icmpClose = iphlp.NewProc("IcmpCloseHandle")
)

// Windows chooses the interface from SourceAddress. Only return a reply
// after an actual echo from the destination, never a netstack-local reply.
func (b *directBridge) echo(p []byte) {
	if len(p) < 28 || p[20] != 8 || p[21] != 0 || binary.BigEndian.Uint16(p[6:])&0x3fff != 0 ||
		checksum.Checksum(p[20:], 0) != 0xffff || !b.acquire(b.pings) {
		return
	}
	packet := bytes.Clone(p)
	go func() {
		defer b.release(b.pings)
		replied := false
		defer func() {
			if !replied {
				b.directError()
			}
		}()
		ips, err := winipcfg.GetUnicastIPAddressTable(windows.AF_INET)
		if err != nil {
			return
		}
		var src uint32
		for _, row := range ips {
			if row.InterfaceIndex == b.index && row.DadState == winipcfg.DadStatePreferred && !row.SkipAsSource {
				ip := row.Address.Addr().As4()
				src = binary.LittleEndian.Uint32(ip[:])
				break
			}
		}
		if src == 0 || b.ctx.Err() != nil {
			return
		}
		h, _, _ := icmpOpen.Call()
		if h == uintptr(windows.InvalidHandle) {
			return
		}
		defer icmpClose.Call(h)
		dst := binary.LittleEndian.Uint32(packet[16:20])
		var reply [core.MTU + 64]byte
		count, _, _ := icmpSend.Call(h, 0, 0, 0, uintptr(src), uintptr(dst),
			uintptr(unsafe.Pointer(unsafe.SliceData(packet[28:]))), uintptr(len(packet)-28), 0,
			uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), 1200)
		if count == 0 || binary.LittleEndian.Uint32(reply[:]) != dst || binary.LittleEndian.Uint32(reply[4:]) != 0 || b.ctx.Err() != nil {
			return
		}
		binary.LittleEndian.PutUint32(packet[16:20], binary.LittleEndian.Uint32(packet[12:16]))
		binary.LittleEndian.PutUint32(packet[12:16], dst)
		packet[20] = 0
		packet[22], packet[23] = 0, 0
		binary.BigEndian.PutUint16(packet[22:], ^checksum.Checksum(packet[20:], 0))
		// Exchanging source and destination preserves the IPv4 checksum.
		replied = true
		b.writeDirect(packet)
	}()
}
