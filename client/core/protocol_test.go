package core

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"testing/iotest"

	"rogue.local/core/testutil"
)

func packet(size int, outbound bool) []byte {
	p := make([]byte, size)
	p[0], p[9] = 0x45, 17
	binary.BigEndian.PutUint16(p[2:], uint16(size))
	offset := 16
	if outbound {
		offset = 12
	}
	copy(p[offset:], Device.Addr().AsSlice())
	return p
}
func frame(p []byte) []byte { return append(binary.BigEndian.AppendUint16(nil, uint16(len(p))), p...) }

func TestWireStream(t *testing.T) {
	var buf [MTU]byte
	for _, chunked := range []bool{false, true} {
		a, b := packet(20, false), packet(MTU, false)
		wire := append([]byte(flowGreeting), frame(a)...)
		wire = append(wire, frame(b)...)
		var reader io.Reader = bytes.NewReader(wire)
		if chunked {
			reader = iotest.OneByteReader(reader)
		}
		if err := readGreeting(reader, flowGreeting); err != nil {
			t.Fatal(err)
		}
		for _, want := range [][]byte{a, b} {
			p, err := readFrame(reader, buf[:])
			if err != nil || !bytes.Equal(p, want) || !ValidPacket(p, false) {
				t.Fatal("frame mismatch", err)
			}
		}
		if _, err := readFrame(reader, buf[:]); err != io.EOF {
			t.Fatal(err)
		}
	}
	for i := 0; i < len(flowGreeting); i++ {
		if readGreeting(bytes.NewBufferString(flowGreeting[:i]), flowGreeting) == nil {
			t.Fatal("partial admission")
		}
	}
	if readGreeting(bytes.NewBufferString("ROGUE-FLOWS-1\r\n"), flowGreeting) == nil {
		t.Fatal("accepted CRLF")
	}
	for _, data := range [][]byte{{0}, {0, 19}, {5, 121}, {0, 20, 1}, {255, 255}} {
		if _, err := readFrame(bytes.NewReader(data), buf[:]); err == nil {
			t.Fatal("bad frame")
		}
	}
}

func TestGatewayPacketPolicy(t *testing.T) {
	for _, out := range []bool{true, false} {
		p := packet(MTU, out)
		if !ValidPacket(p, out) || ValidPacket(p, !out) {
			t.Fatal("Device address direction")
		}
		for _, proto := range []byte{1, 6, 17} {
			p[9] = proto
			if !ValidPacket(p, out) {
				t.Fatal("protocol")
			}
		}
		p[6] = 0x20 // Server permits IPv4 fragments.
		if !ValidPacket(p, out) {
			t.Fatal("fragment")
		}
		for _, change := range []struct {
			offset int
			value  byte
		}{{0, 0x46}, {0, 0x60}, {9, 2}, {2, 0}} {
			b := bytes.Clone(p)
			b[change.offset] = change.value
			if ValidPacket(b, out) {
				t.Fatal("malformed IP accepted")
			}
		}
		if ValidPacket(p[:19], out) || ValidPacket(append(p, 0), out) {
			t.Fatal("size")
		}
	}
}

type queued struct{ packets [][]byte }

func (q *queued) ReadPacket(_ context.Context, b []byte, wait bool) (int, error) {
	if len(q.packets) == 0 {
		if wait {
			return 0, io.EOF
		}
		return 0, nil
	}
	n := copy(b, q.packets[0])
	q.packets = q.packets[1:]
	return n, nil
}
func (*queued) WritePacket([]byte) error { return errors.New("unexpected write") }

func TestImmediateOrderedBatches(t *testing.T) {
	for _, n := range []int{1, 8, 9} {
		q := new(queued)
		lanes := newSplitQueues()
		var wire []byte
		for i := 0; i < n; i++ {
			p := packet(32, true)
			p[9], p[20] = 1, byte(i)
			q.packets = append(q.packets, p)
			wire = append(wire, frame(p)...)
		}
		if err := lanes.read(context.Background(), q); err != io.EOF {
			t.Fatal(err)
		}
		var got []byte
		batches := len(lanes.main)
		for range batches {
			got = append(got, (<-lanes.main).data...)
		}
		if batches != (n+7)/8 || !bytes.Equal(wire, got) {
			t.Fatal("batch or ordering")
		}
	}
}

func TestFullRoutesKeepOnlyEndpoint(t *testing.T) {
	for _, input := range []string{"0.0.0.0", "203.0.113.42", "10.253.240.4", "255.255.255.255"} {
		ip := netip.MustParseAddr(input)
		routes := FullRoutes(ip)
		var count uint64
		for i, r := range routes {
			if r.Contains(ip) {
				t.Fatal("endpoint loop")
			}
			for _, other := range routes[:i] {
				if r.Overlaps(other) {
					t.Fatal("overlap")
				}
			}
			count += uint64(1) << (32 - r.Bits())
		}
		if count != 1<<32-1 {
			t.Fatal("route gap")
		}
	}
}

func TestProfileDefaultsAndConflicts(t *testing.T) {
	p := Settings{Endpoint: netip.MustParseAddr("203.0.113.42"), Subnet: netip.MustParsePrefix("10.77.0.0/24"), DNS: netip.MustParseAddr("1.1.1.1")}
	if err := p.Validate(); err != nil || p.Port != 4433 || p.ServerName != p.Endpoint.String() {
		t.Fatal("defaults", err)
	}
	for _, cidr := range []string{"0.0.0.0/0", "10.253.0.0/16", "10.77.0.9/24", "::/0"} {
		bad := p
		bad.Subnet = netip.MustParsePrefix(cidr)
		if bad.Validate() == nil {
			t.Fatal(cidr)
		}
	}
}

func TestImportLegacyUDPPreference(t *testing.T) {
	dir := t.TempDir()
	_, ca, _ := testutil.Identity(t, "gateway.test")
	_, cert, key := testutil.Identity(t, "peer.test")
	for name, data := range map[string][]byte{"ca.crt": ca, "peer.crt": cert, "peer.key": key} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	const base = `{"endpoint":"192.0.2.1","test_subnet":"10.77.0.10/32","dns":"10.77.0.53","ca":"ca.crt","certificate":"peer.crt","key":"peer.key"`
	path := filepath.Join(dir, "profile.json")
	for _, extra := range []string{"", `,"separate_udp":false`, `,"separate_udp":true`, `,"separate_udp":"true"`, `,"protocol":"legacy"`} {
		if err := os.WriteFile(path, []byte(base+extra+"}"), 0600); err != nil {
			t.Fatal(err)
		}
		id, err := LoadImport(path)
		if extra == `,"separate_udp":"true"` || extra == `,"protocol":"legacy"` {
			if err == nil {
				t.Fatal("accepted invalid transport configuration")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(id.Settings)
		if err != nil || bytes.Contains(b, []byte("separate_udp")) {
			t.Fatal("legacy preference stored", err)
		}
	}
}
