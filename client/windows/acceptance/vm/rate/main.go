// Windows QA probe. Both fixed destinations are inside the isolated VM network.
// This executable is supplied on separate media and never ships with Rogue.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"time"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func stream(target string, op byte) float64 {
	c, err := net.DialTimeout("tcp4", target+":16001", 5*time.Second)
	check(err)
	defer c.Close()
	check(c.SetDeadline(time.Now().Add(20 * time.Second)))
	_, err = c.Write([]byte{op})
	check(err)
	block := make([]byte, 65536)
	for i := range block {
		block[i] = byte(i)
	}
	buf := make([]byte, len(block))
	start := time.Now()
	warm := true
	var total, base uint64
	for {
		if op == 'D' {
			_, err = io.ReadFull(c, buf)
			check(err)
			if !bytes.Equal(buf, block) {
				panic("bad download payload")
			}
		} else {
			n, err := c.Write(block)
			check(err)
			if n != len(block) {
				panic(io.ErrShortWrite)
			}
		}
		total += uint64(len(block))
		if warm && time.Since(start) >= time.Second {
			base, start, warm = total, time.Now(), false
		} else if !warm && time.Since(start) >= 6*time.Second {
			break
		}
	}
	if op == 'U' {
		check(c.(*net.TCPConn).CloseWrite())
		var got uint64
		check(binary.Read(c, binary.BigEndian, &got))
		if got != total {
			panic(fmt.Sprintf("upload receipt: %d of %d", got, total))
		}
	}
	return float64(total-base) * 8 / time.Since(start).Seconds() / 1e6
}

func main() {
	target, source := "10.77.0.10", []byte{10, 77, 0, 2}
	if len(os.Args) == 2 && os.Args[1] == "direct" {
		target, source = "77.88.8.8", []byte{192, 168, 201, 52}
	} else if len(os.Args) != 1 {
		panic("expected no arguments or direct")
	}
	c, err := net.DialTimeout("udp4", target+":16000", 3*time.Second)
	check(err)
	defer c.Close()
	var samples []float64
	for i := 0; i < 105; i++ {
		var req [32]byte
		req[0] = byte(i)
		check(c.SetDeadline(time.Now().Add(2 * time.Second)))
		start := time.Now()
		_, err := c.Write(req[:])
		check(err)
		var buf [64]byte
		n, err := c.Read(buf[:])
		elapsed := time.Since(start)
		check(err)
		if n != 36 || !bytes.Equal(buf[:4], source) || !bytes.Equal(buf[4:36], req[:]) {
			panic("wrong echo or gateway")
		}
		if i >= 5 {
			samples = append(samples, float64(elapsed.Microseconds())/1000)
		}
		time.Sleep(5 * time.Millisecond)
	}
	sort.Float64s(samples)
	down := stream(target, 'D')
	up := stream(target, 'U')
	check(json.NewEncoder(os.Stdout).Encode(map[string]float64{
		"down_mbps": down, "up_mbps": up, "udp_median_ms": (samples[49] + samples[50]) / 2, "udp_p95_ms": samples[94],
	}))
}
