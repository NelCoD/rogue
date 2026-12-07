package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestStream(t *testing.T) {
	var requests, replies, want bytes.Buffer
	for i, sizes := range [][2]int{{8, 8}, {96, 100}, {160, 32768}, {32768, 64}} {
		b := bytes.Repeat([]byte{byte(i)}, sizes[0])
		binary.BigEndian.PutUint16(b, uint16(sizes[0]))
		binary.BigEndian.PutUint16(b[2:], uint16(sizes[1]))
		requests.Write(b)
		want.Write(answer(b))
	}
	flushes := 0
	stream(&requests, &replies, func() { flushes++ })
	if flushes != 4 || !bytes.Equal(replies.Bytes(), want.Bytes()) || replies.Len() != 8+100+32768+64 {
		t.Fatal("incorrect response stream")
	}
}

func TestRejectMalformed(t *testing.T) {
	for _, msg := range [][]byte{
		{0, 8, 0, 8}, {0, 7, 0, 9, 0, 0, 0, 0}, {0, 9, 0, 9, 0, 0, 0, 0},
		{0, 8, 0, 0, 0, 0, 0, 0}, {0, 8, 128, 1, 0, 0, 0, 0}, {128, 1, 0, 9, 0, 0, 0, 0},
	} {
		var out bytes.Buffer
		stream(bytes.NewReader(msg), &out, func() { t.Fatal("unexpected response") })
		if out.Len() != 0 {
			t.Fatal("accepted a malformed message")
		}
	}
}
