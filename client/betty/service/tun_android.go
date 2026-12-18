package main

import (
	"context"
	"errors"
	"io"

	"golang.org/x/sys/unix"
)

var errTun = errors.New("Android TUN unavailable")

// One reader per relay attempt. Only the owner of the whole session closes
// the TUN. A pipe wakes poll on cancellation even when the phone is idle.
type androidTun struct {
	fd   int
	addr [4]byte
	wake [2]int
	stop func() bool
	done chan struct{}
}

func newAndroidTun(fd int, addr [4]byte) (*androidTun, error) {
	d := &androidTun{fd: fd, addr: addr, done: make(chan struct{})}
	if err := unix.Pipe2(d.wake[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		return nil, err
	}
	return d, nil
}

func (d *androidTun) PacketAddress() [4]byte { return d.addr }
func (d *androidTun) close() {
	if d.stop != nil && !d.stop() {
		<-d.done
	}
	unix.Close(d.wake[0])
	unix.Close(d.wake[1])
}

func (d *androidTun) ReadPacket(ctx context.Context, p []byte, wait bool) (int, error) {
	for ctx.Err() == nil {
		n, err := unix.Read(d.fd, p)
		if err == nil && n > 0 {
			return n, nil
		}
		if err == unix.EINTR {
			continue
		}
		if err != unix.EAGAIN {
			return 0, errTun
		}
		if !wait {
			return 0, nil
		}
		if d.stop == nil {
			d.stop = context.AfterFunc(ctx, func() {
				for {
					if _, e := unix.Write(d.wake[1], []byte{1}); e != unix.EINTR {
						break
					}
				}
				close(d.done)
			})
		}
		fds := []unix.PollFd{{Fd: int32(d.fd), Events: unix.POLLIN}, {Fd: int32(d.wake[0]), Events: unix.POLLIN}}
		if _, err = unix.Poll(fds, -1); err == unix.EINTR {
			continue
		}
		if err != nil || fds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return 0, errTun
		}
	}
	return 0, ctx.Err()
}

func (d *androidTun) WritePacket(packet []byte) error {
	for {
		n, err := unix.Write(d.fd, packet)
		if err == unix.EINTR {
			continue
		}
		// A full nonblocking TUN queue drops just this packet.
		if err == unix.EAGAIN {
			return nil
		}
		if err != nil {
			return errTun
		}
		if n != len(packet) {
			return io.ErrShortWrite
		}
		return nil
	}
}
