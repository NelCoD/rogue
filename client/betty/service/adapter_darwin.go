package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
	"rogue.local/betty/service/internal/macnet"
	"rogue.local/core"
)

type macDevice struct {
	control *net.UnixConn
	file    *os.File
	addr    [4]byte
	packets chan []byte
	closed  chan struct{}
	stopped chan struct{}
}

func openDevice(ctx context.Context, id *core.Identity) (*macDevice, error) {
	if _, err := os.Stat(macnet.Helper); err != nil {
		return nil, errors.New("Установите локальный пакет Betty с сетевым помощником")
	}
	dir, err := os.MkdirTemp("/private/tmp", "betty-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "control")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	defer listener.Close()
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()

	const authorize = `on run args
        set commandLine to "/Library/PrivilegedHelperTools/local.rogue.betty.utun"
        repeat with arg in args
            set commandLine to commandLine & " " & quoted form of (contents of arg)
        end repeat
        do shell script commandLine & " </dev/null >/dev/null 2>&1 &" with administrator privileges with prompt "Betty запрашивает доступ для настройки VPN."
    end run`
	if err = exec.CommandContext(ctx, "/usr/bin/osascript", "-e", authorize, path, strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getpid())).Run(); err != nil {
		return nil, errors.New("Не получено разрешение администратора на подключение VPN")
	}
	listener.SetDeadline(time.Now().Add(5 * time.Second))
	conn, err := listener.AcceptUnix()
	if err != nil {
		return nil, errors.New("Сетевой помощник не ответил")
	}
	ok := false
	defer func() {
		if !ok {
			conn.Close()
		}
	}()
	if err = macnet.VerifyPeer(conn, 0, 0); err != nil {
		return nil, err
	}
	stopSetup := context.AfterFunc(ctx, func() { conn.Close() })
	defer stopSetup()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	cfg := macnet.Config{Endpoint: id.Endpoint, DNS: id.DNS}
	if id.Registration != nil {
		cfg.Slot = id.Registration.Slot
	}
	if err = json.NewEncoder(conn).Encode(cfg); err != nil {
		return nil, err
	}
	file, err := receiveInterface(conn)
	if err != nil {
		return nil, errors.New("Не удалось настроить интерфейс, маршруты или DNS macOS")
	}
	conn.SetDeadline(time.Time{})
	dev := &macDevice{control: conn, file: file, addr: id.Tunnel().Addr().As4(), packets: make(chan []byte, 64), closed: make(chan struct{}), stopped: make(chan struct{})}
	go dev.read()
	ok = true
	return dev, nil
}

func receiveInterface(conn *net.UnixConn) (*os.File, error) {
	var status [1]byte
	rights := make([]byte, unix.CmsgSpace(4))
	n, oob, flags, _, err := conn.ReadMsgUnix(status[:], rights)
	if err != nil {
		return nil, err
	}
	if n != 1 || status[0] != 1 || flags&unix.MSG_CTRUNC != 0 {
		return nil, errors.New("helper setup failed")
	}
	messages, err := unix.ParseSocketControlMessage(rights[:oob])
	if err != nil || len(messages) != 1 {
		return nil, errors.New("missing utun descriptor")
	}
	fds, err := unix.ParseUnixRights(&messages[0])
	if err != nil || len(fds) != 1 {
		return nil, errors.New("invalid utun descriptor")
	}
	fd := fds[0]
	unix.CloseOnExec(fd)
	if err = unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "utun"), nil
}

func (d *macDevice) PacketAddress() [4]byte { return d.addr }

func (d *macDevice) read() {
	defer close(d.stopped)
	defer close(d.packets)
	var buf [4 + core.MTU + 1]byte
	for {
		n, err := d.file.Read(buf[:])
		if err != nil {
			return
		}
		// utun prepends a network-order address family. The gateway is IPv4-only.
		if n < 24 || n > 4+core.MTU || binary.BigEndian.Uint32(buf[:4]) != unix.AF_INET {
			continue
		}
		p := append([]byte(nil), buf[4:n]...)
		select {
		case d.packets <- p:
		case <-d.closed:
			return
		}
	}
}

func (d *macDevice) ReadPacket(ctx context.Context, p []byte, wait bool) (int, error) {
	var packet []byte
	var ok bool
	if wait {
		select {
		case packet, ok = <-d.packets:
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	} else {
		select {
		case packet, ok = <-d.packets:
		default:
			return 0, nil
		}
	}
	if !ok {
		return 0, net.ErrClosed
	}
	return copy(p, packet), nil
}

func (d *macDevice) WritePacket(packet []byte) error {
	var frame [core.MTU + 4]byte
	if len(packet) > core.MTU {
		return errors.New("oversize packet")
	}
	binary.BigEndian.PutUint32(frame[:4], unix.AF_INET)
	copy(frame[4:], packet)
	_, err := d.file.Write(frame[:4+len(packet)])
	return err
}

func (d *macDevice) close() {
	close(d.closed)
	d.file.Close()
	<-d.stopped
	d.control.CloseWrite()
}
