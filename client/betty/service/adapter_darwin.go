package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"rogue.local/betty/service/internal/macnet"
	"rogue.local/core"
)

type macDevice struct {
	control *net.UnixConn
	resume  func(context.Context) (*net.UnixConn, error)
	file    *os.File
	addr    [4]byte
	packets chan []byte
	closed  chan struct{}
	stopped chan struct{}
}

var (
	errHelperDenied  = errors.New("Служба отклонила клиент. Установите приложение и службу Betty из одного пакета под учётной записью администратора")
	errHelperBusy    = errors.New("На этом Mac уже запущено другое подключение Betty")
	errHelperMissing = errors.New("Служба Betty недоступна. Проверьте фоновые службы macOS или переустановите пакет Betty")
	errHelperConfig  = errors.New("Не удалось настроить интерфейс, маршруты или DNS macOS")
)

// launchd creates the system socket before activating the daemon.
// The helper authenticates betty-host, and the host checks the opposite peer.
func requestDevice(ctx context.Context, cfg macnet.Config) (*net.UnixConn, *os.File, error) {
	var stat unix.Stat_t
	if err := unix.Lstat(macnet.SocketPath, &stat); err != nil {
		return nil, nil, errHelperMissing
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFSOCK || stat.Uid != 0 || stat.Gid != 80 || stat.Mode&0777 != 0660 {
		return nil, nil, errHelperDenied
	}
	var dial net.Dialer
	socket, err := dial.DialContext(ctx, "unix", macnet.SocketPath)
	if errors.Is(err, os.ErrPermission) {
		return nil, nil, errHelperDenied
	}
	if err != nil {
		return nil, nil, errHelperMissing
	}
	conn := socket.(*net.UnixConn)
	if macnet.VerifyPeerUID(conn, 0) != nil {
		conn.Close()
		return nil, nil, errHelperDenied
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	file, err := exchangeDevice(conn, cfg)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	conn.SetDeadline(time.Time{})
	return conn, file, nil
}

// Send only network settings after the daemon has authorized this host.
func exchangeDevice(conn *net.UnixConn, cfg macnet.Config) (*os.File, error) {
	var status [1]byte
	if _, err := conn.Read(status[:]); err != nil {
		return nil, errHelperMissing
	}
	if status[0] != macnet.Authorized {
		return nil, helperError(status[0])
	}
	if err := json.NewEncoder(conn).Encode(cfg); err != nil {
		return nil, errHelperMissing
	}
	if cfg.Resume != "" {
		if _, err := conn.Read(status[:]); err != nil || status[0] != macnet.Resumed {
			return nil, errHelperConfig
		}
		return nil, nil
	}
	file, err := receiveInterface(conn)
	if err != nil {
		return nil, errHelperConfig
	}
	return file, nil
}

func helperError(status byte) error {
	switch status {
	case macnet.Denied:
		return errHelperDenied
	case macnet.Busy:
		return errHelperBusy
	default:
		return errHelperConfig
	}
}

func openDevice(ctx context.Context, id *core.Identity) (*macDevice, error) {
	cfg := macnet.Config{Endpoint: id.Endpoint, DNS: id.DNS}
	if id.Registration != nil {
		cfg.Slot = id.Registration.Slot
	}
	conn, file, err := requestDevice(ctx, cfg)
	if err != nil {
		return nil, err
	}
	dev := &macDevice{control: conn, file: file, addr: id.Tunnel().Addr().As4(), packets: make(chan []byte, 64), closed: make(chan struct{}), stopped: make(chan struct{})}
	// Read the name from the actual descriptor, never from a saved profile.
	if raw, err := file.SyscallConn(); err == nil {
		raw.Control(func(fd uintptr) {
			cfg.Resume, _ = unix.GetsockoptString(int(fd), 2, 2) // SYSPROTO_CONTROL, UTUN_OPT_IFNAME
		})
	}
	if strings.HasPrefix(cfg.Resume, "utun") {
		dev.resume = func(ctx context.Context) (*net.UnixConn, error) {
			c, _, err := requestDevice(ctx, cfg)
			return c, err
		}
	}
	go dev.read()
	return dev, nil
}

func receiveInterface(conn *net.UnixConn) (*os.File, error) {
	var status [1]byte
	rights := make([]byte, unix.CmsgSpace(4))
	n, oob, flags, _, err := conn.ReadMsgUnix(status[:], rights)
	if err != nil {
		return nil, err
	}
	messages, err := unix.ParseSocketControlMessage(rights[:oob])
	if err != nil || len(messages) != 1 {
		return nil, errors.New("missing utun descriptor")
	}
	fds, err := unix.ParseUnixRights(&messages[0])
	if err != nil || len(fds) != 1 || n != 1 || status[0] != macnet.Ready || flags&unix.MSG_CTRUNC != 0 {
		// recvmsg already installed any received rights. An abandoned utun
		// descriptor would keep its interface and routes alive after failure.
		for _, fd := range fds {
			unix.Close(fd)
		}
		return nil, errHelperConfig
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
	d.control.Close()
}
