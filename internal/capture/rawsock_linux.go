package capture

import (
	"errors"
	"fmt"
	"net"
	"syscall"
)

// ErrTimeout means no packet arrived within the poll interval.
var ErrTimeout = errors.New("capture: timeout")

func htons(v uint16) uint16 { return v<<8 | v>>8 }

const ethPAll = 0x0003

// RawSocket reads every packet of one interface (or of all of them) through
// an AF_PACKET socket. It needs root (CAP_NET_RAW).
type RawSocket struct {
	fd    int
	snap  int
	buf   []byte
	names map[int]string
}

// OpenRaw opens the socket. iface "" or "any" captures on every interface.
func OpenRaw(iface string, snap int) (*RawSocket, error) {
	if snap <= 0 || snap > maxSnap {
		snap = DefaultSnap
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, int(htons(ethPAll)))
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			return nil, errors.New("not permitted to open a raw socket (needs root)")
		}
		return nil, fmt.Errorf("raw socket: %w", err)
	}
	s := &RawSocket{fd: fd, snap: snap, buf: make([]byte, snap), names: map[int]string{}}
	if iface != "" && iface != "any" {
		ifc, err := net.InterfaceByName(iface)
		if err != nil {
			syscall.Close(fd)
			return nil, fmt.Errorf("no such interface %q", iface)
		}
		if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(ethPAll), Ifindex: ifc.Index}); err != nil {
			syscall.Close(fd)
			return nil, fmt.Errorf("bind %s: %w", iface, err)
		}
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4<<20)
	tv := syscall.NsecToTimeval(100e6) // poll every 100 ms so the caller can stop us
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("set timeout: %w", err)
	}
	return s, nil
}

// Read returns the next packet, or ErrTimeout if the line is quiet.
func (s *RawSocket) Read() (Frame, error) {
	for {
		f, err := s.read()
		// Loopback traffic is seen twice, going out and coming in. Like
		// tcpdump, keep only the copy that arrives.
		if err == nil && f.Hatype == 772 && f.Pkt == 4 {
			continue
		}
		return f, err
	}
}

func (s *RawSocket) read() (Frame, error) {
	n, from, err := syscall.Recvfrom(s.fd, s.buf, syscall.MSG_TRUNC)
	if err != nil {
		if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR) {
			return Frame{}, ErrTimeout
		}
		return Frame{}, err
	}
	f := Frame{Time: timeNow(), Len: n}
	if n > s.snap {
		n = s.snap
	}
	f.Data = append([]byte(nil), s.buf[:n]...)
	if ll, ok := from.(*syscall.SockaddrLinklayer); ok {
		f.Hatype = ll.Hatype
		f.Proto = htons(ll.Protocol) // the kernel hands it over in network order
		f.Pkt = ll.Pkttype
		name, ok := s.names[ll.Ifindex]
		if !ok {
			if ifc, err := net.InterfaceByIndex(ll.Ifindex); err == nil {
				name = ifc.Name
			} else {
				name = fmt.Sprintf("if%d", ll.Ifindex)
			}
			s.names[ll.Ifindex] = name
		}
		f.Iface = name
	}
	return f, nil
}

func (s *RawSocket) Close() error { return syscall.Close(s.fd) }
