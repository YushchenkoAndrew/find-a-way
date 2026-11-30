//go:build linux

package tui

import (
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

func ioctl(fd int, req uintptr, arg unsafe.Pointer) error {
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(arg))
	if e != 0 {
		return e
	}
	return nil
}

// IsTerminal reports whether f is a terminal.
func IsTerminal(f *os.File) bool {
	var t syscall.Termios
	return ioctl(int(f.Fd()), syscall.TCGETS, unsafe.Pointer(&t)) == nil
}

// makeRaw puts the terminal into raw mode and returns a function that
// restores the previous settings.
func makeRaw(fd int) (func(), error) {
	var orig syscall.Termios
	if err := ioctl(fd, syscall.TCGETS, unsafe.Pointer(&orig)); err != nil {
		return nil, err
	}
	raw := orig
	raw.Iflag &^= syscall.IGNBRK | syscall.BRKINT | syscall.PARMRK | syscall.ISTRIP |
		syscall.INLCR | syscall.IGNCR | syscall.ICRNL | syscall.IXON
	raw.Lflag &^= syscall.ECHO | syscall.ECHONL | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	raw.Cflag &^= syscall.CSIZE | syscall.PARENB
	raw.Cflag |= syscall.CS8
	raw.Cc[syscall.VMIN] = 1
	raw.Cc[syscall.VTIME] = 0
	if err := ioctl(fd, syscall.TCSETS, unsafe.Pointer(&raw)); err != nil {
		return nil, err
	}
	return func() { _ = ioctl(fd, syscall.TCSETS, unsafe.Pointer(&orig)) }, nil
}

// termSize returns the terminal size in columns and rows (80x24 on failure).
func termSize(fd int) (int, int) {
	var ws struct{ Row, Col, X, Y uint16 }
	if err := ioctl(fd, syscall.TIOCGWINSZ, unsafe.Pointer(&ws)); err != nil || ws.Col == 0 || ws.Row == 0 {
		return 80, 24
	}
	return int(ws.Col), int(ws.Row)
}

// inputGate is the reader the key loop uses for the terminal. It can be
// paused, so that an editor started from the UI gets every keystroke while
// the UI's reader goroutine is not competing for them.
type inputGate struct {
	f      *os.File
	fd     int
	mu     sync.Mutex // held while the reader waits for or reads input
	paused atomic.Bool
}

func newInputGate(f *os.File) *inputGate { return &inputGate{f: f, fd: int(f.Fd())} }

func (g *inputGate) Read(p []byte) (int, error) {
	fd := g.fd
	for {
		g.mu.Lock()
		if !g.paused.Load() {
			ready, err := waitReadable(fd, 50*time.Millisecond)
			if err != nil {
				g.mu.Unlock()
				return 0, err
			}
			if ready {
				n, err := g.f.Read(p)
				g.mu.Unlock()
				return n, err
			}
			g.mu.Unlock()
			continue
		}
		g.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
}

// pause returns once the reader is no longer touching the terminal; no key
// typed from now on is consumed until resume.
func (g *inputGate) pause() {
	g.paused.Store(true)
	g.mu.Lock() // waits for a read in flight (at most one poll interval)
	g.mu.Unlock()
}

func (g *inputGate) resume() { g.paused.Store(false) }

// waitReadable waits up to d for fd to have input.
func waitReadable(fd int, d time.Duration) (bool, error) {
	var set syscall.FdSet
	bits := int(unsafe.Sizeof(set.Bits[0])) * 8
	set.Bits[fd/bits] |= 1 << (uint(fd) % uint(bits))
	tv := syscall.NsecToTimeval(int64(d))
	n, err := syscall.Select(fd+1, &set, nil, nil, &tv)
	if err == syscall.EINTR {
		return false, nil
	}
	return n > 0, err
}
