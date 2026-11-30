package capture

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Source produces frames until it fails or is closed.
type Source interface {
	Next() (Frame, error)
	Close() error
}

// Opener starts capturing on an interface ("any" for all of them).
type Opener func(iface string) (Source, error)

// HelperError is how a helper process ended; Msg is its first line of stderr.
type HelperError struct{ Msg string }

func (e *HelperError) Error() string { return e.Msg }

// Session keeps the most recent packets of one capture.
type Session struct {
	mu      sync.Mutex
	max     int
	pkts    []*Packet
	next    int
	total   int
	t0      time.Time
	paused  bool
	running bool
	err     error
	src     Source
	gen     int
	bytes   int // captured bytes in pkts
	budget  int
}

// DefaultBudget caps the captured bytes a session keeps in memory, whatever
// the packet count: whole 64 KiB loopback packets would otherwise add up.
const DefaultBudget = 128 << 20

// NewSession keeps at most max packets and DefaultBudget bytes.
func NewSession(max int) *Session { return &Session{max: max, budget: DefaultBudget} }

// SetBudget changes the byte cap (for tests).
func (s *Session) SetBudget(n int) { s.mu.Lock(); s.budget = n; s.mu.Unlock() }

// Start (re)starts capturing on iface. Old packets are discarded.
func (s *Session) Start(open Opener, iface string) error {
	s.Stop()
	src, err := open(iface)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pkts, s.next, s.total, s.t0, s.bytes = nil, 0, 0, time.Time{}, 0
	if err != nil {
		s.err = err
		return err
	}
	s.err, s.running, s.src = nil, true, src
	s.gen++
	go s.loop(src, s.gen)
	return nil
}

func (s *Session) loop(src Source, gen int) {
	for {
		f, err := src.Next()
		if err != nil {
			s.mu.Lock()
			if gen == s.gen {
				s.err, s.running = err, false
			}
			s.mu.Unlock()
			_ = src.Close()
			return
		}
		p := Decode(f)
		s.mu.Lock()
		if gen != s.gen {
			s.mu.Unlock()
			return
		}
		if !s.paused {
			if s.t0.IsZero() {
				s.t0 = f.Time
			}
			s.next++
			s.total++
			p.No = s.next
			s.pkts = append(s.pkts, p)
			s.bytes += len(p.Data)
			s.trim()
		}
		s.mu.Unlock()
	}
}

// trim drops the oldest packets once there are too many or they take too
// much memory. It works in chunks, not on every packet. The caller holds mu.
func (s *Session) trim() {
	drop := 0
	if len(s.pkts) > s.max+s.max/4 {
		drop = len(s.pkts) - s.max
		for _, p := range s.pkts[:drop] {
			s.bytes -= len(p.Data)
		}
	}
	if s.bytes > s.budget {
		for drop < len(s.pkts)-1 && s.bytes > s.budget*3/4 {
			s.bytes -= len(s.pkts[drop].Data)
			drop++
		}
	}
	if drop > 0 {
		s.pkts = append([]*Packet(nil), s.pkts[drop:]...)
	}
}

// Stop ends the capture; the packets stay.
func (s *Session) Stop() {
	s.mu.Lock()
	src := s.src
	s.src, s.running = nil, false
	s.gen++
	s.mu.Unlock()
	if src != nil {
		_ = src.Close()
	}
}

func (s *Session) SetPaused(p bool) { s.mu.Lock(); s.paused = p; s.mu.Unlock() }
func (s *Session) Paused() bool     { s.mu.Lock(); defer s.mu.Unlock(); return s.paused }
func (s *Session) Running() bool    { s.mu.Lock(); defer s.mu.Unlock(); return s.running }

// Err is why the capture ended, if it did.
func (s *Session) Err() error { s.mu.Lock(); defer s.mu.Unlock(); return s.err }

// Clear drops the packets and restarts numbering.
func (s *Session) Clear() {
	s.mu.Lock()
	s.pkts, s.next, s.t0, s.bytes = nil, 0, time.Time{}, 0
	s.mu.Unlock()
}

// T0 is the time of the first packet, the origin of the time column.
func (s *Session) T0() time.Time { s.mu.Lock(); defer s.mu.Unlock(); return s.t0 }

// Counts returns how many packets are kept and how many were seen.
func (s *Session) Counts() (kept, seen int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pkts), s.total
}

// Packets returns the packets that pass f, oldest first. The slice is a copy;
// the packets themselves are shared and must not be changed.
func (s *Session) Packets(f *Filter) []*Packet {
	s.mu.Lock()
	defer s.mu.Unlock()
	start := 0
	if len(s.pkts) > s.max {
		start = len(s.pkts) - s.max
	}
	out := make([]*Packet, 0, len(s.pkts)-start)
	for _, p := range s.pkts[start:] {
		if f.Match(p) {
			out = append(out, p)
		}
	}
	return out
}

// ---------------------------------------------------------------- helper process

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.b.Len() > 4096 {
		return len(p), nil
	}
	return s.b.Write(p)
}

func (s *syncBuf) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type execSource struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	r      *bufio.Reader
	stderr *syncBuf
	magic  bool
	once   sync.Once
}

// ExecOpener runs a helper process (see RunHelper) and reads its frames.
// build returns the command line for an interface, typically
// `sudo -n faw -capture-helper <iface>`.
func ExecOpener(build func(iface string) (string, []string)) Opener {
	return func(iface string) (Source, error) {
		name, args := build(iface)
		cmd := exec.Command(name, args...)
		stdin, err := cmd.StdinPipe()
		if err != nil {
			return nil, err
		}
		out, err := cmd.StdoutPipe()
		if err != nil {
			return nil, err
		}
		eb := &syncBuf{}
		cmd.Stderr = eb
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		return &execSource{cmd: cmd, stdin: stdin, r: bufio.NewReaderSize(out, 64<<10), stderr: eb}, nil
	}
}

func (s *execSource) reap() { s.once.Do(func() { _ = s.cmd.Wait() }) }

func (s *execSource) fail(err error) error {
	s.reap()
	for _, l := range strings.Split(s.stderr.String(), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			return &HelperError{Msg: l}
		}
	}
	if err == io.EOF || errors.Is(err, io.ErrUnexpectedEOF) {
		err = errors.New("capture helper exited")
	}
	return err
}

func (s *execSource) Next() (Frame, error) {
	if !s.magic {
		buf := make([]byte, len(Magic))
		if _, err := io.ReadFull(s.r, buf); err != nil {
			return Frame{}, s.fail(err)
		}
		if string(buf) != Magic {
			return Frame{}, s.fail(errors.New("capture helper sent garbage"))
		}
		s.magic = true
	}
	f, err := ReadFrame(s.r)
	if err != nil {
		return Frame{}, s.fail(err)
	}
	return f, nil
}

func (s *execSource) Close() error {
	_ = s.stdin.Close() // the helper stops when its stdin closes
	if s.cmd.Process != nil {
		_ = s.cmd.Process.Signal(syscall.SIGTERM)
	}
	go s.reap()
	return nil
}
