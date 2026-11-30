// Package tui is a dependency-free, lazygit-style terminal UI for NixOS
// networking: firewall ports, VPN, interface traffic and listening sockets.
// It talks to the terminal directly (raw mode + ANSI), so the whole program
// builds with just the Go standard library.
package tui

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// Run starts the UI and blocks until the user quits.
func Run(d Deps) error {
	if !IsTerminal(os.Stdin) || !IsTerminal(os.Stdout) {
		return errors.New("faw needs an interactive terminal")
	}
	fd := int(os.Stdin.Fd())
	restore, err := makeRaw(fd)
	if err != nil {
		return err
	}

	out := bufio.NewWriter(os.Stdout)
	fmt.Fprint(out, "\x1b[?1049h\x1b[?25l") // alternate screen, hide cursor
	if !d.NoMouse {
		fmt.Fprint(out, "\x1b[?1000h\x1b[?1006h") // mouse: clicks + wheel, SGR encoding
	}
	_ = out.Flush()
	defer func() {
		if !d.NoMouse {
			fmt.Fprint(out, "\x1b[?1006l\x1b[?1000l")
		}
		fmt.Fprint(out, "\x1b[?25h\x1b[?1049l")
		_ = out.Flush()
		restore()
	}()

	a := newApp(d)
	a.out = flushWriter{out}
	a.w, a.h = termSize(fd)

	events := make(chan event, 32)
	gate := newInputGate(os.Stdin)
	go readKeys(gate, events)

	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGWINCH, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGINT)
	defer signal.Stop(sig)
	go func() {
		for s := range sig {
			if s == syscall.SIGWINCH {
				events <- event{resize: true}
			} else {
				events <- event{quit: true}
			}
		}
	}()

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	go func() {
		for range ticker.C {
			select {
			case events <- event{tick: true}:
			default: // the loop is busy; skip this tick
			}
		}
	}()

	// The packet view wants frequent redraws; the 1 s tick is too slow.
	go func() {
		t := time.NewTicker(150 * time.Millisecond)
		defer t.Stop()
		for range t.C {
			if a.capLive.Load() {
				select {
				case events <- event{redraw: true}:
				default:
				}
			}
		}
	}()
	defer func() { a.closeCapture(); a.stopPeek() }()

	// An editor (or any program that wants the terminal) runs with the UI
	// put away: normal screen, cooked mode, and nobody else reading keys.
	a.suspend = func(run func()) {
		gate.pause()
		if !d.NoMouse {
			fmt.Fprint(out, "\x1b[?1006l\x1b[?1000l")
		}
		fmt.Fprint(out, "\x1b[?25h\x1b[?1049l")
		_ = out.Flush()
		restore()
		run()
		if r, err := makeRaw(fd); err == nil {
			restore = r
		} else {
			a.quit = true // the terminal is unusable; the deferred cleanup still runs
		}
		fmt.Fprint(out, "\x1b[?1049h\x1b[?25l")
		if !d.NoMouse {
			fmt.Fprint(out, "\x1b[?1000h\x1b[?1006h")
		}
		_, _ = io.WriteString(out, "\x1b[2J")
		_ = out.Flush()
		a.w, a.h = termSize(fd)
		a.last = ""
		gate.resume()
		a.pump() // resizes and signals that arrived meanwhile
	}

	// While a slow step runs (DNS probes, password check) the main loop is
	// inside App.wait; this keeps traffic sampling and resizes going and
	// throws away keys typed in the meantime.
	a.pump = func() {
		for {
			select {
			case ev := <-events:
				switch {
				case ev.quit:
					a.quit = true
				case ev.resize:
					a.w, a.h = termSize(fd)
					_, _ = io.WriteString(a.out, "\x1b[2J")
					a.last = ""
				case ev.tick:
					a.tick()
				}
			default:
				return
			}
		}
	}

	// Read the firewall state (asking for the sudo password if needed).
	a.queue = []job{{kind: jobShow}}
	a.runJobs()

	for !a.quit {
		ev := <-events
		switch {
		case ev.quit:
			a.quit = true
		case ev.resize:
			a.w, a.h = termSize(fd)
			_, _ = io.WriteString(a.out, "\x1b[2J")
			a.last = ""
			a.draw()
		case ev.tick:
			a.tick()
			a.draw()
		case ev.redraw:
			a.capPoll()
			a.draw()
		default:
			a.handle(ev.key)
			if !a.quit {
				a.draw()
			}
		}
	}
	return nil
}

// flushWriter flushes after every write so each frame appears at once.
type flushWriter struct{ w *bufio.Writer }

func (f flushWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	if err == nil {
		err = f.w.Flush()
	}
	return n, err
}
