package tui

import (
	"bytes"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

type key int

const (
	keyRune key = iota
	keyUp
	keyDown
	keyLeft
	keyRight
	keyHome
	keyEnd
	keyPgUp
	keyPgDn
	keyEnter
	keyEsc
	keyBackspace
	keyTab
	keyBackTab
	keyCtrlC
	keyMouse
)

// Mouse buttons as carried in keyEvent.btn.
const (
	btnLeft      = 0
	btnMiddle    = 1
	btnRight     = 2
	btnWheelUp   = 64
	btnWheelDown = 65
)

type keyEvent struct {
	key key
	r   rune

	// keyMouse only: 0-based cell position, button, and press (vs release).
	mx, my int
	btn    int
	press  bool
}

// parseKeys decodes one read() worth of terminal input. A lone ESC byte (as
// opposed to the start of an escape sequence) arrives as the last byte of its
// read, which is how Esc is told apart from arrow keys without timers.
func parseKeys(b []byte) []keyEvent {
	var out []keyEvent
	for i := 0; i < len(b); {
		c := b[i]
		switch {
		case c == 0x1b:
			if i+1 >= len(b) {
				out = append(out, keyEvent{key: keyEsc})
				i++
				continue
			}
			switch b[i+1] {
			case '[':
				j := i + 2
				for j < len(b) && (b[j] < 0x40 || b[j] > 0x7e) {
					j++
				}
				if j >= len(b) {
					i = len(b) // truncated sequence: drop it
					continue
				}
				out = append(out, csiKey(string(b[i+2:j]), b[j])...)
				i = j + 1
			case 'O':
				if i+2 < len(b) {
					out = append(out, csiKey("", b[i+2])...)
					i += 3
				} else {
					i = len(b)
				}
			default:
				// Alt+key: ignore the pair.
				i += 2
			}
		case c == 3:
			out = append(out, keyEvent{key: keyCtrlC})
			i++
		case c == '\r' || c == '\n':
			out = append(out, keyEvent{key: keyEnter})
			i++
		case c == '\t':
			out = append(out, keyEvent{key: keyTab})
			i++
		case c == 0x7f || c == 0x08:
			out = append(out, keyEvent{key: keyBackspace})
			i++
		case c < 0x20:
			i++ // other control characters
		default:
			r, n := utf8.DecodeRune(b[i:])
			if r != utf8.RuneError || n > 1 {
				out = append(out, keyEvent{key: keyRune, r: r})
			}
			i += n
		}
	}
	return out
}

// mouseKey decodes an SGR mouse report: ESC [ < button ; col ; row (M|m).
func mouseKey(params string, press bool) []keyEvent {
	f := strings.Split(strings.TrimPrefix(params, "<"), ";")
	if len(f) != 3 {
		return nil
	}
	b, e1 := strconv.Atoi(f[0])
	x, e2 := strconv.Atoi(f[1])
	y, e3 := strconv.Atoi(f[2])
	if e1 != nil || e2 != nil || e3 != nil || b&32 != 0 { // 32 = motion
		return nil
	}
	b &^= 4 | 8 | 16 // shift, meta, ctrl
	return []keyEvent{{key: keyMouse, mx: x - 1, my: y - 1, btn: b, press: press}}
}

func csiKey(params string, final byte) []keyEvent {
	switch final {
	case 'M', 'm':
		if strings.HasPrefix(params, "<") {
			return mouseKey(params, final == 'M')
		}
		return nil
	case 'A':
		return []keyEvent{{key: keyUp}}
	case 'B':
		return []keyEvent{{key: keyDown}}
	case 'C':
		return []keyEvent{{key: keyRight}}
	case 'D':
		return []keyEvent{{key: keyLeft}}
	case 'Z':
		return []keyEvent{{key: keyBackTab}}
	case 'H':
		return []keyEvent{{key: keyHome}}
	case 'F':
		return []keyEvent{{key: keyEnd}}
	case '~':
		switch params {
		case "1", "7":
			return []keyEvent{{key: keyHome}}
		case "4", "8":
			return []keyEvent{{key: keyEnd}}
		case "5":
			return []keyEvent{{key: keyPgUp}}
		case "6":
			return []keyEvent{{key: keyPgDn}}
		case "3":
			return []keyEvent{{key: keyBackspace}}
		}
	}
	return nil
}

type event struct {
	key    keyEvent
	resize bool
	quit   bool
	tick   bool
	redraw bool // repaint the packet view
}

// splitIncomplete cuts a trailing, not yet finished CSI sequence (ESC [ and
// parameter bytes, no final byte) off b, so it can be completed by the next
// read instead of being mistaken for typed characters.
func splitIncomplete(b []byte) (done, rest []byte) {
	i := bytes.LastIndexByte(b, 0x1b)
	if i < 0 || i+1 >= len(b) || b[i+1] != '[' {
		return b, nil
	}
	for _, c := range b[i+2:] {
		if c >= 0x40 && c <= 0x7e {
			return b, nil // the sequence is complete
		}
	}
	return b[:i], b[i:]
}

// readKeys feeds decoded key events from r into ch until r fails.
func readKeys(r io.Reader, ch chan<- event) {
	buf := make([]byte, 4096)
	var pending []byte
	for {
		n, err := r.Read(buf)
		data := append(pending, buf[:n]...)
		data, pending = splitIncomplete(data)
		pending = append([]byte(nil), pending...)
		for _, k := range parseKeys(data) {
			ch <- event{key: k}
		}
		if err != nil {
			ch <- event{quit: true}
			return
		}
	}
}
