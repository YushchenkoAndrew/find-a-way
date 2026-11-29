package tui

import (
	"io"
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
)

type keyEvent struct {
	key key
	r   rune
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

func csiKey(params string, final byte) []keyEvent {
	switch final {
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
}

// readKeys feeds decoded key events from r into ch until r fails.
func readKeys(r io.Reader, ch chan<- event) {
	buf := make([]byte, 64)
	for {
		n, err := r.Read(buf)
		for _, k := range parseKeys(buf[:n]) {
			ch <- event{key: k}
		}
		if err != nil {
			ch <- event{quit: true}
			return
		}
	}
}
