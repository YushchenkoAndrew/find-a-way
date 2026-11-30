package tui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"faw/internal/capture"
)

// dataLines turns the payload of p into the lines the Data pane shows: the
// application data as text, newlines kept, control bytes as "·". HTTP and
// bare JSON bodies that parse are indented. The second result is a note for
// what the reader should know about it (encrypted, binary, cut short).
func dataLines(p *capture.Packet) (lines []string, notes []string) {
	pay := p.Payload()
	if len(pay) == 0 {
		return nil, nil
	}
	if p.Encrypted() {
		notes = append(notes, "encrypted: only the record headers are readable, the rest is ciphertext")
	}
	if p.Len > len(p.Data) {
		notes = append(notes, fmt.Sprintf("captured %d of %d bytes, the rest was cut off by the snap length", len(p.Data), p.Len))
	}
	text := prettyPayload(pay)
	clean, binary := cleanText(text)
	if binary {
		notes = append(notes, "mostly binary: look at the bytes pane for the real values")
	}
	return strings.Split(clean, "\n"), notes
}

// prettyPayload indents JSON, either bare or as the body of an HTTP message.
func prettyPayload(b []byte) string {
	head, body := b, []byte(nil)
	if i := bytes.Index(b, []byte("\r\n\r\n")); i >= 0 && looksHTTP(b) {
		head, body = b[:i+4], b[i+4:]
	} else if looksHTTP(b) {
		return string(b)
	} else {
		head, body = nil, b
	}
	if t := bytes.TrimSpace(body); len(t) > 1 && (t[0] == '{' || t[0] == '[') {
		var out bytes.Buffer
		if json.Indent(&out, t, "", "  ") == nil {
			return string(head) + out.String()
		}
	}
	return string(b)
}

func looksHTTP(b []byte) bool {
	if bytes.HasPrefix(b, []byte("HTTP/1.")) {
		return true
	}
	for _, m := range []string{"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "} {
		if bytes.HasPrefix(b, []byte(m)) {
			return true
		}
	}
	return false
}

// cleanText makes s safe to draw: tabs become spaces, carriage returns go, and
// anything that is not text becomes "·". binary is set when most of it was.
func cleanText(s string) (out string, binary bool) {
	var sb strings.Builder
	bad, total := 0, 0
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		i += n
		switch {
		case r == '\n':
			sb.WriteByte('\n')
			continue
		case r == '\r':
			continue
		case r == '\t':
			sb.WriteString("    ")
		case r == utf8.RuneError && n == 1, r < 0x20, r == 0x7f, r >= 0x80 && r < 0xa0:
			sb.WriteRune('·')
			bad++
		default:
			sb.WriteRune(r)
		}
		total++
	}
	return sb.String(), total >= 8 && bad*10 > total*3
}

// wrapRunes cuts s into pieces of at most w runes.
func wrapRunes(s string, w int) []string {
	if w < 1 {
		return []string{s}
	}
	r := []rune(s)
	if len(r) <= w {
		return []string{s}
	}
	var out []string
	for len(r) > w {
		out = append(out, string(r[:w]))
		r = r[w:]
	}
	return append(out, string(r))
}
