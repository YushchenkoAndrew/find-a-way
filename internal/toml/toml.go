// Package toml is a small TOML parser covering what faw's config needs:
// comments, key/value pairs (bare, quoted and dotted keys), [tables],
// [[arrays of tables]], basic and literal strings, integers, floats,
// booleans, arrays and inline tables. Multi-line strings and date/time
// values are not supported and produce a clear error.
//
// Parse returns map[string]any whose values are string, int64, float64,
// bool, []any or map[string]any.
package toml

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

type parser struct {
	s string
	i int
}

// Parse decodes a TOML document.
func Parse(src string) (map[string]any, error) {
	p := &parser{s: src}
	root := map[string]any{}
	cur := root

	for {
		p.skipBlank()
		if p.eof() {
			return root, nil
		}
		if p.peek() == '[' {
			var err error
			if cur, err = p.header(root); err != nil {
				return nil, err
			}
			continue
		}
		keys, err := p.keyPath()
		if err != nil {
			return nil, err
		}
		p.skipSpace()
		if p.peek() != '=' {
			return nil, p.errf("expected '=' after key %q", strings.Join(keys, "."))
		}
		p.i++
		p.skipSpace()
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		if err := p.endOfLine(); err != nil {
			return nil, err
		}
		if err := p.set(cur, keys, v); err != nil {
			return nil, err
		}
	}
}

// ---------------------------------------------------------------- helpers

func (p *parser) eof() bool { return p.i >= len(p.s) }

func (p *parser) peek() byte {
	if p.eof() {
		return 0
	}
	return p.s[p.i]
}

func (p *parser) line() int { return 1 + strings.Count(p.s[:min(p.i, len(p.s))], "\n") }

func (p *parser) errf(format string, a ...any) error {
	return fmt.Errorf("line %d: %s", p.line(), fmt.Sprintf(format, a...))
}

func (p *parser) skipSpace() {
	for !p.eof() && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

func (p *parser) skipComment() {
	if p.peek() == '#' {
		for !p.eof() && p.s[p.i] != '\n' {
			p.i++
		}
	}
}

// skipBlank skips whitespace, newlines and comments.
func (p *parser) skipBlank() {
	for !p.eof() {
		switch p.s[p.i] {
		case ' ', '\t', '\r', '\n':
			p.i++
		case '#':
			p.skipComment()
		default:
			return
		}
	}
}

// endOfLine requires only whitespace and an optional comment up to the newline.
func (p *parser) endOfLine() error {
	p.skipSpace()
	p.skipComment()
	if p.eof() {
		return nil
	}
	if p.s[p.i] == '\r' {
		p.i++
	}
	if p.peek() != '\n' {
		return p.errf("unexpected %q after value", string(p.peek()))
	}
	p.i++
	return nil
}

// ---------------------------------------------------------------- keys

func (p *parser) keyPath() ([]string, error) {
	var keys []string
	for {
		p.skipSpace()
		k, err := p.key()
		if err != nil {
			return nil, err
		}
		keys = append(keys, k)
		p.skipSpace()
		if p.peek() != '.' {
			return keys, nil
		}
		p.i++
	}
}

func (p *parser) key() (string, error) {
	switch p.peek() {
	case '"':
		return p.basicString()
	case '\'':
		return p.literalString()
	}
	start := p.i
	for !p.eof() {
		c := p.s[p.i]
		if c == '_' || c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			p.i++
			continue
		}
		break
	}
	if p.i == start {
		return "", p.errf("expected a key")
	}
	return p.s[start:p.i], nil
}

// header parses [a.b] or [[a.b]] and returns the table to fill.
func (p *parser) header(root map[string]any) (map[string]any, error) {
	array := strings.HasPrefix(p.s[p.i:], "[[")
	if array {
		p.i += 2
	} else {
		p.i++
	}
	keys, err := p.keyPath()
	if err != nil {
		return nil, err
	}
	p.skipSpace()
	closer := "]"
	if array {
		closer = "]]"
	}
	if !strings.HasPrefix(p.s[p.i:], closer) {
		return nil, p.errf("expected %q to close the table header", closer)
	}
	p.i += len(closer)
	if err := p.endOfLine(); err != nil {
		return nil, err
	}

	t := root
	for n, k := range keys {
		last := n == len(keys)-1
		switch ex := t[k].(type) {
		case nil:
			if last && array {
				nt := map[string]any{}
				t[k] = []any{nt}
				return nt, nil
			}
			nt := map[string]any{}
			t[k] = nt
			t = nt
		case map[string]any:
			if last && array {
				return nil, p.errf("%q is already a table, not an array of tables", strings.Join(keys, "."))
			}
			t = ex
		case []any:
			if last && array {
				nt := map[string]any{}
				t[k] = append(ex, nt)
				return nt, nil
			}
			if last {
				return nil, p.errf("%q is already an array of tables", strings.Join(keys, "."))
			}
			if len(ex) == 0 {
				return nil, p.errf("%q is an empty array", k)
			}
			sub, ok := ex[len(ex)-1].(map[string]any)
			if !ok {
				return nil, p.errf("%q is not a table", k)
			}
			t = sub
		default:
			return nil, p.errf("%q is already defined as a value", k)
		}
	}
	return t, nil
}

func (p *parser) set(t map[string]any, keys []string, v any) error {
	for _, k := range keys[:len(keys)-1] {
		switch ex := t[k].(type) {
		case nil:
			nt := map[string]any{}
			t[k] = nt
			t = nt
		case map[string]any:
			t = ex
		default:
			return p.errf("%q is already defined as a value", k)
		}
	}
	last := keys[len(keys)-1]
	if _, dup := t[last]; dup {
		return p.errf("duplicate key %q", last)
	}
	t[last] = v
	return nil
}

// ---------------------------------------------------------------- values

func (p *parser) value() (any, error) {
	switch c := p.peek(); {
	case c == '"':
		if strings.HasPrefix(p.s[p.i:], `"""`) {
			return nil, p.errf("multi-line strings are not supported")
		}
		return p.basicString()
	case c == '\'':
		if strings.HasPrefix(p.s[p.i:], `'''`) {
			return nil, p.errf("multi-line strings are not supported")
		}
		return p.literalString()
	case c == '[':
		return p.array()
	case c == '{':
		return p.inlineTable()
	case c == 0:
		return nil, p.errf("expected a value")
	}
	// bare token: bool or number
	start := p.i
	for !p.eof() && !strings.ContainsRune(" \t\r\n,]}#", rune(p.s[p.i])) {
		p.i++
	}
	tok := p.s[start:p.i]
	switch tok {
	case "true":
		return true, nil
	case "false":
		return false, nil
	case "":
		return nil, p.errf("expected a value")
	}
	clean := strings.ReplaceAll(tok, "_", "")
	if n, err := strconv.ParseInt(clean, 0, 64); err == nil {
		return n, nil
	}
	if f, err := strconv.ParseFloat(clean, 64); err == nil {
		return f, nil
	}
	return nil, p.errf("can't parse value %q (strings need quotes; dates are not supported)", tok)
}

func (p *parser) basicString() (string, error) {
	p.i++ // opening quote
	var b strings.Builder
	for {
		if p.eof() || p.s[p.i] == '\n' {
			return "", p.errf("unterminated string")
		}
		c := p.s[p.i]
		switch c {
		case '"':
			p.i++
			return b.String(), nil
		case '\\':
			p.i++
			if p.eof() {
				return "", p.errf("unterminated string")
			}
			e := p.s[p.i]
			p.i++
			switch e {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case '"', '\\':
				b.WriteByte(e)
			case 'u', 'U':
				n := 4
				if e == 'U' {
					n = 8
				}
				if p.i+n > len(p.s) {
					return "", p.errf("bad unicode escape")
				}
				r, err := strconv.ParseUint(p.s[p.i:p.i+n], 16, 32)
				if err != nil || !utf8.ValidRune(rune(r)) {
					return "", p.errf("bad unicode escape")
				}
				b.WriteRune(rune(r))
				p.i += n
			default:
				return "", p.errf("unknown escape \\%c", e)
			}
		default:
			b.WriteByte(c)
			p.i++
		}
	}
}

func (p *parser) literalString() (string, error) {
	p.i++
	start := p.i
	for !p.eof() && p.s[p.i] != '\'' && p.s[p.i] != '\n' {
		p.i++
	}
	if p.peek() != '\'' {
		return "", p.errf("unterminated string")
	}
	s := p.s[start:p.i]
	p.i++
	return s, nil
}

func (p *parser) array() (any, error) {
	p.i++ // [
	out := []any{}
	for {
		p.skipBlank()
		if p.peek() == ']' {
			p.i++
			return out, nil
		}
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		p.skipBlank()
		switch p.peek() {
		case ',':
			p.i++
		case ']':
		default:
			return nil, p.errf("expected ',' or ']' in array")
		}
	}
}

func (p *parser) inlineTable() (any, error) {
	p.i++ // {
	out := map[string]any{}
	p.skipSpace()
	if p.peek() == '}' {
		p.i++
		return out, nil
	}
	for {
		p.skipSpace()
		keys, err := p.keyPath()
		if err != nil {
			return nil, err
		}
		p.skipSpace()
		if p.peek() != '=' {
			return nil, p.errf("expected '=' in inline table")
		}
		p.i++
		p.skipSpace()
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		if err := p.set(out, keys, v); err != nil {
			return nil, err
		}
		p.skipSpace()
		switch p.peek() {
		case ',':
			p.i++
		case '}':
			p.i++
			return out, nil
		default:
			return nil, p.errf("expected ',' or '}' in inline table")
		}
	}
}
