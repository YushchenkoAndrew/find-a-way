package capture

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Filter is a compiled display filter. A nil *Filter matches everything.
//
// The language is a small cut of Wireshark's:
//
//	tcp  udp  dns  tls  http  arp  icmp  quic  wireguard …   protocol present
//	host 10.0.0.1 | ip.addr == 10.0.0.0/8 | src … | dst …     address (CIDR ok)
//	port 443 | tcp.port == 22 | src port 53 | dst port 80     port
//	len > 1000                                                packet length
//	google                                                    text in the info column
//	and or not ! ( )                                          combine (and is implicit)
type Filter struct {
	src string
	fn  func(*Packet) bool
}

// Match reports whether p passes the filter.
func (f *Filter) Match(p *Packet) bool { return f == nil || f.fn(p) }

// And is the filter that needs both f and g; either may be nil.
func (f *Filter) And(g *Filter) *Filter {
	switch {
	case f == nil:
		return g
	case g == nil:
		return f
	}
	return &Filter{src: "(" + f.src + ") and (" + g.src + ")", fn: func(p *Packet) bool { return f.fn(p) && g.fn(p) }}
}

// String is the expression the filter was parsed from.
func (f *Filter) String() string {
	if f == nil {
		return ""
	}
	return f.src
}

type token struct {
	s      string
	quoted bool
}

func tokenize(s string) ([]token, error) {
	var out []token
	rs := []rune(s)
	for i := 0; i < len(rs); {
		c := rs[i]
		switch {
		case c == ' ' || c == '\t':
			i++
		case c == '(' || c == ')':
			out = append(out, token{s: string(c)})
			i++
		case c == '"':
			j := i + 1
			for j < len(rs) && rs[j] != '"' {
				j++
			}
			if j >= len(rs) {
				return nil, fmt.Errorf("unterminated quote")
			}
			out = append(out, token{string(rs[i+1 : j]), true})
			i = j + 1
		case strings.ContainsRune("=!<>&|", c):
			j := i + 1
			if j < len(rs) && (rs[j] == '=' || (c == '&' && rs[j] == '&') || (c == '|' && rs[j] == '|')) {
				j++
			}
			op := string(rs[i:j])
			if op == "=" {
				op = "=="
			}
			out = append(out, token{s: op})
			i = j
		default:
			j := i
			for j < len(rs) && !strings.ContainsRune(" \t()=!<>&|\"", rs[j]) {
				j++
			}
			out = append(out, token{s: string(rs[i:j])})
			i = j
		}
	}
	return out, nil
}

type parser struct {
	t   []token
	pos int
}

func (p *parser) peek() (token, bool) {
	if p.pos < len(p.t) {
		return p.t[p.pos], true
	}
	return token{}, false
}

func (p *parser) next() token { t := p.t[p.pos]; p.pos++; return t }

func (p *parser) isWord(w string) bool {
	t, ok := p.peek()
	return ok && !t.quoted && strings.EqualFold(t.s, w)
}

// Parse compiles an expression. The empty expression matches everything.
func Parse(expr string) (*Filter, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil, nil
	}
	toks, err := tokenize(expr)
	if err != nil {
		return nil, err
	}
	p := &parser{t: toks}
	fn, err := p.or()
	if err != nil {
		return nil, err
	}
	if t, ok := p.peek(); ok {
		return nil, fmt.Errorf("unexpected %q", t.s)
	}
	return &Filter{src: expr, fn: fn}, nil
}

type matcher = func(*Packet) bool

func (p *parser) or() (matcher, error) {
	l, err := p.and()
	if err != nil {
		return nil, err
	}
	for p.isWord("or") || p.isWord("||") {
		p.next()
		r, err := p.and()
		if err != nil {
			return nil, err
		}
		a, b := l, r
		l = func(x *Packet) bool { return a(x) || b(x) }
	}
	return l, nil
}

func (p *parser) and() (matcher, error) {
	l, err := p.not()
	if err != nil {
		return nil, err
	}
	for {
		t, ok := p.peek()
		if !ok || (!t.quoted && (t.s == ")" || strings.EqualFold(t.s, "or") || t.s == "||")) {
			return l, nil
		}
		if p.isWord("and") || p.isWord("&&") {
			p.next()
		}
		r, err := p.not()
		if err != nil {
			return nil, err
		}
		a, b := l, r
		l = func(x *Packet) bool { return a(x) && b(x) }
	}
}

func (p *parser) not() (matcher, error) {
	if p.isWord("not") || p.isWord("!") {
		p.next()
		m, err := p.not()
		if err != nil {
			return nil, err
		}
		return func(x *Packet) bool { return !m(x) }, nil
	}
	return p.atom()
}

func (p *parser) atom() (matcher, error) {
	t, ok := p.peek()
	if !ok {
		return nil, fmt.Errorf("expression ends early")
	}
	if !t.quoted && t.s == "(" {
		p.next()
		m, err := p.or()
		if err != nil {
			return nil, err
		}
		if !p.isWord(")") {
			return nil, fmt.Errorf("missing )")
		}
		p.next()
		return m, nil
	}
	p.next()
	if t.quoted {
		return textMatch(t.s), nil
	}
	w := strings.ToLower(t.s)

	if bit, ok := protoByName[w]; ok {
		return func(x *Packet) bool { return x.Stack&bit != 0 }, nil
	}
	switch w {
	case "host", "addr", "ip.addr", "ipv6.addr", "ip.host":
		return p.addr(true, true)
	case "net":
		return p.addr(true, true)
	case "ip.src", "ipv6.src":
		return p.addr(true, false)
	case "ip.dst", "ipv6.dst":
		return p.addr(false, true)
	case "src", "dst":
		if p.isWord("port") {
			p.next()
			return p.port(w == "src", w == "dst", 0)
		}
		return p.addr(w == "src", w == "dst")
	case "port":
		return p.port(true, true, 0)
	case "tcp.port":
		return p.port(true, true, pTCP)
	case "udp.port":
		return p.port(true, true, pUDP)
	case "tcp.srcport":
		return p.port(true, false, pTCP)
	case "tcp.dstport":
		return p.port(false, true, pTCP)
	case "udp.srcport":
		return p.port(true, false, pUDP)
	case "udp.dstport":
		return p.port(false, true, pUDP)
	case "len", "length", "frame.len":
		return p.length()
	case "and", "or", "&&", "||", ")", "==", "!=", "<", ">", "<=", ">=":
		return nil, fmt.Errorf("unexpected %q", t.s)
	}
	return textMatch(t.s), nil
}

func textMatch(s string) matcher {
	s = strings.ToLower(s)
	return func(x *Packet) bool { return strings.Contains(x.text, s) }
}

// op reads an optional ==, != (default ==).
func (p *parser) op() (neg bool) {
	if t, ok := p.peek(); ok && !t.quoted && (t.s == "==" || t.s == "!=") {
		p.next()
		return t.s == "!="
	}
	return false
}

func (p *parser) addr(src, dst bool) (matcher, error) {
	neg := p.op()
	t, ok := p.peek()
	if !ok || t.s == ")" {
		return nil, fmt.Errorf("an address is expected")
	}
	p.next()
	var in func(netip.Addr) bool
	if strings.Contains(t.s, "/") {
		pre, err := netip.ParsePrefix(t.s)
		if err != nil {
			return nil, fmt.Errorf("bad network %q", t.s)
		}
		in = func(a netip.Addr) bool { return a.IsValid() && pre.Contains(a.Unmap()) }
	} else {
		a, err := netip.ParseAddr(t.s)
		if err != nil {
			return nil, fmt.Errorf("bad address %q", t.s)
		}
		a = a.Unmap()
		in = func(x netip.Addr) bool { return x.IsValid() && x.Unmap() == a }
	}
	return func(x *Packet) bool {
		hit := (src && in(x.SrcIP)) || (dst && in(x.DstIP))
		return hit != neg
	}, nil
}

func (p *parser) port(src, dst bool, need proto) (matcher, error) {
	neg := p.op()
	t, ok := p.peek()
	if !ok {
		return nil, fmt.Errorf("a port is expected")
	}
	p.next()
	n, err := strconv.Atoi(t.s)
	if err != nil || n < 0 || n > 65535 {
		return nil, fmt.Errorf("bad port %q", t.s)
	}
	return func(x *Packet) bool {
		if x.Stack&(pTCP|pUDP) == 0 || (need != 0 && x.Stack&need == 0) {
			return false
		}
		hit := (src && x.SrcPort == n) || (dst && x.DstPort == n)
		return hit != neg
	}, nil
}

func (p *parser) length() (matcher, error) {
	t, ok := p.peek()
	if !ok {
		return nil, fmt.Errorf("a comparison is expected, e.g. len > 1000")
	}
	op := t.s
	switch op {
	case "==", "!=", "<", ">", "<=", ">=":
		p.next()
	default:
		return nil, fmt.Errorf("a comparison is expected, e.g. len > 1000")
	}
	v, ok := p.peek()
	if !ok {
		return nil, fmt.Errorf("a number is expected")
	}
	p.next()
	n, err := strconv.Atoi(v.s)
	if err != nil {
		return nil, fmt.Errorf("bad number %q", v.s)
	}
	return func(x *Packet) bool {
		switch op {
		case "==":
			return x.Len == n
		case "!=":
			return x.Len != n
		case "<":
			return x.Len < n
		case ">":
			return x.Len > n
		case "<=":
			return x.Len <= n
		}
		return x.Len >= n
	}, nil
}
