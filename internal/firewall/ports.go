// Package firewall wraps nixos-firewall-tool: port types, parsing of user
// input, parsing of the tool's "show" output, and a sudo-aware client.
package firewall

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

type Proto string

const (
	TCP Proto = "tcp"
	UDP Proto = "udp"
)

// Port is a single protocol/number pair, e.g. 53317/tcp.
type Port struct {
	Proto Proto
	Num   int
}

func (p Port) String() string { return fmt.Sprintf("%d/%s", p.Num, p.Proto) }

func (p Port) Validate() error {
	if p.Proto != TCP && p.Proto != UDP {
		return fmt.Errorf("unknown protocol %q (use tcp or udp)", p.Proto)
	}
	if p.Num < 1 || p.Num > 65535 {
		return fmt.Errorf("port %d is out of range (1-65535)", p.Num)
	}
	return nil
}

// ParseSpec turns free-form user input into ports. Items are separated by
// commas. Each item is a port number with an optional protocol, in either
// order and with "/", ":" or a space as separator:
//
//	8080            -> 8080/tcp   (tcp is the default: smallest exposure)
//	5353/udp        -> 5353/udp
//	udp 5353        -> 5353/udp
//	8080/both       -> 8080/tcp and 8080/udp
func ParseSpec(s string) ([]Port, error) {
	items := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' })
	if len(items) == 0 {
		return nil, errors.New("enter a port, e.g. 8080 or 5353/udp")
	}

	var out []Port
	seen := map[Port]bool{}
	repl := strings.NewReplacer("/", " ", ":", " ")

	for _, item := range items {
		fields := strings.Fields(repl.Replace(strings.ToLower(item)))

		var numStr, protoStr string
		switch len(fields) {
		case 1:
			numStr = fields[0]
		case 2:
			if isDigits(fields[0]) {
				numStr, protoStr = fields[0], fields[1]
			} else {
				protoStr, numStr = fields[0], fields[1]
			}
		default:
			return nil, fmt.Errorf("can't parse %q", strings.TrimSpace(item))
		}

		n, err := strconv.Atoi(numStr)
		if err != nil {
			return nil, fmt.Errorf("%q is not a port number", numStr)
		}

		var protos []Proto
		switch protoStr {
		case "", "tcp":
			protos = []Proto{TCP}
		case "udp":
			protos = []Proto{UDP}
		case "both", "any":
			protos = []Proto{TCP, UDP}
		default:
			return nil, fmt.Errorf("unknown protocol %q (use tcp, udp or both)", protoStr)
		}

		for _, pr := range protos {
			p := Port{Proto: pr, Num: n}
			if err := p.Validate(); err != nil {
				return nil, err
			}
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out, nil
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
