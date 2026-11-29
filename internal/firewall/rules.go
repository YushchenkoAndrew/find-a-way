package firewall

import (
	"regexp"
	"strconv"
	"strings"
)

// Range is an allowed destination port range for one protocol.
type Range struct {
	Proto  Proto
	Lo, Hi int
}

// Rules is the set of allowed ports found in the firewall's output.
type Rules struct {
	Ranges []Range
}

// Has reports whether p is covered by an accept rule.
func (r Rules) Has(p Port) bool {
	for _, rg := range r.Ranges {
		if rg.Proto == p.Proto && p.Num >= rg.Lo && p.Num <= rg.Hi {
			return true
		}
	}
	return false
}

// Count is the number of accept rules that were recognised.
func (r Rules) Count() int { return len(r.Ranges) }

var (
	protoRe = regexp.MustCompile(`(?i)\b(tcp|udp)\b`)
	// Matches the destination-port part of:
	//   iptables -S      --dport 22        --dports 80,443    --dport 8000:8010
	//   iptables -L -n   dpt:22            dpts:8000:8010     multiport dports 80,443
	//   nft              dport 22          dport { 22, 80 }   dport 8000-8010
	dportRe  = regexp.MustCompile(`(?i)(?:--dports?\b|\bdports?\b|\bdpts?:)\s*(\{[^}]*\}|[0-9][0-9,:\-]*)`)
	acceptRe = regexp.MustCompile(`(?i)accept`)
	denyRe   = regexp.MustCompile(`(?i)\b(drop|reject|log|return)\b`)
)

// ParseRules extracts accepted tcp/udp destination ports from the output of
// `nixos-firewall-tool show`. It is deliberately format-tolerant (iptables
// -S, iptables -L -n and nft are all understood) because the tool's output
// depends on the firewall backend in use. Lines it does not understand are
// ignored.
func ParseRules(out string) Rules {
	var rules Rules
	for _, line := range strings.Split(out, "\n") {
		if !acceptRe.MatchString(line) || denyRe.MatchString(line) {
			continue
		}
		pm := protoRe.FindStringSubmatch(line)
		dm := dportRe.FindStringSubmatch(line)
		if pm == nil || dm == nil {
			continue
		}
		proto := Proto(strings.ToLower(pm[1]))
		spec := strings.Trim(dm[1], "{} ")
		for _, tok := range strings.Split(spec, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			lo, hi := tok, tok
			if i := strings.IndexAny(tok, ":-"); i >= 0 {
				lo, hi = tok[:i], tok[i+1:]
			}
			l, err1 := strconv.Atoi(strings.TrimSpace(lo))
			h, err2 := strconv.Atoi(strings.TrimSpace(hi))
			if err1 != nil || err2 != nil || l > h {
				continue
			}
			rules.Ranges = append(rules.Ranges, Range{Proto: proto, Lo: l, Hi: h})
		}
	}
	return rules
}

// Singles returns the single-port rules (the kind `nixos-firewall-tool open`
// creates) that base does not already cover, without duplicates.
func (r Rules) Singles(base Rules) []Port {
	var out []Port
	seen := map[Port]bool{}
	for _, rg := range r.Ranges {
		if rg.Lo != rg.Hi {
			continue
		}
		p := Port{Proto: rg.Proto, Num: rg.Lo}
		if seen[p] || base.Has(p) {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}
