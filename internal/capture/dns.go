package capture

import (
	"fmt"
	"net/netip"
	"strings"
)

var dnsTypes = map[int]string{
	1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
	33: "SRV", 41: "OPT", 43: "DS", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS", 255: "ANY",
}

func dnsTypeName(t int) string {
	if s := dnsTypes[t]; s != "" {
		return s
	}
	return fmt.Sprintf("TYPE%d", t)
}

var dnsRcodes = map[int]string{1: "Format error", 2: "Server failure", 3: "No such name", 4: "Not implemented", 5: "Refused"}

type dnsQuestion struct {
	Name string
	Type int
}

type dnsRR struct {
	Name  string
	Type  int
	TTL   uint32
	Value string
}

type dnsMsg struct {
	ID      int
	Resp    bool
	Opcode  int
	Rcode   int
	QD      []dnsQuestion
	AN      []dnsRR
	ANCount int
}

// dnsName reads a possibly compressed name starting at off and returns it
// with the offset just after it.
func dnsName(msg []byte, off int) (string, int, bool) {
	var parts []string
	end, hops := -1, 0
	for {
		if off >= len(msg) {
			return "", 0, false
		}
		l := int(msg[off])
		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}
			if len(parts) == 0 {
				return "<Root>", end, true
			}
			return strings.Join(parts, "."), end, true
		case l&0xc0 == 0xc0:
			if off+1 >= len(msg) {
				return "", 0, false
			}
			if end < 0 {
				end = off + 2
			}
			if hops++; hops > 10 {
				return "", 0, false
			}
			off = (l&0x3f)<<8 | int(msg[off+1])
		case l&0xc0 != 0:
			return "", 0, false
		default:
			if off+1+l > len(msg) {
				return "", 0, false
			}
			parts = append(parts, printable(string(msg[off+1:off+1+l])))
			off += 1 + l
		}
	}
}

// parseDNS decodes as much of the message as was captured.
func parseDNS(b []byte) (*dnsMsg, bool) {
	if len(b) < 12 {
		return nil, false
	}
	m := &dnsMsg{ID: be16(b[0:2]), Resp: b[2]&0x80 != 0, Opcode: int(b[2]>>3) & 0xf, Rcode: int(b[3] & 0xf), ANCount: be16(b[6:8])}
	qd := be16(b[4:6])
	off := 12
	for i := 0; i < qd && i < 8; i++ {
		name, n, ok := dnsName(b, off)
		if !ok || n+4 > len(b) {
			return m, true
		}
		m.QD = append(m.QD, dnsQuestion{name, be16(b[n:])})
		off = n + 4
	}
	for i := 0; i < m.ANCount && i < 16; i++ {
		name, n, ok := dnsName(b, off)
		if !ok || n+10 > len(b) {
			return m, true
		}
		rr := dnsRR{Name: name, Type: be16(b[n:]), TTL: be32(b[n+4:])}
		rl := be16(b[n+8:])
		rd := n + 10
		if rd+rl > len(b) {
			return m, true
		}
		data := b[rd : rd+rl]
		switch rr.Type {
		case 1:
			if len(data) == 4 {
				rr.Value = netip.AddrFrom4([4]byte(data)).String()
			}
		case 28:
			if len(data) == 16 {
				rr.Value = netip.AddrFrom16([16]byte(data)).String()
			}
		case 2, 5, 12:
			rr.Value, _, _ = dnsName(b, rd)
		case 15:
			if len(data) > 2 {
				v, _, _ := dnsName(b, rd+2)
				rr.Value = fmt.Sprintf("%d %s", be16(data), v)
			}
		case 16:
			if len(data) > 1 {
				rr.Value = printable(string(data[1:min(len(data), 1+int(data[0]))]))
			}
		}
		m.AN = append(m.AN, rr)
		off = rd + rl
	}
	return m, true
}

func (d *dis) dns(b []byte, mdns bool) {
	p := d.p
	m, ok := parseDNS(b)
	if !ok {
		return
	}
	p.Stack |= pDNS
	p.Proto = "DNS"
	title := "Domain Name System"
	if mdns {
		p.Stack |= pMDNS
		p.Proto, title = "MDNS", "Multicast DNS"
	}
	var s strings.Builder
	if m.Resp {
		s.WriteString("Standard query response")
	} else {
		s.WriteString("Standard query")
	}
	if m.Opcode != 0 {
		fmt.Fprintf(&s, " (opcode %d)", m.Opcode)
	}
	fmt.Fprintf(&s, " 0x%04x", m.ID)
	if m.Resp && dnsRcodes[m.Rcode] != "" {
		s.WriteString(" " + dnsRcodes[m.Rcode])
		p.Warn = true
	}
	for _, q := range m.QD {
		fmt.Fprintf(&s, " %s %s", dnsTypeName(q.Type), q.Name)
	}
	for i, a := range m.AN {
		if i == 4 {
			fmt.Fprintf(&s, " …")
			break
		}
		fmt.Fprintf(&s, " %s %s", dnsTypeName(a.Type), a.Value)
	}
	p.Info = s.String()
	if d.want {
		f := []Field{fld("Transaction ID", "0x%04x", m.ID), fld("Response", "%v", m.Resp), fld("Opcode", "%d", m.Opcode), fld("Response code", "%d %s", m.Rcode, dnsRcodes[m.Rcode])}
		for _, q := range m.QD {
			f = append(f, Field{"Query", q.Name + "  type " + dnsTypeName(q.Type)})
		}
		for _, a := range m.AN {
			f = append(f, Field{"Answer", fmt.Sprintf("%s  %s %s  ttl %d", a.Name, dnsTypeName(a.Type), a.Value, a.TTL)})
		}
		if len(m.AN) < m.ANCount {
			f = append(f, fld("Answers", "%d, %d decoded", m.ANCount, len(m.AN)))
		}
		d.layer(title, p.Info, f...)
	}
}
