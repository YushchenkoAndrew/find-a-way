package capture

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
)

// Field is one "name: value" line in the details tree; Name may be empty.
type Field struct{ Name, Value string }

// Layer is one protocol in the details tree.
type Layer struct {
	Name    string
	Summary string
	Fields  []Field
}

// proto is a bit set of the protocols found in a packet, for filters.
type proto uint32

const (
	pEth proto = 1 << iota
	pVLAN
	pARP
	pIP
	pIPv6
	pTCP
	pUDP
	pICMP
	pICMPv6
	pIGMP
	pDNS
	pMDNS
	pTLS
	pHTTP
	pSSH
	pQUIC
	pDHCP
	pWG
	pNTP
	pSSDP
)

var protoByName = map[string]proto{
	"eth": pEth, "ethernet": pEth, "vlan": pVLAN, "arp": pARP,
	"ip": pIP, "ipv4": pIP, "ip6": pIPv6, "ipv6": pIPv6,
	"tcp": pTCP, "udp": pUDP, "icmp": pICMP, "icmp6": pICMPv6, "icmpv6": pICMPv6,
	"igmp": pIGMP, "dns": pDNS, "mdns": pMDNS, "tls": pTLS, "ssl": pTLS,
	"http": pHTTP, "ssh": pSSH, "quic": pQUIC, "dhcp": pDHCP,
	"wireguard": pWG, "wg": pWG, "ntp": pNTP, "ssdp": pSSDP,
}

// Packet is a decoded frame. It is immutable once it has been numbered.
type Packet struct {
	No int
	Frame

	Src, Dst         string // IP addresses, or MACs for non-IP traffic
	SrcPort, DstPort int
	SrcIP, DstIP     netip.Addr
	Stack            proto  // protocols present, for filters
	Proto            string // the highest layer, as shown in the list
	Info             string
	Warn             bool // resets, unreachable, …: shown in red

	text   string // lower-case haystack for plain-text filters
	pay    []byte // the application data above TCP/UDP: shares memory with Data
	payOff int    // where pay starts inside Data
}

// Payload is the application data carried by the packet (what is above the
// TCP or UDP header), as far as it was captured. It is nil for packets
// without any, and shares memory with Data.
func (p *Packet) Payload() []byte { return p.pay }

// PayloadOffset is where Payload starts inside Data; the bytes before it are
// the link, network and transport headers.
func (p *Packet) PayloadOffset() int {
	if len(p.pay) == 0 {
		return len(p.Data)
	}
	return p.payOff
}

// Encrypted reports a payload that is ciphertext, so that the data view can
// say why it looks like noise.
func (p *Packet) Encrypted() bool { return p.Stack&(pTLS|pQUIC|pWG) != 0 }

// Decode dissects f. It never panics: garbage becomes a packet whose info
// says so.
func Decode(f Frame) (p *Packet) {
	p = &Packet{Frame: f}
	defer func() {
		if r := recover(); r != nil {
			p.Proto, p.Info = "?", "[malformed packet]"
		}
		p.text = strings.ToLower(p.Proto + " " + p.Src + " " + p.Dst + " " + p.Info)
	}()
	d := &dis{p: p}
	d.frame()
	return p
}

// Layers rebuilds the details tree of p.
func (p *Packet) Layers() (out []Layer) {
	q := &Packet{Frame: p.Frame}
	d := &dis{p: q, want: true}
	defer func() {
		if r := recover(); r != nil {
			out = append(d.layers, Layer{Name: "Malformed packet"})
		}
	}()
	d.frame()
	return d.layers
}

// dis is one dissection run. With want set it also collects the details tree.
type dis struct {
	p      *Packet
	want   bool
	layers []Layer
	ttl    int
}

// setPayload records b, a sub-slice of the frame, as the packet's data.
func (d *dis) setPayload(b []byte) {
	p := d.p
	if len(b) == 0 {
		return
	}
	off := cap(p.Data) - cap(b)
	if off < 0 || off+len(b) > len(p.Data) {
		off = max(len(p.Data)-len(b), 0)
	}
	p.pay, p.payOff = b, off
}

// dataLayer adds the "Data" entry of the details tree for a payload no
// dissector claimed.
func (d *dis) dataLayer(b []byte, plen int) {
	if !d.want {
		return
	}
	f := []Field{fld("Length", "%d bytes", plen)}
	if len(b) > 0 {
		f = append(f, fld("Text", "%s", ellipsis(printable(string(b)), 64)))
	}
	if len(b) < plen {
		f = append(f, fld("Captured", "%d of %d bytes", len(b), plen))
	}
	d.layer("Data", fmt.Sprintf("%d bytes", plen), f...)
}

func ellipsis(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func (d *dis) layer(name, summary string, f ...Field) {
	d.layers = append(d.layers, Layer{Name: name, Summary: summary, Fields: f})
}

func fld(n, format string, a ...any) Field { return Field{n, fmt.Sprintf(format, a...)} }

func be16(b []byte) int    { return int(binary.BigEndian.Uint16(b)) }
func be32(b []byte) uint32 { return binary.BigEndian.Uint32(b) }

func mac(b []byte) string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}

var etherNames = map[int]string{
	0x0800: "IPv4", 0x0806: "ARP", 0x8035: "RARP", 0x86dd: "IPv6", 0x8100: "VLAN",
	0x88a8: "QinQ", 0x888e: "EAPOL", 0x88cc: "LLDP", 0x8863: "PPPoE", 0x8864: "PPPoE",
}

func (d *dis) trunc(name string) {
	if d.p.Proto == "" {
		d.p.Proto = name
	}
	d.p.Info = "[truncated packet]"
}

func (d *dis) frame() {
	p := d.p
	data := p.Data
	et := int(p.Frame.Proto)
	switch p.Hatype {
	case 1, 772: // ethernet, loopback
		if len(data) < 14 {
			d.trunc("Ethernet")
			return
		}
		dst, src := mac(data[0:6]), mac(data[6:12])
		et = be16(data[12:14])
		p.Src, p.Dst = src, dst
		p.Stack |= pEth
		if d.want {
			d.layer("Ethernet", src+" → "+dst,
				Field{"Destination", dst}, Field{"Source", src},
				fld("Type", "%s (0x%04x)", etherNames[et], et))
		}
		data = data[14:]
		if et == 0x8100 || et == 0x88a8 {
			if len(data) < 4 {
				d.trunc("VLAN")
				return
			}
			tci := be16(data[0:2])
			p.Stack |= pVLAN
			if d.want {
				d.layer("802.1Q Virtual LAN", fmt.Sprintf("VLAN %d", tci&0x0fff),
					fld("Priority", "%d", tci>>13), fld("VLAN ID", "%d", tci&0x0fff),
					fld("Type", "%s (0x%04x)", etherNames[be16(data[2:4])], be16(data[2:4])))
			}
			et = be16(data[2:4])
			data = data[4:]
		}
		if et < 0x600 {
			p.Proto, p.Info = "LLC", fmt.Sprintf("802.3 frame, length %d", et)
			return
		}
	default: // raw IP (tun, wireguard) or something unknown
		if et != 0x0800 && et != 0x86dd && len(data) > 0 {
			switch data[0] >> 4 {
			case 4:
				et = 0x0800
			case 6:
				et = 0x86dd
			}
		}
	}
	switch et {
	case 0x0800:
		d.ipv4(data)
	case 0x86dd:
		d.ipv6(data)
	case 0x0806:
		d.arp(data)
	default:
		name := etherNames[et]
		if name == "" {
			name = fmt.Sprintf("0x%04x", et)
		}
		p.Proto = name
		p.Info = fmt.Sprintf("Ethertype 0x%04x, %d bytes", et, p.Len)
	}
}

// ---------------------------------------------------------------- ARP

func (d *dis) arp(b []byte) {
	p := d.p
	p.Stack |= pARP
	p.Proto = "ARP"
	if len(b) < 28 || b[4] != 6 || b[5] != 4 {
		d.trunc("ARP")
		return
	}
	op := be16(b[6:8])
	smac, sip := mac(b[8:14]), netip.AddrFrom4([4]byte(b[14:18]))
	tmac, tip := mac(b[18:24]), netip.AddrFrom4([4]byte(b[24:28]))
	if p.Src == "" {
		p.Src, p.Dst = smac, tmac
	}
	switch {
	case op == 1 && sip == tip:
		p.Info = fmt.Sprintf("Gratuitous ARP for %s (Request)", tip)
	case op == 1:
		p.Info = fmt.Sprintf("Who has %s? Tell %s", tip, sip)
	case op == 2:
		p.Info = fmt.Sprintf("%s is at %s", sip, smac)
	default:
		p.Info = fmt.Sprintf("ARP opcode %d", op)
	}
	if d.want {
		d.layer("Address Resolution Protocol", p.Info,
			fld("Opcode", "%d (%s)", op, map[int]string{1: "request", 2: "reply"}[op]),
			Field{"Sender MAC", smac}, Field{"Sender IP", sip.String()},
			Field{"Target MAC", tmac}, Field{"Target IP", tip.String()})
	}
}

// ---------------------------------------------------------------- IP

var ipProtoNames = map[uint8]string{
	1: "ICMP", 2: "IGMP", 4: "IPIP", 6: "TCP", 17: "UDP", 41: "IPv6", 47: "GRE",
	50: "ESP", 51: "AH", 58: "ICMPv6", 89: "OSPF", 103: "PIM", 132: "SCTP",
}

func ipProtoName(n uint8) string {
	if s := ipProtoNames[n]; s != "" {
		return s
	}
	return fmt.Sprintf("proto %d", n)
}

func (d *dis) ipv4(b []byte) {
	p := d.p
	p.Stack |= pIP
	p.Proto = "IPv4"
	if len(b) < 20 || b[0]>>4 != 4 {
		d.trunc("IPv4")
		return
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || len(b) < ihl {
		d.trunc("IPv4")
		return
	}
	tot := be16(b[2:4])
	if tot < ihl { // 0 with TCP segmentation offload: use what we have
		tot = len(b)
	}
	frag := be16(b[6:8])
	mf, off := frag&0x2000 != 0, (frag&0x1fff)*8
	d.ttl = int(b[8])
	pr := b[9]
	p.SrcIP, p.DstIP = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
	p.Src, p.Dst = p.SrcIP.String(), p.DstIP.String()
	if d.want {
		flags := ""
		if frag&0x4000 != 0 {
			flags += "Don't fragment "
		}
		if mf {
			flags += "More fragments"
		}
		d.layer("Internet Protocol Version 4", p.Src+" → "+p.Dst,
			fld("Header length", "%d bytes", ihl), fld("DSCP/ECN", "0x%02x", b[1]),
			fld("Total length", "%d", be16(b[2:4])), fld("Identification", "0x%04x (%d)", be16(b[4:6]), be16(b[4:6])),
			Field{"Flags", strings.TrimSpace(flags)}, fld("Fragment offset", "%d", off),
			fld("Time to live", "%d", b[8]), fld("Protocol", "%s (%d)", ipProtoName(pr), pr),
			fld("Header checksum", "0x%04x", be16(b[10:12])),
			Field{"Source", p.Src}, Field{"Destination", p.Dst})
	}
	if mf || off > 0 {
		p.Info = fmt.Sprintf("Fragmented IP protocol (proto=%s, off=%d, ID=%04x)", ipProtoName(pr), off, be16(b[4:6]))
		return
	}
	d.transport(pr, b[ihl:min(tot, len(b))], tot-ihl)
}

func (d *dis) ipv6(b []byte) {
	p := d.p
	p.Stack |= pIPv6
	p.Proto = "IPv6"
	if len(b) < 40 || b[0]>>4 != 6 {
		d.trunc("IPv6")
		return
	}
	plen, nh := be16(b[4:6]), b[6]
	d.ttl = int(b[7])
	p.SrcIP, p.DstIP = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
	p.Src, p.Dst = p.SrcIP.String(), p.DstIP.String()
	if d.want {
		d.layer("Internet Protocol Version 6", p.Src+" → "+p.Dst,
			fld("Traffic class", "0x%02x", (b[0]&0x0f)<<4|b[1]>>4), fld("Flow label", "0x%05x", int(b[1]&0x0f)<<16|be16(b[2:4])),
			fld("Payload length", "%d", plen), fld("Next header", "%s (%d)", ipProtoName(nh), nh),
			fld("Hop limit", "%d", b[7]), Field{"Source", p.Src}, Field{"Destination", p.Dst})
	}
	rest := b[40:]
	declared := plen
	for i := 0; i < 8; i++ {
		switch nh {
		case 0, 43, 60: // hop-by-hop, routing, destination options
			if len(rest) < 8 {
				d.trunc("IPv6")
				return
			}
			l := (int(rest[1]) + 1) * 8
			if l > len(rest) {
				d.trunc("IPv6")
				return
			}
			nh, rest, declared = rest[0], rest[l:], declared-l
			continue
		case 44: // fragment
			if len(rest) < 8 {
				d.trunc("IPv6")
				return
			}
			if be16(rest[2:4])>>3 != 0 || rest[3]&1 != 0 {
				p.Info = "Fragmented IPv6 protocol"
				return
			}
			nh, rest, declared = rest[0], rest[8:], declared-8
			continue
		}
		break
	}
	declared = max(declared, 0)
	d.transport(nh, rest[:min(declared, len(rest))], declared)
}

// transport dissects the layer above IP. declared is the payload length the
// IP header claims, which may exceed what was captured.
func (d *dis) transport(pr uint8, b []byte, declared int) {
	switch pr {
	case 6:
		d.tcp(b, declared)
	case 17:
		d.udp(b, declared)
	case 1:
		d.icmp(b)
	case 58:
		d.icmp6(b)
	case 2:
		d.p.Stack |= pIGMP
		d.p.Proto, d.p.Info = "IGMP", "Internet Group Management Protocol"
		if len(b) > 0 {
			d.p.Info = map[byte]string{0x11: "Membership Query", 0x12: "Membership Report v1", 0x16: "Membership Report v2", 0x17: "Leave Group", 0x22: "Membership Report v3"}[b[0]]
			if d.p.Info == "" {
				d.p.Info = fmt.Sprintf("IGMP type 0x%02x", b[0])
			}
		}
	default:
		d.p.Proto = ipProtoName(pr)
		d.p.Info = fmt.Sprintf("%s, %d bytes", d.p.Proto, max(declared, 0))
	}
}

// ---------------------------------------------------------------- ICMP

var icmpUnreach = map[byte]string{0: "Network", 1: "Host", 2: "Protocol", 3: "Port", 4: "Fragmentation needed", 9: "Network administratively prohibited", 10: "Host administratively prohibited", 13: "Communication administratively prohibited"}

func (d *dis) icmp(b []byte) {
	p := d.p
	p.Stack |= pICMP
	p.Proto = "ICMP"
	if len(b) < 4 {
		d.trunc("ICMP")
		return
	}
	t, c := b[0], b[1]
	switch {
	case (t == 8 || t == 0) && len(b) >= 8:
		kind := "request"
		if t == 0 {
			kind = "reply"
		}
		p.Info = fmt.Sprintf("Echo (ping) %s  id=0x%04x, seq=%d, ttl=%d", kind, be16(b[4:6]), be16(b[6:8]), d.ttl)
	case t == 3:
		p.Info, p.Warn = "Destination unreachable ("+icmpUnreach[c]+" unreachable)", true
		if icmpUnreach[c] == "" {
			p.Info = fmt.Sprintf("Destination unreachable (code %d)", c)
		}
	case t == 11:
		p.Info = "Time-to-live exceeded"
		if c == 1 {
			p.Info = "Fragment reassembly time exceeded"
		}
	case t == 5:
		p.Info = "Redirect"
	default:
		p.Info = fmt.Sprintf("ICMP type %d, code %d", t, c)
	}
	if d.want {
		d.layer("Internet Control Message Protocol", p.Info, fld("Type", "%d", t), fld("Code", "%d", c), fld("Checksum", "0x%04x", be16(b[2:4])))
	}
}

func (d *dis) icmp6(b []byte) {
	p := d.p
	p.Stack |= pICMPv6
	p.Proto = "ICMPv6"
	if len(b) < 4 {
		d.trunc("ICMPv6")
		return
	}
	t, c := b[0], b[1]
	names := map[byte]string{
		1: "Destination unreachable", 2: "Packet too big", 3: "Time exceeded", 4: "Parameter problem",
		133: "Router solicitation", 134: "Router advertisement", 135: "Neighbor solicitation",
		136: "Neighbor advertisement", 137: "Redirect", 143: "Multicast listener report v2",
		130: "Multicast listener query", 131: "Multicast listener report",
	}
	switch {
	case (t == 128 || t == 129) && len(b) >= 8:
		kind := "request"
		if t == 129 {
			kind = "reply"
		}
		p.Info = fmt.Sprintf("Echo (ping) %s  id=0x%04x, seq=%d, hop limit=%d", kind, be16(b[4:6]), be16(b[6:8]), d.ttl)
	case (t == 135 || t == 136) && len(b) >= 24:
		p.Info = names[t] + " " + netip.AddrFrom16([16]byte(b[8:24])).String()
	case names[t] != "":
		p.Info = names[t]
		p.Warn = t == 1
	default:
		p.Info = fmt.Sprintf("ICMPv6 type %d, code %d", t, c)
	}
	if d.want {
		d.layer("Internet Control Message Protocol v6", p.Info, fld("Type", "%d", t), fld("Code", "%d", c), fld("Checksum", "0x%04x", be16(b[2:4])))
	}
}

// ---------------------------------------------------------------- TCP

var tcpFlagNames = []string{"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"}

func tcpFlags(f byte) string {
	var s []string
	for i, n := range tcpFlagNames {
		if f&(1<<i) != 0 {
			s = append(s, n)
		}
	}
	return strings.Join(s, ", ")
}

func (d *dis) tcp(b []byte, declared int) {
	p := d.p
	p.Stack |= pTCP
	p.Proto = "TCP"
	if len(b) < 20 {
		d.trunc("TCP")
		return
	}
	sp, dp := be16(b[0:2]), be16(b[2:4])
	seq, ack := be32(b[4:8]), be32(b[8:12])
	off := int(b[12]>>4) * 4
	fl, win := b[13], be16(b[14:16])
	if off < 20 {
		d.trunc("TCP")
		return
	}
	p.SrcPort, p.DstPort = sp, dp
	plen := max(declared-off, 0)
	var payload []byte
	if len(b) > off {
		payload = b[off:]
	}
	info := fmt.Sprintf("%d → %d [%s] Seq=%d", sp, dp, tcpFlags(fl), seq)
	if fl&0x10 != 0 {
		info += fmt.Sprintf(" Ack=%d", ack)
	}
	info += fmt.Sprintf(" Win=%d Len=%d", win, plen)
	p.Info = info
	p.Warn = fl&0x04 != 0
	if d.want {
		d.layer("Transmission Control Protocol", fmt.Sprintf("%d → %d", sp, dp),
			fld("Source port", "%d", sp), fld("Destination port", "%d", dp),
			fld("Sequence number", "%d", seq), fld("Acknowledgment number", "%d", ack),
			fld("Header length", "%d bytes", off), fld("Flags", "0x%03x (%s)", int(b[12]&1)<<8|int(fl), tcpFlags(fl)),
			fld("Window", "%d", win), fld("Checksum", "0x%04x", be16(b[16:18])),
			fld("Urgent pointer", "%d", be16(b[18:20])), fld("Options", "%d bytes", off-20),
			fld("Payload", "%d bytes", plen))
	}
	if len(payload) > 0 {
		d.setPayload(payload)
		d.tcpPayload(payload, plen)
	}
}

func (d *dis) tcpPayload(b []byte, plen int) {
	p := d.p
	switch {
	case looksLikeTLS(b):
		p.Stack |= pTLS
		p.Proto = "TLS"
		sni, desc := tlsInfo(b)
		p.Info = desc
		if d.want {
			f := []Field{fld("Content type", "%s (%d)", tlsRecordName(b[0]), b[0]), fld("Version", "0x%04x", be16(b[1:3])), fld("Length", "%d", be16(b[3:5]))}
			if desc != tlsRecordName(b[0]) {
				f = append(f, Field{"Handshake", desc})
			}
			if sni != "" {
				f = append(f, Field{"Server name (SNI)", sni})
			}
			d.layer("Transport Layer Security", desc, f...)
		}
	case isHTTP(b):
		p.Stack |= pHTTP
		p.Proto = "HTTP"
		first := firstLine(b, 120)
		p.Info = first
		if d.want {
			var f []Field
			for _, l := range strings.Split(string(b), "\n") {
				l = strings.TrimRight(l, "\r")
				if l == "" {
					break
				}
				f = append(f, Field{"", printable(l)})
			}
			d.layer("Hypertext Transfer Protocol", first, f...)
		}
	case len(b) > 4 && string(b[:4]) == "SSH-":
		p.Stack |= pSSH
		p.Proto = "SSH"
		p.Info = "Protocol (" + firstLine(b, 80) + ")"
		if d.want {
			d.layer("SSH Protocol", p.Info)
		}
	default:
		d.dataLayer(b, plen)
	}
}

func looksLikeTLS(b []byte) bool {
	return len(b) >= 5 && b[0] >= 0x14 && b[0] <= 0x18 && b[1] == 3 && b[2] <= 4 && be16(b[3:5]) <= 1<<14+2048
}

func tlsRecordName(t byte) string {
	switch t {
	case 0x14:
		return "Change Cipher Spec"
	case 0x15:
		return "Alert"
	case 0x16:
		return "Handshake"
	case 0x17:
		return "Application Data"
	case 0x18:
		return "Heartbeat"
	}
	return "Record"
}

var tlsHandshake = map[byte]string{
	1: "Client Hello", 2: "Server Hello", 4: "New Session Ticket", 8: "Encrypted Extensions",
	11: "Certificate", 12: "Server Key Exchange", 13: "Certificate Request", 14: "Server Hello Done",
	15: "Certificate Verify", 16: "Client Key Exchange", 20: "Finished",
}

// tlsInfo describes a TLS record and, for a Client Hello, extracts the SNI.
func tlsInfo(b []byte) (sni, desc string) {
	desc = tlsRecordName(b[0])
	if b[0] != 0x16 || len(b) < 6 {
		return "", desc
	}
	h := tlsHandshake[b[5]]
	if h == "" {
		return "", desc
	}
	desc = h
	if b[5] == 1 {
		if sni = clientHelloSNI(b[5:]); sni != "" {
			desc += " (SNI=" + sni + ")"
		}
	}
	return sni, desc
}

// clientHelloSNI reads the server_name extension from a handshake message
// that starts at b[0] (the handshake type byte). It returns "" if the
// message is cut off before the extension.
func clientHelloSNI(b []byte) string {
	if len(b) < 4+2+32+1 {
		return ""
	}
	i := 4 + 2 + 32
	i += 1 + int(b[i]) // session id
	if i+2 > len(b) {
		return ""
	}
	i += 2 + be16(b[i:]) // cipher suites
	if i+1 > len(b) {
		return ""
	}
	i += 1 + int(b[i]) // compression
	if i+2 > len(b) {
		return ""
	}
	end := min(i+2+be16(b[i:]), len(b))
	i += 2
	for i+4 <= end {
		typ, l := be16(b[i:]), be16(b[i+2:])
		i += 4
		if typ == 0 { // server_name
			if i+5 > len(b) || i+5 > end+l {
				return ""
			}
			n := be16(b[i+3:])
			if i+5+n > len(b) {
				return ""
			}
			return printable(string(b[i+5 : i+5+n]))
		}
		i += l
	}
	return ""
}

func isHTTP(b []byte) bool {
	for _, m := range []string{"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "} {
		if len(b) > len(m) && string(b[:len(m)]) == m {
			return strings.Contains(firstLine(b, 300), " HTTP/")
		}
	}
	return len(b) > 7 && string(b[:7]) == "HTTP/1."
}

func firstLine(b []byte, max int) string {
	end := len(b)
	for i, c := range b {
		if c == '\r' || c == '\n' {
			end = i
			break
		}
	}
	if end > max {
		end = max
	}
	return printable(string(b[:end]))
}

func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '.'
		}
		return r
	}, s)
}

// ---------------------------------------------------------------- UDP

func (d *dis) udp(b []byte, declared int) {
	p := d.p
	p.Stack |= pUDP
	p.Proto = "UDP"
	if len(b) < 8 {
		d.trunc("UDP")
		return
	}
	sp, dp, ln := be16(b[0:2]), be16(b[2:4]), be16(b[4:6])
	p.SrcPort, p.DstPort = sp, dp
	plen := max(ln-8, 0)
	p.Info = fmt.Sprintf("%d → %d Len=%d", sp, dp, plen)
	if d.want {
		d.layer("User Datagram Protocol", fmt.Sprintf("%d → %d", sp, dp),
			fld("Source port", "%d", sp), fld("Destination port", "%d", dp),
			fld("Length", "%d", ln), fld("Checksum", "0x%04x", be16(b[6:8])))
	}
	pay := b[8:]
	if len(pay) == 0 {
		return
	}
	d.setPayload(pay)
	either := func(n int) bool { return sp == n || dp == n }
	switch {
	case either(53) || either(5353):
		d.dns(pay, either(5353))
	case either(67) || either(68):
		d.dhcp(pay)
	case either(123) && len(pay) >= 48:
		p.Stack |= pNTP
		p.Proto = "NTP"
		p.Info = fmt.Sprintf("NTP Version %d, %s", pay[0]>>3&7, map[byte]string{1: "symmetric active", 2: "symmetric passive", 3: "client", 4: "server", 5: "broadcast"}[pay[0]&7])
		if d.want {
			d.layer("Network Time Protocol", p.Info)
		}
	case either(1900) && (isSSDP(pay)):
		p.Stack |= pSSDP
		p.Proto = "SSDP"
		p.Info = firstLine(pay, 80)
		if d.want {
			d.layer("Simple Service Discovery Protocol", p.Info)
		}
	case isWireGuard(pay):
		p.Stack |= pWG
		p.Proto = "WireGuard"
		p.Info = map[byte]string{1: "Handshake Initiation", 2: "Handshake Response", 3: "Cookie Reply", 4: "Transport Data"}[pay[0]]
		if pay[0] == 4 {
			p.Info += fmt.Sprintf(", %d bytes", len(pay)-16)
		}
		if d.want {
			d.layer("WireGuard", p.Info)
		}
	case either(443) && len(pay) >= 5 && (pay[0]&0x80 != 0 || pay[0]&0x40 != 0):
		p.Stack |= pQUIC
		p.Proto = "QUIC"
		if pay[0]&0x80 != 0 {
			p.Info = []string{"Initial", "0-RTT", "Handshake", "Retry"}[pay[0]>>4&3] + fmt.Sprintf(", version 0x%08x", be32(pay[1:5]))
		} else {
			p.Info = "Protected payload (short header)"
		}
		if d.want {
			d.layer("QUIC", p.Info)
		}
	default:
		d.dataLayer(pay, plen)
	}
}

func isSSDP(b []byte) bool {
	s := string(b[:min(len(b), 12)])
	return strings.HasPrefix(s, "M-SEARCH") || strings.HasPrefix(s, "NOTIFY") || strings.HasPrefix(s, "HTTP/1.1")
}

func isWireGuard(b []byte) bool {
	if len(b) < 32 || b[1] != 0 || b[2] != 0 || b[3] != 0 {
		return false
	}
	switch b[0] {
	case 1:
		return len(b) == 148
	case 2:
		return len(b) == 92
	case 3:
		return len(b) == 64
	case 4:
		return true
	}
	return false
}

// ---------------------------------------------------------------- DHCP

var dhcpTypes = map[byte]string{1: "Discover", 2: "Offer", 3: "Request", 4: "Decline", 5: "ACK", 6: "NAK", 7: "Release", 8: "Inform"}

func (d *dis) dhcp(b []byte) {
	p := d.p
	if len(b) < 241 || be32(b[236:240]) != 0x63825363 {
		return
	}
	p.Stack |= pDHCP
	p.Proto = "DHCP"
	kind := ""
	for i := 240; i+2 <= len(b); {
		if b[i] == 255 {
			break
		}
		if b[i] == 0 {
			i++
			continue
		}
		l := int(b[i+1])
		if b[i] == 53 && i+2 < len(b) {
			kind = dhcpTypes[b[i+2]]
		}
		i += 2 + l
	}
	p.Info = fmt.Sprintf("DHCP %s - Transaction ID 0x%08x", kind, be32(b[4:8]))
	if d.want {
		d.layer("Dynamic Host Configuration Protocol", p.Info,
			Field{"Message type", kind}, fld("Client IP", "%s", netip.AddrFrom4([4]byte(b[12:16]))),
			fld("Your IP", "%s", netip.AddrFrom4([4]byte(b[16:20]))), fld("Client MAC", "%s", mac(b[28:34])))
	}
}
