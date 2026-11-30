package capture

import (
	"encoding/binary"
	"io"
)

const linuxSLL = 113 // LINKTYPE_LINUX_SLL: works for ethernet and raw-IP interfaces alike

// WritePcap writes pkts as a classic pcap file Wireshark and tcpdump open.
// Packets are stored with a "Linux cooked" header, which is what lets one
// file hold frames from several interfaces of different kinds.
func WritePcap(w io.Writer, pkts []*Packet) error {
	le := binary.LittleEndian
	var gh [24]byte
	le.PutUint32(gh[0:], 0xa1b2c3d4)
	le.PutUint16(gh[4:], 2)
	le.PutUint16(gh[6:], 4)
	le.PutUint32(gh[16:], maxSnap)
	le.PutUint32(gh[20:], linuxSLL)
	if _, err := w.Write(gh[:]); err != nil {
		return err
	}
	for _, p := range pkts {
		sll := make([]byte, 16, 16+len(p.Data))
		binary.BigEndian.PutUint16(sll[0:], uint16(p.Pkt))
		hat, proto, data, wire := p.Hatype, p.Frame.Proto, p.Data, p.Len
		switch {
		case (p.Hatype == 1 || p.Hatype == 772) && len(p.Data) >= 14:
			copy(sll[6:], p.Data[6:12])
			binary.BigEndian.PutUint16(sll[4:], 6)
			proto = binary.BigEndian.Uint16(p.Data[12:14])
			data, wire = p.Data[14:], p.Len-14
		default:
			binary.BigEndian.PutUint16(sll[4:], 0)
		}
		binary.BigEndian.PutUint16(sll[2:], hat)
		binary.BigEndian.PutUint16(sll[14:], proto)
		rec := append(sll, data...)

		var h [16]byte
		le.PutUint32(h[0:], uint32(p.Time.Unix()))
		le.PutUint32(h[4:], uint32(p.Time.Nanosecond()/1000))
		le.PutUint32(h[8:], uint32(len(rec)))
		le.PutUint32(h[12:], uint32(16+max(wire, len(data))))
		if _, err := w.Write(h[:]); err != nil {
			return err
		}
		if _, err := w.Write(rec); err != nil {
			return err
		}
	}
	return nil
}
