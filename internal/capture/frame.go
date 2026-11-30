// Package capture is a small packet sniffer: a raw AF_PACKET reader (run as
// root in a helper process), a decoder for the usual protocols, a
// Wireshark-flavoured display filter, and a pcap writer.
package capture

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"time"
)

// Magic starts the helper's output; it tells a real stream from an error.
const Magic = "FAWCAP1\n"

// DefaultSnap is how many bytes of each packet are kept: all of them (a
// loopback packet can be 64 KiB), so the data of a packet is never cut. The
// session's memory budget, not the snap length, bounds the history.
const DefaultSnap = maxSnap

const maxSnap = 65535

// Frame is one captured packet as the kernel delivered it.
type Frame struct {
	Time   time.Time
	Iface  string
	Hatype uint16 // ARPHRD_*: 1 ethernet, 772 loopback, 65534 raw IP (tun, wireguard)
	Proto  uint16 // ethertype, host byte order
	Pkt    uint8  // PACKET_HOST 0, BROADCAST 1, MULTICAST 2, OTHERHOST 3, OUTGOING 4
	Len    int    // length on the wire
	Data   []byte // at most DefaultSnap bytes (shorter than Len only when the helper was started with a smaller snap length)
}

// WriteFrame encodes f for the helper → parent pipe.
func WriteFrame(w io.Writer, f Frame) error {
	var h [22]byte
	binary.BigEndian.PutUint64(h[0:], uint64(f.Time.UnixNano()))
	binary.BigEndian.PutUint32(h[8:], uint32(f.Len))
	binary.BigEndian.PutUint32(h[12:], uint32(len(f.Data)))
	binary.BigEndian.PutUint16(h[16:], f.Hatype)
	binary.BigEndian.PutUint16(h[18:], f.Proto)
	h[20] = f.Pkt
	name := f.Iface
	if len(name) > 255 {
		name = name[:255]
	}
	h[21] = byte(len(name))
	if _, err := w.Write(h[:]); err != nil {
		return err
	}
	if _, err := io.WriteString(w, name); err != nil {
		return err
	}
	_, err := w.Write(f.Data)
	return err
}

// ReadFrame decodes one frame written by WriteFrame.
func ReadFrame(r *bufio.Reader) (Frame, error) {
	var h [22]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return Frame{}, err
	}
	n := int(binary.BigEndian.Uint32(h[12:]))
	if n > maxSnap {
		return Frame{}, errors.New("corrupt capture stream")
	}
	name := make([]byte, h[21])
	if _, err := io.ReadFull(r, name); err != nil {
		return Frame{}, err
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(r, data); err != nil {
		return Frame{}, err
	}
	return Frame{
		Time:   time.Unix(0, int64(binary.BigEndian.Uint64(h[0:]))),
		Iface:  string(name),
		Len:    int(binary.BigEndian.Uint32(h[8:])),
		Hatype: binary.BigEndian.Uint16(h[16:]),
		Proto:  binary.BigEndian.Uint16(h[18:]),
		Pkt:    h[20],
		Data:   data,
	}, nil
}
