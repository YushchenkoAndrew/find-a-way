package capture

import (
	"bufio"
	"io"
	"time"
)

var timeNow = time.Now

// RunHelper is the body of `faw -capture-helper <iface>`: it captures on
// iface and streams frames to out until in reaches EOF (the parent closed
// the pipe or died) or writing fails. It runs as root.
func RunHelper(iface string, in io.Reader, out io.Writer) error {
	sock, err := OpenRaw(iface, DefaultSnap)
	if err != nil {
		return err
	}
	defer sock.Close()

	stop := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, in)
		close(stop)
	}()

	bw := bufio.NewWriterSize(out, 64<<10)
	if _, err := bw.WriteString(Magic); err != nil {
		return err
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	last := time.Now()
	for {
		select {
		case <-stop:
			return nil
		default:
		}
		f, err := sock.Read()
		if err == ErrTimeout {
			if err := bw.Flush(); err != nil {
				return err
			}
			last = time.Now()
			continue
		}
		if err != nil {
			return err
		}
		if err := WriteFrame(bw, f); err != nil {
			return err
		}
		if time.Since(last) > 30*time.Millisecond {
			if err := bw.Flush(); err != nil {
				return err
			}
			last = time.Now()
		}
	}
}
