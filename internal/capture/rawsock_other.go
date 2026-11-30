//go:build !linux

package capture

import "errors"

var ErrTimeout = errors.New("capture: timeout")

type RawSocket struct{}

func OpenRaw(string, int) (*RawSocket, error) {
	return nil, errors.New("packet capture is only supported on Linux")
}
func (*RawSocket) Read() (Frame, error) { return Frame{}, errors.New("unsupported") }
func (*RawSocket) Close() error         { return nil }
