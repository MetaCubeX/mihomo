package nmux

import "errors"

const (
	frameData   = 0x00
	frameOpen   = 0x01
	frameFin    = 0x02
	frameReset  = 0x03
	frameWindow = 0x04
	frameDgram  = 0x05
	framePing   = 0x06
	framePong   = 0x07
	frameGoAway = 0x08
)

const (
	KindStream   = 0x00
	KindDatagram = 0x01
	KindExpose   = 0x02
)

const (
	headerSize = 7
	maxPayload = 16 << 10
)

const MaxDatagram = maxPayload

var (
	ErrClosed   = errors.New("mux: session closed")
	ErrReset    = errors.New("mux: stream reset")
	errProtocol = errors.New("mux: protocol violation")
	errSilent   = errors.New("mux: no reply from the peer")
)
