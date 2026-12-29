// Package mux implements tsumux, the stream multiplexer carried by a
// session. See docs/protocol.md, "tsumux".
package mux

import "errors"

// Frame types. Types 0x08..0x7F are reserved and fatal when received;
// types 0x80..0xFF are extensions that receivers which do not know them
// skip.
const (
	frameData   = 0x00 // stream bytes
	frameOpen   = 0x01 // opens stream id; payload: kind(1) | address
	frameFin    = 0x02 // sender will write no more on stream id
	frameReset  = 0x03 // stream id is aborted in both directions
	frameWindow = 0x04 // payload: uint32 credit increment for stream id
	frameDgram  = 0x05 // one datagram on a datagram stream
	framePing   = 0x06 // payload echoed back in a pong
	framePong   = 0x07
)

// Stream kinds carried by an open frame.
const (
	KindStream   = 0x00 // reliable byte stream (TCP)
	KindDatagram = 0x01 // unreliable datagrams (UDP)
	KindExpose   = 0x02 // names the client serves, for the server's reverse proxy
)

const (
	headerSize = 7 // type(1) | stream id(4) | payload length(2)
	maxPayload = 16 << 10
)

// MaxDatagram is the largest datagram a stream carries.
const MaxDatagram = maxPayload

var (
	ErrClosed   = errors.New("mux: session closed")
	ErrReset    = errors.New("mux: stream reset")
	errProtocol = errors.New("mux: protocol violation")
	errSilent   = errors.New("mux: no reply from the peer")
)
