package seal

import (
	"errors"
)

const (
	magicSize   = 8
	epochSize   = 8
	seqSize     = 8
	sessionSize = 16
	nonceSize   = 32
	proofSize   = 32
	tagSize     = 16

	EpochSeconds = 120

	epochWindow = 1

	helloHeadSize = magicSize + epochSize
	helloBodySize = sessionSize + nonceSize + proofSize
	replyHeadSize = 1 + nonceSize + proofSize
	confirmSize   = proofSize

	maxHandshakePad = 255
	maxDataPad      = 63

	frameHeaderSize = epochSize + seqSize
	aadSize         = 1 + epochSize + seqSize
	aadTag          = 0x01

	minFrameLen = frameHeaderSize + 1 + 1 + tagSize
	maxPlain    = 32 << 10
	maxFrameLen = frameHeaderSize + 1 + maxPlain + maxDataPad + tagSize
)

const (
	labelAuth     = "nakis/seal auth"
	labelEpoch    = "nakis/seal epoch"
	labelKeys     = "nakis/seal keys"
	labelHello    = "nakis/seal hello"
	labelReply    = "nakis/seal reply"
	labelConfirm  = "nakis/seal confirm"
	labelC2SKey   = "nakis/seal c2s key"
	labelC2SNonce = "nakis/seal c2s nonce"
	labelS2CKey   = "nakis/seal s2c key"
	labelS2CNonce = "nakis/seal s2c nonce"
	labelHdrEpoch = "nakis/seal hdr epoch"
	labelHdrSeq   = "nakis/seal hdr seq"
)

var (
	ErrAuth     = errors.New("seal: authentication failed")
	ErrSequence = errors.New("seal: sequence violation")
	ErrProtocol = errors.New("seal: protocol error")
	ErrTooLarge = errors.New("seal: packet too large")
	ErrClock    = errors.New("seal: epoch outside time window")
	ErrReplay   = errors.New("seal: replayed session")
)
