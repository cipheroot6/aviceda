package parser

import (
	"encoding/binary"
	"errors"
)

// IKE header — 28 bytes, identical layout for IKEv1 (RFC 2409) and IKEv2 (RFC 7296).
//
//	0               1               2               3
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|                 Initiator SPI (8 bytes)                       |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|                 Responder SPI (8 bytes)                       |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	| Next Payload  |     Version   | Exchange Type |     Flags     |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|                        Message ID                             |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//	|                          Length                               |
//	+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
const ikeHeaderLen = 28

// IKE version constants.
const (
	VersionIKEv1 = 0x10 // MajorVer<<4 | MinorVer → 1.0
	VersionIKEv2 = 0x20 // → 2.0
)

// Exchange types (shared constants referenced by v1 and v2 walkers).
const (
	ExchIKEv1Base      = 0x02 // Main Mode (IKEv1)
	ExchIKEv1Aggressive = 0x04 // Aggressive Mode (IKEv1, CRITICAL)
	ExchIKEv1Info      = 0x05 // Informational (IKEv1)
	ExchIKEv1Quick     = 0x20 // Quick Mode (IKEv1, Phase 2)
	ExchIKEv2SAInit    = 0x22 // IKE_SA_INIT (34, IKEv2)
	ExchIKEv2Auth      = 0x23 // IKE_AUTH (35, IKEv2)
	ExchIKEv2Child     = 0x24 // CREATE_CHILD_SA (36, IKEv2)
	ExchIKEv2Info      = 0x25 // INFORMATIONAL (37, IKEv2)
)

// ikeHeader is the raw parsed header fields (SPIs kept as raw bytes
// for hex rendering by the walkers).
type ikeHeader struct {
	InitSPI     [8]byte
	RespSPI     [8]byte
	NextPayload byte
	Version     byte
	Exchange    byte
	Flags       byte
	MessageID   uint32
	Length      uint16
}

// Flag bits within the IKE header Flags byte.
const (
	flagInitiator = 0x08 // bit 3: message is from initiator
	flagResponse  = 0x20 // bit 6: response
	flagVersion   = 0x10 // bit 5: version flag (not version number)
)

// errNotIKE is returned when a packet's UDP payload is too short or not IKE.
var errNotIKE = errors.New("not a valid IKE packet")

// parseIKHeader parses the shared 28-byte IKE header from a UDP payload.
func parseIKHeader(payload []byte) (*ikeHeader, error) {
	if len(payload) < ikeHeaderLen {
		return nil, errNotIKE
	}
	h := &ikeHeader{}
	copy(h.InitSPI[:], payload[0:8])
	copy(h.RespSPI[:], payload[8:16])
	h.NextPayload = payload[16]
	h.Version = payload[17]
	h.Exchange = payload[18]
	h.Flags = payload[19]
	h.MessageID = binary.BigEndian.Uint32(payload[20:24])
	h.Length = binary.BigEndian.Uint16(payload[24:26])
	return h, nil
}
