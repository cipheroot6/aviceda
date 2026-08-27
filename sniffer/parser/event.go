package parser

import (
	"encoding/json"
	"time"
)

// IKEEvent is the structured per-session output emitted to the backend.
// It mirrors the JSON output schema defined in plan.md §4.1.
type IKEEvent struct {
	SessionID   string       `json:"session_id"`
	Timestamp   string       `json:"timestamp"`
	SrcIP       string       `json:"src_ip"`
	DstIP       string       `json:"dst_ip"`
	IKEVersion  int          `json:"ike_version"`
	Exchange    string       `json:"exchange_type"`
	InitSPI     string       `json:"initiator_spi"`
	RespSPI     string       `json:"responder_spi"`
	MessageID   uint32       `json:"message_id"`
	Flags       Flags        `json:"flags"`
	Proposals   []Proposal   `json:"proposals"`
	Timing      Timing       `json:"timing"`
	RawFlags    RawFlags     `json:"raw_flags"`
	Payloads    []PayloadNode `json:"payloads,omitempty"`
	PayloadLen  int          `json:"payload_len,omitempty"`
	NumPayloads int          `json:"num_payloads,omitempty"`
}

// Flags holds the parsed IKE header flag bits.
type Flags struct {
	Initiator bool `json:"initiator"`
	Response  bool `json:"response"`
	Version   bool `json:"version"`
}

// Proposal is one offered cipher suite (SA → Proposal → Transforms).
type Proposal struct {
	Num        int         `json:"num"`
	Protocol   string      `json:"protocol"`
	Transforms []Transform `json:"transforms"`
}

// Transform is a single cipher / integrity / PRF / DH attribute.
type Transform struct {
	Type   string `json:"type"`              // ENCR, INTEG, PRF, DH...
	ID     int    `json:"id"`                // raw transform ID
	Name   string `json:"name"`              // resolved name via transforms.go lookup
	Keylen int    `json:"keylen,omitempty"`  // for ENCR transforms with a key-length attribute
}

// Timing holds inter-packet deltas and retransmit count.
type Timing struct {
	PacketDeltasMS  []int64 `json:"packet_deltas_ms"`
	RetransmitCount int     `json:"retransmit_count"`
}

// RawFlags captures behavioral flags extracted from the exchange.
type RawFlags struct {
	AggressiveMode bool `json:"aggressive_mode"`
	NATTraversal   bool `json:"nat_traversal"`
	Fragmentation  bool `json:"fragmentation"`
}

// PayloadNode is a lightweight linear view of the payload chain for the
// frontend IKE trace (plan.md §4.6 /session/[id]).
type PayloadNode struct {
	Type     string `json:"type"`
	Length   int    `json:"length"`
	Critical bool   `json:"critical"`
}

// MarshalJSON serializes the event for IPC / stdout.
func (e *IKEEvent) MarshalJSON() ([]byte, error) {
	type alias IKEEvent
	return json.Marshal((*alias)(e))
}

// NewEvent initialises a fresh event with a timestamp and defaults.
func NewEvent() *IKEEvent {
	return &IKEEvent{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Flags:     Flags{},
		Timing:    Timing{},
		RawFlags:  RawFlags{},
	}
}
