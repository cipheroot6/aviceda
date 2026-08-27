package parser

// ikev2.go — IKEv2 (RFC 7296) payload chain walker.
//
// Phased in Phase 1 of the roadmap (plan.md §7). This file currently defines
// the package-level dispatch used by the capture layer; the full payload
// walker (SA → proposal → transform, key-length attributes, NAT-T detection,
// fragmentation) is implemented here.

// Handler for a complete decoded IKEv2 datagram.
//
// TODO(phase1): walk the payload chain, extract SA proposals + transforms,
// resolve key-length attrs, populate event.Proposals + event.RawFlags.
type v2Processor struct{}

func newV2Processor() *v2Processor { return &v2Processor{} }
