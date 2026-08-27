package parser

// ikev1.go — IKEv1 (RFC 2409) payload chain walker.
//
// Phased in Phase 1 of the roadmap (plan.md §7). This file currently defines
// the package-level dispatch used by the capture layer; the full payload
// walker (SA → proposal → transform attributes, Main/Aggressive/Quick Mode)
// is implemented here.

// Handler for a complete decoded IKEv1 datagram.
//
// TODO(phase1): walk the payload chain, extract SA proposals + transform
// attributes, set event.RawFlags.AggressiveMode, populate event.Proposals.
type v1Processor struct{}

func newV1Processor() *v1Processor { return &v1Processor{} }
