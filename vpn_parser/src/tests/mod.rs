//! Comprehensive integration and unit test suite for `vpn_parser`.
//!
//! Validates RFC compliance, protocol fuzzing, edge cases, stateful ESP/AH flow
//! tracking, and end-to-end packet capture pipelines.

mod capture_pipeline_tests;
mod crypto_matrix_tests;
mod esp_ah_flow_tests;
mod ike_fuzz_tests;
mod nat_traversal_tests;
mod rfc_compliance_tests;
mod session_lifecycle_tests;
