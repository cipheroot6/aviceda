//! PyO3 `#[pyclass]` definitions for `IKESession` and `ESPFlow`.
//!
//! Proposals are exposed as `list[dict]` via a `#[pymethods]` getter (avoids
//! `Vec<PyClass>` which PyO3 does not support). Both classes provide a
//! `to_dict()` method returning a plain JSON-serializable Python dict.

use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};

use crate::capture::{FlowEvent, SessionEvent};
use crate::parser::ike::ProposalInternal;

/// A parsed IKE session exposed to Python.
#[pyclass]
pub struct IKESession {
    // Private — not directly pyo3(get).
    proposals_internal: Vec<ProposalInternal>,

    // Public — direct pyo3(get).
    #[pyo3(get)]
    pub session_id: String,
    #[pyo3(get)]
    pub timestamp: String,
    #[pyo3(get)]
    pub src_ip: String,
    #[pyo3(get)]
    pub dst_ip: String,
    #[pyo3(get)]
    pub ip_version: u8,
    #[pyo3(get)]
    pub ike_version: u8,
    #[pyo3(get)]
    pub exchange_type: u8,
    #[pyo3(get)]
    pub exchange_type_name: String,
    #[pyo3(get)]
    pub initiator_spi: String,
    #[pyo3(get)]
    pub responder_spi: String,
    #[pyo3(get)]
    pub sa_lifetime_seconds: Option<u32>,
    #[pyo3(get)]
    pub notify_payloads: Vec<String>,
    #[pyo3(get)]
    pub vendor_ids: Vec<String>,
    #[pyo3(get)]
    pub auth_method: String,
    #[pyo3(get)]
    pub pfs_enabled: Option<bool>,
    #[pyo3(get)]
    pub vpn_mode: String,
    #[pyo3(get)]
    pub aggressive_mode: bool,
    #[pyo3(get)]
    pub nat_traversal: bool,
    #[pyo3(get)]
    pub retransmit_count: u32,
    #[pyo3(get)]
    pub packet_deltas_ms: Vec<f64>,
    #[pyo3(get)]
    pub ip_version_str: String,
    #[pyo3(get)]
    pub child_sa_lifetime_seconds: Option<u32>,
    #[pyo3(get)]
    pub esp_anti_replay_disabled: Option<bool>,
    #[pyo3(get)]
    pub is_gateway_to_gateway: Option<bool>,
    #[pyo3(get)]
    pub id_payload: Option<String>,
    #[pyo3(get)]
    pub rfc4301_compliant_selectors: Option<bool>,
    #[pyo3(get)]
    pub fragmentation_negotiated: Option<bool>,
}

#[pymethods]
impl IKESession {
    /// Proposals exposed as `list[dict]` — JSON-serializable, no nested pyclass.
    #[getter]
    fn proposals(&self, py: Python) -> PyResult<Py<PyList>> {
        let outer = PyList::empty_bound(py);
        for prop in &self.proposals_internal {
            let pd = PyDict::new_bound(py);
            pd.set_item("num", prop.num)?;
            pd.set_item("protocol", &prop.protocol)?;
            let tlist = PyList::empty_bound(py);
            for t in &prop.transforms {
                let td = PyDict::new_bound(py);
                td.set_item("type", &t.transform_type)?;
                td.set_item("id", t.id)?;
                td.set_item("name", &t.name)?;
                td.set_item("keylen", t.keylen)?;
                tlist.append(td.as_any())?;
            }
            pd.set_item("transforms", tlist)?;
            outer.append(pd.as_any())?;
        }
        Ok(outer.unbind())
    }

    /// Canonical serialization — returns a plain JSON-serializable dict.
    fn to_dict(&self, py: Python) -> PyResult<PyObject> {
        let d = PyDict::new_bound(py);
        d.set_item("session_id", &self.session_id)?;
        d.set_item("timestamp", &self.timestamp)?;
        d.set_item("src_ip", &self.src_ip)?;
        d.set_item("dst_ip", &self.dst_ip)?;
        d.set_item("ip_version", self.ip_version)?;
        d.set_item("ike_version", self.ike_version)?;
        d.set_item("exchange_type", self.exchange_type)?;
        d.set_item("exchange_type_name", &self.exchange_type_name)?;
        d.set_item("initiator_spi", &self.initiator_spi)?;
        d.set_item("responder_spi", &self.responder_spi)?;
        d.set_item("sa_lifetime_seconds", self.sa_lifetime_seconds)?;
        d.set_item("auth_method", &self.auth_method)?;
        d.set_item("aggressive_mode", self.aggressive_mode)?;
        d.set_item("nat_traversal", self.nat_traversal)?;
        d.set_item("pfs_enabled", self.pfs_enabled)?;
        d.set_item("vpn_mode", &self.vpn_mode)?;
        d.set_item("retransmit_count", self.retransmit_count)?;
        d.set_item("proposals", self.proposals(py)?)?;
        d.set_item("notify_payloads", &self.notify_payloads)?;
        d.set_item("vendor_ids", &self.vendor_ids)?;
        d.set_item("packet_deltas_ms", &self.packet_deltas_ms)?;
        d.set_item("ip_version_str", &self.ip_version_str)?;
        d.set_item("child_sa_lifetime_seconds", self.child_sa_lifetime_seconds)?;
        d.set_item("esp_anti_replay_disabled", self.esp_anti_replay_disabled)?;
        d.set_item("is_gateway_to_gateway", self.is_gateway_to_gateway)?;
        d.set_item("id_payload", &self.id_payload)?;
        d.set_item("rfc4301_compliant_selectors", self.rfc4301_compliant_selectors)?;
        d.set_item("fragmentation_negotiated", self.fragmentation_negotiated)?;
        Ok(d.into())
    }
}

/// A parsed ESP/AH flow exposed to Python.
#[pyclass]
pub struct ESPFlow {
    #[pyo3(get)]
    pub flow_id: String,
    #[pyo3(get)]
    pub spi: String,
    #[pyo3(get)]
    pub src_ip: String,
    #[pyo3(get)]
    pub dst_ip: String,
    #[pyo3(get)]
    pub ip_version: u8,
    #[pyo3(get)]
    pub pkt_count: u64,
    #[pyo3(get)]
    pub byte_count: u64,
    #[pyo3(get)]
    pub duration_s: f64,
    #[pyo3(get)]
    pub pkt_sizes: Vec<u32>,
    #[pyo3(get)]
    pub inter_arrival_ms: Vec<f64>,
    #[pyo3(get)]
    pub outbound_pkts: u64,
    #[pyo3(get)]
    pub inbound_pkts: u64,
    #[pyo3(get)]
    pub replay_seq_seen: Vec<u32>,
    #[pyo3(get)]
    pub timestamp: String,
    #[pyo3(get)]
    pub emit_reason: String,
}

#[pymethods]
impl ESPFlow {
    /// Canonical serialization — returns a plain JSON-serializable dict.
    fn to_dict(&self, py: Python) -> PyResult<PyObject> {
        let d = PyDict::new_bound(py);
        d.set_item("flow_id", &self.flow_id)?;
        d.set_item("spi", &self.spi)?;
        d.set_item("src_ip", &self.src_ip)?;
        d.set_item("dst_ip", &self.dst_ip)?;
        d.set_item("ip_version", self.ip_version)?;
        d.set_item("pkt_count", self.pkt_count)?;
        d.set_item("byte_count", self.byte_count)?;
        d.set_item("duration_s", self.duration_s)?;
        d.set_item("pkt_sizes", &self.pkt_sizes)?;
        d.set_item("inter_arrival_ms", &self.inter_arrival_ms)?;
        d.set_item("outbound_pkts", self.outbound_pkts)?;
        d.set_item("inbound_pkts", self.inbound_pkts)?;
        d.set_item("replay_seq_seen", &self.replay_seq_seen)?;
        d.set_item("timestamp", &self.timestamp)?;
        d.set_item("emit_reason", &self.emit_reason)?;
        Ok(d.into())
    }
}

/// Build an `IKESession` pyclass from a plain `SessionEvent`.
pub fn session_to_py(py: Python<'_>, ev: &SessionEvent) -> PyResult<Py<IKESession>> {
    Py::new(
        py,
        IKESession {
            proposals_internal: ev.proposals.clone(),
            session_id: ev.session_id.clone(),
            timestamp: ev.timestamp.clone(),
            src_ip: ev.src_ip.clone(),
            dst_ip: ev.dst_ip.clone(),
            ip_version: ev.ip_version,
            ike_version: ev.ike_version,
            exchange_type: ev.exchange_type,
            exchange_type_name: ev.exchange_type_name.clone(),
            initiator_spi: ev.initiator_spi.clone(),
            responder_spi: ev.responder_spi.clone(),
            sa_lifetime_seconds: ev.sa_lifetime_seconds,
            notify_payloads: ev.notify_payloads.clone(),
            vendor_ids: ev.vendor_ids.clone(),
            auth_method: ev.auth_method.clone(),
            pfs_enabled: ev.pfs_enabled,
            vpn_mode: ev.vpn_mode.clone(),
            aggressive_mode: ev.aggressive_mode,
            nat_traversal: ev.nat_traversal,
            retransmit_count: ev.retransmit_count,
            packet_deltas_ms: ev.packet_deltas_ms.clone(),
            ip_version_str: if ev.ip_version == 6 { "IPv6".to_string() } else { "IPv4".to_string() },
            child_sa_lifetime_seconds: ev.child_sa_lifetime_seconds,
            esp_anti_replay_disabled: ev.esp_anti_replay_disabled,
            is_gateway_to_gateway: ev.is_gateway_to_gateway,
            id_payload: ev.id_payload.clone(),
            rfc4301_compliant_selectors: ev.rfc4301_compliant_selectors,
            fragmentation_negotiated: ev.fragmentation_negotiated,
        },
    )
}

/// Build an `ESPFlow` pyclass from a plain `FlowEvent`.
pub fn flow_to_py(py: Python<'_>, ev: &FlowEvent) -> PyResult<Py<ESPFlow>> {
    Py::new(
        py,
        ESPFlow {
            flow_id: ev.state.flow_id.clone(),
            spi: format!("{:08x}", ev.state.spi),
            src_ip: ev.state.src_ip.clone(),
            dst_ip: ev.state.dst_ip.clone(),
            ip_version: ev.state.ip_version,
            pkt_count: ev.state.pkt_count,
            byte_count: ev.state.byte_count,
            duration_s: ev.state.duration_s(),
            pkt_sizes: ev.state.pkt_sizes.clone(),
            inter_arrival_ms: ev.state.inter_arrival_ms.clone(),
            outbound_pkts: ev.state.outbound_pkts,
            inbound_pkts: ev.state.inbound_pkts,
            replay_seq_seen: ev.state.replay_seq_seen.clone(),
            timestamp: ev.state.timestamp.clone(),
            emit_reason: ev.reason.as_str().to_string(),
        },
    )
}
