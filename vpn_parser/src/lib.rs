//! PyO3 module entry point for `vpn_parser`.
//!
//! Exposes:
//! - `parse_pcap(path) -> (list[IKESession], list[ESPFlow])`
//! - `start_live_capture(interface, on_session, on_flow)`
//! - `stop_capture()`
//!
//! The core parse/capture loops run with the GIL released
//! (`py.detach`) so FastAPI's event loop stays responsive; the GIL is
//! reacquired only to build pyclass objects or invoke Python callbacks.

use std::sync::atomic::{AtomicBool, Ordering};

use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use pyo3::types::PyAny;

mod capture;
mod models;
mod parser;

#[cfg(test)]
mod tests;

use crate::capture::{parse_pcap_file, run_live_capture};
use crate::models::{flow_to_py, session_to_py, ESPFlow, IKESession};

/// Global stop flag for live capture.
static STOP_FLAG: AtomicBool = AtomicBool::new(false);

/// Parse a `.pcap` file into IKE sessions and ESP flows.
#[pyfunction]
fn parse_pcap(py: Python<'_>, path: &str) -> PyResult<(Vec<Py<IKESession>>, Vec<Py<ESPFlow>>)> {
    let (sessions, flows) = py
        .allow_threads(|| parse_pcap_file(path))
        .map_err(PyRuntimeError::new_err)?;

    let sessions = sessions
        .iter()
        .map(|s| session_to_py(py, s))
        .collect::<PyResult<Vec<_>>>()?;
    let flows = flows
        .iter()
        .map(|f| flow_to_py(py, f))
        .collect::<PyResult<Vec<_>>>()?;
    Ok((sessions, flows))
}

/// Start a live capture on the given interface in a background thread.
#[pyfunction]
fn start_live_capture(
    py: Python<'_>,
    interface: &str,
    on_session: Py<PyAny>,
    on_flow: Py<PyAny>,
) -> PyResult<()> {
    STOP_FLAG.store(false, Ordering::SeqCst);
    let interface = interface.to_string();
    py.allow_threads(move || {
        std::thread::spawn(move || {
            let _ = run_live_capture(&interface, on_session, on_flow, &STOP_FLAG);
        });
    });
    Ok(())
}

/// Signal the live capture loop to stop.
#[pyfunction]
fn stop_capture() -> PyResult<()> {
    STOP_FLAG.store(true, Ordering::SeqCst);
    Ok(())
}

/// Check whether the live capture stop flag is set.
pub fn stop_requested() -> bool {
    STOP_FLAG.load(Ordering::SeqCst)
}

#[pymodule]
fn vpn_parser(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(parse_pcap, m)?)?;
    m.add_function(wrap_pyfunction!(start_live_capture, m)?)?;
    m.add_function(wrap_pyfunction!(stop_capture, m)?)?;
    m.add_class::<IKESession>()?;
    m.add_class::<ESPFlow>()?;
    Ok(())
}

pub(crate) fn format_ip(bytes: [u8; 16], version: u8) -> String {
    if version == 4 {
        format!("{}.{}.{}.{}", bytes[12], bytes[13], bytes[14], bytes[15])
    } else {
        let groups: Vec<String> = bytes
            .chunks(2)
            .map(|c| format!("{:x}", u16::from_be_bytes([c[0], c[1]])))
            .collect();
        groups.join(":")
    }
}
