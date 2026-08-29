# VPN Analyser 🛡️

**AI-Powered IPsec VPN Protocol Analyzer & Security Assessment Framework**

> **SIH Problem Statement:** SIH26160 | **Organization:** NTRO | **Theme:** Blockchain & Cybersecurity

VPN Analyser is a local, air-gapped framework that captures or ingests IPsec traffic (live NIC or `.pcap`) and dissects IKEv1/IKEv2 handshakes at the byte level with a **zero-copy Rust parser** compiled as a native Python extension. It runs a deterministic rule engine alongside a 1D CNN anomaly detector to stream risk-scored session data to a real-time Next.js dashboard.

**Crucially, this tool performs metadata-only analysis. There is absolutely no tunnel decryption.**

---

## 🌟 Key Features

- **Zero Decryption:** Evaluates risk purely on handshake metadata, keeping payload contents secure and untouched.
- **Rust-Native Parsing:** A zero-copy `nom` parser in Rust — zero GC pauses, no serialization, no IPC. Packets travel from the network interface to the ML models in a single memory space.
- **Dual-Layer Detection:**
  - **Deterministic Rule Engine:** Flags known vulnerabilities (e.g., DES, MD5, IKEv1 Aggressive Mode) against RFC standards and NIST guidelines.
  - **1D CNN Anomaly Detector:** An intentionally tiny (<15k parameters), CPU-optimized neural network that scores behavioral anomalies and timing attacks in <5ms.
- **Real-Time Dashboard:** A sleek, dark-themed Next.js interface providing live session tables, risk gauges, cipher heatmaps, and scrolling alert feeds.
- **100% Air-Gapped:** Runs completely offline with no cloud dependencies. Uses ONNX Runtime for ML inference and SQLite for storage.

---

## 🏗️ System Architecture

The system is composed of three high-performance components:

1. **vpn_parser — Rust Native Extension (`vpn_parser/`)**: A PyO3 extension compiled directly into the backend process. It captures live traffic or reads `.pcap` files via the `pcap` crate, dissects IKE headers and payload chains with `nom` combinators (IPv4 + IPv6), and tracks ESP/AH flows in a sharded concurrent `DashMap`. Parsed objects are handed to Python directly — no JSON, no sockets, no serialization.
2. **Python Backend (`backend/`)**: A FastAPI server that imports `vpn_parser` like any Python package, runs the deterministic rule engine, and executes the ONNX-compiled ML models. It aggregates the risk score and broadcasts it via WebSockets.
3. **Next.js Dashboard (`dashboard/`)**: A modern React application that visualizes the WebSocket stream and allows for offline `.pcap` uploads and historical analysis.

### Why Rust for the Parser?

Standard Python sniffers drop packets under load due to the GIL and GC pauses. The Rust parser runs with **zero GC**, **zero-copy byte parsing** via `nom`, and compiles directly into Python's process via **PyO3** — packets travel from the network interface to the ML models in a single memory space, with no inter-process communication and no serialization between capture and inference.

---

## 💻 Tech Stack

- **Packet Capture & Dissection:** Rust — `pyo3`, `nom`, `pcap`, `dashmap`
- **Backend & ML Engine:** Python, FastAPI, ONNX Runtime, `aiosqlite`
- **Frontend & Visualization:** Next.js 16 (App Router), Tailwind CSS, `shadcn/ui`, `recharts`
- **Inter-Process Communication:** Direct in-process PyO3 calls (parser → backend) & WebSockets (backend → dashboard)

---

## 🚀 Quick Start (Development)

The repository is currently configured for local development.

### Prerequisites (Arch Linux example)
```bash
sudo pacman -S rust libpcap strongswan tcpreplay python nodejs npm
```

> **maturin** (the Rust → Python build tool) is installed via pip, not pacman:
> ```bash
> pip install "maturin>=1.4"
> ```

### One-Time Setup
```bash
python -m venv .venv
source .venv/bin/activate
pip install "maturin>=1.4" fastapi uvicorn onnxruntime numpy aiosqlite python-multipart reportlab jinja2
```

### Running the Stack

You will need three terminal windows:

**1. Build the Rust Extension**
```bash
cd vpn_parser && source ../.venv/bin/activate && maturin develop --release
```

**2. Start the Backend**
```bash
cd backend && source ../.venv/bin/activate && uvicorn main:app --port 8000
```

**3. Start the Dashboard**
```bash
cd dashboard
npm install
npm run dev
```
*The dashboard will be available at `http://localhost:3000`*

> Prefer one command? `make all` builds the extension and starts backend + dashboard together (see the `Makefile`).

---

## 📁 Project Structure

```text
vpn-analyser/
│
├── Makefile
│
├── vpn_parser/                          ← Rust native extension (PyO3 0.21 + nom)
│   ├── Cargo.toml
│   ├── pyproject.toml                   ← maturin config
│   └── src/
│       ├── lib.rs                       ← PyO3 0.21 module signature
│       ├── capture.rs                   ← pcap crate: live + file, IPv4+IPv6
│       ├── models.rs                    ← IKESession, ESPFlow #[pyclass]
│       │                                   proposals via #[pymethods] getter → list[dict]
│       └── parser/
│           ├── ike.rs                   ← nom: 28-byte IKE header, v1/v2 split
│           ├── ikev1.rs                 ← nom: IKEv1 TLV SA attributes
│           ├── ikev2.rs                 ← nom: IKEv2 payload chain
│           ├── esp.rs                   ← ESP + DashMap flow (50pkt/30s emit)
│           ├── ah.rs                    ← AH header + seq number
│           └── transforms.rs            ← cipher/DH/INTEG tables + status
│
├── backend/                             ← Python 3.11+
│   ├── main.py                          ← FastAPI; asyncio.to_thread for parse_pcap
│   ├── aggregator.py
│   ├── metadata.py
│   ├── threat_matrix.py
│   ├── rules/
│   │   ├── engine.py                    ← R15 uses delta-based seq check
│   │   └── ruleset.py                   ← 22 rules + remediation
│   ├── ml/
│   │   ├── features_a.py                ← IKESession → 28-dim (shared with generator)
│   │   ├── features_b.py                ← ESPFlow → 16-dim (np.fft.rfft, no scipy)
│   │   ├── infer_a.py
│   │   ├── infer_b.py
│   │   ├── infer_c.py
│   │   ├── model_a.onnx
│   │   ├── model_b.onnx                 ← XGBoost native ONNX export
│   │   └── model_c.onnx                 ← skl2onnx (cuttable)
│   ├── report/
│   │   ├── generator.py
│   │   ├── executive.py
│   │   ├── technical.py
│   │   ├── html_report.py
│   │   └── templates/
│   └── db/
│       ├── sessions.py
│       └── schema.sql                   ← PRAGMA journal_mode=WAL; first line
│
├── dashboard/                           ← Next.js 15 + Tailwind CSS v3 + shadcn/ui
│   ├── app/
│   │   ├── page.tsx
│   │   ├── session/[id]/page.tsx
│   │   ├── flow/[id]/page.tsx
│   │   ├── upload/page.tsx
│   │   ├── stats/page.tsx
│   │   ├── threat-matrix/page.tsx
│   │   ├── report/[id]/page.tsx
│   │   └── metadata/page.tsx
│   ├── components/
│   │   ├── SessionTable.tsx
│   │   ├── AlertFeed.tsx
│   │   ├── RiskGauge.tsx
│   │   ├── IKETrace.tsx
│   │   ├── CipherHeatmap.tsx
│   │   ├── ThreatMatrix.tsx
│   │   ├── TrafficTypePie.tsx
│   │   └── MetadataPanel.tsx
│   └── hooks/
│       └── useWebSocket.ts
│
├── scripts/
│   ├── setup-netns.sh                   ← IPv6 forwarding sysctl included
│   ├── gen-traffic.sh
│   ├── gen_training_data.py             ← IKESession dicts → features_a.py → CSV
│   └── gen_esp_features.py
│
├── dataset/
│   ├── ike_anomaly/
│   │   ├── ike_train.csv
│   │   ├── ike_test.csv
│   │   └── README.md
│   └── esp_traffic/
│       ├── esp_train.csv
│       ├── esp_test.csv
│       ├── raw_pcaps/
│       └── README.md
│
├── testdata/
│   ├── s1_gold_voip.pcap
│   ├── s2_aggressive_des_md5.pcap
│   ├── s3_weak_aes128_sha1.pcap
│   ├── s4_transport_mode.pcap
│   ├── s5_ipv6_gcm.pcap
│   ├── s6_downgrade_attack.pcap
│   └── s7_long_lifetime.pcap
│
├── docs/
│   ├── architecture.md
│   ├── api.md
│   ├── model_cards.md
│   └── risk_calibration.md
│
└── README.md
```

---

## 📖 Comprehensive Documentation

For an in-depth breakdown of the architecture, ML model design, feature vectors, rule sets, and our development roadmap, please refer to our full design document:

👉 **[Read the Full System Design (plan_rust.md)](plan_rust.md)**