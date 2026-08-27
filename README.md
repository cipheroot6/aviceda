# VPN Analyser 🛡️

**AI-Powered IPsec VPN Protocol Analyzer & Security Assessment Framework**

> **SIH Problem Statement:** SIH26160 | **Organization:** NTRO | **Theme:** Cybersecurity

VPN Analyser is a local, air-gapped framework designed to capture and ingest IPsec traffic (live NIC or `.pcap`) and dissect IKEv1/IKEv2 handshakes at the byte level. It runs a deterministic rule engine alongside a 1D CNN anomaly detector to stream risk-scored session data to a real-time Next.js dashboard. 

**Crucially, this tool performs metadata-only analysis. There is absolutely no tunnel decryption.**

---

## 🌟 Key Features

- **Zero Decryption:** Evaluates risk purely on handshake metadata, keeping payload contents secure and untouched.
- **Dual-Layer Detection:** 
  - **Deterministic Rule Engine:** Flags known vulnerabilities (e.g., DES, MD5, IKEv1 Aggressive Mode) against RFC standards and NIST guidelines.
  - **1D CNN Anomaly Detector:** An intentionally tiny (<15k parameters), CPU-optimized neural network that scores behavioral anomalies and timing attacks in <5ms.
- **Real-Time Dashboard:** A sleek, dark-themed Next.js interface providing live session tables, risk gauges, cipher heatmaps, and scrolling alert feeds.
- **100% Air-Gapped:** Runs completely offline with no cloud dependencies. Uses ONNX Runtime for ML inference and SQLite for storage.

---

## 🏗️ System Architecture

The system is composed of three decoupled, high-performance components:

1. **Go Sniffer (`sniffer/`)**: Uses `gopacket` to read live traffic or `.pcap` files, dissects IKE headers and payloads, and extracts transform attributes. Sends JSON over a Unix socket.
2. **Python Backend (`backend/`)**: A FastAPI server that ingests JSON, runs the deterministic rule engine, and executes the ONNX-compiled 1D CNN. It aggregates the risk score and broadcasts it via WebSockets.
3. **Next.js Dashboard (`dashboard/`)**: A modern React application that visualizes the WebSocket stream and allows for offline `.pcap` uploads and historical analysis.

---

## 💻 Tech Stack

- **Packet Capture & Dissection:** Go, `google/gopacket`
- **Backend & ML Engine:** Python, FastAPI, ONNX Runtime, `aiosqlite`
- **Frontend & Visualization:** Next.js 16 (App Router), Tailwind CSS, `shadcn/ui`, `recharts`
- **Inter-Process Communication:** Unix Sockets & WebSockets

---

## 🚀 Quick Start (Development)

The repository is currently configured for local development.

### Prerequisites (Arch Linux example)
```bash
sudo pacman -S go libpcap strongswan tcpreplay python nodejs npm
```

### Running the Stack

You will need three terminal windows:

**1. Start the Backend**
```bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

**2. Start the Go Sniffer (PCAP mode)**
```bash
cd sniffer
go run main.go --pcap ../testdata/normal_ikev2.pcap
```

**3. Start the Dashboard**
```bash
cd dashboard
npm install
npm run dev
```
*The dashboard will be available at `http://localhost:3000`*

---

## 📁 Project Structure

```text
vpn-analyser/
├── sniffer/              # Go: gopacket BPF live/offline capture & IKE parser
├── backend/              # Python: FastAPI, Rule Engine, 1D CNN Inference, SQLite
├── dashboard/            # Next.js: Real-time React WebSocket dashboard
├── scripts/              # Bash/Python scripts for test traffic & ML datasets
├── testdata/             # Sample .pcap files for testing and demos
└── plan.md               # Full system design and architecture document
```

---

## 📖 Comprehensive Documentation

For an in-depth breakdown of the architecture, ML model design, feature vectors, rule sets, and our development roadmap, please refer to our full design document:

👉 **[Read the Full System Design (plan.md)](plan.md)**
