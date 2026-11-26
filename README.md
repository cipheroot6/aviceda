<div align="center">

<img src="public/logo.png" alt="Aviceda Logo" width="160" />

# Aviceda
### AI-Powered IPsec VPN Protocol Analyzer & Automated Security Assessment Framework

[![Smart India Hackathon 2026](https://img.shields.io/badge/SIH-2026_Problem_SIH26160-blue?style=for-the-badge&logo=shield)](https://www.sih.gov.in)
[![Organization](https://img.shields.io/badge/Organization-NTRO-red?style=for-the-badge)](https://ntro.gov.in)
[![Rust](https://img.shields.io/badge/Rust-Zero--Copy_nom-DEA584?style=for-the-badge&logo=rust)](https://www.rust-lang.org)
[![Python](https://img.shields.io/badge/Python-3.11+_FastAPI-3776AB?style=for-the-badge&logo=python)](https://fastapi.tiangolo.com)
[![Next.js](https://img.shields.io/badge/Next.js-16_App_Router-000000?style=for-the-badge&logo=nextdotjs)](https://nextjs.org)
[![Air-Gapped](https://img.shields.io/badge/Deployment-100%25_Air--Gapped_Offline-success?style=for-the-badge)]()
[![Zero Decryption](https://img.shields.io/badge/Privacy-Zero_Payload_Decryption-critical?style=for-the-badge)]()

<p align="center">
  <b>A production-grade, 100% air-gapped forensic platform for real-time IPsec (IKEv1/IKEv2, ESP, AH) inspection, zero-copy protocol dissection, multi-model AI threat inference, and automated CISO/SOC executive reporting.</b>
</p>

---

</div>

## 📺 Demonstration Video

Watch the complete **5-minute system demonstration** showcasing live traffic sniffing on Linux network namespaces, strongSwan VPN configuration, real-time attacker threat injection, live Next.js dashboard telemetry, MITRE ATT&CK matrix visualization, and automated PDF forensic report generation.

<div align="center">

<video src="public/demo.mp4" controls="controls" width="100%" poster="public/demo_dashboard.png">
  <source src="public/demo.mp4" type="video/mp4">
  Your browser does not support the video tag.
</video>

<br/>

[![Click to Open Demo Video](public/demo_dashboard.png)](public/demo.mp4)

> 📹 **[Click here to watch or download the HD Walkthrough Video (`public/demo.mp4`)](public/demo.mp4)**  
> *(Video file is mirrored in [public/demo.mp4](public/demo.mp4) and [dashboard/public/demo.mp4](dashboard/public/demo.mp4))*

</div>

### ⏱️ Video Breakdown & Chapters
| Timestamp | Topic | Description |
|:---:|:---|:---|
| `00:00` | **System Overview & Problem Context** | Introduction to SIH26160 (NTRO), air-gapped constraints, and the zero-decryption principle. |
| `00:45` | **Automated strongSwan Lab Setup** | Linux network namespace creation (`left`, `right`, `br-vpn`), veth pairs, and swanctl policies. |
| `01:45` | **Attacker Simulation & Threat Injection** | Executing `attacker.py` to launch IKEv1 Aggressive Mode, NULL encryption, and retransmit floods. |
| `02:50` | **Live Next.js 16 Dashboard & WebSockets** | Real-time session stream, risk gauges, cryptographic heatmaps, and zero-polling telemetry. |
| `04:00` | **MITRE ATT&CK Matrix & Metadata Exposure** | Correlating protocol violations to ATT&CK tactics, identity leaks, and FQDN/email exposure. |
| `04:45` | **Executive & Technical PDF Reports** | Auto-generating auditor-ready compliance briefs and deep forensic technical reports. |

---

## 🎯 Executive Summary & SIH Problem Statement

* **Problem Statement ID:** `SIH26160`
* **Problem Statement Title:** AI-Powered IPsec VPN Protocol Analyzer and Security Assessment Framework
* **Target Organization:** National Technical Research Organisation (NTRO)
* **Domain / Theme:** Blockchain & Cybersecurity (Defense / Enterprise Infrastructure)

### The Challenge
Standard network security analyzers either rely on manual Wireshark inspection—requiring scarce, highly specialized cryptanalytic skills—or demand access to private session keys to decrypt tunnel traffic. In military, intelligence, and high-assurance banking environments, **decrypting payload traffic is strictly unacceptable** due to operational security and compliance regulations. Furthermore, conventional Python sniffers suffer from severe packet drops under line-rate traffic due to Global Interpreter Lock (GIL) contention and Garbage Collection (GC) pauses.

### Our Solution
Aviceda provides a **zero-decryption, metadata-only intelligence framework**. It evaluates handshake negotiation attributes, cipher suites, Diffie-Hellman groups, key exchange lifetimes, inter-packet timing intervals, and encapsulated packet size distributions to detect protocol downgrade attacks, weak cryptography, identity leakages, and anomalies in **sub-millisecond latency**.

```
                ┌─────────────────────────────────────────────────────────────┐
                │                     OPERATIONAL PILLARS                     │
                ├──────────────────────────────┬──────────────────────────────┤
                │   🔒 ZERO PAYLOAD DECRYPTION │ ⚡ MICROSECOND ZERO-COPY RUST │
                │   No private keys required.  │ Handshakes parsed via `nom`  │
                │   Payload stays encrypted.   │ directly into Python memory. │
                ├──────────────────────────────┼──────────────────────────────┤
                │   🧠 DUAL-LAYER INTELLIGENCE │ 📑 INSTANT AUDIT REPORTING   │
                │   22 Deterministic Rules +   │ Automated 1-click CISO & SOC │
                │   3 Offline ONNX AI Models.  │ PDF / HTML forensic reports. │
                └──────────────────────────────┴──────────────────────────────┘
```

---

## 🏛️ End-to-End System Architecture

The architecture connects a low-level Rust kernel/packet dissector directly with Python's AI ecosystem and a modern Next.js 16 reactive frontend:

```mermaid
flowchart TD
    subgraph INGESTION ["1. Ingestion Layer"]
        NIC["Live Network Interface<br/>(br-vpn / eth0 via libpcap)"]
        PCAP["Offline Capture Files<br/>(.pcap / .pcapng via Web UI)"]
    end

    subgraph RUST ["2. Zero-Copy Rust Native Engine (vpn_parser)"]
        NOM["nom Zero-Copy Combinator<br/>(IKEv1 / IKEv2 Dissection)"]
        DASH["DashMap Sharded Cache<br/>(ESP / AH Stateful Flow Tracking)"]
        PYO3["PyO3 In-Process Bridge<br/>(Zero Socket IPC / Zero Serialization)"]
        NIC --> NOM
        PCAP --> NOM
        NIC --> DASH
        PCAP --> DASH
        NOM --> PYO3
        DASH --> PYO3
    end

    subgraph BACKEND ["3. FastAPI Intelligence & AI Engine (:8000)"]
        RULES["Deterministic Rule Engine<br/>(22 RFC / NIST SP 800-77 Rules)"]
        META["Metadata Exposure Analyzer<br/>(FQDN / Email / Vendor Fingerprints)"]
        
        subgraph ML ["Local ONNX Runtime (<5ms)"]
            MOD_A["Model A: 1D-CNN<br/>(IKE Anomaly Detection)"]
            MOD_B["Model B: XGBoost<br/>(ESP Traffic Classifier)"]
            MOD_C["Model C: Logistic Reg<br/>(Cipher Suite Inferrer)"]
        end
        
        AGG["Hybrid Risk Aggregator<br/>Risk Score = (Rules×0.55) + (ML_A×0.35) + (ESP×0.10)"]
        DB[("aiosqlite Database<br/>(WAL Mode / Async First)")]
        WS["WebSocket Broadcaster<br/>(ws://localhost:8000/ws/stream)"]
        PDF["Report Engine<br/>(ReportLab PDF + Jinja2 HTML)"]
    end

    subgraph FRONTEND ["4. Next.js 16 Presentation Layer (:3000)"]
        UI_LIVE["Real-Time Live Feed<br/>(CustomEvent WebSocket Sub)"]
        UI_TABLE["Session & Flow Explorer<br/>(Filters / Multi-Param Search)"]
        UI_GAUGE["Risk Gauges & Radar<br/>(Recharts Analytics)"]
        UI_MATRIX["MITRE ATT&CK Matrix<br/>(Tactic & Technique Heatmap)"]
        UI_UPLOAD["PCAP Drag & Drop<br/>(Chunked Forensic Ingestion)"]
        UI_REPORT["PDF Report Viewer<br/>(Embedded React-PDF / Downloads)"]
    end

    PYO3 --> RULES
    PYO3 --> META
    PYO3 --> MOD_A
    PYO3 --> MOD_B
    PYO3 --> MOD_C
    
    RULES --> AGG
    MOD_A --> AGG
    MOD_B --> AGG
    MOD_C --> AGG
    
    AGG --> DB
    AGG --> WS
    AGG --> PDF
    
    WS -.->|Sub-5ms Latency| UI_LIVE
    UI_LIVE --> UI_TABLE
    UI_LIVE --> UI_GAUGE
    UI_LIVE --> UI_MATRIX
    PDF -.-> UI_REPORT
    UI_UPLOAD -.->|POST /upload| BACKEND
```

---

## ⚡ Technical Innovations

### 1. Zero-Copy Rust Native Dissector (`vpn_parser`)
Conventional Python packet dissection tools like `Scapy` allocate thousands of Python objects per packet, resulting in high latency, memory bloat, and dropped packets under line-rate traffic.
* **Zero Allocations via `nom`**: Byte streams from `libpcap` are parsed via pointer arithmetic and zero-copy byte slices without cloning packet buffers.
* **Concurrent Lock-Free Flow Tracking via `DashMap`**: Encrypted ESP/AH flows are aggregated across threads in a concurrent hash map. Metrics such as min/max/mean/standard deviation of packet sizes, inter-arrival time deltas, and anti-replay sequence increments are computed on-the-fly and emitted every 50 packets or 30 seconds.
* **In-Process PyO3 Memory Bridge**: The Rust crate compiles into a native `.so` library loaded directly into the FastAPI process. Parsed structs (`IKESession`, `ESPFlow`) are mapped directly to Python objects—**eliminating Unix socket IPC, JSON serialization, and marshaling overhead entirely**.

### 2. Dual-Layer Hybrid Intelligence

```
                        ┌────────────────────────────────────────┐
                        │      RAW HANDSHAKE & FLOW METADATA     │
                        └───────────────────┬────────────────────┘
                                            │
                     ┌──────────────────────┴──────────────────────┐
                     ▼                                             ▼
       ┌───────────────────────────┐                 ┌───────────────────────────┐
       │ DETERMINISTIC RULE ENGINE │                 │   3-TIER ONNX ML ENGINE   │
       │  22 RFC & NIST Standards  │                 │  Sub-5ms Local Inference  │
       │  (Crypto, Lifetimes, SA)  │                 │ (Anomaly, Traffic, Mode)  │
       └─────────────┬─────────────┘                 └─────────────┬─────────────┘
                     │ [Weight: 0.55]                              │ [Weights: 0.35 & 0.10]
                     └──────────────────────┬──────────────────────┘
                                            ▼
                           ┌──────────────────────────────────┐
                           │      FUSED RISK AGGREGATOR       │
                           │     SAFE | WARN | CRITICAL       │
                           └──────────────────────────────────┘
```

#### Layer 1: Deterministic Compliance & Vulnerability Engine (22 Rules)
Evaluates handshake configurations against strict RFC specifications (RFC 2409, RFC 7296, RFC 8247, RFC 9395) and NIST Special Publication 800-77 Rev 1 guidelines:

| Rule ID | Severity | Vulnerability Name | Protocol / Reference | Attack Surface / Remediation |
|:---:|:---:|:---|:---|:---|
| **R01** | `HIGH` | IKEv1 Protocol In Use | RFC 9395 | Obsolete protocol; vulnerable to offline dictionary attacks. Migrate to IKEv2. |
| **R02** | `CRITICAL` | Weak Symmetric Cipher (DES / 3DES) | NIST SP 800-131A Rev 2 | 56/112-bit key space breakable via brute force. Enforce AES-256-GCM. |
| **R03** | `HIGH` | Deprecated Integrity Algorithm (MD5) | RFC 6151 | Collision vulnerabilities. Upgrade to HMAC-SHA-256 or AEAD ciphers. |
| **R04** | `CRITICAL` | Insecure DH Group 1 or 2 (768/1024-bit MODP) | RFC 8247 §2.1 | Logjam attack; precomputable discrete logs. Mandate Group 14 (2048-bit) or ECP Group 19/21. |
| **R05** | `CRITICAL` | IKEv1 Aggressive Mode Active | RFC 2409 | Initiator identity and pre-shared key hash sent in plaintext in the first packet. |
| **R06** | `CRITICAL` | NULL Encryption Negotiated | RFC 2410 | Zero confidentiality; payload transmitted in cleartext. Mandate authenticated encryption. |
| **R07** | `MEDIUM` | SHA-1 Integrity Hash | NIST Transition 2030 | Collision vulnerabilities. Migrate to SHA-2 or SHA-3 family. |
| **R08** | `MEDIUM` | Inadequate DH Group 5 (1536-bit MODP) | RFC 8247 §2.1 | Sub-standard security margin for modern adversaries. Enforce DH Group 14+. |
| **R09** | `MEDIUM` | Missing Perfect Forward Secrecy (PFS) | NIST SP 800-77 §4.4 | Phase 2 re-uses Phase 1 master key; compromise of master key exposes all sessions. |
| **R10** | `HIGH` | Pre-Shared Key (PSK) Auth without PFS | Cryptographic Best Practice | Lack of forward secrecy compounds static pre-shared key vulnerabilities. |
| **R11** | `HIGH` | Weak Proposal Offered in Multi-Proposal Offer | Downgrade Attack Surface | Enables active man-in-the-middle attackers to force weak cipher selection. |
| **R12** | `HIGH` | Handshake Retransmit Flood (>5 pkts / 2s) | RFC 7296 §2.4 / DoS | Handshake exhaustion or state table flooding attack. Rate-limit retransmissions. |
| **R13** | `MEDIUM` | Excessive IKE SA Lifetime (>86,400s) | NIST SP 800-77 §4.4 | Increases key reuse risk and cryptanalytic attack window. Limit to 28,800s (8h). |
| **R14** | `MEDIUM` | Excessive Child SA Lifetime (>3,600s) | NIST SP 800-77 §4.4 | Increases data volume encrypted under a single key. Limit to 3,600s (1h). |
| **R15** | `HIGH` | ESP Anti-Replay Protection Disabled | RFC 4303 §3.3 | Zero sequence delta detected across consecutive packets. Allows replay attacks. |
| **R16** | `MEDIUM` | Transport Mode on Gateway-to-Gateway Link | RFC 4301 §4.1 | Exposes internal host IP addresses in packet headers. Use Tunnel Mode. |
| **R17** | `CRITICAL` | IKEv1 Aggressive Mode with PSK | RFC 2409 / Hashcat | Unencrypted identity + hash enables offline dictionary cracking of PSK. |
| **R18** | `INFO` | Vendor ID Fingerprint Leakage | Reconnaissance | Identifies software implementation and exact patch version to adversaries. |
| **R19** | `MEDIUM` | Identity Payload Leakage (FQDN / Email) | Metadata Exposure | Plaintext user/host identifiers reveal network topology and internal naming schemes. |
| **R20** | `INFO` | Unspecified / Unlimited IKE SA Lifetime | NIST SP 800-77 | Allows connections to persist indefinitely without periodic rekeying. |
| **R21** | `MEDIUM` | IPv6 IPsec Without RFC 4301 Selectors | RFC 4301 §4.4 | Selector mismatches allow IPv6 traffic bypass or unencrypted leaks. |
| **R22** | `LOW` | IKEv2 Fragmentation Not Negotiated | RFC 7383 | Large certificates cause IP-level fragmentation, triggering firewall drops. |

#### Layer 2: 3-Tier Machine Learning Inference (Local ONNX)
Runs entirely on CPU using the ONNX Runtime (<5ms latency), eliminating external API calls, cloud dependencies, or GPU requirements:
1. **Model A — IKE Behavioral Anomaly Detector (1D-CNN)**:
   * **Input**: 28-dimensional feature vector extracted from IKE negotiation headers (message lengths, exchange types, transform count, payload presence flags, and inter-arrival time deltas).
   * **Task**: Detects malformed handshakes, fuzzing, retransmission floods, and timing attacks.
   * **Classes**: `benign` (0), `suspicious` (1), `malicious` (2). Emits an anomaly score $[0.0, 1.0]$.
2. **Model B — Encrypted ESP Traffic Classifier (XGBoost)**:
   * **Input**: 16-dimensional statistical feature vector computed over encrypted ESP packet flows (packet size mean, variance, skewness, min/max, flow duration, and byte-rate).
   * **Task**: Identifies the encapsulated protocol/application **without payload decryption**.
   * **Classes**: `VoIP`, `VideoStream`, `WebBrowsing`, `Email`, `ICMP`, `WhatsApp`.
3. **Model C — Cipher Suite Inferrer (Logistic Regression)**:
   * **Input**: 10-dimensional feature vector analyzing packet padding constraints and block size boundaries.
   * **Task**: Acts as a cryptographic fallback when IKE handshakes are obscured or missed.
   * **Classes**: `AES-GCM`, `AES-CBC`, `ChaCha20-Poly1305`, `3DES-CBC`.

#### Layer 3: Mathematical Risk Calibration
The fused risk score is computed through a weighted aggregation formula:

$$\text{Risk Score} = (0.55 \times \text{Rule Score}) + (0.35 \times \text{IKE Anomaly}) + (0.10 \times \text{ESP Penalty})$$

$$\text{Verdict} = \begin{cases} 
\mathbf{SAFE} & \text{Risk Score} < 0.35 \\
\mathbf{WARN} & 0.35 \le \text{Risk Score} < 0.70 \\
\mathbf{CRITICAL} & \text{Risk Score} \ge 0.70 
\end{cases}$$

* **ESP Traffic Penalties**: `WebBrowsing`: 0.00, `Email`: 0.00, `WhatsApp`: 0.10, `VoIP`: 0.20, `VideoStream`: 0.20, `ICMP`: 0.80 (covert tunnel / tunneling indicator).
* **AI Confidence Metric**: Combined confidence score computed as $\frac{\text{Confidence}_{\text{Model A}} + \text{Confidence}_{\text{Model B}}}{2}$.
* **Dynamic SA Linking**: When new ESP flows are detected, parent IKE sessions are automatically updated in SQLite and rebroadcast via WebSockets.

---

## 🗺️ MITRE ATT&CK Matrix Mapping

Rule violations and behavioral anomalies are dynamically correlated to the **MITRE ATT&CK for Enterprise** framework:

```
┌─────────────────────────┬──────────────────────────┬───────────────────────────────────────┐
│ MITRE ATT&CK Tactic     │ Associated Rules         │ Security Implication                  │
├─────────────────────────┼──────────────────────────┼───────────────────────────────────────┤
│ Credential Access       │ R05, R10, R17            │ PSK hash sniffing in Aggressive Mode  │
│ Cryptographic Attack    │ R02, R03, R04, R06-R08   │ Broken ciphers, DES, MD5, DH-1/2, NULL│
│ Downgrade Attack        │ R01, R11                 │ Forcing IKEv1 fallback or weak ciphers│
│ Replay Attack           │ R12, R15                 │ Anti-replay disabled or packet repeat │
│ Reconnaissance          │ R18, R19                 │ Vendor ID / FQDN / Email disclosure   │
│ Denial of Service       │ R12                      │ Handshake retransmit exhaustion       │
│ Persistent Access       │ R13, R14, R20            │ Indefinite SA lifetimes without rekey │
│ Defense Evasion         │ R21, R22                 │ Fragmented or uninspected IPv6 bypass │
└─────────────────────────┴──────────────────────────┴───────────────────────────────────────┘
```

---

## 📊 Automated Forensic Reporting

Aviceda replaces manual SOC reporting by generating auditor-ready documents in milliseconds:
1. **Executive Summary Brief (`/report/{session_id}/pdf`)**: 1–2 page CISO overview with risk dials, key compliance findings, and prioritized remediation actions.
2. **Deep Technical Assessment (`/report/{session_id}/technical/pdf`)**: Complete forensic breakdown detailing packet byte layouts, individual rule hits, cryptographic proposals, and ONNX probability distributions.
3. **Global Batch Assessment (`/report/batch/pdf`)**: Network-wide posture report aggregating multi-session statistics and trend analysis.
4. **Interactive HTML Report (`/report/{session_id}/html`)**: Standalone self-contained HTML report with strict Jinja2 auto-escaping (`default_for_string=True`) to prevent XSS.

---

## 📁 Repository Structure

```text
vpn-analyzer/
├── Makefile                             # Unified build and process runner
├── README.md                            # Comprehensive documentation & demo video
├── AGENTS.md                            # Architecture conventions & system rules
├── plan_rust.md                         # Detailed 77-page engineering blueprint
│
├── public/                              # Root static assets & demo media
│   ├── demo.mp4                         # 1080p full demonstration video (174MB)
│   ├── demo_dashboard.png               # High-resolution dashboard poster
│   └── demo_poster.png                  # Frame preview thumbnail
│
├── vpn_parser/                          # Rust PyO3 native packet dissector crate
│   ├── Cargo.toml                       # Dependencies: nom, pcap, pyo3, dashmap
│   ├── pyproject.toml                   # Maturin build configuration
│   └── src/
│       ├── lib.rs                       # PyO3 module signature & exports
│       ├── capture.rs                   # libpcap live capture loop & PCAP reader
│       ├── models.rs                    # IKESession & ESPFlow #[pyclass] models
│       └── parser/
│           ├── ike.rs                   # 28-byte IKE header & exchange router
│           ├── ikev1.rs                 # IKEv1 TLV transforms & SA attributes
│           ├── ikev2.rs                 # IKEv2 payload linked-chain parser
│           ├── esp.rs                   # Stateful ESP packet tracking & DashMap
│           ├── ah.rs                    # Authentication Header sequence checker
│           └── transforms.rs            # Transform registry & cipher tables
│
├── backend/                             # FastAPI async intelligence server (:8000)
│   ├── main.py                          # API routes, capture queue, rate limiting
│   ├── aggregator.py                    # Hybrid risk scoring & verdict mapping
│   ├── ws.py                            # WebSocket connection & broadcast manager
│   ├── report.py                        # ReportLab PDF & Jinja2 HTML generator
│   ├── requirements.txt                 # Python dependencies
│   ├── rules/
│   │   ├── engine.py                    # Deterministic rule evaluator
│   │   ├── ruleset.py                   # 22 deterministic RFC/NIST rules
│   │   ├── threat_matrix.py             # MITRE ATT&CK tactic mapper
│   │   └── metadata_exposure.py         # ID payload & vendor fingerprint checks
│   ├── ml/
│   │   ├── infer.py                     # ONNX Runtime inference engine
│   │   ├── features_a.py                # 28-dim IKE feature extractor
│   │   ├── features_b.py                # 16-dim ESP feature extractor
│   │   ├── features_c.py                # 10-dim Cipher feature extractor
│   │   ├── model_a.onnx                 # 1D-CNN IKE anomaly model
│   │   ├── model_b.onnx                 # XGBoost ESP traffic classifier
│   │   └── model_c.onnx                 # Logistic regression cipher model
│   └── db/
│       ├── schema.sql                   # SQLite schema with WAL journal mode
│       └── sessions.py                  # aiosqlite asynchronous CRUD operations
│
├── dashboard/                           # Next.js 16 App Router UI (:3000)
│   ├── package.json                     # React 19, Tailwind CSS v4, Lucide
│   ├── app/
│   │   ├── page.tsx                     # Live real-time dashboard & stats
│   │   ├── upload/page.tsx              # PCAP drag-and-drop forensic upload
│   │   ├── threat-matrix/page.tsx       # MITRE ATT&CK visualization grid
│   │   ├── report/[id]/page.tsx         # Embedded react-pdf viewer
│   │   ├── error.tsx                    # React error boundary
│   │   └── global-error.tsx             # Root layout error boundary
│   ├── components/                      # Recharts gauges, session tables, feeds
│   └── public/                          # Public Next.js web assets & demo video
│
├── scripts/                             # Automation, traffic simulation & lab
│   ├── start.sh                         # One-shot demo starter script
│   ├── setup-netns.sh                   # Linux network namespaces setup (br-vpn)
│   ├── setup-ipsec.sh                   # strongSwan/swanctl policy provisioner
│   ├── attacker.py                      # Multi-vector IPsec attack injection tool
│   ├── attacker.sh                      # Attacker terminal wrapper
│   ├── gen-testdata-pcaps.py            # Stdlib-only raw PCAP generator
│   ├── clean_dataset.py                 # Dataset balancing & zero-variance cleaner
│   ├── dataset_analysis.py              # Statistical feature analysis auditor
│   └── test_pdf.py                      # ReportLab PDF generation validator
│
├── testdata/                            # Deterministic evaluation test PCAPs
│   ├── s1_gold_voip.pcap                # IKEv2 SAFE + VoIP ESP traffic
│   ├── s2_aggressive_des_md5.pcap       # IKEv1 CRITICAL (DES, MD5, Aggressive)
│   ├── s3_null_encryption.pcap          # IKEv2 CRITICAL (ENCR_NULL)
│   ├── s4_weak_dh_sha1.pcap             # IKEv2 HIGH (DH Group 2, SHA-1)
│   ├── s5_retransmit_flood.pcap         # IKEv2 HIGH (Retransmit flood >5 pkts)
│   ├── s6_ikev1_main_mode.pcap          # IKEv1 HIGH (Obsolete IKEv1 Main Mode)
│   └── s7_vendor_id_exposure.pcap       # IKEv1 INFO (Vendor ID disclosure)
│
└── dataset/                             # Kaggle ML training features & raw PCAPs
    ├── dataset_analysis_report.json     # Feature statistics & ML balance metrics
    ├── ike_anomaly/                     # IKE training & testing datasets
    ├── esp_traffic/                     # ESP statistical feature datasets
    └── cipher_inference/                # Cipher boundary feature datasets
```

---

## 🚀 Quick Start Guide

### System Prerequisites
* **Operating System**: Linux (Ubuntu 22.04+, Debian 12+, Arch Linux, or Fedora)
* **Packages**: `rust` (1.75+), `cargo`, `libpcap-dev`, `python3` (3.11+), `nodejs` (20+), `strongswan`, `tcpreplay`

```bash
# Ubuntu / Debian
sudo apt-get update && sudo apt-get install -y build-essential libpcap-dev strongswan tcpreplay python3-venv nodejs npm

# Arch Linux
sudo pacman -S --needed base-devel rust libpcap strongswan tcpreplay python nodejs npm
```

---

### Option A: One-Shot Launch (Recommended)

Run the automated one-shot script, which compiles the Rust extension in release mode and launches the backend and dashboard in parallel:

```bash
chmod +x scripts/start.sh
./scripts/start.sh
```

* **Dashboard**: [http://localhost:3000](http://localhost:3000)
* **Backend API**: [http://localhost:8000](http://localhost:8000)
* **Health Check**: `curl http://localhost:8000/health`

---

### Option B: Step-by-Step Manual Setup

#### 1. Prepare Python Environment & Maturin
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install "maturin>=1.4"
pip install -r backend/requirements.txt
```

#### 2. Compile the Zero-Copy Rust Extension
```bash
cd vpn_parser
source ../.venv/bin/activate
maturin develop --release
cd ..
```

#### 3. Start the FastAPI Intelligence Backend
```bash
cd backend
source ../.venv/bin/activate
# Note: Root/sudo privileges are required for raw packet sniffing (libpcap)
sudo ../.venv/bin/python -m uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

#### 4. Start the Next.js Dashboard
In a new terminal:
```bash
cd dashboard
npm install
npm run dev
```

---

## 🧪 Simulation Lab & Threat Injection

Aviceda includes an automated strongSwan network namespace lab to simulate real-world VPN topologies and cyberattacks.

```
       ┌────────────────────────┐                   ┌────────────────────────┐
       │   Namespace: left      │                   │   Namespace: right     │
       │   IP: 10.0.0.1         │                   │   IP: 10.0.0.2         │
       │   (Initiator / Node A) │                   │   (Responder / Node B) │
       └───────────┬────────────┘                   └───────────┬────────────┘
                   │                                            │
                   │           ┌────────────────────┐           │
                   └───────────┤   Bridge: br-vpn   ├───────────┘
                               │   (Packet Sniffer) │
                               └─────────┬──────────┘
                                         │
                             ┌───────────▼───────────┐
                             │  Attacker Injection   │
                             │  (scripts/attacker.py)│
                             └───────────────────────┘
```

### 1. Initialize Network Namespaces & strongSwan
```bash
# Create left, right namespaces and br-vpn bridge
sudo bash scripts/setup-netns.sh

# Provision an IPsec tunnel between left and right
sudo bash scripts/setup-ipsec.sh --mode tunnel --ike v2 --esp aes_gcm
```

### 2. Inject Cyber Threats & Downgrade Attacks
In another terminal, execute the attacker simulation script to inject attack payloads into `br-vpn`:
```bash
# Launch interactive threat injector
sudo python3 scripts/attacker.py
```
The script will send:
1. **Attack 1 (IKEv1 Aggressive Mode)**: Sends DES + MD5 proposal with plaintext identity `admin@corp.local` and Cisco-IOS vendor ID. (*Triggers R01, R02, R03, R04, R05, R17, R18, R19 -> Verdict: CRITICAL*).
2. **Attack 2 (IKEv2 NULL Encryption)**: Injects an SA_INIT request with `ENCR_NULL`. (*Triggers R06 -> Verdict: CRITICAL*).
3. **Attack 3 (Retransmit Flood)**: Injects 10 rapid duplicate SA_INIT packets in <1s. (*Triggers R12 + Model A Anomaly -> Verdict: HIGH/CRITICAL*).

---

## 📂 Pre-Baked Evaluation Test PCAPs

For rapid offline evaluation without setting up network interfaces, use the included PCAP fixtures under `testdata/`:

| Fixture File | Scenario Description | Expected Verdict | Triggered Rule / Model Hits |
|:---|:---|:---:|:---|
| `testdata/s1_gold_voip.pcap` | IKEv2 AES-256-GCM, DH-19, PRF-SHA256 + 20ms VoIP ESP flow | `SAFE` | Clean negotiation; 0 rule hits; Model B identifies `VoIP`. |
| `testdata/s2_aggressive_des_md5.pcap` | IKEv1 Aggressive Mode, DES, MD5, MODP-1024, identity leak | `CRITICAL` | `R01`, `R02`, `R03`, `R04`, `R05`, `R09`, `R10`, `R11`, `R17`, `R19`. |
| `testdata/s3_null_encryption.pcap` | IKEv2 SA_INIT requesting `ENCR_NULL` cipher | `CRITICAL` | `R06` (NULL encryption violation). |
| `testdata/s4_weak_dh_sha1.pcap` | IKEv2 with DH Group 2 (MODP-1024) and SHA-1 integrity | `HIGH` | `R04` (Weak DH), `R07` (SHA-1 integrity). |
| `testdata/s5_retransmit_flood.pcap` | DoS / Handshake retransmit flood (>5 packets in 2s) | `HIGH` | `R12` (Retransmit flood) + Model A Anomaly Score > 0.85. |
| `testdata/s6_ikev1_main_mode.pcap` | Legacy IKEv1 Main Mode handshake | `HIGH` | `R01` (IKEv1 in use; RFC 9395 violation). |
| `testdata/s7_vendor_id_exposure.pcap` | IKE handshake disclosing Vendor ID strings | `INFO` | `R18` (Vendor ID payload reconnaissance risk). |

> **Upload via Web UI**: Navigate to `http://localhost:3000/upload` and drag-and-drop any of the `.pcap` files above for instant analysis.

---

## 🔌 API & WebSocket Reference

### HTTP REST Endpoints
* `POST /upload` — Upload a `.pcap` file for synchronous multi-threaded parsing and ingestion (max 50MB).
* `POST /capture/start` — Start live packet capture on a specified NIC (e.g. `{"interface": "br-vpn"}`).
* `POST /capture/stop` — Stop the active live packet capture.
* `GET /sessions` — List all analyzed IKE sessions (supports `limit` and `offset` pagination).
* `GET /sessions/{id}` — Fetch detailed telemetry for a single session.
* `GET /flows` — List all stateful ESP/AH flows with ML classifications.
* `GET /threat-matrix` — Get aggregated MITRE ATT&CK tactic/technique distribution.
* `GET /metadata-exposure` — Retrieve identity, email, and vendor ID disclosures.
* `GET /report/{id}/pdf` — Download CISO Executive Summary PDF.
* `GET /report/{id}/technical/pdf` — Download Forensic Deep Technical PDF.
* `GET /report/batch/pdf` — Download Global Multi-Session Batch Assessment PDF.
* `GET /report/{id}/html` — Render interactive, standalone HTML audit report.
* `GET /health` — Service health check.

### Real-Time WebSocket
* **URL**: `ws://localhost:8000/ws/stream`
* **Protocol**: JSON event stream delivering real-time payloads:
  * `{"type": "session_update", "session": { ... }}`
  * `{"type": "flow_update", "flow": { ... }}`

---

## 🛡️ Security, Privacy & Air-Gapped Compliance

* **100% Offline by Design**: All ML inference is executed via local ONNX runtimes. No telemetry, analytics, or model weights are ever fetched over external networks.
* **Zero Payload Decryption**: Evaluates security posture purely through packet metadata, headers, and statistical dynamics. Retains full confidentiality of sensitive mission communications.
* **Strict Memory Safety**: The core packet sniffer and parser are implemented in Rust, eliminating buffer overflows, use-after-free bugs, and memory corruption vulnerabilities.
* **Sanitized Template Rendering**: All auto-generated HTML/PDF reports enforce auto-escaping to mitigate cross-site scripting (XSS) via unencrypted packet payload strings.

---

## 📜 License & Evaluation Disclaimer

This project is submitted for the **Smart India Hackathon (SIH) 2026** under Problem Statement **SIH26160**, in partnership with the **National Technical Research Organisation (NTRO)**.

Developed by **Cipheroot**
