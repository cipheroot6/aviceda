# VPN Analyser

AI-powered IPsec VPN protocol analyzer & security assessment framework.
**SIH Problem Statement:** SIH26160 | **Organization:** NTRO | **Theme:** Cybersecurity

> Full design document: [`plan.md`](plan.md)

## Overview

A local, air-gapped framework that captures or ingests IPsec traffic (live NIC
or `.pcap`), dissects IKEv1/IKEv2 handshakes at the byte level, runs a
deterministic rule engine + 1D CNN anomaly detector, and streams risk-scored
session data to a real-time Next.js dashboard. **No tunnel decryption** —
analysis is metadata-only.

## Components

| Dir | Stack | Role |
|-----|-------|------|
| `sniffer/` | Go (gopacket) | IKE capture + byte-level parser → JSON |
| `backend/` | Python (FastAPI) | Rule engine, CNN inference, risk aggregation, SQLite |
| `dashboard/` | Next.js 16 | Real-time WebSocket dashboard |

## Quick Start (dev)

```bash
# Backend (Terminal 1) — venv in backend/.venv
cd backend && .venv/bin/uvicorn main:app --reload --port 8000

# Sniffer (Terminal 2) — pcap mode
cd sniffer && go run main.go --pcap ../testdata/normal_ikev2.pcap

# Dashboard (Terminal 3)
cd dashboard && npm run dev
```

One-command demo startup will be added as `scripts/start.sh` in Phase 6.

## System Packages (Air-gapped, Arch Linux)

```bash
sudo pacman -S go libpcap strongswan tcpreplay python nodejs npm
```

## Roadmap

See [`plan.md`](plan.md) §7 — phases 0–6 (env → parser → rules → ML → backend →
dashboard → demo). This repo is currently scaffolded for **Phase 0/1**.
