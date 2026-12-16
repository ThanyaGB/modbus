# Modbus/TCP Inspection & Policy Enforcement Lab

A reproducible, Docker-based testbed that compares four ways of protecting a
Modbus/TCP PLC from an attacker on an IT/DMZ network, and measures how well each
one blocks attacks and how much latency it costs.

The central idea: **success is judged by the PLC's own journal** (what actually
executed), not by firewall logs, so evasions that fool a filter are still caught.

## Topology

```
IT/DMZ 172.20.1.0/24                         OT 172.20.2.0/24
 scada   (.10)  FC1-4 polling      ┐
 engws   (.20)  authorised FC6/16  ├──► firewall (.254) ──► plc (.10)   simulated Modbus/TCP PLC
 attacker(.66)  writes / evasions  ┘
```

## Firewall configurations compared

| ID | Name | Description |
|----|------|-------------|
| C0 | `open` | Plain routing, no filtering (baseline) |
| C1 | `acl` | iptables port-level ACL |
| C2 | `dpi-packet` | Per-packet function-code filter (stateless; each `recv()` chunk treated as one ADU) |
| C3 | `dpi-stream` | Stream-reassembling DPI gateway (same policy engine as C2, only the stream handling differs) |

## What is tested

- **15 attack types**: 7 direct writes/diagnostics, 3 TCP-segmentation/pipelining
  evasions, 5 protocol anomalies.
- **6 legitimate request types**, to check for false positives.
- Each case repeated 30x per configuration.
- Latency, throughput and gateway CPU for k = 1, 2, 4, 8, 16, 32 concurrent masters.
- Packet captures on both firewall interfaces plus an independent TCP-reassembling pcap auditor.
- Statistics: Wilson 95 % CIs (proportions), Student-t 95 % CIs, Mann-Whitney U with Holm correction.

## Repository layout

```
lab/                    Core library
  modbus.py             Dependency-free Modbus/TCP implementation (byte-exact framing)
  plc.py                Simulated PLC with a ground-truth journal
  gateway.py            Firewall / DPI proxy (modes: packet, stream)
  gwctl.py              Control client for the gateway
  policy.py, policy.json  Policy engine and rules
  attacks.py            Attack and legitimate-traffic catalog
  experiments.py        Effectiveness and load experiments
  pcap_audit.py         TCP-reassembling pcap auditor
docker/                 Dockerfile, entrypoint, firewall (iptables) setup
docker-compose.yml      IT / OT networks and containers
orchestrate.py          Runs the whole campaign, collects results into ./results
analyze.py              Statistics, tables and figures from ./results
tests/                  Unit tests (no Docker needed)
requirements.txt
```

## Requirements

- Python 3.11+
- Docker with Docker Compose v2 (for the full campaign)
- Wireshark (optional, to inspect the captures)

## Quick start

```bash
git clone https://github.com/<your-username>/modbus-ics-lab.git
cd modbus-ics-lab

python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# Unit tests (no Docker needed)
python -m unittest discover -s tests -v

# Smoke test in Docker (about 3 minutes)
python orchestrate.py --quick

# Full campaign (about 20-30 minutes, 30 repetitions / 30 runs per point)
python orchestrate.py

# Tables, figures and summary.json -> results/analysis/
python analyze.py
```

No Docker? A loopback dry run validates the pipeline (C0, C2, C3 only, no iptables):

```bash
python orchestrate.py --local --quick
```

> Dry-run numbers are for pipeline validation only, not for drawing conclusions.

## Output (generated into `results/`, not tracked by git)

| Path | Content |
|------|---------|
| `results/<cfg>/effect_*.jsonl`, `load.csv`, `raw_latency.csv` | Raw attack outcomes, per-run latency / throughput / CPU |
| `results/plc_journal.jsonl` | PLC ground truth: every executed write or anomaly |
| `results/<cfg>/gateway.jsonl` | Firewall log: every verdict, reason, function code, address |
| `results/pcaps/*.pcap`, `results/pcap_audit.json` | Wireshark captures and wire-level counts |
| `results/analysis/` | Tables, figures and `summary.json` |

`<cfg>` is one of `open`, `acl`, `dpi-packet`, `dpi-stream`. Each config has two
captures: `<cfg>_it.pcap` (client side) and `<cfg>_ot.pcap` (what actually reaches the PLC).

## Design notes and limitations

- The per-packet filter (C2) is an **emulation** inside the same proxy (each `recv()`
  chunk = one ADU, first ADU only, no MBAP validation, chunks under 8 bytes pass).
  It models a stateless match and is not a commercial product.
- The PLC is a lenient simulator (accepts protocol-id != 0). PyModbus is not used
  because the evasion tests need byte-exact control over framing and segmentation.
- The gateway is single-threaded Python, so overhead numbers are an upper bound
  for a compiled appliance.
- Docker bridge networks have near-zero propagation delay: compare relative overhead, not absolute milliseconds.

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| `iptables: ... nft ...` errors in `fw.sh` | Add `RUN update-alternatives --set iptables /usr/sbin/iptables-legacy` to `docker/Dockerfile`, then `docker compose build --no-cache` |
| Clients cannot reach `172.20.2.10` in C0 | `docker compose exec firewall sysctl net.ipv4.ip_forward` must be `1`; `docker compose exec scada ip route` must show `172.20.2.0/24 via 172.20.1.254` |
| Subnet 172.20.x already in use | Change the subnets in `docker-compose.yml`, `docker/fw.sh`, `lab/policy.json`, the `lab/gateway.py` default and `orchestrate.py` |
| C2 / C3 time out for everything | `docker compose exec firewall python -m lab.gwctl STATS`; check that `iptables -t nat -S` has the REDIRECT rule |
| Empty pcaps | `docker compose exec firewall ls -l /results/pcaps`; on Windows allow file sharing for the project folder in Docker Desktop |
| pcap audit says "not a classic pcap" | tcpdump must write classic pcap (the default), do not pass `--pcapng` |
| Clean up | `docker compose down -v` |

## Associated paper
This repository is the experimental code behind the paper:

> **Enforcing Read-Only Policy on Industrial Modbus/TCP: Stream-Reassembling
> Inspection versus Port and Per-Packet Filtering**
> Department of Computer Science and Engineering, Ramaiah University of Applied Sciences, Bengaluru, India

The paper reports the results produced by this testbed. It is not included in this
repository; running `orchestrate.py` and `analyze.py` regenerates the underlying data.

## Disclaimer

This is an educational lab. Run the attack tooling only inside the provided
isolated Docker networks and never against systems you do not own or have
permission to test.
