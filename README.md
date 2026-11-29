# Cold-Chain Agentic AI Security Gateway (CN_asgmt4)

An AI-assisted cold-chain refrigeration security gateway and monitoring dashboard built using **UDP** for telemetry/control packets and **TCP** for reliable security alerts and acknowledgments.

## Project Motivation & Security Context

Cold-chain storage facilities—such as chilled vaccine and food warehouses—depend on tight temperature bounds (roughly **1.0°C to 8.0°C**) to prevent spoilage. Inspired by real-world cyberattacks targeting European refrigeration and cold-storage systems, this project explores how unauthorized or spoofed control packets are sent, how a gateway detects unsafe temperature setpoints, and how malicious commands are blocked without interrupting legitimate sensor traffic.

### Threat & Defense Highlights

- **Unsafe Setpoint Protection:** Flags control commands (`COMMAND`) attempting to push target temperatures above safe bounds (for example, `18.5°C > 10.0°C`) and keeps the protected setpoint at `4.0°C`.
- **Authentication & Port-Spoofing Checks:** Detects commands with missing or unverified authentication tokens or mismatched sender ports compared to the known node state.
- **Node-Aware Stateful Blocking:** Tracks `blocked_nodes` `(ip, port, node_id)` and `flagged_node_ids` so rogue commands are dropped while normal `TELEMETRY` from the sensor continues.
- **Agentic AI + Heuristic Fallback:** Uses `gemini-3.5-flash-lite` when an API key is configured, and automatically falls back to `heuristic_soc_agent()` when no key is set or a quota/network limit is hit.

## System Workflow

![Cold-Chain Agentic AI SOC Workflow](assets/workflow.png)

## Protocol Architecture (UDP & TCP)

- **UDP (`127.0.0.1:9005`):** Carries `TELEMETRY` packets from `sensor_node.py` and `COMMAND` packets from `rogue_injector.py`.
- **TCP (`127.0.0.1:9006`):** Streams newline-delimited JSON events (`TELEMETRY_UPDATE`, `SECURITY_ALERT`, `DROPPED_PACKET`) to `soc_monitor.py` and `dashboard_server.py`, receiving `ACK` messages back over the connection.
- **Web Dashboard (`http://127.0.0.1:8080`):** Starts and stops `gateway_server.py`, `soc_monitor.py`, and `sensor_node.py`, triggers `rogue_injector.py`, and displays a recent temperature bar chart, live UDP telemetry logs, and AI SOC decision/block logs.

## Repository Structure

```text
coldchain-ai-soc/
├── gateway_server.py
├── dashboard_server.py
├── soc_monitor.py
├── sensor_node.py
└── key.txt.example
packets/
└── rogue_injector.py
.gitignore
README.md
```

## How to Run & Test

1. **Optional API Key Setup:** Copy `coldchain-ai-soc/key.txt.example` to `coldchain-ai-soc/key.txt` and put your Gemini API key on the first line (or set `GEMINI_API_KEY` in your environment). If omitted, the built-in heuristic agent runs automatically.
2. **Start the Dashboard:**
   ```powershell
   cd C:\Users\qmiza\CN_asgmt4\coldchain-ai-soc
   py -3 dashboard_server.py
   ```

```

## System Preview

![Cold-Chain Agentic AI SOC Dashboard](assets/dashboard-preview.png)
```
