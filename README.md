# SOC Control Room

A portable, zero-dependency SOC dashboard inspired by the **Network Control Room** electric wallboard aesthetic, built so anyone can run it locally and connect **their own data**—whether from **Wazuh**, a live log file (`alerts.json` / `eve.json` / CSV), or their local host.

No `pip install` or database is required. Python 3.9+ standard library only.

## Quick Start

- **Windows:** Double-click `start_windows.cmd`
- **Linux / macOS:** Run `chmod +x start_linux_mac.sh && ./start_linux_mac.sh`
- **Manual:** Run `python3 soc_server.py` and open `http://127.0.0.1:8795`

By default, the server listens only on `127.0.0.1` (localhost) so your credentials and logs stay on your machine.

## Connecting Your Own Data

Click **Connect Data** in the bottom dock of the dashboard (or copy `config.example.json` to `config.json`) and choose one of four modes:

1. **Demo Simulation (`demo`)** — Safe built-in SIEM stream for demos, training, or TV wallboards.
2. **Wazuh Live (`wazuh`)** — Pulls real agents from the Wazuh Manager API (`:55000`) and real alerts from the Wazuh Indexer / OpenSearch (`:9200`, index `wazuh-alerts-*`). Includes an optional TLS verification toggle for self-signed lab certificates.
3. **Live File Tail (`file`)** — Reads and continuously refreshes any Wazuh `alerts.json`, Suricata `eve.json`, JSONL, JSON array, or CSV file on disk. Try pointing it at `./sample_alerts.jsonl` first.
4. **Local Host (`local`)** — Reads live TCP sockets (`ss` / `netstat`) from the machine running `soc_server.py` with no external SIEM needed.

## File Structure

- `soc_server.py` — Pure Python backend server & data connectors
- `web/index.html` — Full multi-view SOC Control Room UI
- `config.example.json` — Example configuration template
- `sample_alerts.jsonl` — Sample Wazuh-style JSONL log file
- `start_windows.cmd` / `start_linux_mac.sh` — One-click launchers
- `data/actions.json` — Persisted analyst triage actions (created automatically)

## Sharing Safely

Before sharing your copy with others, delete `config.json` and `data/` so you do not accidentally include your Wazuh credentials or private alert history.

## Deploying to Vercel (Static Web Demo)

This repository includes `vercel.json` pre-configured to serve `web/`:

1. Push the folder to your GitHub repo (`soc-control-room`).
2. Import the repo into **Vercel** and click **Deploy** (no build command or framework preset needed).
3. On Vercel, visitors get the full interactive dashboard with **Demo Simulation**, **Attack Scenarios**, and private in-browser **Import JSON/CSV**. For live Wazuh API, log file tailing, or local host sockets, users simply download the repo and run `soc_server.py` locally.
