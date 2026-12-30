#!/usr/bin/env python3
"""
SOC Control Room — Portable Backend Server
Zero external dependencies (Python 3.9+ standard library only).
Binds to 127.0.0.1 only by default so users keep full control of their data.

Supported data source modes:
  - demo  : Built-in simulated telemetry (default until user connects data)
  - wazuh : Live Wazuh Manager API (port 55000) + Wazuh Indexer / OpenSearch (port 9200)
  - file  : Live tail of Wazuh alerts.json, Suricata eve.json, JSONL, JSON, or CSV file
  - local : Live local host TCP sockets (netstat/ss) & basic system telemetry
"""
import base64
import csv
import io
import json
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
WEB_DIR = os.path.join(HERE, "web")
DATA_DIR = os.path.join(HERE, "data")
CONFIG_PATH = os.path.join(HERE, "config.json")
ACTIONS_PATH = os.path.join(DATA_DIR, "actions.json")

HOST = os.environ.get("SOC_HOST", "127.0.0.1")
PORT = int(os.environ.get("SOC_PORT", "8795"))

DEFAULT_CONFIG = {
    "mode": "demo",  # demo | wazuh | file | local
    "poll_seconds": 4,
    "wazuh": {
        "manager_url": "https://127.0.0.1:55000",
        "manager_user": "wazuh-wui",
        "manager_pass": "",
        "indexer_url": "https://127.0.0.1:9200",
        "indexer_user": "admin",
        "indexer_pass": "",
        "index_pattern": "wazuh-alerts-*",
        "verify_tls": False
    },
    "file": {
        "path": os.path.join(HERE, "sample_alerts.jsonl")
    },
    "local": {
        "host_label": socket.gethostname()
    }
}


def ensure_dirs():
    os.makedirs(DATA_DIR, exist_ok=True)


def load_json(path, fallback):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return fallback


def save_json(path, obj):
    ensure_dirs()
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)
    os.replace(tmp, path)


def merge_config(base, patch):
    out = json.loads(json.dumps(base))
    for k, v in (patch or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            for sk, sv in v.items():
                # Keep existing secret if UI sends blank placeholder
                if sk in ("manager_pass", "indexer_pass") and sv == "********":
                    continue
                out[k][sk] = sv
        else:
            out[k] = v
    return out


def masked_config(cfg):
    out = json.loads(json.dumps(cfg))
    for k in ("manager_pass", "indexer_pass"):
        if out.get("wazuh", {}).get(k):
            out["wazuh"][k] = "********"
    return out


def http_json(url, method="GET", headers=None, body=None, verify_tls=False, timeout=8):
    ctx = None
    if url.startswith("https://"):
        ctx = ssl.create_default_context()
        if not verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    if data is not None and "Content-Type" not in req.headers:
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        return json.loads(raw) if raw else {}


def basic_auth_header(user, password):
    tok = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    return {"Authorization": f"Basic {tok}"}


def normalize_alert(item, idx=0):
    """Normalize Wazuh JSON, Suricata eve.json, or generic JSON alert into dashboard schema."""
    rule = item.get("rule") if isinstance(item.get("rule"), dict) else {}
    agent = item.get("agent") if isinstance(item.get("agent"), dict) else {}
    data = item.get("data") if isinstance(item.get("data"), dict) else {}
    mitre_raw = rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {}
    mitre_ids = mitre_raw.get("id") or []

    # Timestamp parsing
    ts_val = item.get("timestamp") or item.get("@timestamp") or item.get("ts")
    if isinstance(ts_val, (int, float)):
        ts_ms = int(ts_val * 1000) if ts_val < 1e12 else int(ts_val)
    else:
        ts_ms = int(time.time() * 1000)

    # Suricata eve.json fallback
    if not rule and item.get("alert"):
        sa = item["alert"]
        rule = {
            "id": str(sa.get("signature_id", "EVE")),
            "level": max(1, min(15, 16 - int(sa.get("severity", 2)) * 3)),
            "description": sa.get("signature", "Suricata alert"),
            "groups": [sa.get("category", "suricata")]
        }

    level = rule.get("level", item.get("level", 5))
    try:
        level = max(1, min(15, int(level)))
    except Exception:
        level = 5

    rule_id = str(rule.get("id", item.get("ruleId", "0000")))
    desc = str(rule.get("description", item.get("desc", item.get("message", "Security event"))))
    ag_id = str(agent.get("id", item.get("agentId", "000")))
    ag_name = str(agent.get("name", item.get("agentName", item.get("host", "local-host"))))
    ag_ip = str(agent.get("ip", item.get("agentIp", item.get("dest_ip", "127.0.0.1"))))
    src_ip = str(data.get("srcip", item.get("src_ip", item.get("srcIp", "0.0.0.0"))))
    mitre_id = str(mitre_ids[0]) if mitre_ids else str(item.get("mitre", "T1059"))
    groups = ",".join(rule.get("groups", [])) if isinstance(rule.get("groups"), list) else str(item.get("groups", "siem"))

    # Stable deterministic ID
    ev_id = str(item.get("id") or item.get("_id") or f"LIVE-{rule_id}-{ag_id}-{idx}")

    return {
        "id": ev_id,
        "ts": ts_ms,
        "level": level,
        "ruleId": rule_id,
        "desc": desc,
        "agentId": ag_id,
        "agentName": ag_name,
        "agentIp": ag_ip,
        "srcIp": src_ip,
        "mitre": mitre_id,
        "groups": groups or "siem",
        "geo": "lon",
        "status": "open",
        "analyst": "Unassigned",
        "raw": item
    }


def read_local_netstat():
    """Cross-platform best-effort TCP socket table using OS tools (no root needed)."""
    rows = []
    sysname = platform.system().lower()
    try:
        if "linux" in sysname and shutil.which("ss"):
            out = subprocess.check_output(["ss", "-tunap"], text=True, stderr=subprocess.DEVNULL, timeout=4)
            for line in out.splitlines()[1:45]:
                parts = line.split()
                if len(parts) < 6:
                    continue
                state = parts[1]
                local = parts[4]
                remote = parts[5]
                proc_m = re.search(r'"([^"]+)"', line)
                proc = proc_m.group(1) if proc_m else "system"
                lp = local.rsplit(":", 1)[-1]
                rip, _, rp = remote.rpartition(":")
                rows.append({
                    "proc": proc,
                    "agent": socket.gethostname(),
                    "lport": int(lp) if lp.isdigit() else 0,
                    "rip": rip.strip("[]") or "0.0.0.0",
                    "rport": int(rp) if rp.isdigit() else 0,
                    "state": state.upper(),
                    "verdict": "safe" if rip in ("0.0.0.0", "*", "127.0.0.1", "[::]") else "info"
                })
        elif "windows" in sysname:
            out = subprocess.check_output(["netstat", "-ano"], text=True, stderr=subprocess.DEVNULL, timeout=5)
            for line in out.splitlines():
                line = line.strip()
                if not line.startswith("TCP"):
                    continue
                parts = line.split()
                if len(parts) < 5:
                    continue
                local, remote, state, pid = parts[1], parts[2], parts[3], parts[4]
                lp = local.rsplit(":", 1)[-1]
                rip, _, rp = remote.rpartition(":")
                rows.append({
                    "proc": f"PID {pid}",
                    "agent": socket.gethostname(),
                    "lport": int(lp) if lp.isdigit() else 0,
                    "rip": rip.strip("[]") or "0.0.0.0",
                    "rport": int(rp) if rp.isdigit() else 0,
                    "state": state.upper(),
                    "verdict": "safe" if rip in ("0.0.0.0", "127.0.0.1", "[::]") else "info"
                })
                if len(rows) >= 40:
                    break
        elif shutil.which("netstat"):
            out = subprocess.check_output(["netstat", "-an"], text=True, stderr=subprocess.DEVNULL, timeout=4)
            for line in out.splitlines():
                if "tcp" not in line.lower():
                    continue
                parts = line.split()
                if len(parts) >= 6:
                    rows.append({
                        "proc": "tcp",
                        "agent": socket.gethostname(),
                        "lport": 0,
                        "rip": parts[4],
                        "rport": 0,
                        "state": parts[5].upper(),
                        "verdict": "safe"
                    })
                if len(rows) >= 40:
                    break
    except Exception:
        pass
    return rows


class TelemetryEngine:
    def __init__(self):
        self.lock = threading.Lock()
        self.config = merge_config(DEFAULT_CONFIG, load_json(CONFIG_PATH, {}))
        self.actions = load_json(ACTIONS_PATH, {})  # alert_id -> {status, analyst}
        self.blocked_ips = set()
        self.isolated_agents = set()
        self.state = {
            "mode": self.config["mode"],
            "connected": False,
            "status_msg": "Starting...",
            "updated_at": int(time.time() * 1000),
            "alerts": [],
            "agents": [],
            "netstat": [],
            "eps": 0,
            "source_info": ""
        }
        self._stop = False
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def update_config(self, patch):
        with self.lock:
            self.config = merge_config(self.config, patch)
            save_json(CONFIG_PATH, self.config)
        # Immediate refresh
        self._poll_once()

    def record_action(self, payload):
        kind = payload.get("kind")
        with self.lock:
            if kind in ("ack", "resolve", "fp") and payload.get("id"):
                st = {"ack": "acknowledged", "resolve": "resolved", "fp": "false_positive"}[kind]
                self.actions[payload["id"]] = {"status": st, "analyst": payload.get("analyst", "SOC Analyst")}
                save_json(ACTIONS_PATH, self.actions)
            elif kind == "block" and payload.get("ip"):
                self.blocked_ips.add(payload["ip"])
            elif kind == "toggle_isolate" and payload.get("agent_id"):
                aid = payload["agent_id"]
                if aid in self.isolated_agents:
                    self.isolated_agents.remove(aid)
                else:
                    self.isolated_agents.add(aid)

    def _apply_actions(self, alerts, agents):
        for a in alerts:
            act = self.actions.get(a["id"])
            if act:
                a["status"] = act["status"]
                a["analyst"] = act["analyst"]
        for ag in agents:
            if ag["id"] in self.isolated_agents:
                ag["status"] = "isolated"

    def _poll_wazuh(self, cfg):
        wz = cfg["wazuh"]
        verify = bool(wz.get("verify_tls", False))
        alerts = []
        agents = []
        msgs = []

        # 1) Manager API: JWT auth -> /agents
        mgr_url = wz.get("manager_url", "").rstrip("/")
        if mgr_url and wz.get("manager_user"):
            try:
                tok_res = http_json(
                    f"{mgr_url}/security/user/authenticate",
                    method="POST",
                    headers=basic_auth_header(wz["manager_user"], wz.get("manager_pass", "")),
                    verify_tls=verify,
                )
                jwt = tok_res["data"]["token"]
                ag_res = http_json(
                    f"{mgr_url}/agents?limit=200",
                    headers={"Authorization": f"Bearer {jwt}"},
                    verify_tls=verify,
                )
                for item in ag_res.get("data", {}).get("affected_items", []):
                    os_info = item.get("os") if isinstance(item.get("os"), dict) else {}
                    agents.append({
                        "id": str(item.get("id", "000")),
                        "name": str(item.get("name", "agent")),
                        "ip": str(item.get("ip", "0.0.0.0")),
                        "os": str(os_info.get("name", "Linux")) + " " + str(os_info.get("version", "")).strip(),
                        "group": (item.get("group") or ["default"])[0] if isinstance(item.get("group"), list) else "default",
                        "status": "active" if item.get("status") == "active" else "disconnected",
                        "cpu": 0, "ram": 0,
                        "version": str(item.get("version", "Wazuh")),
                        "sca": 0
                    })
                msgs.append(f"{len(agents)} agents")
            except Exception as e:
                msgs.append(f"Manager API err: {e}")

        # 2) Indexer / OpenSearch: _search alerts
        idx_url = wz.get("indexer_url", "").rstrip("/")
        pattern = wz.get("index_pattern", "wazuh-alerts-*")
        if idx_url:
            try:
                query = {
                    "size": 150,
                    "sort": [{"timestamp": {"order": "desc"}}],
                    "query": {"match_all": {}}
                }
                res = http_json(
                    f"{idx_url}/{pattern}/_search",
                    method="POST",
                    headers=basic_auth_header(wz.get("indexer_user", ""), wz.get("indexer_pass", "")),
                    body=query,
                    verify_tls=verify,
                )
                hits = res.get("hits", {}).get("hits", [])
                for i, h in enumerate(hits):
                    src = h.get("_source", {})
                    src["_id"] = h.get("_id")
                    alerts.append(normalize_alert(src, i))
                msgs.append(f"{len(alerts)} alerts")
            except Exception as e:
                msgs.append(f"Indexer err: {e}")

        ok = bool(agents or alerts)
        self._apply_actions(alerts, agents)
        return {
            "mode": "wazuh",
            "connected": ok,
            "status_msg": " · ".join(msgs) if msgs else "Configure Wazuh URLs",
            "updated_at": int(time.time() * 1000),
            "alerts": alerts,
            "agents": agents,
            "netstat": [],
            "eps": round(len(alerts) / 5) if alerts else 0,
            "source_info": mgr_url or idx_url
        }

    def _poll_file(self, cfg):
        fpath = cfg.get("file", {}).get("path", "")
        if not fpath or not os.path.isfile(fpath):
            return {
                "mode": "file",
                "connected": False,
                "status_msg": f"File not found: {fpath}",
                "updated_at": int(time.time() * 1000),
                "alerts": [], "agents": [], "netstat": [], "eps": 0, "source_info": fpath
            }
        alerts = []
        agents_map = {}
        try:
            with open(fpath, "r", encoding="utf-8", errors="replace") as f:
                if fpath.lower().endswith(".csv"):
                    reader = csv.DictReader(f)
                    for i, row in enumerate(reader):
                        if i >= 200:
                            break
                        alerts.append(normalize_alert(row, i))
                else:
                    # Read last 200 lines for JSONL or full JSON array
                    raw = f.read().strip()
                    if raw.startswith("[") or raw.startswith("{"):
                        try:
                            obj = json.loads(raw)
                            items = obj if isinstance(obj, list) else (obj.get("alerts") or obj.get("hits") or [obj])
                            for i, it in enumerate(items[-200:]):
                                alerts.append(normalize_alert(it, i))
                        except json.JSONDecodeError:
                            for i, line in enumerate(raw.splitlines()[-200:]):
                                line = line.strip()
                                if not line:
                                    continue
                                alerts.append(normalize_alert(json.loads(line), i))
            alerts.reverse()
            for a in alerts:
                agents_map[a["agentId"]] = {
                    "id": a["agentId"], "name": a["agentName"], "ip": a["agentIp"],
                    "os": "From log file", "group": "Imported", "status": "active",
                    "cpu": 0, "ram": 0, "version": "Log", "sca": 0
                }
            agents = list(agents_map.values())
            self._apply_actions(alerts, agents)
            return {
                "mode": "file",
                "connected": True,
                "status_msg": f"Tailing {os.path.basename(fpath)} ({len(alerts)} events)",
                "updated_at": int(time.time() * 1000),
                "alerts": alerts,
                "agents": agents,
                "netstat": [],
                "eps": max(1, round(len(alerts) / 10)),
                "source_info": os.path.basename(fpath)
            }
        except Exception as e:
            return {
                "mode": "file",
                "connected": False,
                "status_msg": f"Parse error: {e}",
                "updated_at": int(time.time() * 1000),
                "alerts": [], "agents": [], "netstat": [], "eps": 0, "source_info": fpath
            }

    def _poll_local(self, cfg):
        ns = read_local_netstat()
        hname = cfg.get("local", {}).get("host_label") or socket.gethostname()
        agents = [{
            "id": "001",
            "name": hname,
            "ip": "127.0.0.1",
            "os": f"{platform.system()} {platform.release()}",
            "group": "Local-Host",
            "status": "active",
            "cpu": 0, "ram": 0,
            "version": f"Python {platform.python_version()}",
            "sca": 90
        }]
        alerts = []
        for i, row in enumerate(ns[:25]):
            if row["state"] == "LISTEN":
                continue
            alerts.append({
                "id": f"LOC-{i+1}",
                "ts": int(time.time() * 1000),
                "level": 3 if row["rip"] in ("127.0.0.1", "0.0.0.0") else 5,
                "ruleId": "LOCAL-NET",
                "desc": f"Active TCP socket: {row['proc']} -> {row['rip']}:{row['rport']} ({row['state']})",
                "agentId": "001", "agentName": hname, "agentIp": "127.0.0.1",
                "srcIp": row["rip"], "mitre": "T1046", "groups": "local,netstat",
                "geo": "lon", "status": "open", "analyst": "Unassigned", "raw": row
            })
        self._apply_actions(alerts, agents)
        return {
            "mode": "local",
            "connected": True,
            "status_msg": f"Local host {hname} · {len(ns)} live TCP sockets",
            "updated_at": int(time.time() * 1000),
            "alerts": alerts,
            "agents": agents,
            "netstat": ns,
            "eps": len(ns),
            "source_info": hname
        }

    def _poll_once(self):
        with self.lock:
            cfg = json.loads(json.dumps(self.config))
        mode = cfg.get("mode", "demo")
        if mode == "wazuh":
            new_state = self._poll_wazuh(cfg)
        elif mode == "file":
            new_state = self._poll_file(cfg)
        elif mode == "local":
            new_state = self._poll_local(cfg)
        else:
            new_state = {
                "mode": "demo",
                "connected": True,
                "status_msg": "Demo simulation active",
                "updated_at": int(time.time() * 1000),
                "alerts": [], "agents": [], "netstat": [], "eps": 0, "source_info": "Demo"
            }
        with self.lock:
            self.state = new_state
            self.state["blocked_ips"] = list(self.blocked_ips)

    def _loop(self):
        while not self._stop:
            self._poll_once()
            time.sleep(max(2, int(self.config.get("poll_seconds", 4))))


ENGINE = TelemetryEngine()


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=WEB_DIR, **kwargs)

    def log_message(self, format, *args):
        pass  # Keep terminal clean

    def _send_json(self, obj, status=200):
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _require_csrf(self):
        if self.headers.get("X-SOC-Dashboard") != "1":
            self._send_json({"error": "Missing X-SOC-Dashboard header"}, 403)
            return False
        return True

    def _read_body_json(self):
        n = int(self.headers.get("Content-Length", "0"))
        if n <= 0 or n > 5 * 1024 * 1024:
            return {}
        return json.loads(self.rfile.read(n).decode("utf-8"))

    def do_GET(self):
        if self.path.startswith("/api/state"):
            with ENGINE.lock:
                self._send_json(ENGINE.state)
            return
        if self.path.startswith("/api/config"):
            with ENGINE.lock:
                self._send_json(masked_config(ENGINE.config))
            return
        return super().do_GET()

    def do_POST(self):
        if not self._require_csrf():
            return
        if self.path == "/api/config":
            try:
                patch = self._read_body_json()
                ENGINE.update_config(patch)
                with ENGINE.lock:
                    self._send_json({"ok": True, "state": ENGINE.state, "config": masked_config(ENGINE.config)})
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
            return
        if self.path == "/api/action":
            try:
                ENGINE.record_action(self._read_body_json())
                self._send_json({"ok": True})
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, 400)
            return
        self._send_json({"error": "Not found"}, 404)


def main():
    ensure_dirs()
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    url = f"http://{HOST}:{PORT}"
    print("=" * 56)
    print("  SOC Control Room — Live Backend Server")
    print("=" * 56)
    print(f"  Dashboard URL : {url}")
    print(f"  Data Mode     : {ENGINE.config.get('mode', 'demo').upper()}")
    print("  Privacy       : Listening on localhost only (127.0.0.1)")
    print("  Stop Server   : Press Ctrl+C")
    print("=" * 56)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down SOC Control Room...")
        srv.server_close()


if __name__ == "__main__":
    main()
