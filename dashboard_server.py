import json
import os
import socket
import subprocess
import sys
import threading
from collections import deque
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TCP_HOST = "127.0.0.1"
TCP_PORT = 9006
WEB_PORT = 8080

SCRIPT_ROOT = os.path.dirname(os.path.abspath(__file__))
if os.path.isfile(os.path.join(SCRIPT_ROOT, "gateway_server.py")):
    COLDCHAIN_DIR = SCRIPT_ROOT
    PARENT_DIR = os.path.dirname(SCRIPT_ROOT)
else:
    COLDCHAIN_DIR = os.path.join(SCRIPT_ROOT, "coldchain-ai-soc")
    PARENT_DIR = SCRIPT_ROOT

ROGUE_SCRIPT = os.path.join(PARENT_DIR, "packets", "rogue_injector.py")

proc_lock = threading.Lock()
processes = {
    "gateway": None,
    "monitor": None,
    "sensor": None,
}

state_lock = threading.Lock()
dashboard_state = {
    "connected": False,
    "node_id": "COLD_UNIT_01",
    "current_temp_c": None,
    "target_temp_c": 4.0,
    "compressor": "ON",
    "blocked_count": 0,
    "status": "IDLE",
    "running": {
        "gateway": False,
        "monitor": False,
        "sensor": False,
    },
    "temp_history": deque(maxlen=25),
    "telemetry_logs": deque(maxlen=35),
    "events": deque(maxlen=25),
}


def push_ui_event(ev_type: str, text: str, ts: str | None = None):
    # Caller must hold state_lock
    now = ts or datetime.now().strftime("%H:%M:%S")
    dashboard_state["events"].appendleft({
        "type": ev_type,
        "time": now,
        "text": text,
    })


def sync_running_flags():
    with proc_lock:
        alive = {}
        for name, proc in processes.items():
            is_alive = proc is not None and proc.poll() is None
            if not is_alive:
                processes[name] = None
            alive[name] = is_alive
    with state_lock:
        for name, is_alive in alive.items():
            dashboard_state["running"][name] = is_alive


def terminate_process_tree(proc: subprocess.Popen):
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
    else:
        proc.terminate()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()


def pump_output(name: str, proc: subprocess.Popen):
    """Echo child output to this terminal AND copy telemetry lines to the dashboard."""
    try:
        for line in proc.stdout:
            line = line.rstrip("\r\n")
            print(line, flush=True)  # same output you see in the terminal
            if "[NORMAL]" in line:
                with state_lock:
                    dashboard_state["telemetry_logs"].appendleft(line)
    except Exception:
        pass


def start_managed_process(name: str, script_path: str, cwd: str) -> dict:
    with proc_lock:
        existing = processes.get(name)
        if existing is not None and existing.poll() is None:
            return {"ok": True, "message": f"{name} is already running."}

        if not os.path.isfile(script_path):
            return {"ok": False, "message": f"Script not found: {script_path}"}

        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"      # lines arrive immediately
        env["PYTHONIOENCODING"] = "utf-8"  # degree sign and box characters don't crash on Windows

        try:
            proc = subprocess.Popen(
                [sys.executable, "-u", script_path],
                cwd=cwd,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
        except Exception as exc:
            return {"ok": False, "message": f"Failed to start {name}: {exc}"}

        processes[name] = proc

    threading.Thread(target=pump_output, args=(name, proc), daemon=True).start()

    with state_lock:
        dashboard_state["running"][name] = True
        if name == "gateway":
            dashboard_state["status"] = "MONITORING"
        push_ui_event("CONTROL", f"Started {os.path.basename(script_path)} (PID {proc.pid})")
    return {"ok": True, "message": f"Started {name}."}


def stop_managed_process(name: str) -> dict:
    with proc_lock:
        proc = processes.get(name)
        processes[name] = None

    if proc is None or proc.poll() is not None:
        with state_lock:
            dashboard_state["running"][name] = False
        return {"ok": True, "message": f"{name} is not running (or was started outside the dashboard)."}

    try:
        terminate_process_tree(proc)
    except Exception as exc:
        with proc_lock:
            processes[name] = proc  # still alive, keep tracking it
        return {"ok": False, "message": f"Failed to stop {name}: {exc}"}

    with state_lock:
        dashboard_state["running"][name] = False
        if name == "sensor":
            dashboard_state["current_temp_c"] = None
        if name == "gateway":
            dashboard_state["status"] = "STOPPED"
        push_ui_event("CONTROL", f"Stopped {name} process tree")
    return {"ok": True, "message": f"Stopped {name}."}


def run_rogue_injector() -> dict:
    if not os.path.isfile(ROGUE_SCRIPT):
        return {"ok": False, "message": f"Rogue script not found: {ROGUE_SCRIPT}"}

    try:
        completed = subprocess.run(
            [sys.executable, ROGUE_SCRIPT],
            cwd=os.path.dirname(ROGUE_SCRIPT),
            capture_output=True,
            text=True,
            timeout=10,
        )
        out = (completed.stdout or completed.stderr or "Sent rogue packet.").strip()
        with state_lock:
            push_ui_event("ATTACK", f"Triggered rogue_injector.py -> {out}")
        return {"ok": True, "message": out}
    except Exception as exc:
        return {"ok": False, "message": f"Failed to run rogue_injector.py: {exc}"}


HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>Cold-Chain Agentic AI SOC Control &amp; Monitor</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }
  h1 { margin: 0 0 4px; font-size: 22px; }
  .sub { color: #94a3b8; font-size: 13px; margin-bottom: 16px; }
  .controls { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 20px; background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px; align-items: center; }
  button { border: none; border-radius: 7px; padding: 9px 14px; font-size: 13px; font-weight: 600; cursor: pointer; transition: opacity 0.15s; }
  button:hover { opacity: 0.9; }
  .btn-start { background: #059669; color: #ecfdf5; }
  .btn-stop { background: #475569; color: #f8fafc; }
  .btn-attack { background: #dc2626; color: #fef2f2; margin-left: auto; }
  .pill { font-size: 12px; padding: 4px 9px; border-radius: 999px; background: #0f172a; border: 1px solid #334155; color: #cbd5e1; }
  .pill.on { border-color: #10b981; color: #34d399; }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 20px; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 16px; }
  .label { font-size: 12px; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.05em; }
  .val { font-size: 28px; font-weight: 700; margin-top: 6px; }
  .safe { color: #34d399; }
  .warn { color: #fbbf24; }
  .panel { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 16px; margin-bottom: 16px; }
  .two-col { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
  .bars { display: flex; align-items: flex-end; gap: 6px; height: 105px; padding-top: 12px; }
  .bar-wrap { flex: 1; display: flex; flex-direction: column; align-items: center; }
  .bar { width: 100%; background: #38bdf8; border-radius: 4px 4px 0 0; min-height: 4px; transition: height 0.2s; }
  .bar-lbl { font-size: 10px; color: #94a3b8; margin-top: 4px; }
  .log { font-family: ui-monospace, monospace; font-size: 12px; line-height: 1.5; max-height: 270px; overflow-y: auto; }
  .entry { padding: 7px 9px; border-bottom: 1px solid #334155; word-break: break-word; }
  .badge { display: inline-block; padding: 2px 7px; border-radius: 4px; font-weight: 700; font-size: 11px; margin-right: 6px; }
  .b-crit { background: #7f1d1d; color: #fecaca; }
  .b-drop { background: #78350f; color: #fde68a; }
  .b-ctrl { background: #1e3a8a; color: #bfdbfe; }
  .b-atk { background: #831843; color: #fbcfe8; }
  @media (max-width: 900px) { .grid, .two-col { grid-template-columns: 1fr; } .btn-attack { margin-left: 0; } }
</style>
</head>
<body>
  <h1>Cold-Chain Agentic AI SOC Control &amp; Monitor</h1>
  <div class="sub">UDP Sensor Ingress (9005) &rarr; Gemini 3.5 Flash Lite Inspection &rarr; TCP Alert &amp; ACK Stream (9006)</div>

  <div class="controls">
    <button class="btn-start" onclick="control('start', 'gateway')">Start Gateway</button>
    <button class="btn-stop" onclick="control('stop', 'gateway')">Stop Gateway</button>
    <span class="pill" id="pill-gateway">Gateway: OFF</span>

    <button class="btn-start" onclick="control('start', 'monitor')">Start SOC Monitor</button>
    <button class="btn-stop" onclick="control('stop', 'monitor')">Stop SOC Monitor</button>
    <span class="pill" id="pill-monitor">Monitor: OFF</span>

    <button class="btn-start" onclick="control('start', 'sensor')">Start Sensor Node</button>
    <button class="btn-stop" onclick="control('stop', 'sensor')">Stop Sensor Node</button>
    <span class="pill" id="pill-sensor">Sensor: OFF</span>

    <button class="btn-attack" onclick="triggerAttack()">Inject Rogue Attack</button>
  </div>

  <div class="grid">
    <div class="card">
      <div class="label">Live Chiller Temp (UDP)</div>
      <div class="val safe" id="curTemp">-- &deg;C</div>
    </div>
    <div class="card">
      <div class="label">Protected Setpoint</div>
      <div class="val safe" id="targetTemp">4.0 &deg;C</div>
    </div>
    <div class="card">
      <div class="label">Attacks Blocked / Dropped</div>
      <div class="val warn" id="blockedCount">0</div>
    </div>
    <div class="card">
      <div class="label">System Posture</div>
      <div class="val safe" id="posture">IDLE</div>
    </div>
  </div>

  <div class="panel">
    <div class="label">Recent UDP Temperature Telemetry (&deg;C) &mdash; Safe Band: 1.0&deg;C &ndash; 8.0&deg;C</div>
    <div class="bars" id="bars"></div>
  </div>

  <div class="two-col">
    <div class="panel">
      <div class="label" style="margin-bottom:8px;">Live UDP Telemetry Logs</div>
      <div class="log" id="telemetryLog"></div>
    </div>
    <div class="panel">
      <div class="label" style="margin-bottom:8px;">Live AI SOC Decisions, Blocks &amp; Controls</div>
      <div class="log" id="log"></div>
    </div>
  </div>

<script>
const esc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

async function control(action, target) {
  try {
    const res = await fetch('/api/control', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action, target })
    });
    const out = await res.json();
    if (!res.ok || !out.ok) {
      alert(out.message || 'Control action failed');
    }
  } catch (err) {
    alert('Request error: ' + err);
  }
  refresh();
}

async function triggerAttack() {
  try {
    const res = await fetch('/api/attack', { method: 'POST' });
    const out = await res.json();
    if (!res.ok || !out.ok) {
      alert(out.message || 'Attack failed');
    }
  } catch (err) {
    alert('Request error: ' + err);
  }
  refresh();
}

function setPill(id, label, isOn) {
  const el = document.getElementById(id);
  el.textContent = label + ': ' + (isOn ? 'ON' : 'OFF');
  el.className = 'pill' + (isOn ? ' on' : '');
}

function badgeClass(type) {
  if (type === 'CRITICAL') return 'b-crit';
  if (type === 'DROPPED') return 'b-drop';
  if (type === 'ATTACK') return 'b-atk';
  return 'b-ctrl';
}

async function refresh() {
  try {
    const res = await fetch('/api/state');
    const data = await res.json();

    setPill('pill-gateway', 'Gateway', data.running.gateway);
    setPill('pill-monitor', 'Monitor', data.running.monitor);
    setPill('pill-sensor', 'Sensor', data.running.sensor);

    document.getElementById('curTemp').textContent =
      data.current_temp_c !== null && data.current_temp_c !== undefined
        ? data.current_temp_c.toFixed(2) + ' °C'
        : '-- °C';
    document.getElementById('targetTemp').textContent = data.target_temp_c.toFixed(1) + ' °C';
    document.getElementById('blockedCount').textContent = data.blocked_count;

    const postureEl = document.getElementById('posture');
    postureEl.textContent = data.status;
    postureEl.className = 'val ' + (data.blocked_count > 0 ? 'warn' : 'safe');

    const barsEl = document.getElementById('bars');
    barsEl.innerHTML = data.temp_history.map(p => {
      const h = Math.min(100, Math.max(10, (p.temp_c / 8.0) * 90));
      return `<div class="bar-wrap"><div class="bar" style="height:${h}px"></div><div class="bar-lbl">${p.temp_c.toFixed(1)}</div></div>`;
    }).join('');

    const tLogEl = document.getElementById('telemetryLog');
    tLogEl.innerHTML = (data.telemetry_logs || []).map(line =>
      `<div class="entry">${esc(line)}</div>`
    ).join('');

    const logEl = document.getElementById('log');
    logEl.innerHTML = (data.events || []).map(e =>
      `<div class="entry"><span class="badge ${badgeClass(e.type)}">${esc(e.type)}</span><strong>[${esc(e.time)}]</strong> ${esc(e.text)}</div>`
    ).join('');
  } catch (err) {}
}
setInterval(refresh, 800);
refresh();
</script>
</body>
</html>
"""


def tcp_listener():
    while True:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.connect((TCP_HOST, TCP_PORT))
                with state_lock:
                    dashboard_state["connected"] = True
                buf = ""
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    buf += chunk.decode("utf-8", errors="replace")
                    while "\n" in buf:
                        line, buf = buf.split("\n", 1)
                        if not line.strip():
                            continue
                        try:
                            msg = json.loads(line)
                        except ValueError:
                            continue  # ignore malformed lines instead of killing the thread
                        ev = msg.get("event")
                        ts_val = msg.get("timestamp")
                        with state_lock:
                            if ev == "TELEMETRY_UPDATE":
                                temp_val = msg.get("temp_c")
                                target_val = msg.get("target_temp_c", 4.0)
                                comp_val = msg.get("compressor", "ON")
                                sender_val = msg.get("sender")
                                pkt_val = msg.get("packet")
                                node_val = msg.get("node_id", "UNKNOWN_NODE")

                                dashboard_state["current_temp_c"] = temp_val
                                dashboard_state["target_temp_c"] = target_val
                                dashboard_state["blocked_count"] = msg.get("blocked_count", 0)
                                dashboard_state["temp_history"].append({
                                    "time": ts_val,
                                    "temp_c": temp_val if temp_val is not None else 0.0,
                                })

                                # When the dashboard started the gateway, pump_output() already
                                # copies the exact terminal lines. Only build a line from the
                                # JSON if the gateway was started outside the dashboard.
                                if not dashboard_state["running"]["gateway"]:
                                    if pkt_val is not None:
                                        sender_str = f" {tuple(sender_val)}" if sender_val else ""
                                        msg_type_str = pkt_val.get("type", "TELEMETRY")
                                        log_line = f"[{ts_val}] [NORMAL] {msg_type_str} from {node_val}{sender_str} -> {pkt_val}"
                                    else:
                                        temp_str = f"{temp_val:.2f}°C" if temp_val is not None else "--°C"
                                        log_line = f"[{ts_val}] [NORMAL] {node_val} | temp={temp_str} | target={target_val:.1f}°C | compressor={comp_val}"
                                    dashboard_state["telemetry_logs"].appendleft(log_line)

                            elif ev == "SECURITY_ALERT":
                                dashboard_state["blocked_count"] = msg.get("blocked_count", 0)
                                dashboard_state["target_temp_c"] = msg.get("target_temp_c", 4.0)
                                dashboard_state["status"] = "ACTIVE DEFENSE"
                                engine = msg.get("engine", "")
                                push_ui_event(
                                    "CRITICAL",
                                    f"[{engine}] {msg.get('reason')} | Action: {msg.get('action_taken')} (Setpoint held at {dashboard_state['target_temp_c']}°C)",
                                    ts_val,
                                )
                                ack = f"ACK:{ts_val}:{msg.get('node_id')}\n"
                                sock.sendall(ack.encode("utf-8"))

                            elif ev == "DROPPED_PACKET":
                                dashboard_state["blocked_count"] = msg.get("blocked_count", 0)
                                push_ui_event(
                                    "DROPPED",
                                    f"{msg.get('reason')} from {msg.get('sender')}",
                                    ts_val,
                                )
        except Exception:
            pass

        # Runs after a clean disconnect or an error: mark disconnected and retry
        with state_lock:
            dashboard_state["connected"] = False
        threading.Event().wait(2.0)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _send_json(self, code: int, obj: dict):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/state":
            sync_running_flags()
            with state_lock:
                payload = {
                    **dashboard_state,
                    "running": dict(dashboard_state["running"]),
                    "temp_history": list(dashboard_state["temp_history"]),
                    "telemetry_logs": list(dashboard_state["telemetry_logs"]),
                    "events": list(dashboard_state["events"]),
                }
            self._send_json(200, payload)
        else:
            body = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            data = {}

        if self.path == "/api/control":
            action = data.get("action")
            target = data.get("target")
            script_map = {
                "gateway": (os.path.join(COLDCHAIN_DIR, "gateway_server.py"), COLDCHAIN_DIR),
                "monitor": (os.path.join(COLDCHAIN_DIR, "soc_monitor.py"), COLDCHAIN_DIR),
                "sensor": (os.path.join(COLDCHAIN_DIR, "sensor_node.py"), COLDCHAIN_DIR),
            }
            if target not in script_map:
                self._send_json(400, {"ok": False, "message": "Unknown target"})
                return
            script_path, cwd = script_map[target]
            if action == "start":
                self._send_json(200, start_managed_process(target, script_path, cwd))
            elif action == "stop":
                self._send_json(200, stop_managed_process(target))
            else:
                self._send_json(400, {"ok": False, "message": "Unknown action"})
        elif self.path == "/api/attack":
            self._send_json(200, run_rogue_injector())
        else:
            self._send_json(404, {"ok": False, "message": "Not found"})


if __name__ == "__main__":
    threading.Thread(target=tcp_listener, daemon=True).start()
    print(f"[DASHBOARD] Open http://127.0.0.1:{WEB_PORT} in your browser...")
    ThreadingHTTPServer(("127.0.0.1", WEB_PORT), Handler).serve_forever()