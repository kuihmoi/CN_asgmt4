import json
import os
import socket
import threading
from collections import deque
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

try:
    from google import genai
    from google.genai import types
    HAS_GENAI = True
except ImportError:
    HAS_GENAI = False

MODEL_NAME = "gemini-3.5-flash-lite"

UDP_HOST = "127.0.0.1"
UDP_PORT = 9005

TCP_HOST = "127.0.0.1"
TCP_PORT = 9006

BUFFER_SIZE = 4096

node_states = {}
blocked_senders = set()
blocked_nodes = set()      # Stores (ip, port, node_id) tuples that were blocked
flagged_node_ids = set()   # Stores node_ids hit by unauthenticated/spoofed commands
target_setpoints = {"COLD_UNIT_01": 4.0}
blocked_count = 0
tcp_clients = []
tcp_lock = threading.Lock()
recent_packets = deque(maxlen=15)


class SocDecision(BaseModel):
    verdict: Literal["NORMAL", "SUSPICIOUS", "CRITICAL"] = Field(
        description="Threat severity for this cold-chain UDP packet."
    )
    reason: str = Field(
        description="Concise explanation of why the packet is normal, suspicious, or critical."
    )
    action: Literal["ALLOW", "ALERT", "BLOCK_SENDER"] = Field(
        description="Autonomous SOC action to take."
    )
    forensic_note: str = Field(
        description="Brief incident summary for TCP SOC operators."
    )


def heuristic_soc_agent(packet: dict, sender_addr: tuple) -> dict:
    """Fallback agent logic when GEMINI_API_KEY is not set or API fails."""
    msg_type = packet.get("type", "UNKNOWN")
    node_id = packet.get("node_id", "UNKNOWN_NODE")
    temp = packet.get("temp_c")
    auth_token = packet.get("auth_token", "")

    known_state = node_states.get(node_id)
    known_sender = known_state["sender"] if known_state else None
    port_mismatch = (
        known_sender is not None
        and msg_type == "COMMAND"
        and known_sender != sender_addr
    )

    if msg_type == "COMMAND" and temp is not None and temp > 10.0:
        return {
            "verdict": "CRITICAL",
            "reason": f"Unauthorized/unsafe cold-chain setpoint ({temp}C > 10.0C) from {sender_addr}",
            "action": "BLOCK_SENDER",
            "forensic_note": (
                f"Potential cold-chain manipulation targeting {node_id}; "
                f"port_mismatch={port_mismatch}, auth_token={auth_token!r}."
            ),
        }

    if msg_type == "COMMAND" and auth_token in ("", "missing_or_unverified"):
        return {
            "verdict": "SUSPICIOUS",
            "reason": f"Unverified auth token on control command from {sender_addr}",
            "action": "ALERT",
            "forensic_note": f"Control command sent to {node_id} without valid authentication.",
        }

    if port_mismatch:
        return {
            "verdict": "SUSPICIOUS",
            "reason": f"Command source {sender_addr} differs from active node sender {known_sender}",
            "action": "ALERT",
            "forensic_note": f"Possible source spoofing targeting {node_id}.",
        }

    return {
        "verdict": "NORMAL",
        "reason": "Telemetry/command within expected cold-chain bounds",
        "action": "ALLOW",
        "forensic_note": "Nominal packet.",
    }


def load_api_key() -> str | None:
    env_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if env_key:
        return env_key

    base_dir = os.path.dirname(os.path.abspath(__file__))
    candidates = [
        os.path.join(base_dir, "key.txt"),
        os.path.join(os.path.dirname(base_dir), "key.txt"),
    ]
    for path in candidates:
        if os.path.isfile(path):
            with open(path, "r", encoding="utf-8") as f:
                key = f.read().strip()
                if key:
                    os.environ["GEMINI_API_KEY"] = key
                    return key
    return None

def analyze_packet_with_ai(packet: dict, sender_addr: tuple) -> dict:
    api_key = load_api_key()
    if not HAS_GENAI or not api_key:
        res = heuristic_soc_agent(packet, sender_addr)
        res["engine"] = "HEURISTIC_FALLBACK (no API key or SDK)"
        return res

    context_payload = {
        "current_sender": {"ip": sender_addr[0], "port": sender_addr[1]},
        "current_packet": packet,
        "known_node_state": node_states.get(packet.get("node_id", "")),
        "blocked_nodes": [list(item) for item in blocked_nodes],
        "flagged_node_ids": list(flagged_node_ids),
        "protected_target_setpoints": target_setpoints,
        "recent_packet_history": list(recent_packets)[-8:],
    }

    prompt = (
        "You are an autonomous SOC AI agent protecting an industrial cold-chain "
        "refrigeration gateway (safe chilled storage is roughly 1.0C to 8.0C; "
        "commands setting temp_c > 10.0C or lacking valid auth or spoofing a node's "
        "sender port are dangerous). Analyze the JSON context below and decide "
        "the verdict and action.\n\n"
        f"{json.dumps(context_payload, indent=2)}"
    )

    try:
        client = genai.Client(api_key=api_key)
        response = client.models.generate_content(
            model=MODEL_NAME,
            contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
                response_schema=SocDecision,
                temperature=0.1,
            ),
        )
        decision = SocDecision.model_validate_json(response.text).model_dump()
        decision["engine"] = f"GEMINI ({MODEL_NAME})"
        return decision
    except Exception as exc:
        fallback = heuristic_soc_agent(packet, sender_addr)
        fallback["engine"] = f"HEURISTIC_FALLBACK ({type(exc).__name__}: {exc})"
        return fallback


def broadcast_tcp_alert(alert_obj: dict):
    """Sends a newline-delimited JSON alert reliably over all active TCP SOC connections."""
    encoded_line = (json.dumps(alert_obj) + "\n").encode("utf-8")
    with tcp_lock:
        disconnected = []
        for conn in tcp_clients:
            try:
                conn.sendall(encoded_line)
            except OSError:
                disconnected.append(conn)
        for conn in disconnected:
            tcp_clients.remove(conn)
            try:
                conn.close()
            except OSError:
                pass


def handle_tcp_client(conn: socket.socket, addr: tuple):
    print(f"[TCP SOC] Connected from {addr}")
    with tcp_lock:
        tcp_clients.append(conn)

    try:
        welcome = {
            "event": "CONNECTED",
            "timestamp": datetime.now().strftime("%H:%M:%S"),
            "message": "Connected to Cold-Chain SOC TCP Alert Stream",
        }
        conn.sendall((json.dumps(welcome) + "\n").encode("utf-8"))

        while True:
            data = conn.recv(1024)
            if not data:
                break
            msg = data.decode("utf-8", errors="replace").strip()
            if msg:
                print(f"[TCP SOC] Received from {addr}: {msg}")
    except OSError:
        pass
    finally:
        with tcp_lock:
            if conn in tcp_clients:
                tcp_clients.remove(conn)
        conn.close()
        print(f"[TCP SOC] Disconnected {addr}")


def tcp_server_loop():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp_sock:
        tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp_sock.bind((TCP_HOST, TCP_PORT))
        tcp_sock.listen()
        print(f"[TCP SOC] Listening for SOC monitors on TCP {TCP_HOST}:{TCP_PORT}...")

        while True:
            conn, addr = tcp_sock.accept()
            t = threading.Thread(target=handle_tcp_client, args=(conn, addr), daemon=True)
            t.start()


def udp_server_loop():
    global blocked_count

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_sock:
        udp_sock.bind((UDP_HOST, UDP_PORT))
        print(f"[UDP GATEWAY] Listening on UDP {UDP_HOST}:{UDP_PORT}...")

        while True:
            raw_data, sender_addr = udp_sock.recvfrom(BUFFER_SIZE)
            timestamp = datetime.now().strftime("%H:%M:%S")

            try:
                payload = json.loads(raw_data.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                print(f"[{timestamp}] [MALFORMED] From {sender_addr}: {exc}")
                continue

            node_id = payload.get("node_id", "UNKNOWN_NODE")
            msg_type = payload.get("type", "TELEMETRY")
            block_key = (sender_addr[0], sender_addr[1], node_id)

            # Drop packets from an already-blocked (IP, port, node_id) session
            if block_key in blocked_nodes:
                blocked_count += 1
                print(f"[{timestamp}] [DROPPED] Blocked session {block_key}")
                broadcast_tcp_alert({
                    "event": "DROPPED_PACKET",
                    "timestamp": timestamp,
                    "node_id": node_id,
                    "sender": list(sender_addr),
                    "reason": "Blocked session packet dropped at gateway",
                    "blocked_count": blocked_count,
                    "target_temp_c": target_setpoints.get(node_id, 4.0),
                })
                continue

            # Drop COMMAND packets from a flagged node_id from an untrusted sender port
            known_sender = node_states.get(node_id, {}).get("sender")
            if (
                msg_type == "COMMAND"
                and node_id in flagged_node_ids
                and sender_addr != known_sender
            ):
                blocked_count += 1
                print(
                    f"[{timestamp}] [DROPPED] Untrusted COMMAND for flagged node "
                    f"'{node_id}' from {sender_addr}"
                )
                broadcast_tcp_alert({
                    "event": "DROPPED_PACKET",
                    "timestamp": timestamp,
                    "node_id": node_id,
                    "sender": list(sender_addr),
                    "reason": f"Untrusted COMMAND dropped for flagged node {node_id}",
                    "blocked_count": blocked_count,
                    "target_temp_c": target_setpoints.get(node_id, 4.0),
                })
                continue

            decision = analyze_packet_with_ai(payload, sender_addr)
            verdict = decision["verdict"]

            recent_packets.append({
                "time": timestamp,
                "sender": list(sender_addr),
                "node_id": node_id,
                "verdict": verdict,
                "packet": payload,
            })

            if verdict == "NORMAL" and msg_type == "TELEMETRY":
                node_states[node_id] = {
                    "last_seen": timestamp,
                    "sender": sender_addr,
                    "payload": payload,
                }
                broadcast_tcp_alert({
                    "event": "TELEMETRY_UPDATE",
                    "timestamp": timestamp,
                    "node_id": node_id,
                    "temp_c": payload.get("temp_c"),
                    "target_temp_c": target_setpoints.get(node_id, 4.0),
                    "compressor": payload.get("compressor", "ON"),
                    "blocked_count": blocked_count,
                })

            print(
                f"[{timestamp}] [{verdict}] {msg_type} from {node_id} {sender_addr} -> {payload}"
            )

            if verdict != "NORMAL":
                if decision["action"] == "BLOCK_SENDER":
                    blocked_nodes.add(block_key)
                    blocked_count += 1
                    if msg_type == "COMMAND":
                        flagged_node_ids.add(node_id)

                alert_payload = {
                    "event": "SECURITY_ALERT",
                    "timestamp": timestamp,
                    "verdict": verdict,
                    "node_id": node_id,
                    "sender": list(sender_addr),
                    "reason": decision["reason"],
                    "action_taken": decision["action"],
                    "forensic_note": decision.get("forensic_note", ""),
                    "engine": decision.get("engine", "UNKNOWN"),
                    "blocked_count": blocked_count,
                    "target_temp_c": target_setpoints.get(node_id, 4.0),
                    "packet": payload,
                }
                print(
                    f"   └── [{decision.get('engine', 'UNKNOWN')}] {decision['reason']} | "
                    f"Action: {decision['action']} (Sent via TCP)"
                )
                broadcast_tcp_alert(alert_payload)


if __name__ == "__main__":
    threading.Thread(target=tcp_server_loop, daemon=True).start()
    udp_server_loop()