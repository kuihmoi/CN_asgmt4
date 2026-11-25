import json
import socket

TCP_SERVER = ("127.0.0.1", 9006)


def start_soc_monitor():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        print(f"[SOC MONITOR] Connecting via TCP to {TCP_SERVER}...")
        sock.connect(TCP_SERVER)

        buffer = ""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                print("[SOC MONITOR] TCP connection closed by gateway.")
                break

            buffer += chunk.decode("utf-8", errors="replace")
            while "\n" in buffer:
                line, buffer = buffer.split("\n", 1)
                if not line.strip():
                    continue

                try:
                    alert = json.loads(line)
                except json.JSONDecodeError:
                    print(f"[SOC MONITOR] Raw TCP message: {line}")
                    continue

                event = alert.get("event")
                if event == "CONNECTED":
                    print(f"[SOC MONITOR] {alert.get('message')} ({alert.get('timestamp')})")
                elif event == "SECURITY_ALERT":
                    print(
                        f"\n[TCP ALERT @ {alert.get('timestamp')}] [{alert.get('verdict')}] "
                        f"Node={alert.get('node_id')} Sender={tuple(alert.get('sender', []))}"
                    )
                    print(f"  Reason : {alert.get('reason')}")
                    print(f"  Action : {alert.get('action_taken')}")
                    print(f"  Payload: {alert.get('packet')}")

                    # Send reliable ACK back over TCP
                    ack_msg = f"ACK:{alert.get('timestamp')}:{alert.get('node_id')}\n"
                    sock.sendall(ack_msg.encode("utf-8"))


if __name__ == "__main__":
    start_soc_monitor()