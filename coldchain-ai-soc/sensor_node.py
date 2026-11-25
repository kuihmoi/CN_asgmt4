import json
import random
import socket
import time

SERVER_ADDR = ("127.0.0.1", 9005)
NODE_ID = "COLD_UNIT_01"
INTERVAL_SEC = 2.0


def run_sensor():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client_sock:
        seq = 0
        print(f"[SENSOR {NODE_ID}] Streaming UDP telemetry to {SERVER_ADDR}...")
        while True:
            seq += 1
            packet = {
                "seq": seq,
                "node_id": NODE_ID,
                "type": "TELEMETRY",
                "zone": "vaccine_chiller_a",
                "temp_c": round(random.uniform(2.1, 4.4), 2),
                "compressor": "ON",
            }
            encoded = json.dumps(packet).encode("utf-8")
            client_sock.sendto(encoded, SERVER_ADDR)
            time.sleep(INTERVAL_SEC)


if __name__ == "__main__":
    run_sensor()