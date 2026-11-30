#!/usr/bin/env python3

import json
import socket
import subprocess
import threading
from pathlib import Path

PROCESS_COUNT = 100
TCP_COUNT = 100
MANIFEST_PATH = Path("/tmp/rtd-stress-manifest.json")

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", 0))
server.listen(128)
server.settimeout(5)

destination_port = server.getsockname()[1]

accepted = []
server_errors = []
processes = []


def accept_connections():
    for _ in range(TCP_COUNT):
        try:
            connection, peer = server.accept()
        except OSError as error:
            server_errors.append(str(error))
            return

        with connection:
            accepted.append(peer)


accept_thread = threading.Thread(
    target=accept_connections,
    name="tcp-accept-thread"
)
accept_thread.start()

try:
    print(f"Starting {PROCESS_COUNT} process executions...")

    for _ in range(PROCESS_COUNT):
        process = subprocess.Popen(
            ["/usr/bin/sleep", "0.05"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        processes.append(process)

    print(f"Generating {TCP_COUNT} TCP connections...")

    for _ in range(TCP_COUNT):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
            client.settimeout(5)
            client.connect(("127.0.0.1", destination_port))

    for process in processes:
        process.wait(timeout=5)

    accept_thread.join(timeout=10)

    if accept_thread.is_alive():
        raise RuntimeError("TCP accept thread did not finish")

    if server_errors or len(accepted) != TCP_COUNT:
        raise RuntimeError(
            f"TCP server accepted {len(accepted)}/{TCP_COUNT} connections: "
            f"{server_errors}"
        )

    manifest = {
        "expected_exec_events": PROCESS_COUNT,
        "process_pids": [process.pid for process in processes],
        "expected_tcp_events": TCP_COUNT,
        "destination_ipv4": "127.0.0.1",
        "destination_port": destination_port,
    }

    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2))

    print("\n[SUCCESS] Stress workload completed.")
    print(f"Process executions: {PROCESS_COUNT}")
    print(f"TCP connections: {len(accepted)}")
    print(f"Destination port: {destination_port}")
    print(f"Manifest: {MANIFEST_PATH}")

finally:
    server.close()

    for process in processes:
        if process.poll() is None:
            process.terminate()

    for process in processes:
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()

    if accept_thread.is_alive():
        accept_thread.join(timeout=6)
