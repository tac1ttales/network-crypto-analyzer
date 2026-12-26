#!/usr/bin/env python3
"""Checks live capture for real: logs in to a small FTP server on this computer
while "nca live" watches the loopback device. Needs admin rights.

Usage: tests/live_test.py <path to nca>
"""

import socket
import subprocess
import sys
import threading
import time

LOOPBACK = {"win32": r"\Device\NPF_Loopback", "darwin": "lo0"}.get(sys.platform, "lo")
BULK = 20_000_000


def serve(listener):
    for _ in range(2):
        connection, _ = listener.accept()
        with connection:
            connection.sendall(b"220 Lab file server\r\n")
            while line := connection.recv(1024):
                if line.startswith(b"RETR"):
                    connection.sendall(bytes(BULK))
                    break
                connection.sendall(b"331 Next\r\n")


def talk(port, lines):
    received = 0
    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        sock.recv(1024)
        for line in lines:
            sock.sendall(line + b"\r\n")
            received = len(sock.recv(1024))
        while lines[-1].startswith(b"RETR") and (data := sock.recv(1 << 16)):
            received += len(data)
    return received


def main():
    nca = sys.argv[1]
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    threading.Thread(target=serve, args=(listener,), daemon=True).start()

    live = subprocess.Popen([nca, "live", "--device", LOOPBACK, "--seconds", "6"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    time.sleep(2)
    assert talk(port, [b"USER alice", b"PASS not-a-real-password"]) > 0
    start = time.time()
    assert talk(port, [b"RETR big-file"]) >= BULK  # a burst, to see if it keeps up
    print(f"burst: {BULK / 1e6:.0f} MB in {time.time() - start:.2f} s\n")
    output, _ = live.communicate(timeout=30)

    lines = output.splitlines()
    print("\n".join(lines[:45] + ["..."] + lines[-8:]))
    assert live.returncode == 0
    assert output.count("FTP login sent unencrypted") == 1, "expected exactly one login warning"
    assert "not-a-real-password" not in output, "the password was printed"
    print("\nlive test passed")


if __name__ == "__main__":
    main()
