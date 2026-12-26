#!/usr/bin/env python3
"""Checks our results against tshark, the command line version of Wireshark.

Usage: tests/compare_with_tshark.py build/nca samples/*.pcap*
"""

import json
import re
import subprocess
import sys
from pathlib import Path


def run(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def tshark(capture, display_filter, *fields):
    options = [part for field in fields for part in ("-e", field)]
    output = run("tshark", "-r", capture, "-o", "tcp.check_checksum:TRUE",
                 "-o", "ip.check_checksum:TRUE", "-o", "udp.check_checksum:TRUE",
                 "-Y", display_filter, "-T", "fields", *options)
    return [line.split("\t") for line in output.splitlines()]


def cipher_names():
    names = {}
    for line in run("tshark", "-G", "values").splitlines():
        parts = line.split("\t")
        if parts[:2] == ["V", "tls.handshake.ciphersuite"]:
            names[int(parts[2], 0)] = parts[3]
    return names


def check(label, ours, theirs):
    same = ours == theirs
    print(f"  {'ok  ' if same else 'DIFF'} {label}: {ours if same else f'{ours} != {theirs}'}")
    return same


def compare(nca, capture, names):
    print(capture)
    ours = json.loads(run(nca, "analyze", "--json", capture))
    tls = [flow for flow in ours["flows"] if flow["cipher_suite"]]
    hellos = tshark(capture, "tls.handshake.type == 2", "tls.handshake.ciphersuite")
    hosts = tshark(capture, "tls.handshake.type == 1", "tls.handshake.extensions_server_name")
    streams = {row[0] for row in tshark(capture, "tcp", "tcp.stream")}
    streams |= {"udp" + row[0] for row in tshark(capture, "udp", "udp.stream")}
    good = [tshark(capture, f"{protocol}.checksum.status == 1", "frame.number")
            for protocol in ("ip", "tcp", "udp")]
    rebuilt = tshark(capture, "ip.reassembled_in || ip.fragments", "ip.id")
    return all([
        check("packets", ours["packets"], len(tshark(capture, "frame", "frame.number"))),
        check("connections", len(ours["flows"]), len(streams)),
        check("cipher suites", [flow["cipher_suite"] for flow in tls],
              [names[int(row[0], 0)] for row in hellos]),
        check("host names", [flow["server_name"] for flow in tls], [row[0] for row in hosts]),
        check("valid checksums (IP + TCP/UDP)", ours["checksums"]["valid"],
              sum(map(len, good))),
        check("packets rebuilt from fragments", ours["reassembled"], len({r[0] for r in rebuilt})),
    ])


def main():
    nca, *captures = sys.argv[1:]
    names = cipher_names()
    results = [compare(nca, capture, names) for capture in captures]

    source = (Path(__file__).parent.parent / "src/cipher_suites.cpp").read_text()
    table = {int(i, 16): n for i, n in re.findall(r'\{(0x[0-9A-F]{4}), "(\w+)"\}', source)}
    wrong = {hex(i): (n, names.get(i)) for i, n in table.items() if names.get(i) != n}
    print(f"cipher table: {len(table)} names, differences: {wrong or 'none'}")
    sys.exit(0 if table and all(results) and not wrong else 1)


if __name__ == "__main__":
    main()
