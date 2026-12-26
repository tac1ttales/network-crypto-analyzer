# Network and Crypto Analyzer

Reads a packet capture and tells you, in plain English, which connections are unencrypted or
weakly encrypted, which packet to look at in Wireshark, why it matters and how to fix it.

It is made for people learning network security: Wireshark shows you thousands of packets, and
this points at the ones that matter. It is written in C++20 with its own packet parser. The only
library is OpenSSL, for hashing, certificates and the cipher benchmark.

```
$ nca analyze samples/cleartext.pcap

  [critical] CLEARTEXT-LOGIN  FTP login sent unencrypted: anyone on the path can read it
      Why it matters: The password crossed the network as ordinary text. Anyone who can
                      capture traffic along the way, for example on the same Wi-Fi, can read
                      it and log in as that person. ...
      How to fix it:  Use the encrypted version: ... SFTP or FTPS for FTP ...
      packet 21  10.77.0.2:52124 -> 10.77.0.1:21
```

(Shortened.) Passwords are located but never printed.

## Build and run

Needs CMake, a C++20 compiler and OpenSSL 3. On Ubuntu:

```
sudo apt install build-essential cmake libssl-dev
cmake -B build && cmake --build build
./build/nca analyze samples/legacy.pcap
./build/nca bench
```

`analyze` accepts `.pcap` and `.pcapng`. Add `--brief` to leave out the explanations, `--json` for
machine-readable output, or `--fail-on high` to exit with status 2 when something serious is found.

Only capture traffic on networks you own or have permission to monitor.

## What it checks

| Area | Checks |
| --- | --- |
| Unencrypted protocols | HTTP, FTP, Telnet, SMTP, POP3, IMAP, DNS, TFTP, SNMP v1/v2c, and exposed logins. TCP protocols are recognised mostly by content, so unusual ports are found too. |
| TLS version | SSL 3.0, TLS 1.0 and 1.1 |
| Cipher suites | NULL, anonymous, export, RC4, DES, 3DES, CBC, and no forward secrecy; weak suites that the client offers |
| Certificates (up to TLS 1.2) | Short RSA keys, MD5 or SHA-1 signatures, expiry at the time of capture, self-signed, wrong host |
| Integrity | IP, TCP and UDP checksums; SHA-256 of the capture file |
| Cost of encryption | Extra bytes on each TLS connection; `nca bench` measures speed and size for five cipher setups |

## How it works

```
capture file -> packets -> connections -> TLS or plain text -> findings -> report
 capture.cpp   packet.cpp    flow.cpp    tls.cpp, cleartext.cpp  analyzer.cpp  report.cpp
```

- **Untrusted input.** All parsing goes through one bounds-checked reader (`bytes.hpp`), so a
  malformed length field cannot cause an out-of-bounds read. Stream sizes are capped, and text
  from the capture is cleaned before it reaches the terminal.
- **TCP reassembly** handles late, repeated and overlapping segments, and sequence number
  wraparound. Packets with bad checksums are left out, as a real receiver would do.
- **Checksum offload** is told apart from corruption. When the network card is due to fill in the
  checksum, a capture on the sending machine sees only a partial value.

## Testing

- `ctest --test-dir build` runs the unit tests, and the samples end to end.
- `tests/compare_with_tshark.py build/nca samples/*` checks packets, connections, cipher suites,
  host names and checksums against Wireshark's own engine, and every name in the cipher table.
- `-DSANITIZE=ON` builds with AddressSanitizer and UBSan. `-DFUZZ=ON` (clang) builds a libFuzzer
  test that feeds the analyzer mutated captures.

The captures in `samples/` come from `lab/make_captures.sh`, which builds a private two-machine
network with Linux namespaces and runs good and bad servers on it. The accounts are made up.

## Limits

- TLS 1.3 encrypts the certificate, so it cannot be checked from a capture. It also hides which
  records belong to the handshake, so the overhead shown is a minimum. The same goes for CBC
  padding.
- Fragmented IP packets are counted but not put back together. QUIC (HTTP/3) is not decoded.
- Telnet is reported, but its login is not singled out.
- A clean report means none of these checks fired. It does not prove that a network is secure.

## Background

This is a rebuild of a college project whose original files were lost.
