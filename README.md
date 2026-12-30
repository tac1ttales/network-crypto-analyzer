# Network and Crypto Analyzer

Watches your network traffic live, or reads a saved capture, and tells you in plain English
which connections are unencrypted or weakly encrypted, which packet to look at in Wireshark, why
it matters and how to fix it.

It is made for people learning network security: Wireshark shows you thousands of packets, and
this points at the ones that matter. It is written in C++20 with its own packet parser. It uses
OpenSSL for hashing, certificates and the cipher benchmark, and libpcap or Npcap to receive live
packets.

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

## Download

Get the file for your system from the [releases page](../../releases/latest) and unzip it.

**Windows:** for live capture, first install [Npcap](https://npcap.com), a free driver that
Wireshark also uses. If you have Wireshark, you probably have it. Then open a terminal in the
unzipped folder:

```
.\nca.exe live
```

Windows may warn that the program is from an unknown publisher, because it is not signed.

**Mac and Linux:** live capture needs admin rights.

```
sudo ./nca live
```

On a Mac, first run `xattr -d com.apple.quarantine nca`, because the program is not signed.
On Linux, install libpcap if it is missing: `sudo apt install libpcap0.8`.

No driver or admin rights are needed to try the samples: `nca analyze samples/legacy.pcap`.

## Use

- `nca live` shows packets as they pass and warns about problems as they happen. It only sees
  traffic to and from your own computer. Ctrl+C stops it. Add `--quiet` for warnings only.
- `nca devices` lists network devices, in case `live` picks the wrong one: `nca live --device 2`.
- `nca analyze <file>` reads a `.pcap` or `.pcapng` file. Add `--brief` to leave out the
  explanations, `--json` for machine-readable output, or `--fail-on high` to exit with status 2
  when something serious is found.
- `nca bench` measures what encryption costs on your computer.

Only capture traffic on networks you own or have permission to monitor.

## Build from source

Needs CMake, a C++20 compiler and OpenSSL 3. On Ubuntu:

```
sudo apt install build-essential cmake libssl-dev
cmake -B build && cmake --build build
```

On Windows, install [MSYS2](https://www.msys2.org), open its **UCRT64** terminal, go to the
project folder, and run:

```
pacman -S mingw-w64-ucrt-x86_64-{gcc,cmake,ninja,openssl}
cmake -G Ninja -B build -DSTATIC=ON && cmake --build build
```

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
file: capture.cpp ------+                                                 +-> analyzer.cpp, report.cpp
                        +-> packet.cpp -> flow.cpp -> checks.cpp ---------+
live: pcap_library.cpp -+   (headers,     (connections)  (tls, cleartext, +-> live_analyzer.cpp, live.cpp
                             reassembly)                  certificate)
```

- **Untrusted input.** Packet, capture and TLS parsing goes through one bounds-checked reader
  (`bytes.hpp`), so a wrong length field cannot cause an out-of-bounds read. Stream sizes are capped, and text
  from the capture is cleaned before it reaches the terminal.
- **Live analysis** judges connections before they are over. Logins are reported at once, but
  "not encrypted" waits two seconds, because mail connections start in plain text and then switch
  to TLS. Only the first 64 KB of each connection is kept, so memory stays bounded.
- **TCP reassembly** handles late, repeated and overlapping segments, and sequence number
  wraparound. Packets with bad checksums are left out, as a real receiver would do.
- **IP fragments** are put back together, so a login split across fragments is still found.
  Overlapping fragments, an old trick for fooling security tools, are thrown away.
- **Checksum offload** is told apart from corruption. When the network card is due to fill in the
  checksum, a capture on the sending machine sees only a partial value.

## Testing

- `ctest --test-dir build` runs the unit tests, and the samples end to end.
- `sudo python3 tests/live_test.py build/nca` logs in to a test server while `nca live` watches.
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
- IPv6 fragments are counted but not put back together. QUIC (HTTP/3) is not decoded.
- Live mode misses a login sent after the first 64 KB of a connection. In very fast bursts it can
  miss packets, and says how many.
- Live capture on Windows is not covered by the automated tests, which have no Npcap driver.
- A clean report means none of these checks fired. It does not prove that a network is secure.

## Background

This is a rebuild of a college project whose original files were lost.
