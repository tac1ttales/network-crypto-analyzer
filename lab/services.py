"""Small stand-in servers and clients for the lab. Every account here is made up.

  services.py serve <address> <cert> <key>     run the plain text and SMTP servers
  services.py cleartext <address>              log in to each one without encryption
  services.py fragments <address>              get a DNS answer too big for one packet
  services.py starttls <address>               start in plain SMTP, then upgrade to TLS
"""

import base64
import socket
import socketserver
import ssl
import struct
import sys
import threading

HTTP, FTP, TELNET, DNS, SMTP = 8080, 21, 23, 53, 25


class Handler(socketserver.StreamRequestHandler):
    def send(self, text):
        self.wfile.write(text if isinstance(text, bytes) else text.encode() + b"\r\n")

    def read(self):
        return self.rfile.readline().decode(errors="replace").strip()


class Http(Handler):
    def handle(self):
        while self.read():
            pass
        body = b"<h1>Intranet</h1>" * 50
        self.send(f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n")
        self.send(body)


class Ftp(Handler):
    def handle(self):
        self.send("220 Lab file server")
        self.read()
        self.send("331 Password required")
        self.read()
        self.send("230 Logged in")
        self.read()
        self.send("221 Goodbye")


class Telnet(Handler):
    def handle(self):
        self.send(b"\xff\xfb\x01\xff\xfb\x03login: ")  # IAC WILL ECHO, WILL SUPPRESS-GO-AHEAD
        self.read()
        self.send(b"Password: ")
        self.read()
        self.send("lab-router>")


class Dns(socketserver.BaseRequestHandler):
    def handle(self):
        query, sock = self.request
        header = query[:2] + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0)
        if query[-4:-2] == b"\0\x10":  # TXT: an answer too big for one Ethernet frame
            text = (b"\xfa" + b"x" * 250) * 12
            answer = b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 60, len(text)) + text
        else:
            answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([10, 77, 0, 1])
        sock.sendto(header + query[12:] + answer, self.client_address)


class Smtp(Handler):
    def handle(self):
        self.send("220 mail.lab.test ESMTP")
        self.read()
        self.send("250-mail.lab.test\r\n250 STARTTLS")
        self.read()
        self.send("220 Ready to start TLS")
        secure = self.server.tls.wrap_socket(self.connection, server_side=True)
        secure.recv(1024)
        secure.sendall(b"250 mail.lab.test\r\n")
        secure.close()


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True


def serve(address, cert, key):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.maximum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(cert, key)
    servers = [Server((address, p), h) for p, h in
               [(HTTP, Http), (FTP, Ftp), (TELNET, Telnet), (SMTP, Smtp)]]
    servers.append(socketserver.UDPServer((address, DNS), Dns))
    for server in servers:
        server.tls = tls
        threading.Thread(target=server.serve_forever).start()


def talk(address, port, lines, wait_first=True):
    with socket.create_connection((address, port), timeout=5) as sock:
        if wait_first:
            sock.recv(4096)
        for line in lines:
            sock.sendall(line.encode() + b"\r\n")
            sock.recv(4096)


def ask_dns(address, record_type):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        name = b"".join(bytes([len(p)]) + p for p in [b"intranet", b"lab", b"test"]) + b"\0"
        sock.sendto(struct.pack(">HHHHHH", 7, 0x0100, 1, 0, 0, 0) + name + struct.pack(">HH", record_type, 1),
                    (address, DNS))
        sock.recv(8192)


def fragments(address):
    ask_dns(address, 16)


def cleartext(address):
    ask_dns(address, 1)
    login = base64.b64encode(b"alice:not-a-real-password").decode()
    talk(address, HTTP, [f"GET /admin HTTP/1.1\r\nHost: intranet.lab.test\r\n"
                         f"Authorization: Basic {login}\r\n"], wait_first=False)
    talk(address, FTP, ["USER alice", "PASS not-a-real-password", "QUIT"])
    talk(address, TELNET, ["alice", "not-a-real-password"])


def starttls(address):
    tls = ssl.create_default_context()
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    with socket.create_connection((address, SMTP), timeout=5) as sock:
        sock.recv(1024)
        for line in (b"EHLO client.lab.test\r\n", b"STARTTLS\r\n"):
            sock.sendall(line)
            sock.recv(1024)
        with tls.wrap_socket(sock, server_hostname="mail.lab.test") as secure:
            secure.sendall(b"EHLO client.lab.test\r\n")
            secure.recv(1024)


if __name__ == "__main__":
    {"serve": serve, "cleartext": cleartext, "starttls": starttls,
     "fragments": fragments}[sys.argv[1]](*sys.argv[2:])
