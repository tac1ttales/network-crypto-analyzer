#include "explain.hpp"

#include <map>

namespace {

const std::map<std::string, Explanation> kExplanations = {
    {"CLEARTEXT-LOGIN",
     {"The password crossed the network as ordinary text. Anyone who can capture traffic along "
      "the way, for example on the same Wi-Fi, can read it and log in as that person. Base64, "
      "used by HTTP Basic, is an encoding and not encryption: anyone can reverse it.",
      "Use the encrypted version: HTTPS for HTTP, SFTP or FTPS for FTP, TLS for mail, SNMPv3 for "
      "SNMP. Change the exposed password, because it should be treated as stolen."}},
    {"CLEARTEXT-PROTOCOL",
     {"Without encryption, anyone along the way can read what is sent, and can also change it "
      "before it arrives without either side noticing.",
      "Switch to the encrypted equivalent: HTTPS for HTTP, SSH for Telnet, SFTP for FTP and "
      "TFTP, TLS for mail."}},
    {"CLEARTEXT-DNS",
     {"DNS turns names into addresses. Even when the website itself uses HTTPS, plain DNS shows "
      "an observer which sites are being looked up. This is still normal on most networks.",
      "Where privacy matters, use DNS over HTTPS or DNS over TLS."}},
    {"TLS-VERSION",
     {"Old TLS versions depend on weak building blocks such as MD5 and SHA-1, and have known "
      "attacks (POODLE on SSL 3.0, BEAST on TLS 1.0). Modern browsers refuse them.",
      "Allow only TLS 1.2 and TLS 1.3 in the server settings."}},
    {"CIPHER-NULL",
     {"This looks like a secure TLS connection, but the chosen cipher does no encryption at all. "
      "You can read the content in the capture.",
      "Remove every NULL cipher suite from the server settings."}},
    {"CIPHER-ANON",
     {"The server never proves who it is. An attacker in the middle can pretend to be the server "
      "to you, and pretend to be you to the server.",
      "Remove anonymous (anon, ADH, AECDH) suites and use a certificate."}},
    {"CIPHER-EXPORT",
     {"In the 1990s, US export law limited keys to 40 bits so they could be broken. Today an "
      "ordinary computer can break them. The FREAK and Logjam attacks used leftovers of this.",
      "Remove every EXPORT cipher suite."}},
    {"CIPHER-RC4",
     {"RC4's output is not quite random. Given enough connections, those patterns let an attacker "
      "work out secrets such as login cookies.",
      "Remove RC4. Use AES-GCM or ChaCha20-Poly1305."}},
    {"CIPHER-DES",
     {"DES has only a 56-bit key. Special hardware could try every key within days in 1998, and "
      "it is far cheaper now.",
      "Remove DES. Use AES-GCM or ChaCha20-Poly1305."}},
    {"CIPHER-3DES",
     {"3DES works on small 64-bit blocks. After tens of gigabytes with one key, blocks start to "
      "repeat, and the repeats leak information. This attack is called Sweet32.",
      "Remove 3DES. Use AES-GCM or ChaCha20-Poly1305."}},
    {"CIPHER-NO-FS",
     {"The client sends the session secret encrypted with the server's long-term key. Someone who "
      "records traffic today and steals that key years later can decrypt all of it. Forward "
      "secrecy avoids this by using a temporary key for each connection.",
      "Prefer suites that start with TLS_ECDHE, or use TLS 1.3, which always has forward "
      "secrecy."}},
    {"CIPHER-CBC",
     {"CBC suites in TLS check for tampering in an awkward order. Small differences in how a "
      "server reacts to bad padding have let attackers decrypt data (Lucky Thirteen, POODLE). "
      "Patched software is not known to be broken, so this is a low severity.",
      "Prefer AES-GCM or ChaCha20-Poly1305, which encrypt and check in one step."}},
    {"CIPHER-UNKNOWN",
     {"This tool does not have this cipher suite in its table, so it cannot say if it is safe.",
      "Look up the number in the IANA TLS Cipher Suites registry."}},
    {"OFFER-WEAK-CIPHER",
     {"The client lists the ciphers it accepts, and the server picks one. A broken cipher on that "
      "list may end up being used if the server is old or malicious.",
      "Update the client program or its TLS library, or disable those suites in its settings."}},
    {"CERT-WEAK-KEY",
     {"The security of RSA depends on the key being too large to factor. Researchers factored an "
      "829-bit key in 2020, so 1024 bits is too close for comfort.",
      "Create a new certificate with a 2048-bit RSA key or a P-256 elliptic curve key."}},
    {"CERT-WEAK-HASH",
     {"A certificate is trusted because its hash was signed. For MD5 and SHA-1, attackers can "
      "make two different files with the same hash, so a signature could be moved to a fake.",
      "Get a new certificate signed with SHA-256."}},
    {"CERT-EXPIRED",
     {"Clients should reject an expired certificate. If this connection carried on, the client "
      "may not be checking certificates at all, and would accept an attacker's too.",
      "Renew the certificate, and automate renewal, for example with Let's Encrypt."}},
    {"CERT-NOT-YET-VALID",
     {"The certificate's start date is in the future. Either it was set up wrongly or a clock is "
      "wrong, and wrong clocks also break other security checks.",
      "Check the clock on both machines, then the certificate's dates."}},
    {"CERT-SELF-SIGNED",
     {"Nobody independent vouches for this certificate. A client that accepts it without having "
      "been told about it in advance would accept one made by an attacker as well.",
      "Use a certificate from a public authority, or install your organisation's own authority "
      "on its clients. On a home lab this is usually fine."}},
    {"CERT-WRONG-HOST",
     {"The client asked for one name and got a certificate for another. That can be a setup "
      "mistake, but it is also what an interception attack looks like.",
      "Get a certificate that lists the right name under Subject Alternative Name."}},
    {"CERT-UNREADABLE",
     {"The certificate is damaged or uses a feature OpenSSL does not support.",
      "Export it from Wireshark and inspect it by hand."}},
    {"INTEGRITY-CHECKSUM",
     {"Every packet carries a small sum of its contents, and here it does not match. That usually "
      "means faulty hardware. Checksums catch accidents only: an attacker can simply recalculate "
      "one, which is why encryption also needs a tag that depends on a secret key.",
      "Check cables, network cards and drivers. For protection from tampering, use TLS."}},
};

} // namespace

Explanation explain(const std::string& code) {
    auto it = kExplanations.find(code);
    return it == kExplanations.end() ? Explanation{} : it->second;
}

std::vector<std::string> explained_codes() {
    std::vector<std::string> codes;
    for (const auto& [code, text] : kExplanations) codes.push_back(code);
    return codes;
}
