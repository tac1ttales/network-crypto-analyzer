#include "checks.hpp"

#include "certificate.hpp"
#include "cleartext.hpp"
#include "tls.hpp"

#include <algorithm>

namespace {

class FlowChecker {
public:
    FlowChecker(const Flow& flow, std::vector<Finding>& findings)
        : findings_(findings), flow_(flow.name()) {}

    FlowSummary run(const Flow& flow) {
        FlowSummary summary;
        summary.name = flow_;
        summary.packets = flow.packets;
        summary.payload_bytes = flow.payload_bytes;

        std::optional<CleartextProtocol> cleartext;
        if (flow.transport == Transport::Udp) {
            summary.protocol = "udp";
            cleartext = detect_cleartext_udp(flow.first_datagram, flow.server_port);
        } else {
            summary.protocol = "tcp";
            ByteView client = flow.from_client.data(), server = flow.from_server.data();
            std::optional<size_t> client_tls = find_tls_start(client);
            std::optional<size_t> server_tls = find_tls_start(server);
            bool is_tls = client_tls || server_tls;
            if (is_tls) check_tls(flow, client_tls, server_tls, summary);

            // With STARTTLS there is plain text before the handshake, and a login
            // sent there is still exposed.
            ByteView client_plain = client.first(client_tls.value_or(is_tls ? 0 : client.size()));
            ByteView server_plain = server.first(server_tls.value_or(is_tls ? 0 : server.size()));
            cleartext = detect_cleartext_tcp(client_plain, server_plain, flow.server_port);
            if (cleartext && cleartext->name == "Telnet")
                cleartext->login_at = find_telnet_login(flow.from_client, flow.from_server);
            if (cleartext && is_tls) {
                summary.protocol = cleartext->name + " + " + summary.protocol;
                if (!cleartext->login_at) cleartext.reset(); // it did upgrade
            }
            if (to_text(server.first(std::min<size_t>(server.size(), 4))) == "SSH-")
                summary.protocol = "SSH";
        }
        if (cleartext) {
            if (summary.cipher_suite.empty()) summary.protocol = cleartext->name;
            size_t packet = flow.first_packet;
            if (cleartext->login_at && flow.transport == Transport::Tcp)
                packet = flow.from_client.packet_at(*cleartext->login_at);
            report_cleartext(*cleartext, packet);
        }
        return summary;
    }

private:
    void report_cleartext(const CleartextProtocol& protocol, size_t packet) {
        if (protocol.login_at)
            add({Severity::Critical, "CLEARTEXT-LOGIN",
                 protocol.name + " login sent unencrypted: anyone on the path can read it",
                 packet});
        else if (protocol.name == "DNS")
            add({Severity::Info, "CLEARTEXT-DNS", "DNS lookups are readable on the network",
                 packet});
        else
            add({protocol.name == "Telnet" ? Severity::High : Severity::Medium,
                 "CLEARTEXT-PROTOCOL", protocol.name + " traffic is not encrypted", packet});
    }

    void check_tls(const Flow& flow, std::optional<size_t> client_start,
                   std::optional<size_t> server_start, FlowSummary& summary) {
        TlsStream client, server;
        if (client_start)
            client = parse_tls(ByteView(flow.from_client.data()).subspan(*client_start));
        if (server_start)
            server = parse_tls(ByteView(flow.from_server.data()).subspan(*server_start));

        summary.protocol = "TLS (handshake not completed)";
        if (client.client_hello) {
            summary.server_name = client.client_hello->server_name;
            check_offer(*client.client_hello,
                        flow.from_client.packet_at(*client_start + client.hello_at));
        }
        if (!server.server_hello) return;

        size_t hello = flow.from_server.packet_at(*server_start + server.hello_at);
        size_t certificate = flow.from_server.packet_at(*server_start + server.certificate_at);
        uint16_t version = server.server_hello->version;
        uint16_t suite = server.server_hello->cipher_suite;
        summary.protocol = tls_version_name(version);
        summary.cipher_suite = cipher_suite_name(suite);

        if (version <= 0x0300)
            add({Severity::High, "TLS-VERSION", "SSL 3.0 is broken (POODLE) and prohibited", hello});
        else if (version <= 0x0302)
            add({Severity::Medium, "TLS-VERSION",
                 tls_version_name(version) + " is deprecated by RFC 8996", hello});
        for (const Weakness& weakness : cipher_suite_weaknesses(suite))
            add({weakness.severity, weakness.code, weakness.reason, hello});
        if (!cipher_suite_known(suite))
            add({Severity::Low, "CIPHER-UNKNOWN", summary.cipher_suite + " was not evaluated", hello});
        if (!server.certificate.empty())
            for (const Weakness& weakness : certificate_weaknesses(
                     server.certificate, summary.server_name, flow.start_time))
                add({weakness.severity, weakness.code, weakness.reason, certificate});

        size_t records = client.data_records + server.data_records;
        size_t encrypted = client.data_bytes + server.data_bytes;
        size_t added = std::min(encrypted, records * record_expansion(suite, version));
        summary.tls_bytes = client.total_bytes + server.total_bytes;
        summary.tls_overhead = summary.tls_bytes - (encrypted - added);
    }

    // Weak suites that a client only offers are a smaller problem than one that
    // was chosen, but they let a weak or malicious server pick them.
    void check_offer(const ClientHello& hello, size_t packet) {
        std::string weak;
        for (uint16_t suite : hello.cipher_suites) {
            for (const Weakness& weakness : cipher_suite_weaknesses(suite)) {
                if (weakness.severity < Severity::High) continue;
                weak += (weak.empty() ? "" : ", ") + cipher_suite_name(suite);
                break;
            }
        }
        if (!weak.empty())
            add({Severity::Low, "OFFER-WEAK-CIPHER", "client offers broken ciphers: " + weak, packet});
    }

    void add(Finding finding) {
        finding.flow = flow_;
        findings_.push_back(std::move(finding));
    }

    std::vector<Finding>& findings_;
    std::string flow_;
};

} // namespace

FlowSummary check_flow(const Flow& flow, std::vector<Finding>& findings) {
    return FlowChecker(flow, findings).run(flow);
}
