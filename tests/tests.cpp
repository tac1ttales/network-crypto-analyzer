// Unit tests build packets by hand, byte by byte, so each one shows exactly what
// it is about. The sample tests at the end run real traffic through everything.
#include "analyzer.hpp"
#include "benchmark.hpp"
#include "cleartext.hpp"
#include "explain.hpp"
#include "flow.hpp"
#include "live_analyzer.hpp"
#include "packet.hpp"
#include "reassembly.hpp"
#include "report.hpp"
#include "tls.hpp"

#include <algorithm>
#include <iostream>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string_view>

namespace {

int failures = 0;
std::string current_test;

#define CHECK(condition)                                                                  \
    do {                                                                                  \
        if (!(condition)) {                                                               \
            failures++;                                                                   \
            std::cerr << current_test << ": line " << __LINE__ << ": " #condition "\n";   \
        }                                                                                 \
    } while (false)

template <typename Action>
bool throws(Action action) {
    try {
        action();
    } catch (const std::runtime_error&) {
        return true;
    }
    return false;
}

Bytes bytes(std::string_view text) { return {text.begin(), text.end()}; }

void put16(Bytes& out, size_t value) {
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value));
}
void put32(Bytes& out, uint32_t value) {
    put16(out, value >> 16);
    put16(out, value & 0xffff);
}
void append(Bytes& out, const Bytes& more) { out.insert(out.end(), more.begin(), more.end()); }

void set_checksum(Bytes& data, size_t at, uint16_t sum) {
    data[at] = static_cast<uint8_t>(~sum >> 8);
    data[at + 1] = static_cast<uint8_t>(~sum);
}

constexpr uint8_t kSyn = 0x02, kAck = 0x10;

struct TcpOptions {
    uint16_t source_port = 50000, destination_port = 443;
    uint32_t sequence = 1000;
    uint8_t flags = kAck;
    bool from_server = false;
};

// An Ethernet + IPv4 + TCP packet with correct checksums.
Bytes tcp_packet(const Bytes& payload, TcpOptions options = {}) {
    Bytes client = {10, 0, 0, 2}, server = {10, 0, 0, 1};
    if (options.from_server) {
        std::swap(client, server);
        std::swap(options.source_port, options.destination_port);
    }
    Bytes tcp;
    put16(tcp, options.source_port);
    put16(tcp, options.destination_port);
    put32(tcp, options.sequence);
    put32(tcp, 0);
    append(tcp, {0x50, options.flags, 0xff, 0xff, 0, 0, 0, 0});
    append(tcp, payload);
    Bytes pseudo = client;
    append(pseudo, server);
    put16(pseudo, 6);
    put16(pseudo, tcp.size());
    set_checksum(tcp, 16, ones_complement_sum(tcp, ones_complement_sum(pseudo)));

    Bytes ip = {0x45, 0};
    put16(ip, 20 + tcp.size());
    append(ip, {0, 0, 0, 0, 64, 6, 0, 0});
    append(ip, client);
    append(ip, server);
    set_checksum(ip, 10, ones_complement_sum(ip));

    Bytes frame(12, 0xaa);
    put16(frame, 0x0800);
    append(frame, ip);
    append(frame, tcp);
    return frame;
}

RawPacket raw(const Bytes& data, uint32_t link_type = 1) {
    return {1.0, link_type, static_cast<uint32_t>(data.size()), data};
}

// Cuts the IP packet in an Ethernet frame into fragments of `size` data bytes.
std::vector<Bytes> split(const Bytes& frame, size_t size) {
    constexpr size_t kLink = 14, kHeaders = 34;
    std::vector<Bytes> result;
    for (size_t at = kHeaders; at < frame.size(); at += size) {
        size_t end = std::min(at + size, frame.size());
        Bytes part(frame.begin(), frame.begin() + kHeaders);
        part.insert(part.end(), frame.begin() + static_cast<long>(at),
                    frame.begin() + static_cast<long>(end));
        size_t total = part.size() - kLink, offset = (at - kHeaders) / 8;
        part[16] = static_cast<uint8_t>(total >> 8);
        part[17] = static_cast<uint8_t>(total);
        part[20] = static_cast<uint8_t>((end < frame.size() ? 0x20 : 0) | offset >> 8);
        part[21] = static_cast<uint8_t>(offset);
        part[24] = part[25] = 0;
        set_checksum(part, 24, ones_complement_sum(ByteView(part).subspan(kLink, 20)));
        result.push_back(part);
    }
    return result;
}

Bytes pcap_file(const std::vector<Bytes>& packets) {
    Bytes file;
    put32(file, 0xA1B2C3D4);
    put16(file, 2);
    put16(file, 4);
    put32(file, 0);
    put32(file, 0);
    put32(file, 65535);
    put32(file, 1);
    for (const Bytes& packet : packets) {
        put32(file, 1700000000);
        put32(file, 0);
        put32(file, static_cast<uint32_t>(packet.size()));
        put32(file, static_cast<uint32_t>(packet.size()));
        append(file, packet);
    }
    return file;
}

Bytes tls_record(uint8_t type, const Bytes& body) {
    Bytes out = {type, 3, 3};
    put16(out, body.size());
    append(out, body);
    return out;
}

Bytes server_hello(uint16_t version, uint16_t suite) {
    Bytes body;
    put16(body, version);
    body.resize(body.size() + 32); // random
    body.push_back(0);             // no session id
    put16(body, suite);
    body.push_back(0); // no compression
    Bytes message = {2, 0, 0, static_cast<uint8_t>(body.size())};
    append(message, body);
    return message;
}

bool has(const Report& report, std::string_view code) {
    return std::any_of(report.findings.begin(), report.findings.end(),
                       [&](const Finding& f) { return f.code == code; });
}

void test_reader_stops_at_the_end() {
    Bytes data = {1, 2, 3};
    ByteReader in(data);
    CHECK(in.u16() == 0x0102);
    CHECK(in.u16() == 0);
    CHECK(!in.ok());
    CHECK(in.u8() == 0); // stays failed, although one byte is left
}

void test_parses_tcp() {
    Packet p;
    RawPacket r = raw(tcp_packet(bytes("hello"), {.sequence = 77}));
    CHECK(parse_packet(r, p) == ParseStatus::Ok);
    CHECK(p.source == "10.0.0.2" && p.destination == "10.0.0.1");
    CHECK(p.source_port == 50000 && p.destination_port == 443);
    CHECK(p.sequence == 77 && p.ack && !p.syn);
    CHECK(to_text(p.payload) == "hello");
    CHECK(p.ip_checksum == Checksum::Valid && p.transport_checksum == Checksum::Valid);
}

void test_vlan_tag_and_padding() {
    Bytes frame = tcp_packet(bytes("hi"));
    frame.insert(frame.begin() + 12, {0x81, 0x00, 0x00, 0x05});
    frame.resize(frame.size() + 10); // Ethernet pads short frames
    Packet p;
    RawPacket r = raw(frame);
    CHECK(parse_packet(r, p) == ParseStatus::Ok);
    CHECK(to_text(p.payload) == "hi");
}

void test_checksum_detects_changes() {
    Bytes frame = tcp_packet(bytes("pay 100"));
    frame.back() = '9';
    Packet p;
    RawPacket r = raw(frame);
    parse_packet(r, p);
    CHECK(p.transport_checksum == Checksum::Invalid);
    CHECK(p.ip_checksum == Checksum::Valid);
}

void test_checksum_offload_is_not_an_error() {
    Bytes frame = tcp_packet(bytes("data"));
    // What the kernel leaves behind: only the sum of the pseudo header.
    Bytes pseudo = {10, 0, 0, 2, 10, 0, 0, 1, 0, 6, 0, 24};
    uint16_t sum = ones_complement_sum(pseudo);
    frame[14 + 20 + 16] = static_cast<uint8_t>(sum >> 8);
    frame[14 + 20 + 17] = static_cast<uint8_t>(sum);
    Packet p;
    RawPacket r = raw(frame);
    parse_packet(r, p);
    CHECK(p.transport_checksum == Checksum::Offloaded);
}

void test_rejects_bad_headers() {
    const Bytes good = tcp_packet(bytes("x"));
    for (size_t size = 0; size < good.size(); size++) { // cut anywhere
        Packet p;
        RawPacket r = raw(Bytes(good.begin(), good.begin() + static_cast<long>(size)));
        CHECK(parse_packet(r, p) == ParseStatus::Malformed);
    }
    Bytes short_header = good;
    short_header[14] = 0x42; // says the IP header is 8 bytes
    Packet p;
    RawPacket r = raw(short_header);
    CHECK(parse_packet(r, p) == ParseStatus::Malformed);
}

void test_ipv6_udp() {
    Bytes packet = {0x60, 0, 0, 0, 0, 12, 17, 64};
    Bytes address(16);
    address[15] = 1;
    append(packet, address);
    append(packet, address);
    append(packet, {0x30, 0x39, 0, 53, 0, 12, 0, 0, 'a', 'b', 'c', 'd'});
    Packet p;
    RawPacket r = raw(packet, 101); // no link header
    CHECK(parse_packet(r, p) == ParseStatus::Ok);
    CHECK(p.source == "::1" && p.destination_port == 53);
    CHECK(to_text(p.payload) == "abcd");
}

void test_stream_reorders() {
    TcpStream s;
    s.start_at(100);
    s.add(103, bytes("lo "), 2);
    s.add(106, bytes("bob"), 3);
    CHECK(s.data().empty() && s.incomplete());
    s.add(100, bytes("hel"), 4);
    CHECK(to_text(s.data()) == "hello bob" && !s.incomplete());
    CHECK(s.packet_at(0) == 4 && s.packet_at(4) == 2 && s.packet_at(8) == 3);
}

void test_stream_repeats_and_overlaps() {
    TcpStream s;
    s.start_at(0);
    s.add(0, bytes("abcd"));
    s.add(0, bytes("abcd")); // sent twice
    s.add(2, bytes("XXef")); // the first copy of "cd" wins
    CHECK(to_text(s.data()) == "abcdef");
    s.add(0xfffffffe, bytes("??")); // before the start
    CHECK(to_text(s.data()) == "abcdef");
}

void test_stream_sequence_wraps() {
    TcpStream s;
    s.start_at(0xfffffffe);
    s.add(0, bytes("cd"));
    s.add(0xfffffffe, bytes("ab"));
    CHECK(to_text(s.data()) == "abcd");
}

void test_reassembly_finds_a_login_hidden_in_fragments() {
    Bytes login = tcp_packet(bytes("USER bob\r\nPASS secret\r\n"), {.destination_port = 21});
    std::vector<Bytes> parts = split(login, 32);
    CHECK(parts.size() == 2);
    parts.push_back(tcp_packet(bytes("220 FTP\r\n"), {.destination_port = 21, .from_server = true}));
    std::vector<Bytes> reversed = {parts[1], parts[0], parts[2]};
    for (const auto& frames : {parts, reversed}) {
        Report report = analyze(pcap_file(frames));
        CHECK(report.fragments == 2 && report.reassembled == 1);
        CHECK(report.checksums_invalid == 0);
        CHECK(has(report, "CLEARTEXT-LOGIN"));
        CHECK(report.findings[0].packet == 2); // the fragment that completed it
    }
}

void test_reassembly_rejects_tricks() {
    std::vector<Bytes> parts = split(tcp_packet(Bytes(60, 'x')), 32); // 3 parts
    auto feed = [](Reassembler& reassembler, const Bytes& frame, double time = 1) {
        RawPacket r = raw(frame);
        r.timestamp = time;
        Packet p;
        parse_packet(r, p);
        return reassembler.add(p);
    };
    Reassembler repeats;
    feed(repeats, parts[0]);
    feed(repeats, parts[0]);
    feed(repeats, parts[2]);
    CHECK(feed(repeats, parts[1])); // a repeated fragment does no harm

    Reassembler overlaps;
    Bytes different = parts[0];
    different.back() ^= 1;
    feed(overlaps, parts[0]);
    CHECK(!feed(overlaps, different) && overlaps.waiting() == 0);

    // The "last" fragment ends before one we already have. Counting bytes alone would
    // call this complete, although the start of the packet never came.
    Reassembler short_end;
    std::vector<Bytes> small = split(tcp_packet(Bytes(12, 'x')), 8); // 4 parts
    feed(short_end, small[2]);
    Bytes false_end = small[1];
    false_end[20] = 0; // clears "more fragments"
    false_end[24] = false_end[25] = 0;
    set_checksum(false_end, 24,
                 ones_complement_sum(ByteView(false_end).subspan(14, 20)));
    CHECK(!feed(short_end, false_end) && short_end.waiting() == 0);

    Reassembler timeout;
    feed(timeout, parts[0]);
    feed(timeout, parts[1]);
    CHECK(!feed(timeout, parts[2], 100)); // far too late
}

void test_flow_direction_and_port_reuse() {
    std::vector<Bytes> frames = {
        tcp_packet({}, {.sequence = 10, .flags = kSyn}),
        tcp_packet({}, {.sequence = 10, .flags = kSyn}), // retransmitted
        tcp_packet({}, {.sequence = 90, .flags = kSyn | kAck, .from_server = true}),
        tcp_packet(bytes("one"), {.sequence = 11}),
        tcp_packet({}, {.sequence = 5000, .flags = kSyn}), // a new connection
        tcp_packet(bytes("two"), {.sequence = 5001}),
    };
    std::vector<RawPacket> raws;
    for (const Bytes& frame : frames) raws.push_back(raw(frame));
    FlowTable table;
    for (const RawPacket& r : raws) {
        Packet p;
        parse_packet(r, p);
        table.add(p);
    }
    CHECK(table.flows().size() == 2);
    CHECK(table.flows().front().name() == "10.0.0.2:50000 -> 10.0.0.1:443");
    CHECK(to_text(table.flows().front().from_client.data()) == "one");
    CHECK(to_text(table.flows().back().from_client.data()) == "two");
}

void test_tls_message_split_across_records() {
    Bytes hello = server_hello(0x0303, 0xC02F);
    Bytes stream = tls_record(22, Bytes(hello.begin(), hello.begin() + 10));
    append(stream, tls_record(22, Bytes(hello.begin() + 10, hello.end())));
    append(stream, tls_record(23, Bytes(100)));
    TlsStream tls = parse_tls(stream);
    CHECK(tls.server_hello && tls.server_hello->cipher_suite == 0xC02F);
    CHECK(tls.data_records == 1 && tls.data_bytes == 100);
}

void test_tls_after_starttls() {
    Bytes stream = bytes("220 ready\r\n");
    append(stream, tls_record(22, server_hello(0x0303, 0xC02F)));
    CHECK(find_tls_start(stream) == 11u);
    CHECK(!find_tls_start(bytes("just some text that is not TLS")));
}

void test_cipher_ratings() {
    auto worst = [](uint16_t id) {
        Severity result = Severity::Info;
        for (const Weakness& w : cipher_suite_weaknesses(id)) result = std::max(result, w.severity);
        return result;
    };
    CHECK(worst(0x1301) == Severity::Info);     // TLS 1.3 AES-GCM
    CHECK(worst(0xCCA8) == Severity::Info);     // ECDHE ChaCha20
    CHECK(worst(0xC013) == Severity::Low);      // ECDHE CBC
    CHECK(worst(0x009C) == Severity::Medium);   // RSA key exchange
    CHECK(worst(0x0005) == Severity::High);     // RC4
    CHECK(worst(0x000A) == Severity::High);     // 3DES
    CHECK(worst(0x0009) == Severity::High);     // DES
    CHECK(worst(0x003B) == Severity::Critical); // NULL
    CHECK(worst(0x0034) == Severity::Critical); // anonymous
    CHECK(worst(0x0003) == Severity::Critical); // export
    CHECK(worst(0x0045) == Severity::Low);      // Camellia, temporary keys
    CHECK(worst(0x0041) == Severity::Medium);   // Camellia, RSA key exchange
    CHECK(is_signalling_value(0x1A1A) && !is_signalling_value(0x1301));
}

void test_record_expansion() {
    CHECK(record_expansion(0x1301, 0x0304) == 17); // tag, content type
    CHECK(record_expansion(0xC02F, 0x0303) == 24); // nonce, tag
    CHECK(record_expansion(0xCCA8, 0x0303) == 16); // tag
    CHECK(record_expansion(0x002F, 0x0303) == 37); // IV, SHA-1 MAC, padding
    CHECK(record_expansion(0x002F, 0x0301) == 21); // no IV in TLS 1.0
    CHECK(record_expansion(0x0041, 0x0303) == 37); // Camellia blocks are as big as AES
    CHECK(record_expansion(0x000A, 0x0303) == 29); // 3DES blocks are half the size
}

void test_cleartext_logins() {
    auto login = [](std::string_view client, std::string_view server) {
        auto found = detect_cleartext_tcp(bytes(client), bytes(server), 9999);
        return found && found->login_at;
    };
    CHECK(login("GET / HTTP/1.1\r\nauthorization: basic YTpi\r\n\r\n", ""));
    CHECK(!login("GET / HTTP/1.1\r\nHost: a\r\n\r\n", "HTTP/1.1 200 OK\r\n"));
    CHECK(login("USER bob\r\nPASS x\r\n", "220 FTP\r\n"));
    CHECK(login("EHLO me\r\nAUTH PLAIN AGEAYg==\r\n", "220 mail\r\n"));
    CHECK(login("a1 LOGIN bob x\r\n", "* OK ready\r\n"));
    CHECK(login("USER bob\r\nPASS x\r\n", "+OK ready\r\n"));
    CHECK(!detect_cleartext_tcp(bytes("\x01\x02\x03"), bytes("\x04"), 9999));
    Bytes snmp = {0x30, 0x0b, 2, 1, 1, 4, 6, 'p', 'u', 'b', 'l', 'i', 'c'};
    CHECK(detect_cleartext_udp(snmp, 161)->login_at);
}

void test_telnet_login() {
    TcpStream client, server;
    client.add(0, bytes("\xff\xfd\x01"), 1);
    server.add(0, bytes("\xff\xfb\x01login: "), 2);
    client.add(3, bytes("bob\r\n"), 3);
    CHECK(!find_telnet_login(client, server)); // only the user name so far
    server.add(10, bytes("Password: "), 4);
    CHECK(!find_telnet_login(client, server)); // not typed yet
    client.add(8, bytes("\xff\xfe\x05"), 5);   // a command, not typing
    CHECK(!find_telnet_login(client, server));
    client.add(11, bytes("s"), 6); // real Telnet sends each key as it is pressed
    client.add(12, bytes("3"), 7);
    CHECK(find_telnet_login(client, server) == 11u);
    CHECK(client.packet_at(11) == 6);
}

void test_corrupt_packets_are_reported_and_ignored() {
    Bytes bad = tcp_packet(bytes("USER bob\r\nPASS x\r\n"), {.destination_port = 21});
    bad.back() ^= 1;
    Report report = analyze(pcap_file({tcp_packet({}), bad}));
    CHECK(report.checksums_invalid == 1 && report.flows.size() == 1);
    CHECK(has(report, "INTEGRITY-CHECKSUM") && report.findings[0].packet == 2);
}

void test_damaged_capture_keeps_good_packets() {
    Bytes file = pcap_file({tcp_packet(bytes("a")), tcp_packet(bytes("b"))});
    file.resize(file.size() - 3);
    Capture capture = parse_capture(file);
    CHECK(capture.packets.size() == 1 && capture.damaged);
    CHECK(throws([] { parse_capture(bytes("not a capture")); }));
}

void test_seal_and_open() {
    Bytes keys(64);
    for (size_t i = 0; i < keys.size(); i++) keys[i] = static_cast<uint8_t>(i);
    for (const Algorithm& algorithm : benchmark_algorithms()) {
        for (size_t size : {0, 1, 16, 1400}) {
            Bytes message(size, 'm');
            Bytes sealed = seal(algorithm, keys, message);
            CHECK(open(algorithm, keys, sealed) == message);
        }
        // Changing any single byte of nonce, ciphertext or tag must be noticed.
        Bytes sealed = seal(algorithm, keys, bytes("transfer 100"));
        for (size_t i = 0; i < sealed.size(); i++) {
            Bytes changed = sealed;
            changed[i] ^= 1;
            CHECK(throws([&] { open(algorithm, keys, changed); }));
        }
    }
}

void test_output_is_safe_to_print() {
    Report report;
    FlowSummary flow;
    flow.server_name = "evil\x1b[2J\"\n";
    report.flows.push_back(flow);
    std::ostringstream text, json;
    print_text(text, report, Style::Brief);
    print_json(json, report);
    CHECK(text.str().find('\x1b') == std::string::npos);
    CHECK(json.str().find("evil\\u001b[2J\\\"\\u000a") != std::string::npos);
}

// Feeds packets to the live analyzer and returns the codes it warned about.
struct LiveRun {
    LiveAnalyzer analyzer;
    std::vector<std::string> codes;

    void add(const Bytes& frame, double time) {
        RawPacket r = raw(frame);
        r.timestamp = time;
        Packet packet;
        ParseStatus status;
        for (const Finding& f : analyzer.add(r, packet, status)) codes.push_back(f.code);
    }
    void tick(double time) {
        for (const Finding& f : analyzer.tick(time)) codes.push_back(f.code);
    }
};

void test_live_warns_at_once_about_logins() {
    LiveRun run;
    run.add(tcp_packet(bytes("220 hi\r\n"), {.destination_port = 21, .from_server = true}), 100);
    run.add(tcp_packet(bytes("USER bob\r\nPA"), {.destination_port = 21}), 100.1);
    CHECK(run.codes.empty());
    run.add(tcp_packet(bytes("SS x\r\n"), {.destination_port = 21, .sequence = 1012}), 100.2);
    CHECK(run.codes == std::vector<std::string>{"CLEARTEXT-LOGIN"});
    run.add(tcp_packet(bytes("QUIT\r\n"), {.destination_port = 21, .sequence = 1018}), 100.3);
    CHECK(run.codes.size() == 1); // not repeated
}

void test_live_waits_for_starttls() {
    LiveRun upgrades, stays_plain;
    TcpOptions from_server = {.destination_port = 25, .from_server = true};
    for (LiveRun* run : {&upgrades, &stays_plain})
        run->add(tcp_packet(bytes("220 mail\r\n"), from_server), 100);
    from_server.sequence += 10;
    upgrades.add(tcp_packet(tls_record(22, server_hello(0x0303, 0xC02F)), from_server), 100.5);
    for (LiveRun* run : {&upgrades, &stays_plain}) {
        run->tick(101);
        CHECK(run->codes.empty()); // too early to say
        run->tick(103);
    }
    CHECK(upgrades.codes.empty());
    CHECK(stays_plain.codes == std::vector<std::string>{"CLEARTEXT-PROTOCOL"});
}

void test_live_forgets_old_connections() {
    LiveRun run;
    for (uint16_t port = 1; port <= 500; port++)
        run.add(tcp_packet(bytes("x"), {.source_port = port}), 100);
    CHECK(run.analyzer.active_connections() == 500);
    run.add(tcp_packet(bytes("x"), {.source_port = 9999}), 250);
    run.tick(250);
    CHECK(run.analyzer.active_connections() == 1 && run.analyzer.connections() == 501);
}

Report sample(const std::string& name) { return analyze(read_file(SAMPLES "/" + name)); }

void test_samples() {
    Report modern = sample("modern.pcap");
    CHECK(modern.findings.empty());
    CHECK(modern.flows.size() == 1 && modern.flows[0].protocol == "TLS 1.3");
    CHECK(modern.flows[0].server_name == "shop.lab.test");

    Report legacy = sample("legacy.pcap");
    for (const char* code : {"CIPHER-NULL", "CERT-WEAK-KEY", "CERT-WEAK-HASH", "CERT-EXPIRED",
                             "CERT-WRONG-HOST", "CERT-SELF-SIGNED", "TLS-VERSION", "CIPHER-NO-FS",
                             "CIPHER-CBC", "OFFER-WEAK-CIPHER"})
        CHECK(has(legacy, code));

    Report cleartext = sample("cleartext.pcap");
    CHECK(cleartext.flows.size() == 4);
    CHECK(std::count_if(cleartext.findings.begin(), cleartext.findings.end(),
                        [](const Finding& f) { return f.code == "CLEARTEXT-LOGIN"; }) == 3);

    Report starttls = sample("starttls.pcapng");
    CHECK(starttls.flows.size() == 1 && starttls.flows[0].protocol == "SMTP + TLS 1.2");
    CHECK(!has(starttls, "CLEARTEXT-PROTOCOL"));

    Report fragments = sample("fragments.pcap");
    CHECK(fragments.fragments == 3 && fragments.reassembled == 1);
    CHECK(fragments.flows.size() == 1 && fragments.flows[0].payload_bytes > 3000);

    for (const Report* report : {&modern, &legacy, &cleartext, &starttls, &fragments}) {
        CHECK(report->malformed == 0 && report->checksums_invalid == 0);
        for (const Finding& finding : report->findings) {
            CHECK(!explain(finding.code).why.empty());
            CHECK(finding.packet > 0 && finding.packet <= report->packets);
        }
    }
}

// Packet by packet, the live analyzer must reach the same verdicts as the one that
// sees the whole file at once.
void test_live_agrees_with_file_analysis() {
    for (const char* name : {"modern.pcap", "legacy.pcap", "cleartext.pcap", "starttls.pcapng",
                             "fragments.pcap"}) {
        LiveAnalyzer live;
        std::multiset<std::string> from_live, from_file;
        double last = 0;
        for (const RawPacket& r : parse_capture(read_file(SAMPLES "/" + std::string(name))).packets) {
            Packet packet;
            ParseStatus status;
            for (const Finding& f : live.add(r, packet, status)) from_live.insert(f.flow + f.detail);
            last = r.timestamp;
        }
        for (const Finding& f : live.tick(last + 5)) from_live.insert(f.flow + f.detail);
        for (const Finding& f : sample(name).findings) from_file.insert(f.flow + f.detail);
        CHECK(from_live == from_file);
    }
}

void test_every_cipher_finding_is_explained() {
    for (int id = 0; id <= 0xffff; id++)
        for (const Weakness& w : cipher_suite_weaknesses(static_cast<uint16_t>(id)))
            CHECK(!explain(w.code).fix.empty());
}

} // namespace

int main() {
    int count = 0;
#define RUN(test) (current_test = #test, count++, test())
    RUN(test_reader_stops_at_the_end);
    RUN(test_parses_tcp);
    RUN(test_vlan_tag_and_padding);
    RUN(test_checksum_detects_changes);
    RUN(test_checksum_offload_is_not_an_error);
    RUN(test_rejects_bad_headers);
    RUN(test_ipv6_udp);
    RUN(test_stream_reorders);
    RUN(test_stream_repeats_and_overlaps);
    RUN(test_stream_sequence_wraps);
    RUN(test_reassembly_finds_a_login_hidden_in_fragments);
    RUN(test_reassembly_rejects_tricks);
    RUN(test_flow_direction_and_port_reuse);
    RUN(test_tls_message_split_across_records);
    RUN(test_tls_after_starttls);
    RUN(test_cipher_ratings);
    RUN(test_record_expansion);
    RUN(test_cleartext_logins);
    RUN(test_telnet_login);
    RUN(test_corrupt_packets_are_reported_and_ignored);
    RUN(test_damaged_capture_keeps_good_packets);
    RUN(test_seal_and_open);
    RUN(test_output_is_safe_to_print);
    RUN(test_live_warns_at_once_about_logins);
    RUN(test_live_waits_for_starttls);
    RUN(test_live_forgets_old_connections);
    RUN(test_samples);
    RUN(test_live_agrees_with_file_analysis);
    RUN(test_every_cipher_finding_is_explained);
    std::cout << count << " tests, " << failures << " failed checks\n";
    return failures ? 1 : 0;
}
