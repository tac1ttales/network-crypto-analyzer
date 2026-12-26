#include "analyzer.hpp"

#include "packet.hpp"
#include "reassembly.hpp"

#include <openssl/sha.h>

#include <algorithm>

namespace {

std::string sha256_hex(ByteView data) {
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(data.data(), data.size(), digest);
    std::string text;
    for (unsigned char byte : digest) {
        text += "0123456789abcdef"[byte >> 4];
        text += "0123456789abcdef"[byte & 15];
    }
    return text;
}

class Analyzer {
public:
    Report run(ByteView file) {
        report_.sha256 = sha256_hex(file);
        Capture capture = parse_capture(file);
        report_.damaged = capture.damaged;
        FlowTable table = read_packets(capture);
        for (const Flow& flow : table.flows())
            report_.flows.push_back(check_flow(flow, report_.findings));
        std::stable_sort(report_.findings.begin(), report_.findings.end(),
                         [](const Finding& a, const Finding& b) { return a.severity > b.severity; });
        return std::move(report_);
    }

private:
    FlowTable read_packets(const Capture& capture) {
        FlowTable table;
        Reassembler reassembler;
        double first = 0, last = 0;
        for (const RawPacket& raw : capture.packets) {
            if (report_.packets++ == 0) first = last = raw.timestamp;
            first = std::min(first, raw.timestamp);
            last = std::max(last, raw.timestamp);

            Packet packet;
            packet.number = report_.packets;
            ParseStatus status = parse_packet(raw, packet);
            if (status == ParseStatus::NotIp) report_.not_ip++;
            if (status == ParseStatus::Malformed) report_.malformed++;
            if (status != ParseStatus::Ok) continue;
            if (packet.fragment) report_.fragments++;
            // A receiver throws away packets with a bad checksum. Believing them
            // here would let an attacker show us data the receiver never accepted.
            if (!count_checksums(packet)) continue;

            std::optional<RawPacket> whole = reassembler.add(packet);
            if (whole) {
                size_t number = packet.number; // the fragment that completed it
                packet = Packet{};
                packet.number = number;
                if (parse_packet(*whole, packet) != ParseStatus::Ok) continue;
                packet.ip_checksum = Checksum::NotChecked; // we wrote that one ourselves
                if (!count_checksums(packet)) continue;
                report_.reassembled++;
            }
            table.add(packet);
        }
        report_.duration = last - first;
        if (report_.checksums_invalid > 0)
            report_.findings.push_back({Severity::Medium, "INTEGRITY-CHECKSUM",
                 std::to_string(report_.checksums_invalid) +
                     " packets failed their checksum: corrupted or altered in transit",
                 first_invalid_});
        return table;
    }

    // Returns false if the packet is corrupt.
    bool count_checksums(const Packet& packet) {
        bool intact = true;
        for (Checksum checksum : {packet.ip_checksum, packet.transport_checksum}) {
            if (checksum == Checksum::Valid) report_.checksums_valid++;
            if (checksum == Checksum::Offloaded) report_.checksums_offloaded++;
            if (checksum == Checksum::Invalid) intact = false;
        }
        if (!intact) if (report_.checksums_invalid++ == 0) first_invalid_ = packet.number;
        return intact;
    }

    Report report_;
    size_t first_invalid_ = 0;
};

} // namespace

Report analyze(ByteView file) { return Analyzer().run(file); }
