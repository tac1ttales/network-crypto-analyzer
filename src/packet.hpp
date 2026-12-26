// Turns the raw bytes of one packet into addresses, ports and payload.
#pragma once

#include "capture.hpp"

#include <cstdint>
#include <optional>
#include <string>

enum class Transport { None, Tcp, Udp };

enum class Checksum {
    NotChecked, // truncated, fragmented, or not used by this packet
    Valid,
    Invalid,
    Offloaded, // left for the network card to fill in, so not an error
};

// One piece of a packet that was split on the way.
struct Ipv4Fragment {
    uint16_t id = 0;
    uint8_t protocol = 0;
    size_t offset = 0; // where the piece belongs, in bytes
    bool more = false; // false for the last piece
    ByteView header, data;
};

struct Packet {
    size_t number = 0; // position in the capture from 1, the same as Wireshark's "No."
    double timestamp = 0;
    std::string source, destination;
    uint16_t source_port = 0, destination_port = 0;
    Transport transport = Transport::None;
    bool fragment = false;
    std::optional<Ipv4Fragment> ipv4_fragment; // only if captured in full

    uint32_t sequence = 0; // TCP only
    bool syn = false, ack = false, fin = false, reset = false;

    Checksum ip_checksum = Checksum::NotChecked;
    Checksum transport_checksum = Checksum::NotChecked;
    ByteView payload; // points into the RawPacket, which must outlive this
};

enum class ParseStatus { Ok, NotIp, Malformed };

ParseStatus parse_packet(const RawPacket& raw, Packet& packet);

// The Internet checksum (RFC 1071): a 16-bit one's complement sum, not yet inverted.
uint16_t ones_complement_sum(ByteView data, uint32_t start = 0);
