#include "packet.hpp"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#endif

#include <algorithm>

namespace {

constexpr uint16_t kIpv4 = 0x0800, kIpv6 = 0x86DD;

std::string address_text(int family, ByteView address) {
    char text[INET6_ADDRSTRLEN] = {};
    inet_ntop(family, address.data(), text, sizeof text);
    return text;
}

// Reads the link header and returns the EtherType of what follows it.
// Returns 0 for link types and frames that do not carry IP.
uint16_t parse_link_header(uint32_t link_type, ByteReader& in) {
    auto type_from_ip_version = [&in] {
        ByteReader peek = in;
        int version = peek.u8() >> 4;
        return version == 4 ? kIpv4 : version == 6 ? kIpv6 : uint16_t{0};
    };
    switch (link_type) {
        case 1: { // Ethernet: destination MAC, source MAC, EtherType
            in.skip(12);
            uint16_t type = in.u16();
            while (type == 0x8100 || type == 0x88A8) { // VLAN tags
                in.skip(2);
                type = in.u16();
            }
            return type;
        }
        case 0: // BSD loopback
            in.skip(4);
            return type_from_ip_version();
        case 12:
        case 101: // no link header
            return type_from_ip_version();
        case 113: // Linux "any" interface
            in.skip(14);
            return in.u16();
        case 276: { // Linux "any" interface, version 2
            uint16_t type = in.u16();
            in.skip(18);
            return type;
        }
        default: return 0;
    }
}

// Checks a TCP or UDP checksum. It also covers a "pseudo header" of the IP
// addresses, protocol and length, which catches packets delivered to the wrong host.
Checksum check_transport(ByteView addresses, uint8_t protocol, ByteView segment,
                         size_t checksum_offset) {
    uint32_t pseudo = ones_complement_sum(addresses);
    pseudo += protocol;
    pseudo += static_cast<uint32_t>(segment.size() >> 16);
    pseudo += static_cast<uint32_t>(segment.size() & 0xffff);

    if (ones_complement_sum(segment, pseudo) == 0xffff) return Checksum::Valid;

    // With checksum offload the kernel stores only the pseudo header sum and the
    // network card finishes it. A capture on the sending machine sees it unfinished.
    uint16_t stored = static_cast<uint16_t>(segment[checksum_offset] << 8 |
                                            segment[checksum_offset + 1]);
    if (stored == ones_complement_sum({}, pseudo)) return Checksum::Offloaded;
    return Checksum::Invalid;
}

bool parse_transport(uint8_t protocol, ByteView addresses, ByteView segment, bool complete,
                     Packet& packet) {
    ByteReader in(segment);
    packet.source_port = in.u16();
    packet.destination_port = in.u16();

    if (protocol == IPPROTO_TCP) {
        packet.sequence = in.u32();
        in.skip(4); // acknowledgement number
        size_t header_size = (in.u8() >> 4) * 4u;
        uint8_t flags = in.u8();
        in.skip(6); // window, checksum, urgent pointer
        if (!in.ok() || header_size < 20) return false;
        in.skip(header_size - 20); // options
        if (!in.ok()) return false;
        packet.transport = Transport::Tcp;
        packet.syn = flags & 0x02;
        packet.ack = flags & 0x10;
        packet.fin = flags & 0x01;
        packet.reset = flags & 0x04;
        packet.payload = segment.subspan(header_size);
        if (complete)
            packet.transport_checksum = check_transport(addresses, protocol, segment, 16);
        return true;
    }

    uint16_t length = in.u16();
    uint16_t checksum = in.u16();
    if (!in.ok() || length < 8) return false;
    packet.transport = Transport::Udp;
    segment = segment.first(std::min<size_t>(length, segment.size()));
    packet.payload = segment.subspan(8);
    bool unused = checksum == 0; // allowed for UDP over IPv4
    if (complete && !unused && segment.size() == length)
        packet.transport_checksum = check_transport(addresses, protocol, segment, 6);
    return true;
}

ParseStatus parse_ipv4(ByteView data, bool truncated, Packet& packet) {
    ByteReader in(data);
    uint8_t first = in.u8();
    size_t header_size = (first & 0x0f) * 4u;
    in.skip(1);
    size_t total_size = in.u16();
    uint16_t id = in.u16();
    uint16_t fragment = in.u16();
    in.skip(1);
    uint8_t protocol = in.u8();
    in.skip(2);
    ByteView addresses = in.take(8);
    if (!in.ok() || first >> 4 != 4 || header_size < 20 || header_size > data.size())
        return ParseStatus::Malformed;

    // A total length of 0 appears when the network card splits large sends itself.
    if (total_size == 0) total_size = data.size();
    if (total_size < header_size) return ParseStatus::Malformed;
    if (total_size > data.size() && !truncated) return ParseStatus::Malformed;
    bool complete = total_size <= data.size();
    data = data.first(std::min(total_size, data.size())); // drops Ethernet padding

    packet.source = address_text(AF_INET, addresses.first(4));
    packet.destination = address_text(AF_INET, addresses.subspan(4));
    packet.ip_checksum = ones_complement_sum(data.first(header_size)) == 0xffff
                             ? Checksum::Valid
                             : Checksum::Invalid;

    constexpr uint16_t kMoreFragments = 0x2000, kOffsetMask = 0x1fff;
    packet.fragment = fragment & (kMoreFragments | kOffsetMask);
    if (packet.fragment && complete)
        packet.ipv4_fragment = Ipv4Fragment{id,
                                            protocol,
                                            (fragment & kOffsetMask) * size_t{8},
                                            (fragment & kMoreFragments) != 0,
                                            data.first(header_size),
                                            data.subspan(header_size)};
    if (packet.fragment || (protocol != IPPROTO_TCP && protocol != IPPROTO_UDP))
        return ParseStatus::Ok;
    return parse_transport(protocol, addresses, data.subspan(header_size), complete, packet)
               ? ParseStatus::Ok
               : ParseStatus::Malformed;
}

ParseStatus parse_ipv6(ByteView data, bool truncated, Packet& packet) {
    ByteReader in(data);
    uint8_t first = in.u8();
    in.skip(3);
    size_t payload_size = in.u16();
    uint8_t next = in.u8();
    in.skip(1);
    ByteView addresses = in.take(32);
    if (!in.ok() || first >> 4 != 6) return ParseStatus::Malformed;

    packet.source = address_text(AF_INET6, addresses.first(16));
    packet.destination = address_text(AF_INET6, addresses.subspan(16));

    if (payload_size == 0) payload_size = in.remaining();
    if (payload_size > in.remaining() && !truncated) return ParseStatus::Malformed;
    bool complete = payload_size <= in.remaining();
    ByteView body = in.take(std::min(payload_size, in.remaining()));

    // Optional extension headers sit between the IPv6 header and TCP or UDP.
    constexpr uint8_t kHopByHop = 0, kRouting = 43, kFragment = 44, kDestination = 60;
    while (next == kHopByHop || next == kRouting || next == kDestination) {
        ByteReader extension(body);
        next = extension.u8();
        size_t size = (extension.u8() + 1u) * 8u;
        if (!extension.ok() || size > body.size()) return ParseStatus::Malformed;
        body = body.subspan(size);
    }
    packet.fragment = next == kFragment;
    if (next != IPPROTO_TCP && next != IPPROTO_UDP) return ParseStatus::Ok;
    return parse_transport(next, addresses, body, complete, packet) ? ParseStatus::Ok
                                                                    : ParseStatus::Malformed;
}

} // namespace

uint16_t ones_complement_sum(ByteView data, uint32_t start) {
    uint64_t sum = start;
    for (size_t i = 0; i < data.size(); i += 2) {
        sum += static_cast<uint32_t>(data[i]) << 8;
        if (i + 1 < data.size()) sum += data[i + 1];
    }
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16); // carries wrap around
    return static_cast<uint16_t>(sum);
}

ParseStatus parse_packet(const RawPacket& raw, Packet& packet) {
    packet.timestamp = raw.timestamp;
    ByteReader in(raw.data);
    uint16_t type = parse_link_header(raw.link_type, in);
    if (!in.ok()) return ParseStatus::Malformed;
    ByteView rest = in.take(in.remaining());
    if (type == kIpv4) return parse_ipv4(rest, raw.truncated(), packet);
    if (type == kIpv6) return parse_ipv6(rest, raw.truncated(), packet);
    return ParseStatus::NotIp;
}
