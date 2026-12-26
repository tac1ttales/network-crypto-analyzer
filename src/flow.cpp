#include "flow.hpp"

#include <algorithm>
#include <iterator>

namespace {

// Limits so that a hostile capture cannot use unlimited memory.
constexpr size_t kMaxStream = 64u << 20;
constexpr size_t kMaxWaiting = 4u << 20;

std::string endpoint(const std::string& address, uint16_t port) {
    bool ipv6 = address.find(':') != std::string::npos;
    return (ipv6 ? "[" + address + "]" : address) + ":" + std::to_string(port);
}

} // namespace

void TcpStream::start_at(uint32_t first_sequence) {
    if (!first_sequence_) first_sequence_ = first_sequence;
}

void TcpStream::add(uint32_t sequence, ByteView payload, size_t packet_number) {
    if (payload.empty() || discarded_) return;
    start_at(sequence); // capture began mid-connection, so there was no SYN

    // Sequence numbers wrap around at 2^32. The signed difference from the next
    // expected number is still correct across the wrap.
    uint32_t expected = *first_sequence_ + static_cast<uint32_t>(data_.size());
    int64_t offset = static_cast<int64_t>(data_.size()) +
                     static_cast<int32_t>(sequence - expected);
    if (offset < 0) {
        size_t before_start = static_cast<size_t>(-offset);
        if (before_start >= payload.size()) return;
        payload = payload.subspan(before_start);
        offset = 0;
    }

    if (static_cast<uint64_t>(offset) > data_.size()) {
        if (waiting_size_ + payload.size() > kMaxWaiting) {
            dropped_ = true;
            return;
        }
        Segment& segment = waiting_[offset];
        if (payload.size() > segment.data.size()) { // otherwise it is a repeat
            waiting_size_ += payload.size() - segment.data.size();
            segment.packet_number = packet_number;
            segment.data.assign(payload.begin(), payload.end());
        }
        return;
    }

    append(offset, payload, packet_number);
    // The gap may be filled now, which releases segments that were waiting.
    while (!waiting_.empty() && waiting_.begin()->first <= data_.size()) {
        auto segment = waiting_.extract(waiting_.begin());
        waiting_size_ -= segment.mapped().data.size();
        append(segment.key(), segment.mapped().data, segment.mapped().packet_number);
    }
}

// Adds the part of the payload that is new. Where segments overlap, the copy
// that arrived first wins.
void TcpStream::append(uint64_t offset, ByteView payload, size_t packet_number) {
    size_t already_have = data_.size() - offset;
    if (already_have >= payload.size()) return;
    payload = payload.subspan(already_have);
    size_t room = kMaxStream - data_.size();
    if (payload.size() > room) {
        dropped_ = true;
        payload = payload.first(room);
    }
    if (payload.empty()) return;
    packet_starts_[data_.size()] = packet_number;
    data_.insert(data_.end(), payload.begin(), payload.end());
}

void TcpStream::discard() {
    *this = TcpStream();
    discarded_ = true;
}

size_t TcpStream::packet_at(size_t offset) const {
    auto after = packet_starts_.upper_bound(offset);
    return after == packet_starts_.begin() ? 0 : std::prev(after)->second;
}

std::optional<size_t> TcpStream::first_offset_after(size_t packet_number) const {
    for (const auto& [offset, number] : packet_starts_)
        if (number > packet_number) return offset;
    return std::nullopt;
}

std::string Flow::name() const {
    return endpoint(client, client_port) + " -> " + endpoint(server, server_port);
}

Flow* FlowTable::add(const Packet& packet) {
    if (packet.transport == Transport::None) return nullptr;
    std::string from = endpoint(packet.source, packet.source_port);
    std::string to = endpoint(packet.destination, packet.destination_port);
    std::string protocol = packet.transport == Transport::Tcp ? "tcp " : "udp ";
    // Sorting the two ends gives both directions the same key.
    std::string key = protocol + std::min(from, to) + " " + std::max(from, to);

    bool opening = packet.syn && !packet.ack;
    auto found = index_.find(key);
    bool is_new = found == index_.end();
    if (!is_new && opening) {
        // The same ports with a different starting number is a new connection.
        // The same number is only a retransmitted SYN.
        const Flow& previous = *found->second;
        is_new = previous.client_syn != packet.sequence;
    }
    if (is_new) {
        // The client is whoever sends the SYN. Without one, assume that the
        // server is the side with the lower port number.
        bool reply = packet.syn ? packet.ack : packet.source_port < packet.destination_port;
        Flow flow;
        flow.transport = packet.transport;
        flow.first_packet = packet.number;
        flow.start_time = packet.timestamp;
        flow.client = reply ? packet.destination : packet.source;
        flow.server = reply ? packet.source : packet.destination;
        flow.client_port = reply ? packet.destination_port : packet.source_port;
        flow.server_port = reply ? packet.source_port : packet.destination_port;
        if (opening) flow.client_syn = packet.sequence;
        flow.key = key;
        flows_.push_back(std::move(flow));
        index_[key] = std::prev(flows_.end());
    }

    Flow& flow = *index_[key];
    flow.last_time = packet.timestamp;
    if (packet.fin || packet.reset) flow.closed = true;
    flow.packets++;
    flow.payload_bytes += packet.payload.size();
    if (packet.transport == Transport::Udp) {
        if (flow.first_datagram.empty())
            flow.first_datagram.assign(packet.payload.begin(), packet.payload.end());
        return &flow;
    }
    bool from_client = packet.source == flow.client && packet.source_port == flow.client_port;
    TcpStream& stream = from_client ? flow.from_client : flow.from_server;
    // A SYN uses up one sequence number, so data starts right after it.
    uint32_t data_sequence = packet.sequence + (packet.syn ? 1 : 0);
    if (packet.syn) stream.start_at(data_sequence);
    stream.add(data_sequence, packet.payload, packet.number);
    return &flow;
}

void FlowTable::remove_idle(double since) {
    for (auto flow = flows_.begin(); flow != flows_.end();) {
        if (flow->last_time >= since) {
            ++flow;
            continue;
        }
        auto indexed = index_.find(flow->key);
        // A newer connection may have taken over the same key.
        if (indexed != index_.end() && indexed->second == flow) index_.erase(indexed);
        flow = flows_.erase(flow);
    }
}
