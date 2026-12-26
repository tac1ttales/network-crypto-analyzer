// Groups packets into conversations and puts TCP data back in order.
#pragma once

#include "packet.hpp"

#include <list>
#include <map>
#include <optional>
#include <string>
#include <vector>

// One direction of a TCP connection. Segments can arrive late, twice, or
// overlapping. The sequence number says where each one belongs.
class TcpStream {
public:
    void start_at(uint32_t first_sequence);
    void add(uint32_t sequence, ByteView payload, size_t packet_number = 0);

    const Bytes& data() const { return data_; }
    // Frees the memory and ignores any further data.
    void discard();

    // The number of the packet that delivered this byte of data().
    size_t packet_at(size_t offset) const;

    // Where the data that arrived after the given packet begins.
    std::optional<size_t> first_offset_after(size_t packet_number) const;
    // True if some bytes never showed up, or the stream was too long to keep.
    bool incomplete() const { return !waiting_.empty() || dropped_; }

private:
    struct Segment {
        size_t packet_number = 0;
        Bytes data;
    };
    void append(uint64_t offset, ByteView payload, size_t packet_number);

    std::optional<uint32_t> first_sequence_;
    Bytes data_;                      // everything received with no gaps
    std::map<size_t, size_t> packet_starts_; // offset in data_ -> packet number
    std::map<uint64_t, Segment> waiting_; // segments after a gap, by stream offset
    size_t waiting_size_ = 0;
    bool dropped_ = false;
    bool discarded_ = false;
};

struct Flow {
    Transport transport = Transport::None;
    std::string client, server;
    uint16_t client_port = 0, server_port = 0;
    double start_time = 0, last_time = 0;
    bool closed = false; // either side ended the connection
    size_t first_packet = 0; // number in the capture
    size_t packets = 0;
    size_t payload_bytes = 0;

    TcpStream from_client, from_server; // TCP
    Bytes first_datagram;               // UDP

    std::optional<uint32_t> client_syn;
    std::string name() const;
    std::string key; // the same for both directions
};

class FlowTable {
public:
    // Returns the connection that the packet belongs to, or nullptr if it has none.
    // The pointer stays valid until the connection is removed.
    Flow* add(const Packet& packet);
    const std::list<Flow>& flows() const { return flows_; }

    // Forgets connections with no packets since the given time.
    void remove_idle(double since);

private:
    std::list<Flow> flows_;
    std::map<std::string, std::list<Flow>::iterator> index_; // by connection key
};
