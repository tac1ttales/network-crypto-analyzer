// Puts IPv4 packets that were split into fragments back together.
//
// A packet too big for a link is cut into fragments. Only the first one has the TCP
// or UDP header, so none of them means much alone. Splitting an attack across
// fragments is also an old way to get past tools that look at one packet at a time.
#pragma once

#include "packet.hpp"

#include <map>
#include <optional>
#include <tuple>

class Reassembler {
public:
    // Returns the whole packet when this fragment is the last one missing. It has
    // no link header, and its checksum and length are filled in again.
    std::optional<RawPacket> add(const Packet& packet);

    size_t waiting() const { return pending_.size(); }

private:
    // Fragments of one packet share these. The id alone is reused quickly.
    using Key = std::tuple<std::string, std::string, uint8_t, uint16_t>;

    struct Pending {
        double start_time = 0;
        Bytes header;                  // from the first fragment
        std::map<size_t, Bytes> parts; // by offset
        size_t received = 0;
        size_t total = 0; // known once the last fragment arrives
    };

    void remove_old(double now);

    std::map<Key, Pending> pending_;
};
