// Analyzes traffic while it is still arriving.
//
// With a file, every connection can be judged when all of it is known. Live, there
// are three extra problems:
//   1. A connection has to be judged again as more of it arrives, and the same
//      warning must not be repeated each time.
//   2. An early verdict can be wrong. Mail connections start as plain text and
//      then switch to TLS, so "not encrypted" has to wait a moment.
//   3. Traffic never ends, so data must be forgotten or memory would run out.
#pragma once

#include "checks.hpp"
#include "flow.hpp"
#include "packet.hpp"
#include "reassembly.hpp"

#include <cstddef>
#include <map>
#include <set>
#include <string>
#include <vector>

class LiveAnalyzer {
public:
    // Returns warnings that are new. `packet` is filled in for display, and its
    // status says if it could be read.
    std::vector<Finding> add(const RawPacket& raw, Packet& packet, ParseStatus& status);

    // Call regularly, also when no packets arrive. Returns warnings that were
    // waiting for more evidence and are now certain enough.
    std::vector<Finding> tick(double now);

    size_t packets() const { return packets_; }
    size_t connections() const { return connections_; }
    size_t active_connections() const { return table_.flows().size(); }

private:
    struct State {
        bool waiting = false;  // a warning is being held back
        bool finished = false; // nothing more to learn, data discarded
    };

    std::vector<Finding> judge(Flow& flow, double now);

    std::vector<Finding> add_to_flow(const Packet& packet);

    Reassembler reassembler_;
    FlowTable table_;
    std::map<Flow*, State> states_;
    std::set<std::string> reported_; // warnings already given, one per server
    size_t packets_ = 0, connections_ = 0;
    double last_tick_ = 0, last_cleanup_ = 0;
};
