// Runs every check over a capture and collects the results.
#pragma once

#include "capture.hpp"
#include "checks.hpp"

#include <string>
#include <vector>

struct Report {
    std::string sha256; // of the capture file, to show later that it is unchanged
    size_t packets = 0, not_ip = 0, malformed = 0, fragments = 0;
    size_t reassembled = 0; // packets put back together from fragments
    size_t checksums_valid = 0, checksums_invalid = 0, checksums_offloaded = 0;
    double duration = 0;
    bool damaged = false;
    std::vector<FlowSummary> flows;
    std::vector<Finding> findings; // most severe first
};

Report analyze(ByteView file);
