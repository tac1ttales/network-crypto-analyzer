// Runs every check over a capture and collects the results.
#pragma once

#include "capture.hpp"
#include "cipher_suites.hpp"

#include <string>
#include <vector>

struct Finding {
    Severity severity;
    std::string code;
    std::string detail;
    size_t packet = 0;     // where to look, as numbered by Wireshark; 0 if no single place
    std::string flow = {}; // empty if it is about the whole capture
};

struct FlowSummary {
    std::string name;
    std::string protocol;     // "TLS 1.2", "HTTP", "tcp" when not recognised
    std::string cipher_suite; // TLS only, like the fields below
    std::string server_name;
    size_t packets = 0;
    size_t payload_bytes = 0;
    size_t tls_bytes = 0;
    // Handshake, record headers, nonces and tags. This is a minimum: TLS 1.3 hides which
    // records belong to the handshake, and CBC hides how much padding was added.
    size_t tls_overhead = 0;
};

struct Report {
    std::string sha256; // of the capture file, to show later that it is unchanged
    size_t packets = 0, not_ip = 0, malformed = 0, fragments = 0;
    size_t checksums_valid = 0, checksums_invalid = 0, checksums_offloaded = 0;
    double duration = 0;
    bool damaged = false;
    std::vector<FlowSummary> flows;
    std::vector<Finding> findings; // most severe first
};

Report analyze(ByteView file);
