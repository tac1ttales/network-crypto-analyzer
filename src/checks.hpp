// The checks for one connection. Used for capture files and for live traffic.
#pragma once

#include "cipher_suites.hpp"
#include "flow.hpp"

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

// Adds what is wrong with the connection, going by the data seen so far.
FlowSummary check_flow(const Flow& flow, std::vector<Finding>& findings);
