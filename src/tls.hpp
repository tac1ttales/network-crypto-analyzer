// Reads the unencrypted parts of a TLS connection: who is calling whom, which
// version and cipher they agreed on, and (before TLS 1.3) the certificate.
#pragma once

#include "bytes.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

struct ClientHello {
    uint16_t max_version = 0;
    std::vector<uint16_t> cipher_suites;
    std::string server_name;
};

struct ServerHello {
    uint16_t version = 0;
    uint16_t cipher_suite = 0;
};

// What one side of the connection sent.
struct TlsStream {
    std::optional<ClientHello> client_hello;
    std::optional<ServerHello> server_hello;
    Bytes certificate; // the server's own certificate in DER form
    size_t hello_at = 0, certificate_at = 0; // positions in the stream
    size_t data_records = 0;
    size_t data_bytes = 0;  // encrypted application data, without record headers
    size_t total_bytes = 0; // everything, headers included
};

// Finds where TLS begins. Usually 0, but protocols such as SMTP start in plain
// text and upgrade with STARTTLS. Empty if the stream has no TLS handshake.
std::optional<size_t> find_tls_start(ByteView stream);

TlsStream parse_tls(ByteView stream);

std::string tls_version_name(uint16_t version);
