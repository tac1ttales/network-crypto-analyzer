// Recognises protocols that send their data unencrypted.
#pragma once

#include "bytes.hpp"

#include <optional>
#include <string>

struct CleartextProtocol {
    std::string name;
    // Where a login was sent in readable form, as a position in the client's data.
    std::optional<size_t> login_at;
};

// Looks at the content first, so services on unusual ports are still found.
std::optional<CleartextProtocol> detect_cleartext_tcp(ByteView client, ByteView server,
                                                      uint16_t server_port);
std::optional<CleartextProtocol> detect_cleartext_udp(ByteView datagram, uint16_t server_port);
