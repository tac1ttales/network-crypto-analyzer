// Recognises protocols that send their data unencrypted.
#pragma once

#include "bytes.hpp"
#include "flow.hpp"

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

// Telnet has no login command to search for: the server prints "Password:" and the
// user types. Returns where in the client's data the answer to that prompt starts.
std::optional<size_t> find_telnet_login(const TcpStream& client, const TcpStream& server);
