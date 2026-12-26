#include "cleartext.hpp"

#include <algorithm>
#include <cctype>
#include <string_view>

namespace {

std::string upper_text(ByteView data) {
    constexpr size_t kSearchLimit = 256 * 1024;
    std::string text = to_text(data.first(std::min(data.size(), kSearchLimit)));
    std::transform(text.begin(), text.end(), text.begin(),
                   [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    return text;
}

using Position = std::optional<size_t>;

Position find_text(std::string_view text, std::string_view wanted) {
    size_t at = text.find(wanted);
    return at == std::string_view::npos ? Position{} : at;
}

// Finds the first line that starts with the given (upper case) text.
Position find_line(std::string_view text, std::string_view start) {
    if (text.starts_with(start)) return 0;
    Position newline = find_text(text, "\n" + std::string(start));
    return newline ? Position(*newline + 1) : Position{};
}

bool is_http_request(std::string_view client) {
    std::string_view line = client.substr(0, client.find('\n'));
    if (line.find(" HTTP/1.") == std::string_view::npos) return false;
    for (std::string_view method :
         {"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "})
        if (line.starts_with(method)) return true;
    return false;
}

bool is_telnet_negotiation(ByteView data) { // IAC WILL/WONT/DO/DONT
    return data.size() >= 3 && data[0] == 0xff && data[1] >= 0xfb && data[1] <= 0xfe;
}

// Telnet mixes commands into the typed text. Each starts with the byte 255 (IAC).
// Returns the position of the next typed character, or the end of the data.
size_t next_typed_character(ByteView data, size_t at) {
    constexpr uint8_t kSubnegotiationEnd = 240, kSubnegotiation = 250, kWill = 251, kIac = 255;
    while (at < data.size()) {
        if (data[at] == '\r' || data[at] == '\n' || data[at] == 0) {
            at++; // Enter alone is not an answer
        } else if (data[at] != kIac) {
            return at;
        } else if (at + 1 < data.size() && data[at + 1] == kSubnegotiation) {
            at += 2; // runs until IAC SE
            while (at + 1 < data.size() &&
                   !(data[at] == kIac && data[at + 1] == kSubnegotiationEnd))
                at++;
            at += 2;
        } else {
            // WILL, WONT, DO and DONT are followed by an option number.
            at += at + 1 < data.size() && data[at + 1] >= kWill ? 3 : 2;
        }
    }
    return data.size();
}

} // namespace

std::optional<CleartextProtocol> detect_cleartext_tcp(ByteView client_data, ByteView server_data,
                                                      uint16_t server_port) {
    if (client_data.empty() && server_data.empty()) return std::nullopt;
    if (is_telnet_negotiation(client_data) || is_telnet_negotiation(server_data) ||
        server_port == 23)
        return CleartextProtocol{"Telnet", {}};

    std::string client = upper_text(client_data);
    std::string server = upper_text(server_data);

    if (is_http_request(client) || server.starts_with("HTTP/1."))
        return CleartextProtocol{"HTTP", find_line(client, "AUTHORIZATION: BASIC ")};
    if (server.starts_with("+OK"))
        return CleartextProtocol{"POP3", find_line(client, "PASS ")};
    if (server.starts_with("* OK")) {
        // IMAP commands start with a tag the client makes up: "a1 LOGIN user pass"
        return CleartextProtocol{"IMAP", find_text(client, " LOGIN ")};
    }
    if (server.starts_with("220")) { // both SMTP and FTP greet with 220
        if (find_line(client, "EHLO ") || find_line(client, "HELO ") || server_port == 25 ||
            server_port == 587) {
            Position plain = find_line(client, "AUTH PLAIN");
            return CleartextProtocol{
                "SMTP", plain ? plain : find_line(client, "AUTH LOGIN")};
        }
        return CleartextProtocol{"FTP", find_line(client, "PASS ")};
    }
    return std::nullopt;
}

std::optional<CleartextProtocol> detect_cleartext_udp(ByteView data, uint16_t server_port) {
    if (data.empty()) return std::nullopt;
    if (server_port == 53) return CleartextProtocol{"DNS", {}};
    if (server_port == 69) return CleartextProtocol{"TFTP", {}};
    if (server_port == 161 || server_port == 162) {
        // SEQUENCE { INTEGER version, OCTET STRING community, ... }. Versions 1 and
        // 2c (0 and 1 here) use the readable community string as the password.
        ByteReader in(data);
        uint8_t sequence = in.u8();
        uint8_t length = in.u8();
        if (length & 0x80) in.skip(length & 0x7f);
        uint8_t type = in.u8(), size = in.u8(), version = in.u8();
        if (in.ok() && sequence == 0x30 && type == 2 && size == 1 && version <= 1)
            return CleartextProtocol{"SNMP v1/v2c", 0};
    }
    return std::nullopt;
}

std::optional<size_t> find_telnet_login(const TcpStream& client, const TcpStream& server) {
    Position prompt = find_text(upper_text(server.data()), "PASSWORD:");
    if (!prompt) return std::nullopt;
    // The two directions are separate streams. Packet numbers say what came first.
    Position answer = client.first_offset_after(server.packet_at(*prompt));
    if (!answer) return std::nullopt;
    size_t typed = next_typed_character(client.data(), *answer);
    return typed < client.data().size() ? Position(typed) : Position{};
}
