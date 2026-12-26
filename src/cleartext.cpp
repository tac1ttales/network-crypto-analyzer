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
