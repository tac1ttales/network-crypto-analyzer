#include "tls.hpp"

#include <algorithm>
#include <cstdio>
#include <iterator>
#include <map>

namespace {

enum RecordType : uint8_t { kChangeCipherSpec = 20, kAlert = 21, kHandshake = 22, kData = 23 };
enum HandshakeType : uint8_t { kClientHello = 1, kServerHello = 2, kCertificate = 11 };
enum Extension : uint16_t { kServerName = 0, kSupportedVersions = 43 };

constexpr size_t kMaxRecord = (1u << 14) + 2048; // RFC 5246 section 6.2.3

// Calls handle(type, body) for each extension. Extensions are optional.
template <typename Handler>
void each_extension(ByteReader& in, Handler handle) {
    if (in.remaining() < 2) return;
    ByteReader list(in.take(in.u16()));
    while (list.remaining() >= 4) {
        uint16_t type = list.u16();
        ByteView body = list.take(list.u16());
        if (!list.ok()) return;
        handle(type, ByteReader(body));
    }
}

std::optional<ClientHello> parse_client_hello(ByteView body) {
    ByteReader in(body);
    ClientHello hello;
    hello.max_version = in.u16();
    in.skip(32);      // random
    in.skip(in.u8()); // session id
    ByteReader suites(in.take(in.u16()));
    in.skip(in.u8()); // compression methods
    if (!in.ok()) return std::nullopt;
    while (suites.remaining() >= 2) hello.cipher_suites.push_back(suites.u16());

    each_extension(in, [&hello](uint16_t type, ByteReader ext) {
        if (type == kServerName) {
            ext.skip(3); // list length, name type
            ByteView name = ext.take(ext.u16());
            if (ext.ok()) hello.server_name = to_text(name);
        } else if (type == kSupportedVersions) {
            // TLS 1.3 clients claim 1.2 in the old field, because some servers
            // reject numbers they do not know. The real list is here.
            ByteReader versions(ext.take(ext.u8()));
            while (versions.remaining() >= 2) {
                uint16_t version = versions.u16();
                if (version <= 0x0304) // skips GREASE and draft numbers
                    hello.max_version = std::max(hello.max_version, version);
            }
        }
    });
    return hello;
}

std::optional<ServerHello> parse_server_hello(ByteView body) {
    ByteReader in(body);
    ServerHello hello;
    hello.version = in.u16();
    in.skip(32);      // random
    in.skip(in.u8()); // session id
    hello.cipher_suite = in.u16();
    in.skip(1); // compression method
    if (!in.ok()) return std::nullopt;

    each_extension(in, [&hello](uint16_t type, ByteReader ext) {
        if (type == kSupportedVersions && ext.remaining() >= 2) hello.version = ext.u16();
    });
    return hello;
}

Bytes first_certificate(ByteView body) {
    ByteReader in(body);
    in.skip(3); // length of the whole chain
    ByteView certificate = in.take(in.u24());
    return {certificate.begin(), certificate.end()};
}

// `pieces` maps a position in `messages` to the position in the TCP stream of the
// record it came from.
void parse_handshake(ByteView messages, const std::map<size_t, size_t>& pieces,
                     TlsStream& result) {
    ByteReader in(messages);
    while (in.remaining() >= 4) {
        size_t stream_position = std::prev(pieces.upper_bound(in.offset()))->second;
        uint8_t type = in.u8();
        ByteView body = in.take(in.u24());
        if (!in.ok()) return;
        if (type == kClientHello && !result.client_hello) {
            result.client_hello = parse_client_hello(body);
            result.hello_at = stream_position;
        } else if (type == kServerHello && !result.server_hello) {
            result.server_hello = parse_server_hello(body);
            result.hello_at = stream_position;
        } else if (type == kCertificate && result.certificate.empty()) {
            result.certificate = first_certificate(body);
            result.certificate_at = stream_position;
        }
    }
}

} // namespace

std::optional<size_t> find_tls_start(ByteView stream) {
    constexpr size_t kSearchLimit = 64 * 1024;
    size_t limit = std::min(stream.size(), kSearchLimit);
    for (size_t i = 0; i + 9 <= limit; i++) {
        ByteReader in(stream.subspan(i));
        if (in.u8() != kHandshake || in.u8() != 3 || in.u8() > 4) continue;
        size_t record_size = in.u16();
        uint8_t type = in.u8();
        if (record_size < 4 || record_size > kMaxRecord) continue;
        if (type != kClientHello && type != kServerHello) continue;
        // These bytes could be a coincidence. Only a hello that parses counts.
        ByteView start = stream.subspan(i, std::min(stream.size() - i, kMaxRecord + 5));
        TlsStream parsed = parse_tls(start);
        if (parsed.client_hello || parsed.server_hello) return i;
    }
    return std::nullopt;
}

TlsStream parse_tls(ByteView stream) {
    TlsStream result;
    Bytes handshake; // one message can span several records
    std::map<size_t, size_t> pieces;
    bool encrypted = false;
    ByteReader in(stream);

    while (in.remaining() >= 5) {
        uint8_t type = in.u8();
        uint8_t major = in.u8();
        in.skip(1);
        uint16_t length = in.u16();
        if (type < kChangeCipherSpec || type > kData || major != 3 || length > kMaxRecord) break;
        ByteView body = in.take(length);
        if (!in.ok()) break;

        result.total_bytes += 5 + length;
        if (type == kChangeCipherSpec) {
            encrypted = true; // handshake records after this are unreadable
        } else if (type == kHandshake && !encrypted) {
            if (!body.empty()) pieces[handshake.size()] = in.offset() - length;
            handshake.insert(handshake.end(), body.begin(), body.end());
        } else if (type == kData) {
            result.data_records++;
            result.data_bytes += length;
        }
    }
    parse_handshake(handshake, pieces, result);
    return result;
}

std::string tls_version_name(uint16_t version) {
    switch (version) {
        case 0x0300: return "SSL 3.0";
        case 0x0301: return "TLS 1.0";
        case 0x0302: return "TLS 1.1";
        case 0x0303: return "TLS 1.2";
        case 0x0304: return "TLS 1.3";
    }
    char text[32];
    std::snprintf(text, sizeof text, "Unknown (0x%04X)", version);
    return text;
}
