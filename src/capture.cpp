#include "capture.hpp"

#include <cmath>
#include <fstream>
#include <iterator>
#include <stdexcept>

namespace {

// Capture files are written in the byte order of the machine that made them, so
// unlike network data the order has to be detected from a magic number.
class FileReader {
public:
    FileReader(ByteView data, bool little) : reader_(data), little_(little) {}

    uint16_t u16() {
        uint16_t v = reader_.u16();
        return little_ ? static_cast<uint16_t>((v >> 8) | (v << 8)) : v;
    }
    uint32_t u32() {
        uint32_t v = reader_.u32();
        if (!little_) return v;
        return (v >> 24) | ((v >> 8) & 0xff00) | ((v << 8) & 0xff0000) | (v << 24);
    }
    ByteView take(size_t n) { return reader_.take(n); }
    void skip(size_t n) { reader_.skip(n); }
    bool ok() const { return reader_.ok(); }
    size_t remaining() const { return reader_.remaining(); }

private:
    ByteReader reader_;
    bool little_;
};

RawPacket make_packet(double time, uint32_t link_type, uint32_t original, ByteView data) {
    return {time, link_type, original, Bytes(data.begin(), data.end())};
}

// pcap: a 24-byte file header, then [16-byte record header][packet] repeated.
Capture parse_pcap(ByteView file, bool little, bool nanoseconds) {
    Capture capture;
    FileReader in(file, little);
    in.skip(20); // magic, version, time zone, accuracy, snap length
    uint32_t link_type = in.u32() & 0xffff;
    if (!in.ok()) throw std::runtime_error("pcap header is incomplete");

    while (in.remaining() > 0) {
        uint32_t seconds = in.u32();
        uint32_t fraction = in.u32();
        uint32_t captured = in.u32();
        uint32_t original = in.u32();
        ByteView data = in.take(captured);
        if (!in.ok()) {
            capture.damaged = true;
            break;
        }
        double time = seconds + fraction / (nanoseconds ? 1e9 : 1e6);
        capture.packets.push_back(make_packet(time, link_type, original, data));
    }
    return capture;
}

struct Interface {
    uint32_t link_type = 0;
    double seconds_per_tick = 1e-6;
};

Interface parse_interface(FileReader block) {
    Interface result;
    result.link_type = block.u16();
    block.skip(6); // reserved, snap length
    while (block.remaining() >= 4) {
        uint16_t code = block.u16();
        uint16_t length = block.u16();
        ByteView value = block.take(length);
        block.skip((4 - length % 4) % 4);
        if (code == 0 || !block.ok()) break;
        if (code == 9 && length == 1) { // if_tsresol: the clock's precision
            int exponent = value[0] & 0x7f;
            result.seconds_per_tick = std::pow(value[0] & 0x80 ? 2.0 : 10.0, -exponent);
        }
    }
    return result;
}

// pcapng: a list of blocks, each [type][length][body][length again].
Capture parse_pcapng(ByteView file) {
    constexpr uint32_t kSection = 0x0A0D0D0A, kInterface = 1, kSimple = 3, kEnhanced = 6;
    Capture capture;
    std::vector<Interface> interfaces;
    bool little = true;
    size_t offset = 0;

    while (offset < file.size()) {
        ByteView rest = file.subspan(offset);
        if (rest.size() < 12) {
            capture.damaged = true;
            break;
        }
        // The section type reads the same in both byte orders. The byte-order
        // mark that follows it says how to read everything else.
        if (ByteReader(rest).u32() == kSection) {
            little = rest[8] == 0x4D;
            interfaces.clear();
        }
        FileReader header(rest, little);
        uint32_t type = header.u32();
        uint32_t length = header.u32();
        if (length < 12 || length % 4 != 0 || length > rest.size()) {
            capture.damaged = true;
            break;
        }
        FileReader body(rest.subspan(8, length - 12), little);

        if (type == kInterface) {
            interfaces.push_back(parse_interface(body));
        } else if (type == kEnhanced) {
            uint32_t interface = body.u32();
            uint64_t ticks = static_cast<uint64_t>(body.u32()) << 32;
            ticks |= body.u32();
            uint32_t captured = body.u32();
            uint32_t original = body.u32();
            ByteView data = body.take(captured);
            if (body.ok() && interface < interfaces.size()) {
                const Interface& source = interfaces[interface];
                capture.packets.push_back(make_packet(ticks * source.seconds_per_tick,
                                                      source.link_type, original, data));
            } else {
                capture.damaged = true;
            }
        } else if (type == kSimple && !interfaces.empty()) {
            uint32_t original = body.u32();
            ByteView data = body.take(std::min<size_t>(original, body.remaining()));
            if (body.ok())
                capture.packets.push_back(
                    make_packet(0, interfaces[0].link_type, original, data));
        }
        offset += length;
    }
    return capture;
}

} // namespace

Capture parse_capture(ByteView file) {
    switch (ByteReader(file).u32()) {
        case 0xA1B2C3D4: return parse_pcap(file, false, false);
        case 0xD4C3B2A1: return parse_pcap(file, true, false);
        case 0xA1B23C4D: return parse_pcap(file, false, true);
        case 0x4D3CB2A1: return parse_pcap(file, true, true);
        case 0x0A0D0D0A: return parse_pcapng(file);
        default: throw std::runtime_error("not a pcap or pcapng file");
    }
}

Bytes read_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open " + path);
    Bytes data{std::istreambuf_iterator<char>(in), {}};
    if (in.bad()) throw std::runtime_error("cannot read " + path);
    return data;
}
