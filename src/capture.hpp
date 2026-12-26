// Reads capture files: classic .pcap (tcpdump) and .pcapng (Wireshark's default).
#pragma once

#include "bytes.hpp"

#include <string>

struct RawPacket {
    double timestamp = 0;       // seconds since 1970
    uint32_t link_type = 0;     // what the first header is, e.g. 1 = Ethernet
    uint32_t original_size = 0; // size on the wire; larger than data if truncated
    Bytes data;

    bool truncated() const { return original_size > data.size(); }
};

struct Capture {
    std::vector<RawPacket> packets;
    bool damaged = false; // the file ended or broke part way through
};

// Throws std::runtime_error if the data is not a capture file at all.
Capture parse_capture(ByteView file);

// Throws std::runtime_error if the file cannot be read.
Bytes read_file(const std::string& path);
