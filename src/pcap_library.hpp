// Live capture through libpcap (Linux, macOS) or Npcap (Windows).
//
// The library is loaded when it is needed instead of being linked in. One program
// file then works everywhere, and analyzing files needs no capture library at all.
#pragma once

#include "capture.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

struct Device {
    std::string name;        // what the system calls it
    std::string description; // may be empty
    std::vector<std::string> addresses;
};

std::vector<Device> find_devices();

class LiveCapture {
public:
    // Throws std::runtime_error with advice if the device cannot be opened.
    explicit LiveCapture(const std::string& device);
    ~LiveCapture();

    // The next packet, or empty if none is waiting. Never blocks.
    std::optional<RawPacket> next();

    // Packets lost because we did not read them fast enough.
    size_t dropped() const;

private:
    struct Handle;
    std::unique_ptr<Handle> handle_;
};
