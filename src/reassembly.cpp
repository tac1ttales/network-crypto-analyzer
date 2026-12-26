#include "reassembly.hpp"

#include <algorithm>
#include <iterator>

namespace {

constexpr double kTimeout = 30.0; // Linux waits this long for missing fragments
constexpr size_t kMaxPending = 1000;
constexpr size_t kMaxPacket = 65535;

} // namespace

std::optional<RawPacket> Reassembler::add(const Packet& packet) {
    if (!packet.ipv4_fragment) return std::nullopt;
    const Ipv4Fragment& fragment = *packet.ipv4_fragment;
    size_t begin = fragment.offset, end = begin + fragment.data.size();
    // Offsets count in units of 8 bytes, so every part but the last must fit that.
    bool bad_size = fragment.more && fragment.data.size() % 8 != 0;
    if (fragment.data.empty() || bad_size || fragment.header.size() + end > kMaxPacket)
        return std::nullopt;

    remove_old(packet.timestamp);
    Key key{packet.source, packet.destination, fragment.protocol, fragment.id};
    if (!pending_.contains(key) && pending_.size() >= kMaxPending) return std::nullopt;
    Pending& pending = pending_[key];
    if (pending.parts.empty()) pending.start_time = packet.timestamp;

    // An exact repeat is harmless. Any other overlap is either broken or an attempt
    // to show us something different from what the receiver sees, so give up on it.
    auto same = pending.parts.find(begin);
    if (same != pending.parts.end() && std::ranges::equal(same->second, fragment.data))
        return std::nullopt;
    auto next = pending.parts.lower_bound(begin);
    bool overlaps = (next != pending.parts.end() && next->first < end) ||
                    (next != pending.parts.begin() &&
                     std::prev(next)->first + std::prev(next)->second.size() > begin);
    // Nothing may lie beyond the last fragment, whichever of the two came first.
    bool beyond_end = (pending.total && end > pending.total) ||
                      (!fragment.more && next != pending.parts.end());
    if (overlaps || beyond_end) {
        pending_.erase(key);
        return std::nullopt;
    }

    pending.parts[begin].assign(fragment.data.begin(), fragment.data.end());
    pending.received += fragment.data.size();
    if (begin == 0) pending.header.assign(fragment.header.begin(), fragment.header.end());
    if (!fragment.more) pending.total = end;
    // Nothing overlaps or lies beyond the end, so having the right number of bytes
    // means having them all.
    if (pending.total == 0 || pending.received != pending.total) return std::nullopt;

    Bytes whole = std::move(pending.header);
    size_t header_size = whole.size();
    for (const auto& [offset, part] : pending.parts)
        whole.insert(whole.end(), part.begin(), part.end());
    pending_.erase(key);

    auto put16 = [&whole](size_t at, size_t value) {
        whole[at] = static_cast<uint8_t>(value >> 8);
        whole[at + 1] = static_cast<uint8_t>(value);
    };
    put16(2, whole.size());
    put16(6, 0); // no longer a fragment
    put16(10, 0);
    put16(10, static_cast<uint16_t>(~ones_complement_sum(ByteView(whole).first(header_size))));
    constexpr uint32_t kNoLinkHeader = 101;
    uint32_t size = static_cast<uint32_t>(whole.size());
    return RawPacket{packet.timestamp, kNoLinkHeader, size, std::move(whole)};
}

void Reassembler::remove_old(double now) {
    std::erase_if(pending_, [now](const auto& entry) {
        return entry.second.start_time < now - kTimeout;
    });
}
