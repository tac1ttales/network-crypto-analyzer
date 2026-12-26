// Bounds-checked reading of untrusted bytes.
//
// Every parser in this project reads through ByteReader and never indexes a raw
// pointer. A read past the end returns 0 and sets a "failed" flag that stays set,
// so a parser can read a whole header and check ok() once at the end.
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

using Bytes = std::vector<uint8_t>;
using ByteView = std::span<const uint8_t>;

class ByteReader {
public:
    explicit ByteReader(ByteView data) : data_(data) {}

    bool ok() const { return !failed_; }
    size_t offset() const { return offset_; }
    size_t remaining() const { return data_.size() - offset_; }

    // Network protocols send the most significant byte first ("big endian").
    uint8_t u8() { return static_cast<uint8_t>(big_endian(1)); }
    uint16_t u16() { return static_cast<uint16_t>(big_endian(2)); }
    uint32_t u24() { return big_endian(3); }
    uint32_t u32() { return big_endian(4); }

    ByteView take(size_t count) {
        if (failed_ || count > remaining()) {
            failed_ = true;
            return {};
        }
        ByteView view = data_.subspan(offset_, count);
        offset_ += count;
        return view;
    }

    void skip(size_t count) { take(count); }

private:
    uint32_t big_endian(size_t count) {
        uint32_t value = 0;
        for (uint8_t byte : take(count)) value = (value << 8) | byte;
        return value;
    }

    ByteView data_;
    size_t offset_ = 0;
    bool failed_ = false;
};

inline std::string to_text(ByteView data) { return {data.begin(), data.end()}; }
