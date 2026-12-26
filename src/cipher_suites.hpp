// Names the TLS cipher suites and says what is wrong with the weak ones.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

enum class Severity { Info, Low, Medium, High, Critical };
const char* severity_name(Severity severity);

struct Weakness {
    Severity severity;
    std::string code; // stable identifier used in reports
    std::string reason;
};

// "TLS_AES_128_GCM_SHA256", or "Unknown (0x1234)".
std::string cipher_suite_name(uint16_t id);
bool cipher_suite_known(uint16_t id);

// Reserved values that browsers and libraries send as signals, not real ciphers.
bool is_signalling_value(uint16_t id);

// Empty for a suite with no known problem.
std::vector<Weakness> cipher_suite_weaknesses(uint16_t id);

// Bytes that a TLS record adds to the data inside it, besides the 5-byte header.
// CBC adds 1 to 16 bytes of padding that cannot be seen from outside, so for CBC
// suites this is the minimum. `version` is the wire value, e.g. 0x0303 for TLS 1.2.
size_t record_expansion(uint16_t suite, uint16_t version);
