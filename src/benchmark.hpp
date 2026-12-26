// Measures what encryption costs, in speed and in extra bytes.
#pragma once

#include "bytes.hpp"

#include <ostream>
#include <string>
#include <vector>

struct Algorithm {
    std::string name;
    std::string openssl_cipher;
    bool authenticated; // AEAD: encrypts and detects tampering in one step
};

const std::vector<Algorithm>& benchmark_algorithms();

// Returns nonce + ciphertext + tag. Authentication is AEAD where the cipher has
// it, otherwise HMAC-SHA256 over the ciphertext (encrypt-then-MAC).
// `keys` holds a 32-byte encryption key and then a 32-byte MAC key.
Bytes seal(const Algorithm& algorithm, ByteView keys, ByteView plaintext);

// Throws std::runtime_error if the message was changed in any way.
Bytes open(const Algorithm& algorithm, ByteView keys, ByteView sealed);

void run_benchmark(std::ostream& out);
