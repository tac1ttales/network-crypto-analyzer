#include "benchmark.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <chrono>
#include <iomanip>
#include <memory>
#include <stdexcept>

namespace {

constexpr size_t kAeadTag = 16, kMacTag = 32, kKey = 32;

void require(bool success, const char* step) {
    if (!success) throw std::runtime_error(std::string("crypto failure: ") + step);
}

struct CipherContext {
    const EVP_CIPHER* cipher;
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> context;
    size_t nonce_size;

    explicit CipherContext(const Algorithm& algorithm)
        : cipher(EVP_get_cipherbyname(algorithm.openssl_cipher.c_str())),
          context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free) {
        require(cipher && context, "cipher not available");
        nonce_size = static_cast<size_t>(EVP_CIPHER_get_iv_length(cipher));
    }
};

Bytes hmac(ByteView keys, ByteView message) {
    Bytes tag(kMacTag);
    unsigned int size = 0;
    ByteView key = keys.subspan(kKey, kKey);
    require(HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()), message.data(),
                 message.size(), tag.data(), &size),
            "HMAC");
    return tag;
}

} // namespace

const std::vector<Algorithm>& benchmark_algorithms() {
    static const std::vector<Algorithm> algorithms = {
        {"AES-128-GCM", "aes-128-gcm", true},
        {"AES-256-GCM", "aes-256-gcm", true},
        {"ChaCha20-Poly1305", "chacha20-poly1305", true},
        {"AES-256-CBC + HMAC", "aes-256-cbc", false},
        {"3DES-CBC + HMAC", "des-ede3-cbc", false},
    };
    return algorithms;
}

Bytes seal(const Algorithm& algorithm, ByteView keys, ByteView plaintext) {
    require(keys.size() == 2 * kKey, "key size");
    CipherContext c(algorithm);
    // A nonce must never repeat with the same key, so each message gets a new one.
    Bytes out(c.nonce_size + plaintext.size() + EVP_MAX_BLOCK_LENGTH);
    require(RAND_bytes(out.data(), static_cast<int>(c.nonce_size)) == 1, "random nonce");

    int written = 0, final_size = 0;
    uint8_t* body = out.data() + c.nonce_size;
    require(EVP_EncryptInit_ex(c.context.get(), c.cipher, nullptr, keys.data(), out.data()) == 1,
            "encrypt setup");
    require(EVP_EncryptUpdate(c.context.get(), body, &written, plaintext.data(),
                              static_cast<int>(plaintext.size())) == 1,
            "encrypt");
    require(EVP_EncryptFinal_ex(c.context.get(), body + written, &final_size) == 1,
            "encrypt finish");
    out.resize(c.nonce_size + static_cast<size_t>(written + final_size));

    Bytes tag(kAeadTag);
    if (algorithm.authenticated)
        require(EVP_CIPHER_CTX_ctrl(c.context.get(), EVP_CTRL_AEAD_GET_TAG, kAeadTag,
                                    tag.data()) == 1,
                "read tag");
    else
        tag = hmac(keys, out);
    out.insert(out.end(), tag.begin(), tag.end());
    return out;
}

Bytes open(const Algorithm& algorithm, ByteView keys, ByteView sealed) {
    require(keys.size() == 2 * kKey, "key size");
    CipherContext c(algorithm);
    size_t tag_size = algorithm.authenticated ? kAeadTag : kMacTag;
    require(sealed.size() >= c.nonce_size + tag_size, "message too short");
    ByteView signed_part = sealed.first(sealed.size() - tag_size);
    ByteView tag = sealed.last(tag_size);
    ByteView ciphertext = signed_part.subspan(c.nonce_size);

    if (!algorithm.authenticated) {
        // Check the MAC before decrypting. CRYPTO_memcmp takes the same time
        // wherever the first difference is, so timing gives nothing away.
        Bytes expected = hmac(keys, signed_part);
        require(CRYPTO_memcmp(expected.data(), tag.data(), tag_size) == 0, "message was changed");
    }

    Bytes out(ciphertext.size() + EVP_MAX_BLOCK_LENGTH);
    int written = 0, final_size = 0;
    require(EVP_DecryptInit_ex(c.context.get(), c.cipher, nullptr, keys.data(), sealed.data()) == 1,
            "decrypt setup");
    require(EVP_DecryptUpdate(c.context.get(), out.data(), &written, ciphertext.data(),
                              static_cast<int>(ciphertext.size())) == 1,
            "decrypt");
    if (algorithm.authenticated)
        require(EVP_CIPHER_CTX_ctrl(c.context.get(), EVP_CTRL_AEAD_SET_TAG, kAeadTag,
                                    const_cast<uint8_t*>(tag.data())) == 1,
                "set tag");
    require(EVP_DecryptFinal_ex(c.context.get(), out.data() + written, &final_size) == 1,
            "message was changed");
    out.resize(static_cast<size_t>(written + final_size));
    return out;
}

void run_benchmark(std::ostream& out) {
    using Clock = std::chrono::steady_clock;
    Bytes keys(2 * kKey);
    require(RAND_bytes(keys.data(), static_cast<int>(keys.size())) == 1, "random key");

    out << "Encrypting and authenticating messages (one thread)\n\n"
        << std::left << std::setw(22) << "Algorithm" << std::right << std::setw(10) << "Message"
        << std::setw(12) << "MB/s" << std::setw(14) << "Extra bytes" << std::setw(12)
        << "Overhead\n";
    for (const Algorithm& algorithm : benchmark_algorithms()) {
        for (size_t size : {64, 1400, 16384}) { // a keystroke, a packet, a TLS record
            Bytes message(size, 0x5a);
            size_t extra = seal(algorithm, keys, message).size() - size;
            size_t messages = 0;
            auto start = Clock::now();
            std::chrono::duration<double> elapsed{};
            while (elapsed.count() < 0.3) {
                for (int i = 0; i < 50; i++) seal(algorithm, keys, message);
                messages += 50;
                elapsed = Clock::now() - start;
            }
            double speed = static_cast<double>(messages * size) / elapsed.count() / 1e6;
            out << std::left << std::setw(22) << algorithm.name << std::right << std::setw(10)
                << size << std::fixed << std::setprecision(0) << std::setw(12) << speed
                << std::setw(14) << extra << std::setprecision(1) << std::setw(10)
                << 100.0 * static_cast<double>(extra) / static_cast<double>(size) << "%\n";
        }
    }
}
