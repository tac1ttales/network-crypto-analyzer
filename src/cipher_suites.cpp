#include "cipher_suites.hpp"

#include <cstdio>
#include <map>
#include <string_view>

namespace {

// From the IANA TLS Cipher Suites registry. Old suites are here on purpose:
// recognising them is the point.
const std::map<uint16_t, std::string_view> kSuites = {
    {0x0000, "TLS_NULL_WITH_NULL_NULL"},
    {0x0001, "TLS_RSA_WITH_NULL_MD5"},
    {0x0002, "TLS_RSA_WITH_NULL_SHA"},
    {0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5"},
    {0x0004, "TLS_RSA_WITH_RC4_128_MD5"},
    {0x0005, "TLS_RSA_WITH_RC4_128_SHA"},
    {0x0006, "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5"},
    {0x0008, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA"},
    {0x0009, "TLS_RSA_WITH_DES_CBC_SHA"},
    {0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"},
    {0x0011, "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA"},
    {0x0012, "TLS_DHE_DSS_WITH_DES_CBC_SHA"},
    {0x0013, "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA"},
    {0x0014, "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA"},
    {0x0015, "TLS_DHE_RSA_WITH_DES_CBC_SHA"},
    {0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"},
    {0x0018, "TLS_DH_anon_WITH_RC4_128_MD5"},
    {0x001B, "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA"},
    {0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA"},
    {0x0032, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA"},
    {0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"},
    {0x0034, "TLS_DH_anon_WITH_AES_128_CBC_SHA"},
    {0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"},
    {0x0038, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA"},
    {0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA"},
    {0x003A, "TLS_DH_anon_WITH_AES_256_CBC_SHA"},
    {0x003B, "TLS_RSA_WITH_NULL_SHA256"},
    {0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256"},
    {0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256"},
    {0x0041, "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA"},
    {0x0045, "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA"},
    {0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256"},
    {0x006B, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256"},
    {0x0084, "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA"},
    {0x0088, "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA"},
    {0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256"},
    {0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384"},
    {0x009E, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"},
    {0x009F, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"},
    {0x1301, "TLS_AES_128_GCM_SHA256"},
    {0x1302, "TLS_AES_256_GCM_SHA384"},
    {0x1303, "TLS_CHACHA20_POLY1305_SHA256"},
    {0x1304, "TLS_AES_128_CCM_SHA256"},
    {0x1305, "TLS_AES_128_CCM_8_SHA256"},
    {0xC006, "TLS_ECDHE_ECDSA_WITH_NULL_SHA"},
    {0xC007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA"},
    {0xC008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA"},
    {0xC009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"},
    {0xC00A, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"},
    {0xC010, "TLS_ECDHE_RSA_WITH_NULL_SHA"},
    {0xC011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA"},
    {0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"},
    {0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"},
    {0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"},
    {0xC015, "TLS_ECDH_anon_WITH_NULL_SHA"},
    {0xC016, "TLS_ECDH_anon_WITH_RC4_128_SHA"},
    {0xC017, "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA"},
    {0xC018, "TLS_ECDH_anon_WITH_AES_128_CBC_SHA"},
    {0xC019, "TLS_ECDH_anon_WITH_AES_256_CBC_SHA"},
    {0xC023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"},
    {0xC024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384"},
    {0xC027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"},
    {0xC028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"},
    {0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"},
    {0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"},
    {0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
    {0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"},
    {0xC09C, "TLS_RSA_WITH_AES_128_CCM"},
    {0xC09D, "TLS_RSA_WITH_AES_256_CCM"},
    {0xC09E, "TLS_DHE_RSA_WITH_AES_128_CCM"},
    {0xC09F, "TLS_DHE_RSA_WITH_AES_256_CCM"},
    {0xC0AC, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM"},
    {0xC0AD, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM"},
    {0xC0AE, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8"},
    {0xC0AF, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8"},
    {0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"},
    {0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"},
    {0xCCAA, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256"},
};

std::string_view find_name(uint16_t id) {
    auto it = kSuites.find(id);
    return it == kSuites.end() ? std::string_view{} : it->second;
}

bool contains(std::string_view text, std::string_view part) {
    return text.find(part) != std::string_view::npos;
}

} // namespace

const char* severity_name(Severity severity) {
    switch (severity) {
        case Severity::Info: return "info";
        case Severity::Low: return "low";
        case Severity::Medium: return "medium";
        case Severity::High: return "high";
        case Severity::Critical: return "critical";
    }
    return "unknown";
}

std::string cipher_suite_name(uint16_t id) {
    std::string_view name = find_name(id);
    if (!name.empty()) return std::string(name);
    char text[32];
    std::snprintf(text, sizeof text, "Unknown (0x%04X)", id);
    return text;
}

bool cipher_suite_known(uint16_t id) { return !find_name(id).empty(); }

bool is_signalling_value(uint16_t id) {
    // GREASE values (RFC 8701) look like 0x0A0A, 0x1A1A ... 0xFAFA.
    bool grease = (id & 0x0f0f) == 0x0a0a && (id >> 8) == (id & 0xff);
    return grease || id == 0x00FF || id == 0x5600;
}

std::vector<Weakness> cipher_suite_weaknesses(uint16_t id) {
    std::string_view name = find_name(id);
    std::vector<Weakness> found;
    if (contains(name, "NULL"))
        found.push_back({Severity::Critical, "CIPHER-NULL", "NULL cipher: the data is not encrypted"});
    if (contains(name, "_anon_") || name == "TLS_NULL_WITH_NULL_NULL")
        found.push_back({Severity::Critical, "CIPHER-ANON",
                         "anonymous key exchange: anyone can impersonate the server"});
    if (contains(name, "EXPORT"))
        found.push_back({Severity::Critical, "CIPHER-EXPORT",
                         "export-grade 40-bit key: can be brute-forced"});
    if (contains(name, "RC4"))
        found.push_back({Severity::High, "CIPHER-RC4", "RC4 is broken and prohibited by RFC 7465"});
    if (contains(name, "_DES_"))
        found.push_back({Severity::High, "CIPHER-DES", "DES has a 56-bit key: can be brute-forced"});
    if (contains(name, "3DES"))
        found.push_back({Severity::High, "CIPHER-3DES",
                         "3DES has a 64-bit block: open to the Sweet32 attack (CVE-2016-2183)"});
    if (name.starts_with("TLS_RSA_"))
        found.push_back({Severity::Medium, "CIPHER-NO-FS",
                         "RSA key exchange has no forward secrecy: a stolen server key "
                         "decrypts old captures"});
    if (contains(name, "_CBC_"))
        found.push_back({Severity::Low, "CIPHER-CBC",
                         "CBC mode has a history of padding oracle attacks: prefer GCM or ChaCha20"});
    return found;
}

size_t record_expansion(uint16_t suite, uint16_t version) {
    std::string_view name = find_name(suite);
    size_t tag = contains(name, "CCM_8") ? 8 : 16;
    if (version >= 0x0304) return tag + 1; // plus the hidden content type byte
    if (contains(name, "GCM") || contains(name, "CCM")) return tag + 8; // explicit nonce
    if (contains(name, "CHACHA20")) return tag;

    size_t mac = name.ends_with("_MD5")      ? 16
                 : name.ends_with("_SHA")    ? 20
                 : name.ends_with("_SHA256") ? 32
                 : name.ends_with("_SHA384") ? 48
                                             : 0;
    if (!contains(name, "_CBC_")) return mac; // RC4 and NULL
    // DES, 3DES and RC2 use 8-byte blocks. AES and Camellia use 16.
    size_t block = contains(name, "DES") || contains(name, "RC2") ? 8 : 16;
    size_t iv = version >= 0x0302 ? block : 0; // TLS 1.0 reuses the previous block
    return iv + mac + 1;
}
