#include "certificate.hpp"

#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/x509v3.h>

#include <ctime>
#include <memory>

std::vector<Weakness> certificate_weaknesses(ByteView der, const std::string& host, double when) {
    const unsigned char* data = der.data();
    std::unique_ptr<X509, decltype(&X509_free)> cert(
        d2i_X509(nullptr, &data, static_cast<long>(der.size())), X509_free);
    if (!cert) return {{Severity::Low, "CERT-UNREADABLE", "the certificate could not be decoded"}};

    std::vector<Weakness> found;
    EVP_PKEY* key = X509_get0_pubkey(cert.get());
    if (key && EVP_PKEY_get_base_id(key) == EVP_PKEY_RSA && EVP_PKEY_get_bits(key) < 2048)
        found.push_back({Severity::High, "CERT-WEAK-KEY",
                         "RSA key is only " + std::to_string(EVP_PKEY_get_bits(key)) +
                             " bits: 2048 is the minimum"});

    int hash = NID_undef;
    X509_get_signature_info(cert.get(), &hash, nullptr, nullptr, nullptr);
    if (hash == NID_md5 || hash == NID_sha1)
        found.push_back({Severity::High, "CERT-WEAK-HASH",
                         std::string("signed with ") + OBJ_nid2ln(hash) +
                             ": collisions make forged certificates possible"});

    if (when > 0) {
        std::time_t time = static_cast<std::time_t>(when);
        if (X509_cmp_time(X509_get0_notAfter(cert.get()), &time) < 0)
            found.push_back({Severity::High, "CERT-EXPIRED",
                             "the certificate had expired when this was captured"});
        if (X509_cmp_time(X509_get0_notBefore(cert.get()), &time) > 0)
            found.push_back({Severity::High, "CERT-NOT-YET-VALID",
                             "the certificate was not valid yet when this was captured"});
    }

    if (X509_self_signed(cert.get(), 0) == 1)
        found.push_back({Severity::Medium, "CERT-SELF-SIGNED",
                         "self-signed: clients cannot tell it from an impostor's"});
    if (!host.empty() && X509_check_host(cert.get(), host.data(), host.size(), 0, nullptr) == 0)
        found.push_back({Severity::High, "CERT-WRONG-HOST",
                         "the certificate is not for the host the client asked for"});
    return found;
}
