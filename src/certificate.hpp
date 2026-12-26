// Checks an X.509 certificate seen in a capture, using OpenSSL to decode it.
#pragma once

#include "bytes.hpp"
#include "cipher_suites.hpp"

#include <string>
#include <vector>

// Dates are judged at `when`, the time of the capture, so old captures are
// treated fairly. Pass 0 if the time is unknown. `host` may be empty.
std::vector<Weakness> certificate_weaknesses(ByteView der, const std::string& host, double when);
