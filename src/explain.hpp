// Plain-English background for each finding, for people who are still learning.
#pragma once

#include <string>
#include <vector>

struct Explanation {
    std::string why; // what an attacker gains
    std::string fix;
};

// Empty text if the code is not known.
Explanation explain(const std::string& code);

std::vector<std::string> explained_codes();
