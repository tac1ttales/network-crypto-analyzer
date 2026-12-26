// The live screen: packets scroll by, and warnings appear between them.
#pragma once

#include <ostream>
#include <string>

struct LiveOptions {
    std::string device;  // number or name from list_devices; empty picks one
    bool quiet = false;  // only warnings
    int seconds = 0;     // 0 means until Ctrl+C
};

void list_devices(std::ostream& out);
void run_live(std::ostream& out, const LiveOptions& options);
