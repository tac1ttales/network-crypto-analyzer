// Fuzz test: feeds millions of mutated captures to the analyzer. A tool that reads
// files from strangers must never crash or read out of bounds on any of them.
#include "analyzer.hpp"
#include "live_analyzer.hpp"
#include "report.hpp"

#include <sstream>
#include <stdexcept>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    try {
        Report report = analyze({data, size});
        std::ostringstream out;
        print_text(out, report, Style::Explained);
        print_json(out, report);

        LiveAnalyzer live; // the same packets, one at a time
        for (const RawPacket& raw : parse_capture({data, size}).packets) {
            Packet packet;
            ParseStatus status;
            live.add(raw, packet, status);
            live.tick(raw.timestamp);
        }
    } catch (const std::runtime_error&) {
        // Expected when the data is not a capture file.
    }
    return 0;
}
