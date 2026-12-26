#include "analyzer.hpp"
#include "benchmark.hpp"
#include "live.hpp"
#include "report.hpp"

#include <cstdlib>
#include <exception>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace {

constexpr const char* kUsage =
    "Usage:\n"
    "  nca analyze <capture> [--brief | --json] [--fail-on <severity>]\n"
    "  nca live [--device <number or name>] [--quiet] [--seconds <n>]\n"
    "  nca devices\n"
    "  nca bench\n"
    "\n"
    "analyze reads a .pcap or .pcapng file and reports weak or missing encryption,\n"
    "with the packet number to look up in Wireshark, why it matters and how to fix it.\n"
    "  --brief    leave out the explanations\n"
    "  --json     machine-readable output\n"
    "  --fail-on  exit with status 2 if a finding is at least this severe\n"
    "live does the same for this computer's own traffic, as it happens. Ctrl+C stops it.\n"
    "It only needs a device if it picks the wrong one: \"nca devices\" lists them.\n"
    "  --quiet    show only warnings, not every packet\n"
    "  --seconds  stop after this long\n"
    "bench measures the speed and size cost of common ciphers on this machine.\n"
    "\n"
    "Severities: info, low, medium, high, critical.\n"
    "Exit status: 0 done, 1 error, 2 a finding reached the --fail-on severity.\n";

std::optional<Severity> parse_severity(const std::string& text) {
    for (Severity s : {Severity::Info, Severity::Low, Severity::Medium, Severity::High,
                       Severity::Critical})
        if (text == severity_name(s)) return s;
    return std::nullopt;
}

int usage_error(const std::string& message) {
    std::cerr << "nca: " << message << "\n\n" << kUsage;
    return 1;
}

int run(const std::vector<std::string>& args) {
    if (args.empty()) return usage_error("no command given");
    if (args[0] == "--help" || args[0] == "-h") {
        std::cout << kUsage;
        return 0;
    }
    if (args[0] == "bench") {
        if (args.size() > 1) return usage_error("bench takes no options");
        run_benchmark(std::cout);
        return 0;
    }
    if (args[0] == "devices") {
        if (args.size() > 1) return usage_error("devices takes no options");
        list_devices(std::cout);
        return 0;
    }
    if (args[0] == "live") {
        LiveOptions options;
        for (size_t i = 1; i < args.size(); i++) {
            bool has_value = i + 1 < args.size();
            if (args[i] == "--quiet") {
                options.quiet = true;
            } else if (args[i] == "--device" && has_value) {
                options.device = args[++i];
            } else if (args[i] == "--seconds" && has_value) {
                options.seconds = std::atoi(args[++i].c_str());
                if (options.seconds <= 0) return usage_error("--seconds needs a whole number");
            } else {
                return usage_error("unexpected argument " + args[i]);
            }
        }
        run_live(std::cout, options);
        return 0;
    }
    if (args[0] != "analyze") return usage_error("unknown command " + args[0]);

    std::string path;
    bool json = false;
    Style style = Style::Explained;
    std::optional<Severity> fail_on;
    for (size_t i = 1; i < args.size(); i++) {
        if (args[i] == "--json") {
            json = true;
        } else if (args[i] == "--brief") {
            style = Style::Brief;
        } else if (args[i] == "--fail-on") {
            if (++i < args.size()) fail_on = parse_severity(args[i]);
            if (!fail_on) return usage_error("--fail-on needs a severity");
        } else if (args[i].starts_with("--") || !path.empty()) {
            return usage_error("unexpected argument " + args[i]);
        } else {
            path = args[i];
        }
    }
    if (path.empty()) return usage_error("no capture file given");

    Report report = analyze(read_file(path));
    json ? print_json(std::cout, report) : print_text(std::cout, report, style);
    // Findings are sorted, so the first is the most severe.
    bool failed = fail_on && !report.findings.empty() && report.findings[0].severity >= *fail_on;
    return failed ? 2 : 0;
}

} // namespace

int main(int argc, char** argv) {
    try {
        return run({argv + 1, argv + argc});
    } catch (const std::exception& error) {
        std::cerr << "nca: " << error.what() << "\n";
        return 1;
    }
}
