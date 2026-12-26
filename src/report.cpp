#include "report.hpp"

#include "explain.hpp"

#include <cstdio>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <string_view>

namespace {

// Not called "quoted": for std::string arguments the compiler would silently prefer
// std::quoted, which does not escape control characters.
std::string json_string(std::string_view text) {
    std::string result = "\"";
    for (unsigned char c : text) {
        if (c == '"' || c == '\\') {
            result += '\\';
            result += static_cast<char>(c);
        } else if (c < 0x20 || c >= 0x7f) {
            char escape[8];
            std::snprintf(escape, sizeof escape, "\\u%04x", c);
            result += escape;
        } else {
            result += static_cast<char>(c);
        }
    }
    return result + "\"";
}

double overhead_percent(const FlowSummary& flow) {
    return flow.tls_bytes ? 100.0 * flow.tls_overhead / flow.tls_bytes : 0;
}

// Breaks long text into lines, indented under its label.
void print_wrapped(std::ostream& out, std::string_view label, const std::string& text) {
    constexpr size_t kWidth = 70;
    out << "      " << label;
    std::istringstream words(text);
    size_t column = 0;
    for (std::string word; words >> word; column += word.size() + 1) {
        if (column + word.size() > kWidth) {
            out << "\n      " << std::string(label.size(), ' ');
            column = 0;
        }
        out << (column ? " " : "") << word;
    }
    out << "\n";
}

void print_location(std::ostream& out, const Finding& finding) {
    if (finding.packet == 0 && finding.flow.empty()) return;
    out << "      ";
    if (finding.packet) out << "packet " << finding.packet << "  ";
    out << finding.flow << "\n";
}

} // namespace

std::string printable(std::string_view text) {
    std::string safe;
    for (unsigned char c : text) safe += c >= 0x20 && c < 0x7f ? static_cast<char>(c) : '?';
    return safe;
}

void print_explanation(std::ostream& out, const std::string& code) {
    Explanation text = explain(code);
    print_wrapped(out, "Why it matters: ", text.why);
    print_wrapped(out, "How to fix it:  ", text.fix);
}

void print_text(std::ostream& out, const Report& report, Style style) {
    out << std::fixed << std::setprecision(1);
    out << "Capture   " << report.packets << " packets over " << std::setprecision(3) << report.duration << std::setprecision(1) << " s\n"
        << "SHA-256   " << report.sha256 << "\n"
        << "Skipped   " << report.not_ip << " not IP, " << report.malformed << " malformed\n"
        << "Fragments " << report.fragments << ", rebuilt into " << report.reassembled
        << " packets\n"
        << "Checksums " << report.checksums_valid << " valid, " << report.checksums_offloaded
        << " offloaded, " << report.checksums_invalid << " packets failed\n";
    if (report.damaged) out << "Warning   the file is damaged, so packets are missing\n";

    out << "\nConnections (" << report.flows.size() << ")\n";
    for (const FlowSummary& flow : report.flows) {
        out << "  " << flow.name << "  " << flow.protocol << "  " << flow.payload_bytes
            << " bytes\n";
        if (!flow.server_name.empty()) out << "      host " << printable(flow.server_name) << "\n";
        if (!flow.cipher_suite.empty())
            out << "      " << flow.cipher_suite << ", at least " << flow.tls_overhead
                << " bytes of overhead (" << overhead_percent(flow) << "%)\n";
    }

    // The same problem on many connections is shown once, with a list of places.
    std::map<std::string, std::vector<const Finding*>> groups;
    std::vector<std::string> order;
    for (const Finding& finding : report.findings) {
        std::string key = finding.code + finding.detail;
        if (groups[key].empty()) order.push_back(key);
        groups[key].push_back(&finding);
    }
    out << "\nFindings (" << order.size() << ")\n";
    std::set<std::string> explained;
    if (order.empty()) out << "  none\n";
    for (const std::string& key : order) {
        const std::vector<const Finding*>& group = groups[key];
        if (style == Style::Explained) out << "\n";
        out << "  [" << severity_name(group[0]->severity) << "] " << group[0]->code << "  "
            << group[0]->detail << "\n";
        // Two findings can share an explanation, for example two kinds of login.
        if (style == Style::Explained && explained.insert(group[0]->code).second)
            print_explanation(out, group[0]->code);
        constexpr size_t kShown = 5;
        for (size_t i = 0; i < group.size() && i < kShown; i++)
            print_location(out, *group[i]);
        if (group.size() > kShown)
            out << "      and " << group.size() - kShown << " more connections\n";
    }
}

void print_json(std::ostream& out, const Report& report) {
    out << "{\n  \"sha256\": " << json_string(report.sha256) << ",\n  \"packets\": " << report.packets
        << ",\n  \"duration_seconds\": " << report.duration << ",\n  \"not_ip\": " << report.not_ip
        << ",\n  \"malformed\": " << report.malformed << ",\n  \"fragments\": " << report.fragments
        << ",\n  \"reassembled\": " << report.reassembled << ",\n  \"damaged\": " << (report.damaged ? "true" : "false")
        << ",\n  \"checksums\": {\"valid\": " << report.checksums_valid
        << ", \"offloaded\": " << report.checksums_offloaded
        << ", \"failed_packets\": " << report.checksums_invalid << "},\n  \"flows\": [";
    const char* separator = "\n";
    for (const FlowSummary& flow : report.flows) {
        out << separator << "    {\"name\": " << json_string(flow.name)
            << ", \"protocol\": " << json_string(flow.protocol)
            << ", \"cipher_suite\": " << json_string(flow.cipher_suite)
            << ", \"server_name\": " << json_string(flow.server_name)
            << ", \"packets\": " << flow.packets << ", \"payload_bytes\": " << flow.payload_bytes
            << ", \"tls_bytes\": " << flow.tls_bytes
            << ", \"tls_overhead_bytes\": " << flow.tls_overhead << "}";
        separator = ",\n";
    }
    out << "\n  ],\n  \"findings\": [";
    separator = "\n";
    for (const Finding& finding : report.findings) {
        out << separator << "    {\"severity\": " << json_string(severity_name(finding.severity))
            << ", \"code\": " << json_string(finding.code) << ", \"detail\": " << json_string(finding.detail)
            << ", \"packet\": " << finding.packet << ", \"flow\": " << json_string(finding.flow) << "}";
        separator = ",\n";
    }
    out << "\n  ]\n}\n";
}
