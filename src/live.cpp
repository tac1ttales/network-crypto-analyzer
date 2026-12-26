#include "live.hpp"

#include "live_analyzer.hpp"
#include "pcap_library.hpp"
#include "report.hpp"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>

#include <windows.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <chrono>
#include <csignal>
#include <ctime>
#include <iomanip>
#include <map>
#include <set>
#include <stdexcept>
#include <thread>

namespace {

// A terminal is far slower than a network. Past this many lines a second, packets
// are still analyzed but only counted on screen.
constexpr size_t kLinesPerSecond = 25;

volatile std::sig_atomic_t stop_requested = 0;
void request_stop(int) { stop_requested = 1; }

double now_seconds() {
    using namespace std::chrono;
    return duration<double>(system_clock::now().time_since_epoch()).count();
}

// Returns true if color codes can be used.
bool prepare_terminal() {
#ifdef _WIN32
    HANDLE console = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    return GetConsoleMode(console, &mode) &&
           SetConsoleMode(console, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
#else
    return isatty(STDOUT_FILENO);
#endif
}

// The address this computer uses to reach the internet. Connecting a UDP socket
// only makes the system choose a route: nothing is sent.
std::string outgoing_address() {
#ifdef _WIN32
    WSADATA data;
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0) return "";
    using Socket = SOCKET;
    auto close_socket = [](Socket s) { closesocket(s); };
#else
    using Socket = int;
    auto close_socket = [](Socket s) { close(s); };
#endif
    Socket s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s == static_cast<Socket>(-1)) return "";
    sockaddr_in target{};
    target.sin_family = AF_INET;
    target.sin_port = htons(53);
    inet_pton(AF_INET, "192.0.2.1", &target.sin_addr); // reserved for documentation
    sockaddr_in local{};
    socklen_t size = sizeof local;
    char text[INET_ADDRSTRLEN] = {};
    if (connect(s, reinterpret_cast<sockaddr*>(&target), sizeof target) == 0 &&
        getsockname(s, reinterpret_cast<sockaddr*>(&local), &size) == 0)
        inet_ntop(AF_INET, &local.sin_addr, text, sizeof text);
    close_socket(s);
    return text;
}

Device choose_device(const std::string& wanted) {
    std::vector<Device> devices = find_devices();
    if (devices.empty())
        throw std::runtime_error("no network devices found: admin rights may be needed");
    if (!wanted.empty()) {
        for (size_t i = 0; i < devices.size(); i++)
            if (wanted == devices[i].name || wanted == std::to_string(i + 1)) return devices[i];
        throw std::runtime_error("no device " + wanted + ": run \"nca devices\" to list them");
    }
    std::string address = outgoing_address();
    for (const Device& device : devices)
        for (const std::string& candidate : device.addresses)
            if (candidate == address) return device;
    throw std::runtime_error(
        "cannot tell which network device is in use: run \"nca devices\", then add --device");
}

std::string device_label(const Device& device) {
    return printable(device.description.empty() ? device.name : device.description);
}

class Screen {
public:
    Screen(std::ostream& out, bool quiet) : out_(out), quiet_(quiet), color_(prepare_terminal()) {}

    void packet(const RawPacket& raw, const Packet& packet, ParseStatus status) {
        if (quiet_) return;
        if (raw.timestamp - second_start_ >= 1) {
            show_skipped();
            second_start_ = raw.timestamp;
            lines_ = 0;
        }
        if (lines_ >= kLinesPerSecond) {
            skipped_++;
            return;
        }
        lines_++;
        out_ << clock_text(raw.timestamp) << "  #" << std::left << std::setw(7) << packet.number;
        if (status != ParseStatus::Ok) {
            out_ << (status == ParseStatus::NotIp ? "not IP" : "malformed");
        } else {
            const char* kind = packet.transport == Transport::Tcp   ? "TCP"
                               : packet.transport == Transport::Udp ? "UDP"
                                                                    : "IP";
            out_ << std::setw(5) << kind << endpoint(packet.source, packet.source_port) << " -> "
                 << endpoint(packet.destination, packet.destination_port);
        }
        out_ << "  " << raw.original_size << " bytes\n";
    }

    void warning(const Finding& finding) {
        counts_[finding.severity]++;
        const char* color = finding.severity >= Severity::High     ? "\x1b[1;31m"
                            : finding.severity >= Severity::Medium ? "\x1b[1;33m"
                                                                   : "\x1b[36m";
        out_ << "\n" << (color_ ? color : "") << "[" << severity_name(finding.severity) << "] "
             << printable(finding.detail) << (color_ ? "\x1b[0m" : "") << "\n      "
             << finding.flow;
        if (finding.packet) out_ << "  packet " << finding.packet;
        out_ << "\n";
        // The explanation is only useful the first time.
        if (explained_.insert(finding.code).second) print_explanation(out_, finding.code);
        out_ << "\n";
    }

    void summary(const LiveAnalyzer& analyzer, size_t dropped) {
        show_skipped();
        out_ << "\nStopped. " << analyzer.packets() << " packets in " << analyzer.connections()
             << " connections.\n";
        if (dropped)
            out_ << dropped << " more packets arrived too fast and were missed. Try --quiet.\n";
        if (counts_.empty()) out_ << "No warnings.\n";
        for (auto it = counts_.rbegin(); it != counts_.rend(); ++it)
            out_ << "  " << it->second << " " << severity_name(it->first) << "\n";
        out_.flush();
    }

private:
    static std::string endpoint(const std::string& address, uint16_t port) {
        if (port == 0) return address;
        bool ipv6 = address.find(':') != std::string::npos;
        return (ipv6 ? "[" + address + "]" : address) + ":" + std::to_string(port);
    }

    static std::string clock_text(double timestamp) {
        std::time_t time = static_cast<std::time_t>(timestamp);
        char text[16] = {};
        if (const std::tm* local = std::localtime(&time))
            std::strftime(text, sizeof text, "%H:%M:%S", local);
        return text;
    }

    void show_skipped() {
        if (skipped_) out_ << "          ... and " << skipped_ << " more packets\n";
        skipped_ = 0;
    }

    std::ostream& out_;
    bool quiet_, color_;
    double second_start_ = 0;
    size_t lines_ = 0, skipped_ = 0;
    std::map<Severity, size_t> counts_;
    std::set<std::string> explained_;
};

} // namespace

void list_devices(std::ostream& out) {
    std::vector<Device> devices = find_devices();
    if (devices.empty()) out << "No network devices found. Admin rights may be needed.\n";
    for (size_t i = 0; i < devices.size(); i++) {
        out << i + 1 << ". " << device_label(devices[i]) << "\n";
        for (const std::string& address : devices[i].addresses) out << "      " << address << "\n";
    }
}

void run_live(std::ostream& out, const LiveOptions& options) {
    Device device = choose_device(options.device);
    LiveCapture capture(device.name);
    LiveAnalyzer analyzer;
    Screen screen(out, options.quiet);
    stop_requested = 0;
    std::signal(SIGINT, request_stop);
    std::signal(SIGTERM, request_stop);

    out << "Watching " << device_label(device) << ". Press Ctrl+C to stop.\n\n" << std::flush;
    double start = now_seconds();
    while (!stop_requested && (options.seconds == 0 || now_seconds() - start < options.seconds)) {
        // Read a batch, then look at the clock, so heavy traffic cannot starve tick().
        bool idle = true;
        for (int i = 0; i < 1000; i++) {
            std::optional<RawPacket> raw = capture.next();
            if (!raw) break;
            idle = false;
            Packet packet;
            ParseStatus status;
            std::vector<Finding> findings = analyzer.add(*raw, packet, status);
            screen.packet(*raw, packet, status);
            for (const Finding& finding : findings) screen.warning(finding);
        }
        for (const Finding& finding : analyzer.tick(now_seconds())) screen.warning(finding);
        out.flush();
        if (idle) std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    screen.summary(analyzer, capture.dropped());
}
