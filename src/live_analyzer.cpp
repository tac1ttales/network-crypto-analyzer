#include "live_analyzer.hpp"

#include <utility>

namespace {

// Handshakes and logins happen at the start, so that is all that is kept.
constexpr size_t kInterestingBytes = 64 * 1024;
constexpr size_t kGiveUpBytes = 1024 * 1024;
// How long a connection gets to switch to TLS before it counts as unencrypted.
constexpr double kPatience = 2.0;
constexpr double kIdleLimit = 120.0;
constexpr double kTickInterval = 0.25, kCleanupInterval = 10.0;
constexpr size_t kMaxRemembered = 100000;

} // namespace

std::vector<Finding> LiveAnalyzer::add(const RawPacket& raw, Packet& packet, ParseStatus& status) {
    packet = Packet{};
    packet.number = ++packets_;
    status = parse_packet(raw, packet);
    if (status != ParseStatus::Ok || packet.ip_checksum == Checksum::Invalid) return {};

    if (std::optional<RawPacket> whole = reassembler_.add(packet)) {
        Packet rebuilt; // `packet` stays the fragment, because that is what arrived
        rebuilt.number = packet.number;
        if (parse_packet(*whole, rebuilt) != ParseStatus::Ok) return {};
        return add_to_flow(rebuilt);
    }
    return add_to_flow(packet);
}

std::vector<Finding> LiveAnalyzer::add_to_flow(const Packet& packet) {
    if (packet.transport_checksum == Checksum::Invalid) return {};

    size_t before = table_.flows().size();
    Flow* flow = table_.add(packet);
    if (!flow) return {};
    if (table_.flows().size() > before) connections_++;
    if (packet.payload.empty() && !flow->closed) return {};
    return judge(*flow, packet.timestamp);
}

std::vector<Finding> LiveAnalyzer::judge(Flow& flow, double now) {
    State& state = states_[&flow];
    if (state.finished) return {};

    std::vector<Finding> findings, fresh;
    check_flow(flow, findings);
    size_t kept = flow.from_client.data().size() + flow.from_server.data().size();
    bool seen_enough = kept > kInterestingBytes || flow.closed ||
                       flow.transport == Transport::Udp || now - flow.start_time >= kPatience;
    state.waiting = false;
    for (Finding& finding : findings) {
        if (finding.code == "CLEARTEXT-PROTOCOL" && !seen_enough) {
            state.waiting = true;
            continue;
        }
        // A browser opens many connections to one server. Warn about it once.
        std::string problem = finding.code + " " + finding.detail + " " + flow.server + " " +
                              std::to_string(flow.server_port);
        if (reported_.insert(problem).second) fresh.push_back(std::move(finding));
    }
    // If a packet was lost, `kept` stops growing. The total still says when to give up.
    if (kept > kInterestingBytes || flow.payload_bytes > kGiveUpBytes ||
        flow.transport == Transport::Udp) {
        state.finished = true;
        flow.from_client.discard();
        flow.from_server.discard();
    }
    return fresh;
}

std::vector<Finding> LiveAnalyzer::tick(double now) {
    std::vector<Finding> fresh;
    if (now - last_tick_ < kTickInterval) return fresh;
    last_tick_ = now;
    for (auto& [flow, state] : states_)
        if (state.waiting)
            for (Finding& finding : judge(*flow, now)) fresh.push_back(std::move(finding));

    if (now - last_cleanup_ >= kCleanupInterval) {
        last_cleanup_ = now;
        std::erase_if(states_, [now](const auto& entry) {
            return entry.first->last_time < now - kIdleLimit;
        });
        table_.remove_idle(now - kIdleLimit);
        if (reported_.size() > kMaxRemembered) reported_.clear();
    }
    return fresh;
}
