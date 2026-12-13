
#include "netguard/traffic_aggregator.hpp"

#include <map>
#include <utility>
#include <stdexcept>
#include <limits>

namespace netguard {

namespace {

void safeAdd(std::uint64_t& total, std::uint64_t value) {
    if (value > std::numeric_limits<std::uint64_t>::max() - total) {
        throw std::overflow_error("Traffic counter overflow.");
    }

    total += value;
}

} // anonymous namespace

std::vector<DeviceWindow> TrafficAggregator::aggregate(
    const std::vector<TrafficObservation>& observations,
    std::uint64_t windowSeconds
) {
    if (windowSeconds == 0) {
        throw std::invalid_argument(
            "Window duration must be positive."
        );
    }

    using WindowKey = std::pair<
        std::string,
        std::uint64_t
    >;

    std::map<WindowKey, DeviceWindow> windows;

    for (const auto& item : observations) {

        auto windowStart =
            (item.timestamp / windowSeconds) * windowSeconds;

        WindowKey key{item.deviceIp, windowStart};

        auto& window = windows[key];

        window.deviceIp = item.deviceIp;
        window.startTime = windowStart;

        safeAdd(window.totalPackets, item.packets);
        safeAdd(window.totalBytes, item.bytes);

        window.uniquePeers.insert(item.peerIp);

        if (item.direction == Direction::Outbound) {
            safeAdd(window.outboundBytes, item.bytes);
        } else {
            safeAdd(window.inboundBytes, item.bytes);
        }
    }

    std::vector<DeviceWindow> result;
    result.reserve(windows.size());

    for (auto& entry : windows) {
        result.push_back(std::move(entry.second));
    }

    return result;
}

} // namespace netguard
