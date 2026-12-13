
#include "netguard/behavior_profile.hpp"

#include <algorithm>
#include <cmath>
#include <stdexcept>

namespace netguard {

namespace {

double median(std::vector<double> values) {
    if (values.empty()) {
        throw std::invalid_argument("Empty metric dataset.");
    }

    std::sort(values.begin(), values.end());

    const auto middle = values.size() / 2;

    if (values.size() % 2 == 0) {
        return (values[middle - 1] + values[middle]) / 2.0;
    }

    return values[middle];
}

MetricBaseline calculateBaseline(
    const std::vector<double>& values,
    double minimumScale
) {
    const double center = median(values);

    std::vector<double> deviations;
    deviations.reserve(values.size());

    for (double value : values) {
        deviations.push_back(std::abs(value - center));
    }

    const double mad = median(deviations);

    return {
        center,
        std::max({1.4826 * mad, center * 0.15, minimumScale})
    };
}

} // anonymous namespace

std::map<std::string, DeviceProfile> BehaviorProfiler::learn(
    const std::vector<DeviceWindow>& windows
) {
    if (windows.empty()) {
        throw std::invalid_argument("No training data available.");
    }

    std::map<std::string,
             std::vector<const DeviceWindow*>> grouped;

    for (const auto& window : windows) {
        grouped[window.deviceIp].push_back(&window);
    }

    std::map<std::string, DeviceProfile> profiles;

    for (const auto& [deviceIp, records] : grouped) {

        if (records.size() < 5) {
            throw std::runtime_error(
                "Insufficient training windows for " + deviceIp
            );
        }

        std::vector<double> packets;
        std::vector<double> traffic;
        std::vector<double> outbound;
        std::vector<double> peers;

        DeviceProfile profile;

        profile.deviceIp = deviceIp;
        profile.trainingWindows = records.size();

        for (const auto* record : records) {
            packets.push_back(
                static_cast<double>(record->totalPackets)
            );

            traffic.push_back(
                static_cast<double>(record->totalBytes)
            );

            outbound.push_back(
                static_cast<double>(record->outboundBytes)
            );

            peers.push_back(
                static_cast<double>(record->uniquePeers.size())
            );

            profile.knownPeers.insert(
                record->uniquePeers.begin(),
                record->uniquePeers.end()
            );
        }

        profile.packetVolume = calculateBaseline(packets, 5.0);
        profile.trafficBytes = calculateBaseline(traffic, 1024.0);
        profile.outboundBytes = calculateBaseline(outbound, 1024.0);
        profile.peerCount = calculateBaseline(peers, 1.0);

        profiles.emplace(deviceIp, profile);
    }

    return profiles;
}

} // namespace netguard
