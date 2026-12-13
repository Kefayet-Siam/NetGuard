
#pragma once

#include "netguard/traffic.hpp"

#include <cstddef>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace netguard {

struct MetricBaseline {
    double median{0.0};
    double scale{1.0};
};

struct DeviceProfile {
    std::string deviceIp;

    MetricBaseline packetVolume;
    MetricBaseline trafficBytes;
    MetricBaseline outboundBytes;
    MetricBaseline peerCount;

    std::set<std::string> knownPeers;

    std::size_t trainingWindows{0};
};

class BehaviorProfiler {
public:
    [[nodiscard]]
    static std::map<std::string, DeviceProfile> learn(
        const std::vector<DeviceWindow>& windows
    );
};

} // namespace netguard
