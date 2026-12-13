
#pragma once

#include "netguard/traffic.hpp"
#include <vector>

namespace netguard {

class TrafficAggregator {
public:
    [[nodiscard]]
    static std::vector<DeviceWindow> aggregate(
        const std::vector<TrafficObservation>& observations,
        std::uint64_t windowSeconds = 60
    );
};

} // namespace netguard
