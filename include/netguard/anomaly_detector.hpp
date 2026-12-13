
#pragma once

#include "netguard/behavior_profile.hpp"

#include <optional>
#include <string>
#include <vector>

namespace netguard {

enum class Severity {
    Normal,
    Low,
    Medium,
    High,
    Unknown
};

struct AnomalyEvidence {
    std::string feature;
    double expected{0.0};
    double observed{0.0};
    double contribution{0.0};
};

struct DetectionResult {
    std::string deviceIp;
    std::uint64_t timestamp{0};

    std::optional<int> riskScore;
    Severity severity{Severity::Unknown};

    std::vector<AnomalyEvidence> evidence;
};

class AnomalyDetector {
public:
    [[nodiscard]]
    static DetectionResult detect(
        const DeviceWindow& window,
        const DeviceProfile* profile
    );
};

} // namespace netguard
