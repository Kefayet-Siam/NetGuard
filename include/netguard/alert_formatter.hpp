
#pragma once

#include "netguard/anomaly_detector.hpp"

#include <string>
#include <vector>

namespace netguard {

struct AlertExplanation {
    std::string english;
    std::string bangla;
};

class AlertFormatter {
public:
    [[nodiscard]]
    static std::string severityName(Severity severity);

    [[nodiscard]]
    static std::vector<AlertExplanation> explain(
        const DetectionResult& result
    );
};

} // namespace netguard
