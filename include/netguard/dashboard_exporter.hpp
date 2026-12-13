
#pragma once

#include "netguard/anomaly_detector.hpp"

#include <filesystem>
#include <vector>

namespace netguard {

class DashboardExporter {
public:
    static void exportDashboard(
        const std::vector<DetectionResult>& results,
        const std::filesystem::path& directory
    );
};

} // namespace netguard
