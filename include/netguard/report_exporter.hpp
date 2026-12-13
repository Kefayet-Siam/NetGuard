
#pragma once

#include "netguard/anomaly_detector.hpp"

#include <filesystem>
#include <vector>

namespace netguard {

class ReportExporter {
public:
    static void exportReports(
        const std::vector<DetectionResult>& results,
        const std::filesystem::path& directory
    );

private:
    static void exportCsv(
        const std::vector<DetectionResult>& results,
        const std::filesystem::path& path
    );

    static void exportJson(
        const std::vector<DetectionResult>& results,
        const std::filesystem::path& path
    );
};

} // namespace netguard
