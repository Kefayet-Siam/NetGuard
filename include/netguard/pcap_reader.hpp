
#pragma once

#include "netguard/traffic.hpp"

#include <filesystem>
#include <set>
#include <string>
#include <vector>

namespace netguard {

class PcapReader {
public:
    [[nodiscard]]
    static std::vector<TrafficObservation> read(
        const std::filesystem::path& filePath,
        const std::set<std::string>& localIps
    );
};

} // namespace netguard
