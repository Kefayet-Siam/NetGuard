
#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace netguard {

struct NetworkInterface {
    std::string name;
    std::string description;
};

class LiveCapture {
public:
    [[nodiscard]]
    static bool available();

    [[nodiscard]]
    static std::vector<NetworkInterface> interfaces();

    static std::size_t capture(
        const std::string& interfaceName,
        std::uint32_t durationSeconds,
        const std::filesystem::path& outputPath
    );
};

} // namespace netguard
