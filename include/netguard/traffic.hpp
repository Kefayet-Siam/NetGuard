
#pragma once

#include <cstdint>
#include <string>
#include <set>

namespace netguard {

enum class Protocol {
    TCP,
    UDP,
    ICMP,
    Other
};

enum class Direction {
    Inbound,
    Outbound
};

struct TrafficObservation {
    std::uint64_t timestamp{0};

    std::string deviceIp;
    std::string peerIp;

    std::uint64_t bytes{0};
    std::uint64_t packets{0};

    Protocol protocol{Protocol::Other};
    Direction direction{Direction::Inbound};
};

struct DeviceWindow {
    std::string deviceIp;

    std::uint64_t startTime{0};
    std::uint64_t totalPackets{0};
    std::uint64_t totalBytes{0};

    std::uint64_t inboundBytes{0};
    std::uint64_t outboundBytes{0};

    std::set<std::string> uniquePeers;
};

} // namespace netguard
