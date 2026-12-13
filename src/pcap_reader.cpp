
#include "netguard/pcap_reader.hpp"
#include "netguard/ipv4_network.hpp"

#include <array>
#include <fstream>
#include <stdexcept>
#include <vector>

namespace netguard {

namespace {

std::uint32_t read32(
    const unsigned char* data,
    bool littleEndian
) {
    std::uint32_t value = 0;

    for (int i = 0; i < 4; ++i) {
        int index = littleEndian ? 3 - i : i;
        value = (value << 8) | data[index];
    }

    return value;
}

std::string readIp(const unsigned char* data) {
    return std::to_string(data[0]) + "." +
           std::to_string(data[1]) + "." +
           std::to_string(data[2]) + "." +
           std::to_string(data[3]);
}

Protocol identifyProtocol(unsigned char value) {
    switch (value) {
        case 1:  return Protocol::ICMP;
        case 6:  return Protocol::TCP;
        case 17: return Protocol::UDP;
        default: return Protocol::Other;
    }
}

} // anonymous namespace

std::vector<TrafficObservation> PcapReader::read(
    const std::filesystem::path& filePath,
    const std::set<std::string>& localIps
) {
    if (localIps.empty()) {
        throw std::invalid_argument(
            "At least one local IP or subnet is required."
        );
    }

    // Support individual IPv4 addresses and CIDR subnets.
    std::vector<Ipv4Network> networks;

    networks.reserve(localIps.size());

    for (const auto& address : localIps) {
        networks.emplace_back(address);
    }

    const auto isLocal = [&](const std::string& ip) {

        for (const auto& network : networks) {
            if (network.contains(ip)) {
                return true;
            }
        }

        return false;
    };

    std::ifstream file(filePath, std::ios::binary);

    if (!file) {
        throw std::runtime_error(
            "Unable to open PCAP file."
        );
    }

    std::array<unsigned char, 24> header{};

    if (!file.read(
        reinterpret_cast<char*>(header.data()),
        header.size()
    )) {
        throw std::runtime_error(
            "Invalid PCAP header."
        );
    }

    const auto magic = read32(header.data(), false);

    bool littleEndian =
        magic == 0xd4c3b2a1 ||
        magic == 0x4d3cb2a1;

    if (!littleEndian &&
        magic != 0xa1b2c3d4 &&
        magic != 0xa1b23c4d) {
        throw std::runtime_error(
            "Unsupported PCAP format."
        );
    }

    if ((read32(header.data() + 20, littleEndian)
         & 0xffff) != 1) {
        throw std::runtime_error(
            "Only Ethernet captures are supported."
        );
    }

    std::vector<TrafficObservation> observations;

    std::array<unsigned char, 16> packetHeader{};

    while (true) {

        file.read(
            reinterpret_cast<char*>(packetHeader.data()),
            packetHeader.size()
        );

        if (file.gcount() == 0 && file.eof()) {
            break;
        }

        if (!file) {
            throw std::runtime_error(
                "Truncated packet header."
            );
        }

        auto timestamp =
            read32(packetHeader.data(), littleEndian);

        auto capturedLength =
            read32(packetHeader.data() + 8, littleEndian);

        auto originalLength =
            read32(packetHeader.data() + 12, littleEndian);

        constexpr std::uint32_t maxPacketSize =
            16 * 1024 * 1024;

        if (capturedLength > maxPacketSize ||
            capturedLength > originalLength) {
            throw std::runtime_error(
                "Invalid packet length."
            );
        }

        std::vector<unsigned char> packet(capturedLength);

        if (capturedLength > 0 && !file.read(
            reinterpret_cast<char*>(packet.data()),
            capturedLength
        )) {
            throw std::runtime_error(
                "Truncated packet data."
            );
        }

        if (packet.size() < 34) {
            continue;
        }

        std::size_t offset = 14;

        unsigned int etherType =
            (packet[12] << 8) | packet[13];

        // Handle VLAN-tagged Ethernet frames.
        while (etherType == 0x8100 ||
               etherType == 0x88a8) {

            if (packet.size() < offset + 4) {
                break;
            }

            etherType =
                (packet[offset + 2] << 8) |
                 packet[offset + 3];

            offset += 4;
        }

        // Process IPv4 packets only.
        if (etherType != 0x0800 ||
            packet.size() < offset + 20) {
            continue;
        }

        const auto* ip = packet.data() + offset;

        unsigned int headerLength =
            (ip[0] & 0x0f) * 4;

        if ((ip[0] >> 4) != 4 ||
            headerLength < 20 ||
            packet.size() < offset + headerLength) {
            continue;
        }

        auto sourceIp = readIp(ip + 12);

        auto destinationIp = readIp(ip + 16);

        auto protocol = identifyProtocol(ip[9]);

        // Outbound traffic from a monitored IPv4 address.
        if (isLocal(sourceIp)) {

            observations.push_back({
                timestamp,
                sourceIp,
                destinationIp,
                originalLength,
                1,
                protocol,
                Direction::Outbound
            });
        }

        // Inbound traffic to a monitored IPv4 address.
        if (isLocal(destinationIp)) {

            observations.push_back({
                timestamp,
                destinationIp,
                sourceIp,
                originalLength,
                1,
                protocol,
                Direction::Inbound
            });
        }
    }

    return observations;
}

} // namespace netguard
