

#include "netguard/pcap_reader.hpp"

#include <iostream>
#include <set>
#include <string>
#include <string_view>
#include <exception>

namespace {

void printHelp() {
    std::cout
        << "NetGuard v0.1.0\n"
        << "Network Intrusion Detection System\n\n"
        << "Usage:\n"
        << "  netguard --version\n"
        << "  netguard --help\n"
        << "  netguard inspect <file.pcap> <local-ip> [more-ips]\n";
}

} // anonymous namespace

int main(int argc, char* argv[]) {
    if (argc == 1 ||
        (argc == 2 && std::string_view(argv[1]) == "--help")) {
        printHelp();
        return 0;
    }

    if (argc == 2 &&
        std::string_view(argv[1]) == "--version") {
        std::cout << "NetGuard v0.1.0\n";
        return 0;
    }

    if (std::string_view(argv[1]) != "inspect" || argc < 4) {
        std::cerr << "Invalid command.\n";
        printHelp();
        return 2;
    }

    try {
        std::set<std::string> localIps;

        for (int i = 3; i < argc; ++i) {
            localIps.insert(argv[i]);
        }

        auto observations = netguard::PcapReader::read(
            argv[2], localIps
        );

        std::cout << "\n[NetGuard Analysis]\n";
        std::cout << "Observations: "
                  << observations.size() << '\n';

        for (const auto& item : observations) {
            std::cout << item.deviceIp
                      << " | Peer: " << item.peerIp
                      << " | Bytes: " << item.bytes
                      << " | Direction: "
                      << (item.direction ==
                          netguard::Direction::Outbound
                          ? "OUT" : "IN")
                      << '\n';
        }

        return 0;

    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << '\n';
        return 1;
    }
}
