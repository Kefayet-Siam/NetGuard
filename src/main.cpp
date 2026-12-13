
#include "netguard/pcap_reader.hpp"
#include "netguard/traffic_aggregator.hpp"
#include "netguard/behavior_profile.hpp"
#include "netguard/anomaly_detector.hpp"
#include "netguard/alert_formatter.hpp"
#include "netguard/baseline_store.hpp"
#include "netguard/report_exporter.hpp"
#include "netguard/dashboard_exporter.hpp"

#include <iostream>
#include <string>
#include <string_view>
#include <set>
#include <vector>
#include <charconv>
#include <filesystem>
#include <stdexcept>
#include <system_error>

using namespace netguard;

namespace {

constexpr std::uint64_t windowSeconds = 60;

void printHelp() {
    std::cout
        << "NetGuard v0.1.0\n"
        << "Adaptive Network Intrusion Detection System\n\n"
        << "Available commands:\n"
        << "  netguard --version\n"
        << "  netguard --help\n"
        << "  netguard inspect <pcap> <local-ip> [more-ips]\n"
        << "  netguard learn <storage> <pcap> <local-ip> [more-ips]\n"
        << "  netguard analyze <storage> <pcap> <local-ip> [more-ips]\n"
        << "  netguard report <storage> <pcap> <output-dir> <local-ip> [more-ips]\n"
        << "  netguard propose <storage> <pcap> <local-ip> [more-ips]\n"
        << "  netguard profiles <storage>\n"
        << "  netguard audit <storage>\n"
        << "  netguard approve <storage> <device-ip> <version> <reason>\n"
        << "  netguard reject <storage> <device-ip> <version> <reason>\n"
        << "  netguard rollback <storage> <device-ip> <version> <reason>\n";
}

std::set<std::string> collectIps(
    int argc,
    char* argv[],
    int start
) {
    std::set<std::string> addresses;

    for (int i = start; i < argc; ++i) {
        addresses.insert(argv[i]);
    }

    return addresses;
}

std::uint64_t parseVersion(std::string_view value) {
    std::uint64_t version = 0;

    auto [end, error] = std::from_chars(
        value.data(),
        value.data() + value.size(),
        version
    );

    if (error != std::errc{} ||
        end != value.data() + value.size() ||
        version == 0) {
        throw std::invalid_argument(
            "Invalid baseline version."
        );
    }

    return version;
}

std::string protocolName(Protocol protocol) {
    switch (protocol) {
        case Protocol::TCP: return "TCP";
        case Protocol::UDP: return "UDP";
        case Protocol::ICMP: return "ICMP";
        default: return "OTHER";
    }
}

std::string statusName(ProfileStatus status) {
    switch (status) {
        case ProfileStatus::Active: return "ACTIVE";
        case ProfileStatus::Pending: return "PENDING";
        case ProfileStatus::Archived: return "ARCHIVED";
        case ProfileStatus::Rejected: return "REJECTED";
    }

    return "UNKNOWN";
}

std::vector<DeviceWindow> readWindows(
    const std::string& capture,
    const std::set<std::string>& localIps
) {
    auto observations =
        PcapReader::read(capture, localIps);

    auto windows = TrafficAggregator::aggregate(
        observations,
        windowSeconds
    );

    if (windows.empty()) {
        throw std::runtime_error(
            "No matching network traffic found."
        );
    }

    return windows;
}

std::vector<DetectionResult> analyzeWindows(
    const std::vector<DeviceWindow>& windows,
    const BaselineStore& store
) {
    std::vector<DetectionResult> results;

    results.reserve(windows.size());

    for (const auto& window : windows) {

        const auto* baseline =
            store.active(window.deviceIp);

        if (baseline != nullptr &&
            baseline->windowSeconds != windowSeconds) {

            throw std::runtime_error(
                "Baseline window duration mismatch."
            );
        }

        results.push_back(
            AnomalyDetector::detect(
                window,
                baseline ? &baseline->profile : nullptr
            )
        );
    }

    return results;
}

void printDetection(const DetectionResult& result) {

    std::cout
        << "\n----------------------------------------\n"
        << "Device: " << result.deviceIp << '\n'
        << "Timestamp: " << result.timestamp << '\n'
        << "Severity: "
        << AlertFormatter::severityName(result.severity)
        << '\n'
        << "Risk Score: ";

    if (result.riskScore.has_value()) {
        std::cout << *result.riskScore << "/100\n";
    } else {
        std::cout << "Unknown\n";
    }

    for (const auto& message :
         AlertFormatter::explain(result)) {

        std::cout
            << "EN: " << message.english << '\n'
            << "BN: " << message.bangla << '\n';
    }
}

} // anonymous namespace

int main(int argc, char* argv[]) {

    if (argc == 1) {
        printHelp();
        return 0;
    }

    const std::string command = argv[1];

    if (command == "--version" && argc == 2) {
        std::cout << "NetGuard v0.1.0\n";
        return 0;
    }

    if (command == "--help" && argc == 2) {
        printHelp();
        return 0;
    }

    try {

        if (command == "inspect" && argc >= 4) {

            auto observations = PcapReader::read(
                argv[2],
                collectIps(argc, argv, 3)
            );

            std::cout << "Observations: "
                      << observations.size() << '\n';

            for (const auto& item : observations) {

                std::cout
                    << item.deviceIp
                    << " | Peer: " << item.peerIp
                    << " | Protocol: "
                    << protocolName(item.protocol)
                    << " | Bytes: " << item.bytes
                    << " | Direction: "
                    << (item.direction == Direction::Outbound
                        ? "OUT" : "IN")
                    << '\n';
            }

            return 0;
        }

        if ((command == "learn" ||
             command == "propose") && argc >= 5) {

            auto store = BaselineStore::load(argv[2]);

            auto windows = readWindows(
                argv[3],
                collectIps(argc, argv, 4)
            );

            auto profiles = BehaviorProfiler::learn(windows);

            for (const auto& [ip, profile] : profiles) {

                if (command == "learn") {
                    store.addInitial(profile, windowSeconds);
                } else {
                    store.propose(profile, windowSeconds);
                }

                std::cout << "Processed profile: "
                          << ip << '\n';
            }

            store.save(argv[2]);

            std::cout << "Baseline storage saved.\n";

            return 0;
        }

        if (command == "analyze" && argc >= 5) {

            auto store = BaselineStore::load(argv[2]);

            auto windows = readWindows(
                argv[3],
                collectIps(argc, argv, 4)
            );

            auto results = analyzeWindows(windows, store);

            for (const auto& result : results) {
                printDetection(result);
            }

            return 0;
        }

        if (command == "report" && argc >= 6) {

            auto store = BaselineStore::load(argv[2]);

            const std::filesystem::path directory = argv[4];

            auto windows = readWindows(
                argv[3],
                collectIps(argc, argv, 5)
            );

            auto results = analyzeWindows(windows, store);

            ReportExporter::exportReports(
                results, directory
            );

            DashboardExporter::exportDashboard(
                results, directory
            );

            std::cout
                << "\nSecurity report generated successfully.\n"
                << "Total results: " << results.size() << '\n'
                << "CSV: " << directory / "report.csv" << '\n'
                << "JSON: " << directory / "report.json" << '\n'
                << "Dashboard: "
                << directory / "dashboard.html" << '\n';

            return 0;
        }

        if (command == "profiles" && argc == 3) {

            auto store = BaselineStore::load(argv[2]);

            for (const auto& entry : store.history()) {

                std::cout
                    << entry.profile.deviceIp
                    << " | Version: " << entry.version
                    << " | Status: " << statusName(entry.status)
                    << " | Training windows: "
                    << entry.profile.trainingWindows
                    << '\n';
            }

            return 0;
        }

        if (command == "audit" && argc == 3) {

            auto store = BaselineStore::load(argv[2]);

            for (const auto& event : store.auditLog()) {

                std::cout
                    << event.timestamp
                    << " | Device: " << event.deviceIp
                    << " | Version: " << event.version
                    << " | Action: " << event.action
                    << " | Reason: " << event.reason
                    << '\n';
            }

            return 0;
        }

        if ((command == "approve" ||
             command == "reject" ||
             command == "rollback") && argc == 6) {

            auto store = BaselineStore::load(argv[2]);

            const std::string device = argv[3];
            const auto version = parseVersion(argv[4]);
            const std::string reason = argv[5];

            if (command == "approve") {
                store.approve(device, version, reason);
            } else if (command == "reject") {
                store.reject(device, version, reason);
            } else {
                store.rollback(device, version, reason);
            }

            store.save(argv[2]);

            std::cout << "Baseline updated successfully.\n";

            return 0;
        }

        std::cerr << "Invalid command or arguments.\n";

        printHelp();

        return 2;

    } catch (const std::exception& error) {

        std::cerr << "NetGuard Error: "
                  << error.what() << '\n';

        return 1;
    }
}
