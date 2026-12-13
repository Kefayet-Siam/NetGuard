
#include "netguard/pcap_reader.hpp"
#include "netguard/traffic_aggregator.hpp"
#include "netguard/behavior_profile.hpp"
#include "netguard/anomaly_detector.hpp"
#include "netguard/alert_formatter.hpp"
#include "netguard/baseline_store.hpp"
#include "netguard/report_exporter.hpp"
#include "netguard/dashboard_exporter.hpp"
#include "netguard/live_capture.hpp"

#include <iostream>
#include <string>
#include <string_view>
#include <set>
#include <map>
#include <vector>
#include <charconv>
#include <filesystem>
#include <stdexcept>
#include <system_error>
#include <cstdint>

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
        << "  netguard discover <pcap> <local-subnet>\n"
        << "  netguard inspect <pcap> <local-ip> [more-ips]\n"
        << "  netguard learn <storage> <pcap> <local-ip> [more-ips]\n"
        << "  netguard analyze <storage> <pcap> <local-ip> [more-ips]\n"
        << "  netguard report <storage> <pcap> <output-dir> <local-ip> [more-ips]\n"
        << "  netguard propose <storage> <pcap> <local-ip> [more-ips]\n"
        << "  netguard profiles <storage>\n"
        << "  netguard audit <storage>\n"
        << "  netguard approve <storage> <device-ip> <version> <reason>\n"
        << "  netguard reject <storage> <device-ip> <version> <reason>\n"
        << "  netguard rollback <storage> <device-ip> <version> <reason>\n"
        << "  netguard interfaces\n"
        << "  netguard capture <interface> <seconds> <output.pcap>\n"
        << "  netguard monitor <storage> <interface> <seconds> <output.pcap> <report-dir> <local-ip> [more-ips]\n";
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
            "Invalid positive integer."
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

void exportAllReports(
    const std::vector<DetectionResult>& results,
    const std::filesystem::path& directory
) {
    ReportExporter::exportReports(
        results, directory
    );

    DashboardExporter::exportDashboard(
        results, directory
    );

    std::cout
        << "\nSecurity reports generated successfully.\n"
        << "Total results: " << results.size() << '\n'
        << "CSV: " << directory / "report.csv" << '\n'
        << "JSON: " << directory / "report.json" << '\n'
        << "Dashboard: "
        << directory / "dashboard.html" << '\n';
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

        // Passive network device discovery
        if (command == "discover" && argc == 4) {

            auto observations = PcapReader::read(
                argv[2],
                {argv[3]}
            );

            std::map<std::string, std::size_t> devices;

            for (const auto& observation : observations) {
                ++devices[observation.deviceIp];
            }

            std::cout
                << "\n[NETGUARD PASSIVE DEVICE DISCOVERY]\n"
                << "Network: " << argv[3] << '\n'
                << "Observed IP addresses: "
                << devices.size() << "\n\n";

            for (const auto& [ip, count] : devices) {
                std::cout
                    << "Device IP: " << ip
                    << " | Observations: "
                    << count << '\n';
            }

            return 0;
        }

        // Network interface discovery
        if (command == "interfaces" && argc == 2) {

            auto interfaces = LiveCapture::interfaces();

            std::cout
                << "\nAvailable Network Interfaces\n"
                << "----------------------------\n";

            for (const auto& interface : interfaces) {
                std::cout
                    << "Name: " << interface.name << '\n'
                    << "Description: "
                    << interface.description << "\n\n";
            }

            return 0;
        }

        // Live packet capture
        if (command == "capture" && argc == 5) {

            const auto seconds = parseVersion(argv[3]);

            if (seconds > 3600) {
                throw std::invalid_argument(
                    "Maximum capture duration is 3600 seconds."
                );
            }

            std::cout
                << "Live packet capture started...\n"
                << "Duration: " << seconds
                << " seconds.\n" << std::flush;

            const auto captured = LiveCapture::capture(
                argv[2],
                static_cast<std::uint32_t>(seconds),
                argv[4]
            );

            std::cout
                << "Capture completed.\n"
                << "Packets captured: " << captured << '\n'
                << "Output: " << argv[4] << '\n';

            return 0;
        }

        // Live network monitoring
        if (command == "monitor" && argc >= 8) {

            auto store = BaselineStore::load(argv[2]);

            const auto seconds = parseVersion(argv[4]);

            if (seconds < 60 || seconds > 3600) {
                throw std::invalid_argument(
                    "Monitoring duration must be 60 to 3600 seconds."
                );
            }

            const std::filesystem::path directory = argv[6];

            std::cout
                << "\n[NETGUARD LIVE MONITORING]\n"
                << "Capture started...\n"
                << "Monitoring duration: " << seconds
                << " seconds.\n" << std::flush;

            const auto captured = LiveCapture::capture(
                argv[3],
                static_cast<std::uint32_t>(seconds),
                argv[5]
            );

            std::cout
                << "Packets captured: " << captured << '\n'
                << "Analyzing traffic...\n";

            auto windows = readWindows(
                argv[5],
                collectIps(argc, argv, 7)
            );

            auto results = analyzeWindows(
                windows, store
            );

            for (const auto& result : results) {
                printDetection(result);
            }

            exportAllReports(results, directory);

            std::cout << "Monitoring completed.\n";

            return 0;
        }

        // Offline packet inspection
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

        // Baseline learning and candidate creation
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

                std::cout
                    << "Processed profile: "
                    << ip << '\n';
            }

            store.save(argv[2]);

            std::cout << "Baseline storage saved.\n";

            return 0;
        }

        // Anomaly detection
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

        // Dashboard and report generation
        if (command == "report" && argc >= 6) {

            auto store = BaselineStore::load(argv[2]);

            const std::filesystem::path directory = argv[4];

            auto windows = readWindows(
                argv[3],
                collectIps(argc, argv, 5)
            );

            auto results = analyzeWindows(windows, store);

            exportAllReports(results, directory);

            return 0;
        }

        // Device profile history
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

        // Security audit history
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

        // Review and version management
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

            std::cout
                << "Baseline updated successfully.\n";

            return 0;
        }

        std::cerr << "Invalid command or arguments.\n";

        printHelp();

        return 2;

    } catch (const std::exception& error) {

        std::cerr
            << "NetGuard Error: "
            << error.what() << '\n';

        return 1;
    }
}
