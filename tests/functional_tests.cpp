
#include "netguard/pcap_reader.hpp"
#include "netguard/traffic_aggregator.hpp"
#include "netguard/behavior_profile.hpp"
#include "netguard/anomaly_detector.hpp"
#include "netguard/alert_formatter.hpp"
#include "netguard/baseline_store.hpp"
#include "netguard/report_exporter.hpp"
#include "netguard/dashboard_exporter.hpp"
#include "netguard/ipv4_network.hpp"

#include <array>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <cstdint>

using namespace netguard;

namespace {

void check(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error(message);
    }

    std::cout << "[PASS] " << message << '\n';
}

void write32(
    std::ostream& output,
    std::uint32_t value
) {
    for (int i = 0; i < 4; ++i) {
        output.put(
            static_cast<char>((value >> (8 * i)) & 255)
        );
    }
}

void writePacket(
    std::ostream& output,
    std::uint32_t timestamp,
    std::uint32_t originalLength,
    unsigned char peer
) {
    std::array<unsigned char, 34> packet{};

    packet[12] = 0x08;
    packet[13] = 0x00;
    packet[14] = 0x45;

    const auto ipLength = originalLength - 14;

    packet[16] = static_cast<unsigned char>(ipLength >> 8);
    packet[17] = static_cast<unsigned char>(ipLength & 255);

    packet[22] = 64;
    packet[23] = 17;

    packet[26] = 192;
    packet[27] = 168;
    packet[28] = 1;
    packet[29] = 105;

    packet[30] = 192;
    packet[31] = 0;
    packet[32] = 2;
    packet[33] = peer;

    write32(output, timestamp);
    write32(output, 0);
    write32(output, packet.size());
    write32(output, originalLength);

    output.write(
        reinterpret_cast<const char*>(packet.data()),
        packet.size()
    );
}

void createPcap(
    const std::filesystem::path& path,
    bool anomalous
) {
    std::ofstream output(path, std::ios::binary);

    if (!output) {
        throw std::runtime_error(
            "Unable to create test capture."
        );
    }

    write32(output, 0xa1b2c3d4);
    write32(output, 0x00040002);
    write32(output, 0);
    write32(output, 0);
    write32(output, 65535);
    write32(output, 1);

    for (int i = 0; i < 6; ++i) {

        const auto timestamp =
            static_cast<std::uint32_t>(
                1700000040 + i * 60
            );

        if (anomalous && i == 5) {

            for (int j = 0; j < 30; ++j) {
                writePacket(
                    output,
                    timestamp,
                    1000,
                    static_cast<unsigned char>(20 + j % 3)
                );
            }

        } else {
            writePacket(output, timestamp, 42, 10);
        }
    }

    output.close();

    if (!output) {
        throw std::runtime_error(
            "Test capture write failed."
        );
    }
}

} // anonymous namespace

int main() {
    try {

        const std::string device = "192.168.1.105";

        const std::filesystem::path directory =
            "test-artifacts";

        std::filesystem::remove_all(directory);
        std::filesystem::create_directories(directory);

        createPcap(directory / "trusted.pcap", false);
        createPcap(directory / "observed.pcap", true);

        // IPv4 and CIDR validation
        Ipv4Network network("192.168.1.0/24");

        check(
            network.contains(device) &&
            !network.contains("192.168.2.105"),
            "IPv4 subnet matching"
        );

        // PCAP reader
        auto observations = PcapReader::read(
            directory / "trusted.pcap",
            {device}
        );

        check(
            observations.size() == 6,
            "PCAP packet reader"
        );

        check(
            observations.front().protocol == Protocol::UDP,
            "UDP protocol identification"
        );

        auto discovered = PcapReader::read(
            directory / "trusted.pcap",
            {"192.168.1.0/24"}
        );

        check(
            discovered.size() == 6,
            "Passive subnet discovery"
        );

        // Traffic aggregation
        auto windows =
            TrafficAggregator::aggregate(observations);

        check(
            windows.size() == 6,
            "Traffic aggregation"
        );

        // Device behavior learning
        auto profiles = BehaviorProfiler::learn(windows);

        check(
            profiles.contains(device),
            "Device behavior profiling"
        );

        auto profile = profiles.at(device);

        // Normal traffic detection
        auto normal = AnomalyDetector::detect(
            windows.front(),
            &profile
        );

        check(
            normal.severity == Severity::Normal,
            "Normal traffic detection"
        );

        // Anomalous traffic detection
        auto observed = PcapReader::read(
            directory / "observed.pcap",
            {device}
        );

        auto observedWindows =
            TrafficAggregator::aggregate(observed);

        auto anomaly = AnomalyDetector::detect(
            observedWindows.back(),
            &profile
        );

        check(
            anomaly.severity == Severity::High,
            "High deviation detection"
        );

        check(
            anomaly.riskScore.has_value() &&
            *anomaly.riskScore >= 65 &&
            *anomaly.riskScore <= 100,
            "Dynamic risk scoring"
        );

        // Explainable alerts
        auto explanations =
            AlertFormatter::explain(anomaly);

        check(
            !explanations.empty() &&
            !explanations.front().english.empty() &&
            !explanations.front().bangla.empty(),
            "Bilingual security alerts"
        );

        auto unknown = AnomalyDetector::detect(
            observedWindows.back(),
            nullptr
        );

        check(
            unknown.severity == Severity::Unknown &&
            !unknown.riskScore.has_value(),
            "Unknown device handling"
        );

        // Baseline version management
        BaselineStore store;

        store.addInitial(profile);
        store.propose(profile);

        check(
            store.active(device) != nullptr &&
            store.active(device)->version == 1,
            "Pending baseline isolation"
        );

        store.approve(device, 2, "Verified test candidate");

        check(
            store.active(device)->version == 2,
            "Baseline approval"
        );

        store.rollback(device, 1, "Restore trusted baseline");

        check(
            store.active(device)->version == 1,
            "Baseline rollback"
        );

        store.propose(profile);
        store.reject(device, 3, "Rejected test candidate");

        check(
            store.active(device)->version == 1,
            "Baseline rejection"
        );

        // Persistent storage
        const auto storage = directory / "baselines.dat";

        store.save(storage);

        auto restored = BaselineStore::load(storage);

        check(
            restored.active(device) != nullptr &&
            restored.active(device)->version == 1,
            "Persistent baseline storage"
        );

        check(
            restored.history().size() == 3,
            "Version history recovery"
        );

        check(
            restored.auditLog().size() == 6,
            "Audit log recovery"
        );

        restored.save(storage);

        check(
            BaselineStore::load(storage).history().size() == 3,
            "Storage replacement"
        );

        // Report and dashboard generation
        const auto reportDirectory = directory / "reports";

        ReportExporter::exportReports(
            {normal, anomaly, unknown},
            reportDirectory
        );

        DashboardExporter::exportDashboard(
            {normal, anomaly, unknown},
            reportDirectory
        );

        check(
            std::filesystem::file_size(
                reportDirectory / "report.csv"
            ) > 0,
            "CSV report generation"
        );

        check(
            std::filesystem::file_size(
                reportDirectory / "report.json"
            ) > 0,
            "JSON report generation"
        );

        check(
            std::filesystem::file_size(
                reportDirectory / "dashboard.html"
            ) > 0,
            "Security dashboard generation"
        );

        std::cout << "\nALL NETGUARD TESTS PASSED.\n";

        return 0;

    } catch (const std::exception& error) {

        std::cerr
            << "[FAIL] " << error.what() << '\n';

        return 1;
    }
}
