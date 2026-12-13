
#include "netguard/baseline_store.hpp"

#include <fstream>
#include <iomanip>
#include <limits>
#include <stdexcept>
#include <cmath>
#include <map>
#include <set>
#include <utility>
#include <locale>
#include <system_error>

namespace netguard {

namespace {

constexpr std::size_t maxRecords = 100000;

void writeMetric(
    std::ostream& output,
    const MetricBaseline& metric
) {
    output << metric.median << ' '
           << metric.scale << ' ';
}

void readMetric(
    std::istream& input,
    MetricBaseline& metric
) {
    if (!(input >> metric.median >> metric.scale) ||
        !std::isfinite(metric.median) ||
        !std::isfinite(metric.scale) ||
        metric.median < 0.0 ||
        metric.scale <= 0.0) {
        throw std::runtime_error(
            "Invalid baseline metric."
        );
    }
}

std::size_t readCount(std::istream& input) {
    std::size_t count = 0;

    if (!(input >> count) || count > maxRecords) {
        throw std::runtime_error(
            "Invalid record count."
        );
    }

    return count;
}

} // anonymous namespace

void BaselineStore::save(
    const std::filesystem::path& path
) const {
    if (versions_.size() > maxRecords ||
        audit_.size() > maxRecords) {
        throw std::runtime_error(
            "Storage limit exceeded."
        );
    }

    auto temporaryPath = path;
    temporaryPath += ".tmp";

    try {
        std::ofstream output(
            temporaryPath,
            std::ios::binary | std::ios::trunc
        );

        if (!output) {
            throw std::runtime_error(
                "Unable to create baseline file."
            );
        }

        output.imbue(std::locale::classic());

        output << std::setprecision(
            std::numeric_limits<double>::max_digits10
        );

        output << "NETGUARD_BASELINES 1\n";
        output << versions_.size() << '\n';

        for (const auto& entry : versions_) {

            const auto& profile = entry.profile;

            if (profile.knownPeers.size() > maxRecords) {
                throw std::runtime_error(
                    "Peer storage limit exceeded."
                );
            }

            output << std::quoted(profile.deviceIp) << ' '
                   << entry.version << ' '
                   << entry.windowSeconds << ' '
                   << static_cast<int>(entry.status) << ' '
                   << profile.trainingWindows << '\n';

            writeMetric(output, profile.packetVolume);
            writeMetric(output, profile.trafficBytes);
            writeMetric(output, profile.outboundBytes);
            writeMetric(output, profile.peerCount);

            output << '\n';
            output << profile.knownPeers.size() << '\n';

            for (const auto& peer : profile.knownPeers) {
                output << std::quoted(peer) << '\n';
            }
        }

        output << audit_.size() << '\n';

        for (const auto& event : audit_) {

            output << std::quoted(event.deviceIp) << ' '
                   << event.version << ' '
                   << std::quoted(event.action) << ' '
                   << std::quoted(event.reason) << ' '
                   << event.timestamp << '\n';
        }

        output.close();

        if (!output) {
            throw std::runtime_error(
                "Failed to write baseline data."
            );
        }

        std::filesystem::rename(
            temporaryPath,
            path
        );

    } catch (...) {

        std::error_code error;

        std::filesystem::remove(
            temporaryPath,
            error
        );

        throw;
    }
}

BaselineStore BaselineStore::load(
    const std::filesystem::path& path
) {
    BaselineStore store;

    if (!std::filesystem::exists(path)) {
        return store;
    }

    std::ifstream input(path, std::ios::binary);

    if (!input) {
        throw std::runtime_error(
            "Unable to open baseline file."
        );
    }

    input.imbue(std::locale::classic());

    std::string signature;
    int formatVersion = 0;

    if (!(input >> signature >> formatVersion) ||
        signature != "NETGUARD_BASELINES" ||
        formatVersion != 1) {
        throw std::runtime_error(
            "Unsupported baseline file format."
        );
    }

    const auto versionCount = readCount(input);

    std::set<
        std::pair<std::string, std::uint64_t>
    > versionKeys;

    std::map<std::string, int> activeCounts;

    for (std::size_t i = 0; i < versionCount; ++i) {

        BaselineVersion entry;

        int status = 0;

        if (!(input
              >> std::quoted(entry.profile.deviceIp)
              >> entry.version
              >> entry.windowSeconds
              >> status
              >> entry.profile.trainingWindows)) {
            throw std::runtime_error(
                "Corrupted profile."
            );
        }

        if (entry.profile.deviceIp.empty() ||
            entry.version == 0 ||
            entry.windowSeconds == 0 ||
            entry.profile.trainingWindows < 5 ||
            status < 0 || status > 3) {
            throw std::runtime_error(
                "Invalid profile data."
            );
        }

        entry.status =
            static_cast<ProfileStatus>(status);

        if (!versionKeys.insert({
            entry.profile.deviceIp,
            entry.version
        }).second) {
            throw std::runtime_error(
                "Duplicate baseline version."
            );
        }

        auto& activeCount =
            activeCounts[entry.profile.deviceIp];

        if (entry.status == ProfileStatus::Active) {
            ++activeCount;
        }

        readMetric(input, entry.profile.packetVolume);
        readMetric(input, entry.profile.trafficBytes);
        readMetric(input, entry.profile.outboundBytes);
        readMetric(input, entry.profile.peerCount);

        const auto peerCount = readCount(input);

        for (std::size_t j = 0; j < peerCount; ++j) {

            std::string peer;

            if (!(input >> std::quoted(peer)) ||
                peer.empty()) {
                throw std::runtime_error(
                    "Invalid peer data."
                );
            }

            entry.profile.knownPeers.insert(peer);
        }

        store.versions_.push_back(
            std::move(entry)
        );
    }

    for (const auto& [device, count] : activeCounts) {

        if (count != 1) {
            throw std::runtime_error(
                "Invalid active profile count: " + device
            );
        }
    }

    const auto auditCount = readCount(input);

    for (std::size_t i = 0; i < auditCount; ++i) {

        AuditEvent event;

        if (!(input
              >> std::quoted(event.deviceIp)
              >> event.version
              >> std::quoted(event.action)
              >> std::quoted(event.reason)
              >> event.timestamp)) {
            throw std::runtime_error(
                "Corrupted audit data."
            );
        }

        if (!versionKeys.contains({
            event.deviceIp,
            event.version
        })) {
            throw std::runtime_error(
                "Audit references an unknown version."
            );
        }

        store.audit_.push_back(
            std::move(event)
        );
    }

    input >> std::ws;

    if (!input.eof()) {
        throw std::runtime_error(
            "Unexpected baseline file content."
        );
    }

    return store;
}

} // namespace netguard
