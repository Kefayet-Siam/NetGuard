
#include "netguard/baseline_store.hpp"

#include <algorithm>
#include <chrono>
#include <limits>
#include <stdexcept>

namespace netguard {

void BaselineStore::recordEvent(
    const std::string& deviceIp,
    std::uint64_t version,
    const std::string& action,
    const std::string& reason
) {
    const auto timestamp =
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()
        ).count();

    audit_.push_back({
        deviceIp,
        version,
        action,
        reason,
        timestamp
    });
}

void BaselineStore::addInitial(
    const DeviceProfile& profile,
    std::uint64_t windowSeconds
) {
    if (profile.deviceIp.empty() ||
        profile.trainingWindows < 5 ||
        windowSeconds == 0) {
        throw std::invalid_argument("Invalid device profile.");
    }

    for (const auto& entry : versions_) {
        if (entry.profile.deviceIp == profile.deviceIp) {
            throw std::runtime_error(
                "Device profile already exists."
            );
        }
    }

    versions_.push_back({
        profile,
        1,
        windowSeconds,
        ProfileStatus::Active
    });

    recordEvent(
        profile.deviceIp, 1,
        "LEARN", "Initial trusted profile"
    );
}

void BaselineStore::propose(
    const DeviceProfile& profile,
    std::uint64_t windowSeconds
) {
    const auto* current = active(profile.deviceIp);

    if (current == nullptr) {
        throw std::runtime_error(
            "No existing trusted profile."
        );
    }

    if (profile.trainingWindows < 5 ||
        windowSeconds != current->windowSeconds) {
        throw std::invalid_argument(
            "Invalid candidate profile."
        );
    }

    std::uint64_t latest = 0;

    for (const auto& entry : versions_) {
        if (entry.profile.deviceIp == profile.deviceIp) {
            latest = std::max(latest, entry.version);
        }
    }

    if (latest == std::numeric_limits<std::uint64_t>::max()) {
        throw std::overflow_error("Version limit reached.");
    }

    const auto nextVersion = latest + 1;

    versions_.push_back({
        profile,
        nextVersion,
        windowSeconds,
        ProfileStatus::Pending
    });

    recordEvent(
        profile.deviceIp, nextVersion,
        "PROPOSE", "Awaiting manual review"
    );
}

void BaselineStore::review(
    const std::string& deviceIp,
    std::uint64_t version,
    ProfileStatus expected,
    const std::string& action,
    const std::string& reason
) {
    if (reason.find_first_not_of(" \t\r\n") ==
        std::string::npos) {
        throw std::invalid_argument(
            "Review reason is required."
        );
    }

    auto target = std::find_if(
        versions_.begin(),
        versions_.end(),
        [&](const BaselineVersion& entry) {
            return entry.profile.deviceIp == deviceIp &&
                   entry.version == version;
        }
    );

    if (target == versions_.end() ||
        target->status != expected) {
        throw std::runtime_error(
            "Invalid profile version or status."
        );
    }

    if (action == "REJECT") {
        target->status = ProfileStatus::Rejected;
    } else {
        for (auto& entry : versions_) {
            if (entry.profile.deviceIp == deviceIp &&
                entry.status == ProfileStatus::Active) {
                entry.status = ProfileStatus::Archived;
            }
        }

        target->status = ProfileStatus::Active;
    }

    recordEvent(deviceIp, version, action, reason);
}

void BaselineStore::approve(
    const std::string& deviceIp,
    std::uint64_t version,
    const std::string& reason
) {
    review(
        deviceIp, version,
        ProfileStatus::Pending,
        "APPROVE", reason
    );
}

void BaselineStore::reject(
    const std::string& deviceIp,
    std::uint64_t version,
    const std::string& reason
) {
    review(
        deviceIp, version,
        ProfileStatus::Pending,
        "REJECT", reason
    );
}

void BaselineStore::rollback(
    const std::string& deviceIp,
    std::uint64_t version,
    const std::string& reason
) {
    review(
        deviceIp, version,
        ProfileStatus::Archived,
        "ROLLBACK", reason
    );
}

const BaselineVersion* BaselineStore::active(
    const std::string& deviceIp
) const {
    for (const auto& entry : versions_) {
        if (entry.profile.deviceIp == deviceIp &&
            entry.status == ProfileStatus::Active) {
            return &entry;
        }
    }

    return nullptr;
}

const std::vector<BaselineVersion>&
BaselineStore::history() const {
    return versions_;
}

const std::vector<AuditEvent>&
BaselineStore::auditLog() const {
    return audit_;
}

} // namespace netguard
