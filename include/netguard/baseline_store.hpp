
#pragma once

#include "netguard/behavior_profile.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace netguard {

enum class ProfileStatus {
    Active,
    Pending,
    Archived,
    Rejected
};

struct BaselineVersion {
    DeviceProfile profile;

    std::uint64_t version{0};
    std::uint64_t windowSeconds{60};

    ProfileStatus status{ProfileStatus::Pending};
};

struct AuditEvent {
    std::string deviceIp;
    std::uint64_t version{0};
    std::string action;
    std::string reason;
    std::int64_t timestamp{0};
};

class BaselineStore {
public:
    void save(const std::filesystem::path& path) const;

    [[nodiscard]]
    static BaselineStore load(
        const std::filesystem::path& path
    );

    void addInitial(
        const DeviceProfile& profile,
        std::uint64_t windowSeconds = 60
    );

    void propose(
        const DeviceProfile& profile,
        std::uint64_t windowSeconds = 60
    );

    void approve(
        const std::string& deviceIp,
        std::uint64_t version,
        const std::string& reason
    );

    void reject(
        const std::string& deviceIp,
        std::uint64_t version,
        const std::string& reason
    );

    void rollback(
        const std::string& deviceIp,
        std::uint64_t version,
        const std::string& reason
    );

    [[nodiscard]]
    const BaselineVersion* active(
        const std::string& deviceIp
    ) const;

    [[nodiscard]]
    const std::vector<BaselineVersion>& history() const;

    [[nodiscard]]
    const std::vector<AuditEvent>& auditLog() const;

private:
    std::vector<BaselineVersion> versions_;
    std::vector<AuditEvent> audit_;

    void review(
        const std::string& deviceIp,
        std::uint64_t version,
        ProfileStatus expected,
        const std::string& action,
        const std::string& reason
    );

    void recordEvent(
        const std::string& deviceIp,
        std::uint64_t version,
        const std::string& action,
        const std::string& reason
    );
};

} // namespace netguard
