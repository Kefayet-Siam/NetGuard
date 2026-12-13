
#include "netguard/anomaly_detector.hpp"

#include <algorithm>
#include <cmath>
#include <stdexcept>

namespace netguard {

namespace {

double evaluateMetric(
    DetectionResult& result,
    const std::string& feature,
    double observed,
    const MetricBaseline& baseline,
    double weight
) {
    if (!std::isfinite(baseline.median) ||
        !std::isfinite(baseline.scale) ||
        baseline.scale <= 0.0) {
        throw std::invalid_argument("Invalid baseline metric.");
    }

    const double deviation = std::max(
        0.0,
        (observed - baseline.median) / baseline.scale
    );

    const double strength = std::clamp(
        (deviation - 2.0) / 4.0,
        0.0,
        1.0
    );

    const double contribution = strength * weight;

    if (contribution > 0.0) {
        result.evidence.push_back({
            feature,
            baseline.median,
            observed,
            contribution * 100.0
        });
    }

    return contribution;
}

Severity classifyRisk(int score) {
    if (score >= 65) return Severity::High;
    if (score >= 30) return Severity::Medium;
    if (score >= 10) return Severity::Low;

    return Severity::Normal;
}

} // anonymous namespace

DetectionResult AnomalyDetector::detect(
    const DeviceWindow& window,
    const DeviceProfile* profile
) {
    DetectionResult result;

    result.deviceIp = window.deviceIp;
    result.timestamp = window.startTime;

    if (profile == nullptr) {
        return result;
    }

    if (profile->deviceIp != window.deviceIp) {
        throw std::invalid_argument("Device profile mismatch.");
    }

    double risk = 0.0;

    risk += evaluateMetric(
        result,
        "Packet Volume",
        static_cast<double>(window.totalPackets),
        profile->packetVolume,
        0.20
    );

    risk += evaluateMetric(
        result,
        "Traffic Volume",
        static_cast<double>(window.totalBytes),
        profile->trafficBytes,
        0.20
    );

    risk += evaluateMetric(
        result,
        "Outbound Traffic",
        static_cast<double>(window.outboundBytes),
        profile->outboundBytes,
        0.20
    );

    risk += evaluateMetric(
        result,
        "Peer Count",
        static_cast<double>(window.uniquePeers.size()),
        profile->peerCount,
        0.15
    );

    std::size_t newPeers = 0;

    for (const auto& peer : window.uniquePeers) {
        if (!profile->knownPeers.contains(peer)) {
            ++newPeers;
        }
    }

    const double peerRisk = std::min(
        1.0,
        static_cast<double>(newPeers) / 3.0
    ) * 0.25;

    risk += peerRisk;

    if (newPeers > 0) {
        result.evidence.push_back({
            "Unseen Network Peers",
            0.0,
            static_cast<double>(newPeers),
            peerRisk * 100.0
        });
    }

    result.riskScore = static_cast<int>(
        std::lround(std::clamp(risk, 0.0, 1.0) * 100.0)
    );

    result.severity = classifyRisk(*result.riskScore);

    std::sort(
        result.evidence.begin(),
        result.evidence.end(),
        [](const auto& a, const auto& b) {
            return a.contribution > b.contribution;
        }
    );

    return result;
}

} // namespace netguard
