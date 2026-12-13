
#include "netguard/alert_formatter.hpp"

#include <sstream>
#include <iomanip>
#include <locale>

namespace netguard {

namespace {

std::string formatNumber(double value) {
    std::ostringstream stream;

    stream.imbue(std::locale::classic());
    stream << std::fixed
           << std::setprecision(2)
           << value;

    return stream.str();
}

std::string translateFeature(const std::string& feature) {

    if (feature == "Packet Volume")
        return "প্যাকেটের পরিমাণ";

    if (feature == "Traffic Volume")
        return "নেটওয়ার্ক ট্রাফিকের পরিমাণ";

    if (feature == "Outbound Traffic")
        return "বহির্গামী ট্রাফিক";

    if (feature == "Peer Count")
        return "যোগাযোগকারী ঠিকানার সংখ্যা";

    if (feature == "Unseen Network Peers")
        return "অপরিচিত নেটওয়ার্ক ঠিকানা";

    return feature;
}

} // anonymous namespace

std::string AlertFormatter::severityName(Severity severity) {
    switch (severity) {
        case Severity::Normal:  return "NORMAL";
        case Severity::Low:     return "LOW";
        case Severity::Medium:  return "MEDIUM";
        case Severity::High:    return "HIGH";
        case Severity::Unknown: return "UNKNOWN";
    }

    return "UNKNOWN";
}

std::vector<AlertExplanation> AlertFormatter::explain(
    const DetectionResult& result
) {
    std::vector<AlertExplanation> explanations;

    if (!result.riskScore.has_value()) {
        explanations.push_back({
            "No trusted behavior profile is available.",
            "ডিভাইসটির বিশ্বস্ত আচরণ প্রোফাইল নেই।"
        });

        return explanations;
    }

    if (result.evidence.empty()) {
        explanations.push_back({
            "No significant behavior deviation detected.",
            "উল্লেখযোগ্য অস্বাভাবিক আচরণ শনাক্ত হয়নি।"
        });

        return explanations;
    }

    for (const auto& evidence : result.evidence) {

        std::string english =
            evidence.feature +
            ": Expected " +
            formatNumber(evidence.expected) +
            ", Observed " +
            formatNumber(evidence.observed) +
            ", Risk contribution " +
            formatNumber(evidence.contribution) +
            " points.";

        std::string bangla =
            translateFeature(evidence.feature) +
            ": প্রত্যাশিত " +
            formatNumber(evidence.expected) +
            ", বর্তমান " +
            formatNumber(evidence.observed) +
            ", ঝুঁকির স্কোরে অবদান " +
            formatNumber(evidence.contribution) +
            " পয়েন্ট।";

        explanations.push_back({
            english,
            bangla
        });
    }

    return explanations;
}

} // namespace netguard
