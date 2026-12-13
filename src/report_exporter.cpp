
#include "netguard/report_exporter.hpp"
#include "netguard/alert_formatter.hpp"

#include <fstream>
#include <iomanip>
#include <limits>
#include <locale>
#include <stdexcept>
#include <string>

namespace netguard {

namespace {

std::string escapeJson(const std::string& value) {
    std::string result;

    constexpr char hex[] = "0123456789abcdef";

    for (unsigned char character : value) {
        switch (character) {
            case '"':  result += "\\\""; break;
            case '\\': result += "\\\\"; break;
            case '\n': result += "\\n";  break;
            case '\r': result += "\\r";  break;
            case '\t': result += "\\t";  break;

            default:
                if (character < 32) {
                    result += "\\u00";
                    result += hex[character >> 4];
                    result += hex[character & 15];
                } else {
                    result += static_cast<char>(character);
                }
        }
    }

    return result;
}

std::string escapeCsv(std::string value) {

    if (!value.empty() &&
        std::string("=+-@\t\r\n").find(value.front()) !=
        std::string::npos) {

        value.insert(value.begin(), '\'');
    }

    std::string result = "\"";

    for (char character : value) {

        if (character == '"') {
            result += "\"\"";
        } else {
            result += character;
        }
    }

    result += '"';

    return result;
}

} // anonymous namespace

void ReportExporter::exportReports(
    const std::vector<DetectionResult>& results,
    const std::filesystem::path& directory
) {
    std::filesystem::create_directories(directory);

    exportCsv(results, directory / "report.csv");
    exportJson(results, directory / "report.json");
}

void ReportExporter::exportCsv(
    const std::vector<DetectionResult>& results,
    const std::filesystem::path& path
) {
    std::ofstream file(path, std::ios::binary);

    if (!file) {
        throw std::runtime_error(
            "Unable to create CSV report."
        );
    }

    // UTF-8 BOM for spreadsheet compatibility.
    file << "\xEF\xBB\xBF";

    file << "Device IP,Timestamp,Severity,Risk Score,"
         << "English Explanation,Bangla Explanation\n";

    for (const auto& result : results) {

        std::string english;
        std::string bangla;

        for (const auto& message :
             AlertFormatter::explain(result)) {

            if (!english.empty()) english += " | ";
            if (!bangla.empty()) bangla += " | ";

            english += message.english;
            bangla += message.bangla;
        }

        file << escapeCsv(result.deviceIp) << ','
             << result.timestamp << ','
             << AlertFormatter::severityName(result.severity)
             << ',';

        if (result.riskScore.has_value()) {
            file << *result.riskScore;
        }

        file << ','
             << escapeCsv(english) << ','
             << escapeCsv(bangla) << '\n';
    }

    file.close();

    if (!file) {
        throw std::runtime_error("CSV report write failed.");
    }
}

void ReportExporter::exportJson(
    const std::vector<DetectionResult>& results,
    const std::filesystem::path& path
) {
    std::ofstream file(path, std::ios::binary);

    if (!file) {
        throw std::runtime_error(
            "Unable to create JSON report."
        );
    }

    file.imbue(std::locale::classic());

    file << std::setprecision(
        std::numeric_limits<double>::max_digits10
    );

    file << "{\n"
         << "  \"application\": \"NetGuard\",\n"
         << "  \"version\": \"0.1.0\",\n"
         << "  \"total_results\": " << results.size() << ",\n"
         << "  \"results\": [\n";

    for (std::size_t i = 0; i < results.size(); ++i) {

        const auto& result = results[i];

        file << "    {\n"
             << "      \"device_ip\": \""
             << escapeJson(result.deviceIp) << "\",\n"
             << "      \"timestamp\": "
             << result.timestamp << ",\n"
             << "      \"severity\": \""
             << AlertFormatter::severityName(result.severity)
             << "\",\n"
             << "      \"risk_score\": ";

        if (result.riskScore.has_value()) {
            file << *result.riskScore;
        } else {
            file << "null";
        }

        file << ",\n      \"evidence\": [";

        for (std::size_t j = 0;
             j < result.evidence.size(); ++j) {

            const auto& evidence = result.evidence[j];

            if (j > 0) file << ',';

            file << "\n        {\n"
                 << "          \"feature\": \""
                 << escapeJson(evidence.feature) << "\",\n"
                 << "          \"expected\": "
                 << evidence.expected << ",\n"
                 << "          \"observed\": "
                 << evidence.observed << ",\n"
                 << "          \"contribution\": "
                 << evidence.contribution << '\n'
                 << "        }";
        }

        file << "\n      ],\n"
             << "      \"explanations\": [";

        auto messages = AlertFormatter::explain(result);

        for (std::size_t j = 0; j < messages.size(); ++j) {

            if (j > 0) file << ',';

            file << "\n        {\n"
                 << "          \"english\": \""
                 << escapeJson(messages[j].english)
                 << "\",\n"
                 << "          \"bangla\": \""
                 << escapeJson(messages[j].bangla)
                 << "\"\n"
                 << "        }";
        }

        file << "\n      ]\n"
             << "    }";

        if (i + 1 < results.size()) {
            file << ',';
        }

        file << '\n';
    }

    file << "  ]\n}\n";

    file.close();

    if (!file) {
        throw std::runtime_error("JSON report write failed.");
    }
}

} // namespace netguard
