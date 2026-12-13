
#include "netguard/dashboard_exporter.hpp"
#include "netguard/alert_formatter.hpp"

#include <algorithm>
#include <fstream>
#include <map>
#include <string>
#include <stdexcept>

namespace netguard {

namespace {

std::string escapeHtml(const std::string& text) {
    std::string result;

    for (char character : text) {
        switch (character) {
            case '&': result += "&amp;"; break;
            case '<': result += "&lt;"; break;
            case '>': result += "&gt;"; break;
            case '"': result += "&quot;"; break;
            case '\'': result += "&#39;"; break;
            default: result += character;
        }
    }

    return result;
}

} // anonymous namespace

void DashboardExporter::exportDashboard(
    const std::vector<DetectionResult>& results,
    const std::filesystem::path& directory
) {
    std::filesystem::create_directories(directory);

    std::ofstream file(
        directory / "dashboard.html",
        std::ios::binary
    );

    if (!file) {
        throw std::runtime_error(
            "Unable to create security dashboard."
        );
    }

    std::map<Severity, std::size_t> counts;

    for (const auto& result : results) {
        ++counts[result.severity];
    }

    file << R"HTML(
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>NetGuard Security Dashboard</title>

<style>
* {
    box-sizing: border-box;
}

body {
    margin: 0;
    background: #080e19;
    color: #e2e8f0;
    font-family: Arial, sans-serif;
}

header {
    padding: 24px 5%;
    border-bottom: 1px solid #263346;
    background: #101827;
}

h1 {
    margin: 0;
    color: #38d9c5;
    font-size: 28px;
}

header p {
    color: #94a3b8;
    margin-bottom: 0;
}

main {
    max-width: 1500px;
    margin: auto;
    padding: 30px 5%;
}

.cards {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(145px, 1fr));
    gap: 16px;
    margin-bottom: 30px;
}

.card {
    background: #111c2c;
    border: 1px solid #263346;
    padding: 20px;
    border-radius: 12px;
}

.card span {
    color: #94a3b8;
    font-size: 13px;
}

.card h2 {
    margin: 12px 0 0;
    font-size: 32px;
}

.high {
    color: #f87171;
}

.medium {
    color: #fbbf24;
}

.low {
    color: #60a5fa;
}

.normal {
    color: #34d399;
}

.unknown {
    color: #94a3b8;
}

.panel {
    padding: 20px;
    background: #111c2c;
    border: 1px solid #263346;
    border-radius: 12px;
    overflow-x: auto;
}

.controls {
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    margin-bottom: 20px;
}

input, select {
    padding: 11px;
    background: #080e19;
    color: white;
    border: 1px solid #334155;
    border-radius: 6px;
}

input {
    flex: 1;
    min-width: 180px;
}

table {
    width: 100%;
    border-collapse: collapse;
    text-align: left;
}

th, td {
    padding: 16px 12px;
    border-bottom: 1px solid #263346;
    vertical-align: top;
}

th {
    color: #94a3b8;
    font-size: 12px;
    text-transform: uppercase;
}

td {
    font-size: 14px;
}

.badge {
    font-weight: bold;
    font-size: 12px;
}

progress {
    display: block;
    width: 90px;
    height: 7px;
    margin-top: 8px;
    accent-color: #38d9c5;
}

small {
    color: #94a3b8;
    display: block;
    margin-top: 7px;
    line-height: 1.6;
}

footer {
    text-align: center;
    color: #64748b;
    padding: 25px;
    font-size: 13px;
}
</style>
</head>

<body>

<header>
    <h1>NETGUARD</h1>
    <p>Device Behavior & Network Security Analysis</p>
</header>

<main>

<div class="cards">
)HTML";

    auto writeCard = [&](const std::string& label,
                         std::size_t value,
                         const std::string& color) {
        file << "<div class=\"card\">"
             << "<span>" << label << "</span>"
             << "<h2 class=\"" << color << "\">"
             << value << "</h2></div>\n";
    };

    writeCard("Total Observations", results.size(), "");
    writeCard("High Risk", counts[Severity::High], "high");
    writeCard("Medium Risk", counts[Severity::Medium], "medium");
    writeCard("Low Risk", counts[Severity::Low], "low");
    writeCard("Normal", counts[Severity::Normal], "normal");
    writeCard("Unknown", counts[Severity::Unknown], "unknown");

    file << R"HTML(
</div>

<section class="panel">

<h2>Network Observations</h2>

<div class="controls">
    <input id="search" type="search"
           aria-label="Search device IP"
           placeholder="Search device IP">

    <select id="severity" aria-label="Filter severity">
        <option value="ALL">All severity levels</option>
        <option value="HIGH">High</option>
        <option value="MEDIUM">Medium</option>
        <option value="LOW">Low</option>
        <option value="NORMAL">Normal</option>
        <option value="UNKNOWN">Unknown</option>
    </select>
</div>

<table id="observations">

<thead>
<tr>
    <th>Device IP</th>
    <th>Timestamp (UTC)</th>
    <th>Severity</th>
    <th>Risk Score</th>
    <th>Explanation</th>
</tr>
</thead>

<tbody>
)HTML";

    for (const auto& result : results) {

        const std::string severity =
            AlertFormatter::severityName(result.severity);

        std::string color = "unknown";

        switch (result.severity) {
            case Severity::High: color = "high"; break;
            case Severity::Medium: color = "medium"; break;
            case Severity::Low: color = "low"; break;
            case Severity::Normal: color = "normal"; break;
            default: break;
        }

        file << "<tr data-severity=\"" << severity << "\">"
             << "<td>" << escapeHtml(result.deviceIp) << "</td>"
             << "<td class=\"timestamp\">"
             << result.timestamp << "</td>"
             << "<td class=\"badge " << color << "\">"
             << severity << "</td><td>";

        if (result.riskScore.has_value()) {
            int score = std::clamp(*result.riskScore, 0, 100);

            file << score << "/100"
                 << "<progress max=\"100\" value=\""
                 << score << "\" aria-label=\"Risk score\">"
                 << "</progress>";
        } else {
            file << "Unknown";
        }

        file << "</td><td>";

        for (const auto& message :
             AlertFormatter::explain(result)) {

            file << "<div>"
                 << escapeHtml(message.english)
                 << "<small lang=\"bn\">"
                 << escapeHtml(message.bangla)
                 << "</small></div>";
        }

        file << "</td></tr>\n";
    }

    file << R"HTML(
</tbody>
</table>

<p id="empty" hidden>No matching observations.</p>

</section>
</main>

<footer>
    NetGuard v0.1.0 — Offline behavioral analysis.
    Risk scores are indicators, not proof of intrusion.
</footer>

<script>
const search = document.getElementById('search');
const severity = document.getElementById('severity');
const rows = document.querySelectorAll('#observations tbody tr');

function filterResults() {
    const keyword = search.value.trim().toLowerCase();
    const selected = severity.value;
    let visible = 0;

    rows.forEach(row => {
        const ip = row.cells[0].textContent.toLowerCase();

        const matches =
            ip.includes(keyword) &&
            (selected === 'ALL' ||
             row.dataset.severity === selected);

        row.hidden = !matches;

        if (matches) visible++;
    });

    document.getElementById('empty').hidden = visible !== 0;
}

document.querySelectorAll('.timestamp').forEach(cell => {
    const date = new Date(Number(cell.textContent) * 1000);

    if (!Number.isNaN(date.getTime())) {
        cell.textContent = date.toISOString();
    }
});

search.addEventListener('input', filterResults);
severity.addEventListener('change', filterResults);

filterResults();
</script>

</body>
</html>
)HTML";

    file.close();

    if (!file) {
        throw std::runtime_error(
            "Dashboard export failed."
        );
    }
}

} // namespace netguard
