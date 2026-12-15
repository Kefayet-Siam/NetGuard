
<div align="center">

# NETGUARD

### Adaptive & Explainable Network Intrusion Detection System

A modern C++20 network security research project designed for behavioral analysis, anomaly detection, and transparent risk assessment.

[![CI](https://github.com/Kefayet-Siam/NetGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/Kefayet-Siam/NetGuard/actions/workflows/ci.yml)
[![Windows Build](https://github.com/Kefayet-Siam/NetGuard/actions/workflows/windows-build.yml/badge.svg)](https://github.com/Kefayet-Siam/NetGuard/actions/workflows/windows-build.yml)

![C++](https://img.shields.io/badge/C%2B%2B-20-00599C?style=for-the-badge&logo=cplusplus)
![CMake](https://img.shields.io/badge/CMake-Build-064F8C?style=for-the-badge&logo=cmake)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)
![Status](https://img.shields.io/badge/Status-Experimental-orange?style=for-the-badge)

[Download](https://github.com/Kefayet-Siam/NetGuard/releases)
•
[Features](#key-features)
•
[Architecture](#system-architecture)
•
[Quick Start](#quick-start)
•
[Documentation](#command-reference)

</div>

---

## Overview

**NetGuard** is an experimental network intrusion detection
system designed to identify deviations from normal device
behavior through statistical network traffic analysis.

Instead of relying exclusively on predefined attack
signatures, NetGuard builds device-specific behavioral
profiles and evaluates observed traffic against trusted
baselines.

The system emphasizes explainability, controlled baseline
adaptation, privacy-aware analysis, and transparent
security reporting.

## Project Objectives

- Monitor authorized network traffic.
- Identify observable network devices.
- Establish trusted device behavior profiles.
- Detect unusual network activity.
- Generate interpretable security risk assessments.
- Support controlled adaptation through manual review.
- Provide accessible security reports and visualization.

## Key Features

| Feature | Description |
|---|---|
| Live Packet Capture | Capture IPv4 traffic using Npcap or libpcap |
| Offline Analysis | Analyze previously recorded PCAP files |
| Passive Discovery | Identify IP addresses visible in network captures |
| Protocol Identification | Identify TCP, UDP and ICMP traffic |
| Traffic Aggregation | Aggregate device traffic into time-based observation windows |
| Behavior Learning | Create statistical profiles for individual devices |
| Anomaly Detection | Identify deviations from trusted behavior |
| Dynamic Risk Scoring | Assign an interpretable score between 0 and 100 |
| Explainable Alerts | Generate English and Bangla security explanations |
| Baseline Management | Propose, approve, reject and restore behavior profiles |
| Audit Logging | Maintain baseline transition history |
| Security Dashboard | Generate interactive HTML analysis reports |
| Report Export | Export structured CSV and JSON data |
| Automated Testing | Verify functionality through CTest and GitHub Actions |

## System Architecture

```mermaid
flowchart TD
    A[Authorized Network Traffic] --> B{Capture Source}
    B --> C[Live Capture]
    B --> D[Offline PCAP]

    C --> E[PCAP Reader]
    D --> E

    E --> F[Traffic Aggregation]
    F --> G[Device Behavior Profiling]

    G --> H[Trusted Baseline]
    G --> I[Candidate Baseline]

    I --> J{Manual Review}
    J -->|Approve| H
    J -->|Reject| K[Retain Trusted Baseline]

    F --> L[Anomaly Detection]
    H --> L

    L --> M[Risk Scoring]
    M --> N[Explainable Alerts]

    N --> O[HTML Dashboard]
    N --> P[CSV Reports]
    N --> Q[JSON Reports]
```

## Technology Stack

| Component | Technology |
|---|---|
| Core Engine | C++20 |
| Build System | CMake |
| Packet Capture | Npcap / libpcap |
| Statistical Analysis | Median and Median Absolute Deviation |
| Local Persistence | Versioned file-based storage |
| Dashboard | HTML5, CSS3 and JavaScript |
| Testing | CTest |
| CI/CD | GitHub Actions |
| Platforms | Windows and Linux |
| License | MIT |

## Detection Methodology

NetGuard aggregates network traffic into 60-second
active observation windows.

Each device profile contains statistical information
about its expected network behavior.

The detection engine evaluates the following indicators:

| Indicator | Risk Weight |
|---|---:|
| Packet volume | 20% |
| Total traffic volume | 20% |
| Outbound traffic | 20% |
| Peer count | 15% |
| Previously unseen network peers | 25% |

Median and Median Absolute Deviation (MAD) are used
to characterize baseline behavior and measure deviation.

### Risk Classification

| Score | Severity | Interpretation |
|---|---|---|
| 0–9 | NORMAL | No significant risk indication |
| 10–29 | LOW | Minor behavioral deviation |
| 30–64 | MEDIUM | Notable behavioral deviation |
| 65–100 | HIGH | Significant deviation requiring review |
| N/A | UNKNOWN | Trusted baseline unavailable |

> A risk score is a heuristic estimate of behavioral
> deviation. It is not a confirmed intrusion or a
> calibrated probability of an attack.

## Quick Start

### Option 1 — Windows Binary

Download a Windows x64 package from the
[GitHub Releases](https://github.com/Kefayet-Siam/NetGuard/releases) page.

Two build configurations are available:

| Edition | Description |
|---|---|
| Offline | Analyze PCAP files without a capture driver |
| Live | Capture and analyze actual network traffic |

The Live Edition requires the
[Npcap Driver](https://npcap.com/#download).

Extract the downloaded package and open PowerShell
inside the extracted directory.

Verify the application:

```powershell
.\netguard.exe --version
```

Display available commands:

```powershell
.\netguard.exe --help
```

### Option 2 — Build from Source

Requirements:

- C++20 compatible compiler
- CMake 3.20 or newer
- Git
- Npcap SDK or libpcap development library
  for optional live capture

```bash
git clone https://github.com/Kefayet-Siam/NetGuard.git
cd NetGuard
cmake -S . -B build
cmake --build build --config Release
```

### Linux Live Capture Build

```bash
sudo apt-get install libpcap-dev
cmake -S . -B build -DNETGUARD_ENABLE_LIVE_CAPTURE=ON
cmake --build build --config Release
```

For Windows live capture builds, the Npcap SDK include
directory and x64 library must be supplied to CMake.

See the automated Windows build workflow for the
complete configuration.

## Live Network Analysis

The following examples use Windows PowerShell.

### 1. List Network Interfaces

```powershell
.\netguard.exe interfaces
```

### 2. Configure the Capture Target

```powershell
$iface = 'YOUR_NETWORK_INTERFACE'
$ip = 'YOUR_LOCAL_IPV4_ADDRESS'
```

Replace both placeholders with your own values.

### 3. Capture Trusted Network Traffic

```powershell
.\netguard.exe capture $iface 600 trusted.pcap
```

### 4. Create a Device Behavior Baseline

```powershell
.\netguard.exe learn baselines.dat trusted.pcap $ip
```

### 5. Monitor Network Behavior

```powershell
.\netguard.exe monitor baselines.dat $iface 120 observed.pcap reports $ip
```

### 6. Open the Security Dashboard

```powershell
Invoke-Item .\reports\dashboard.html
```

Live capture may require administrator permissions,
depending on the installed capture driver configuration.

## Passive Device Discovery

NetGuard can identify IPv4 endpoints visible in an
authorized network capture.

```powershell
.\netguard.exe discover capture.pcap 192.168.1.0/24
```

This is passive observation, not an active network scan.

The discovered IP addresses do not necessarily represent
all devices currently connected to the router.

## Security Dashboard

NetGuard generates a local interactive dashboard containing:

- Total network observations
- Severity classifications
- Device IP addresses
- Risk score indicators
- English and Bangla alert explanations
- Device search
- Severity filtering

Generated output:

```text
reports/
├── dashboard.html
├── report.csv
└── report.json
```

The dashboard can be opened directly in a modern browser.
No web server or cloud backend is required.

## Command Reference

| Command | Purpose |
|---|---|
| `--version` | Display application version |
| `--help` | Display usage instructions |
| `interfaces` | List network interfaces |
| `capture` | Record live network traffic |
| `discover` | Identify observed IPv4 endpoints |
| `inspect` | Inspect captured packet metadata |
| `learn` | Create trusted behavior profiles |
| `analyze` | Evaluate observed network behavior |
| `report` | Generate dashboard and reports |
| `monitor` | Perform timed capture and analysis |
| `propose` | Create a candidate baseline |
| `approve` | Approve a candidate baseline |
| `reject` | Reject a candidate baseline |
| `rollback` | Restore a previously trusted baseline |
| `profiles` | Display baseline version history |
| `audit` | Display baseline management history |

## Baseline Management

NetGuard does not automatically accept every newly
observed behavior as trusted.

Instead, candidate profiles can be reviewed before
being approved.

```bash
netguard propose baselines.dat candidate.pcap 192.168.1.10

netguard profiles baselines.dat

netguard approve baselines.dat 192.168.1.10 2 "Verified change"

netguard rollback baselines.dat 192.168.1.10 1 "Restore trusted baseline"

netguard audit baselines.dat
```

Only independently verified legitimate behavior should
be approved.

## Project Structure

```text
NetGuard/
│
├── .github/
│   └── workflows/
│       ├── ci.yml
│       └── windows-build.yml
│
├── include/
│   └── netguard/
│       ├── traffic.hpp
│       ├── ipv4_network.hpp
│       ├── pcap_reader.hpp
│       ├── traffic_aggregator.hpp
│       ├── behavior_profile.hpp
│       ├── anomaly_detector.hpp
│       ├── alert_formatter.hpp
│       ├── baseline_store.hpp
│       ├── report_exporter.hpp
│       ├── dashboard_exporter.hpp
│       └── live_capture.hpp
│
├── src/
│   ├── main.cpp
│   ├── pcap_reader.cpp
│   ├── traffic_aggregator.cpp
│   ├── behavior_profile.cpp
│   ├── anomaly_detector.cpp
│   ├── alert_formatter.cpp
│   ├── baseline_store.cpp
│   ├── baseline_persistence.cpp
│   ├── report_exporter.cpp
│   ├── dashboard_exporter.cpp
│   └── live_capture.cpp
│
├── tests/
│   └── functional_tests.cpp
│
├── CMakeLists.txt
├── .gitignore
├── LICENSE
├── SECURITY.md
└── README.md
```

## Testing & Validation

Run the automated test suite:

```bash
ctest --test-dir build -C Release --output-on-failure
```

Test coverage includes:

- IPv4 subnet matching
- PCAP packet parsing
- Protocol identification
- Traffic aggregation
- Device behavior learning
- Normal and anomalous behavior detection
- Risk scoring
- Baseline approval and rollback
- Persistent storage
- Audit history
- Dashboard and report generation
- CLI integration

### Real-World Validation

Live packet capture and passive network discovery
have been exercised on a Windows laptop connected
to a local Wi-Fi network.

Further evaluation using representative and labeled
network security datasets is required to establish
detection accuracy and false-positive rates.

Automated tests use synthetic network captures.

## Privacy & Security

NetGuard follows a local-first analysis approach.

The live capture implementation retains Ethernet
and IPv4 header metadata rather than application
payloads.

However, IP addresses, traffic patterns and generated
reports may contain sensitive information.

Do not publish private network captures or personal
security reports.

For vulnerability reporting, see
[SECURITY.md](SECURITY.md).

## Current Limitations

- Classic Ethernet/IPv4 PCAP support.
- Timed live capture followed by analysis, rather
  than continuous dashboard streaming.
- IP-based device identification.
- Limited visibility into traffic from other devices
  on switched or wireless networks.
- Heuristic detection requiring further validation.
- Single-process local baseline storage.
- No automatic blocking or intrusion prevention.

## Development Roadmap

### Implemented

- [x] C++20 detection engine
- [x] Offline PCAP analysis
- [x] Live packet capture
- [x] Passive network discovery
- [x] Statistical behavior profiling
- [x] Dynamic risk scoring
- [x] Explainable bilingual alerts
- [x] Versioned baseline storage
- [x] CSV and JSON exports
- [x] Interactive HTML dashboard
- [x] Cross-platform CI pipeline

### Planned

- [ ] Continuous real-time dashboard
- [ ] IPv6 and PCAPNG support
- [ ] MAC-based device identification
- [ ] Network topology visualization
- [ ] Per-device bandwidth monitoring
- [ ] SQLite database integration
- [ ] Advanced anomaly detection models
- [ ] Public dataset benchmarking
- [ ] Desktop graphical user interface

## Research References

1. Mirsky et al. — Kitsune: An Ensemble of
   Autoencoders for Online Network Intrusion Detection.
   https://arxiv.org/abs/1802.09089

2. Meidan et al. — N-BaIoT: Network-Based Detection
   of IoT Botnet Attacks Using Deep Autoencoders.
   https://doi.org/10.1109/MPRV.2018.03367731

3. NIST IR 8349 — Methodology for Characterizing
   Network Behavior of Internet of Things Devices.
   https://doi.org/10.6028/NIST.IR.8349

## Contributing

Contributions, bug reports and feature suggestions
are welcome.

Please ensure that changes are documented and pass
the automated test suite before submitting a pull request.

## Responsible Use

NetGuard is intended for educational research and
defensive network security.

Use it only on networks you own or have explicit
authorization to monitor.

NetGuard is an experimental prototype, not a
production-grade intrusion detection system.

## License

This project is distributed under the MIT License.

See [LICENSE](LICENSE) for details.

---

<div align="center">

## Developer

### Md. Kefayet Alam Siam

Computer Science and Engineering  
Southeast University, Bangladesh

**Computer Networking · Cybersecurity · Robotics · C++**

[![GitHub](https://img.shields.io/badge/GitHub-Kefayet--Siam-181717?style=for-the-badge&logo=github)](https://github.com/Kefayet-Siam)

If you find this project useful, consider giving it a star.

</div>
