
# NetGuard

An adaptive, explainable network intrusion detection prototype built with modern C++20.

NetGuard analyzes network traffic, learns device-specific behavior, identifies anomalies, and generates security reports with transparent risk assessments.

## Features

- Live packet capture with Npcap / libpcap
- Offline PCAP analysis
- Passive IPv4 device discovery
- TCP, UDP and ICMP protocol identification
- Per-device statistical behavior profiling
- Anomaly detection and dynamic risk scoring
- Explainable alerts in English and Bangla
- Baseline approval, rejection and rollback
- Persistent profile storage and audit history
- Interactive HTML security dashboard
- CSV and JSON report export
- Cross-platform automated testing

## System Architecture

```mermaid
flowchart TD
    A[Network Traffic] --> B[Live or Offline Capture]
    B --> C[PCAP Reader]
    C --> D[Traffic Aggregation]
    D --> E[Behavior Profiling]
    E --> F[Anomaly Detection]
    G[Trusted Baseline Storage] --> F
    F --> H[Risk Scoring]
    H --> I[Explainable Alerts]
    I --> J[Security Dashboard]
    I --> K[CSV and JSON Reports]
    E --> L[Manual Baseline Review]
    L --> G
```

## Technology Stack

| Technology | Purpose |
|---|---|
| C++20 | Core detection engine |
| CMake | Build configuration |
| Npcap / libpcap | Optional packet capture |
| HTML, CSS, JavaScript | Security dashboard |
| CTest | Functional testing |
| GitHub Actions | Continuous integration |

## Project Structure

```text
NetGuard/
├── .github/workflows/
├── include/netguard/
├── src/
├── tests/
│   └── functional_tests.cpp
├── CMakeLists.txt
└── README.md
```

## Getting Started

### Requirements

- C++20 compatible compiler
- CMake 3.20 or newer
- Npcap SDK or libpcap development library for optional live capture

### Build

```bash
cmake -S . -B build
cmake --build build --config Release
```

Executable locations:

- Linux: `build/netguard`
- Windows (Visual Studio generator): `build/Release/netguard.exe`

### Enable Live Capture

```bash
cmake -S . -B build -DNETGUARD_ENABLE_LIVE_CAPTURE=ON
cmake --build build --config Release
```

Live capture requires the appropriate platform library, driver and capture permissions.

## Usage

The examples below use `netguard` to represent the executable. Run it from its build directory or supply its full path.

### Packet Inspection

```bash
netguard inspect capture.pcap 192.168.1.105
```

### Passive Device Discovery

```bash
netguard discover capture.pcap 192.168.1.0/24
```

### Learn Trusted Device Behavior

```bash
netguard learn baselines.dat trusted.pcap 192.168.1.105
```

### Anomaly Detection

```bash
netguard analyze baselines.dat observed.pcap 192.168.1.105
```

### Generate Security Dashboard

```bash
netguard report baselines.dat observed.pcap reports 192.168.1.105
```

Output files:

- `reports/dashboard.html`
- `reports/report.csv`
- `reports/report.json`

### Live Packet Capture

```bash
netguard interfaces
netguard capture "INTERFACE_NAME" 600 capture.pcap
```

### Baseline Management

```bash
netguard propose baselines.dat candidate.pcap 192.168.1.105
netguard profiles baselines.dat
netguard approve baselines.dat 192.168.1.105 2 "Verified change"
netguard rollback baselines.dat 192.168.1.105 1 "Restore trusted baseline"
netguard audit baselines.dat
```

## Detection Methodology

NetGuard uses statistical baselines based on median and median absolute deviation (MAD).

The detection engine considers packet volume, total traffic, outbound traffic, peer count, and previously unseen peers.

| Risk Score | Severity |
|---|---|
| 0–9 | Normal |
| 10–29 | Low |
| 30–64 | Medium |
| 65–100 | High |

Risk scores are heuristic indicators, not calibrated attack probabilities.

## Key Design Decisions

- Device-specific behavior profiles.
- Human-reviewed baseline adaptation.
- Versioned baselines with rollback.
- Transparent, bilingual security explanations.
- Local-first processing without cloud dependencies.

## Testing

```bash
ctest --test-dir build -C Release --output-on-failure
```

Tests cover packet parsing, profiling, anomaly detection, baseline management, storage, reporting, and CLI integration.

The test suite generates synthetic PCAP files and an example dashboard at:

```text
build/test-artifacts/cli-report/dashboard.html
```

## Limitations

- Currently supports classic Ethernet/IPv4 PCAP captures.
- Live monitoring analyzes traffic after a timed capture.
- Passive discovery only identifies IP addresses visible in captured traffic.
- Device identity is IP-based.
- Baseline quality depends on representative trusted training data.
- This is a research and educational prototype, not a production IDS.

## Responsible Use

Use NetGuard only on networks and traffic you own or are explicitly authorized to monitor.

Do not publish private packet captures, baseline databases, or sensitive security reports.

## Related Research

- Kitsune: https://arxiv.org/abs/1802.09089
- N-BaIoT: https://doi.org/10.1109/MPRV.2018.03367731
- NIST IoT Network Behavior: https://doi.org/10.6028/NIST.IR.8349

## Developer

**Md. Kefayet Alam Siam**

Computer Science and Engineering  
Computer Networking | Cybersecurity | C++ Development
