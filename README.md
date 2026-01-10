# 🚀 PcapXploit - Ultimate CTF Network Forensics Tool

> **Developed by Shoaib Bin Rashid (R3D_XplOiT)**

**PcapXploit** is an automated, CTF-optimized network analysis tool designed to extract flags, credentials, and attacker insights from PCAP files in seconds.

It goes beyond standard analysis by automatically answering common CTF questions, tracking authentication success/failure, and hunting for CVE patterns and flags.

---

## ✨ Key Features

### 🎯 Instant CTF Answers
Automatically generates answers for common questions:
- **Attacker & Victim IPs** (with confidence scoring)
- **Attack Vectors** (Ports, CVEs used)
- **Timeline** (Attack start time, duration)
- **Flags** (Regex-based discovery)

### 🔐 Advanced Credential Extraction
- **Protocols:** HTTP (Basic, POST, JSON), FTP, SMTP.
- **Deep Extraction:** Parses URL-encoded forms, JSON bodies, and raw payloads.
- **Status Tracking:** Distinguishes between **successful logins** and failed attempts (e.g., HTTP 200 vs 401, FTP 230 vs 530).

### 🔍 Vulnerability & Anomaly Detection
- **CVE Patterns:** Detects Shellshock, Log4Shell, EternalBlue, Heartbleed, and more.
- **Port Scans:** Identifies horizontal and vertical scanning behavior.
- **Hidden Files:** "Carves" files (PNG, ZIP, PDF) hidden within raw TCP streams.

### 📊 Structured Output
Generates a `pcapxp_out/` directory with organized findings:
- `80_answers/ctf_quick_answers.txt`: **Start here!** Summarized "Instant Wins".
- `30_creds/successful_authentications.csv`: Verified working credentials.
- `90_flags/flags_detected.csv`: Potential flags found in traffic.
- `70_anomalies/`: CVEs and port scan data.

---

## 🛠️ Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/Shoaib-Bin-Rashid/PcapXploit.git
   cd PcapXploit
   ```

2. **Install dependencies:**
   This tool requires Python 3. It is recommended to install the optional libraries for full functionality:
   ```bash
   pip3 install scapy rich
   ```
   *Note: `tshark` (Wireshark command line) is highly recommended for best results.*

---

## 🚀 Usage

### Quick Start
Run the tool against a PCAP file and search for a flag (default prefix "flag"):

```bash
python3 pcapxploit.py challenge.pcap flag
```

### Advanced Usage

**Custom Flag Format:**
```bash
python3 pcapxploit.py traffic.pcap 'CTF\{.*?\}'
```

**Carve Hidden Files (Experimental):**
```bash
python3 pcapxploit.py data.pcap --carve-files
```

**Fast Mode (Skip heavy analysis):**
```bash
python3 pcapxploit.py large_capture.pcap --quick
```

---

## 📂 Output Structure

After running the tool, check the `pcapxp_out/` directory:

```text
pcapxp_out/
├── 80_answers/
│   └── ctf_quick_answers.txt    ← 🏆 READ THIS FIRST (Summary)
├── 30_creds/
│   ├── successful_authentications.csv
│   └── authentication_attempts.csv
├── 90_flags/
│   └── flags_detected.csv
├── 70_anomalies/
│   ├── port_scans.csv
│   └── cve_detections.csv
└── 41_hidden/                   ← Extracted files (images, zips, etc.)
```

---

## 🛡️ Supported Detections

| Category | Detections |
|----------|------------|
| **Credentials** | HTTP POST/Basic, FTP, SMTP, JSON payloads |
| **CVEs** | Shellshock, Log4Shell, EternalBlue, Apache Struts, Heartbleed |
| **Anomalies** | Port Scanning, Private/Public IP Heuristics |
| **Files** | PNG, JPG, ZIP, PDF, GIF |

---

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

---

## Contact

**Developed by Shoaib Bin Rashid (R3D_XplOiT)**

-   **LinkedIn:** [Shoaib Bin Rashid](https://www.linkedin.com/in/shoaib-bin-rashid/)
-   **Email:** [shoaibbinrashid11@gmail.com](mailto:shoaibbinrashid11@gmail.com)
-   **GitHub:** [Shoaib Bin Rashid](https://github.com/Shoaib-Bin-Rashid)
-   **Twitter / X:** [@ShoaibBinRashi1](https://x.com/ShoaibBinRashi1)

---

## License

MIT License © 2025 Shoaib Bin Rashid (R3D_XplOiT)
See [LICENSE](LICENSE) file for details.