# 🚀 PcapXploit - Quick Start Guide

## 🎯 THE ULTIMATE VERSION: `pcapxploit.py`

**This is your CTF-domination weapon!**

---

## ⚡ INSTANT CTF SUCCESS (30 seconds)

```bash
# Run this command and get instant answers:
python3 pcapxploit.py challenge.pcap flag

# Check instant results:
cat pcapxp_out/80_answers/ctf_quick_answers.txt
```

**That's it! You'll have working credentials and flags in seconds!**

---

## 📁 WHAT'S IN THIS FOLDER:

- **`pcapxploit.py`** - 🌟 **THE ULTIMATE CTF TOOL** (USE THIS ONE!)
- **`README.md`** - Complete feature documentation  
- **`QUICK_START.md`** - This guide

---

## 🎪 EXAMPLE OUTPUT:

```
🏆 CTF QUICK ANSWERS - challenge.pcap
==================================================

INSTANT WINS:
✅ What is the attacker's IP address?
   → 192.168.1.200
   📍 Frame: Multiple frames

✅ What credentials were successfully used?
   → admin:password123
   📍 Frame: 1247-1248

WORKING CREDENTIALS:
✅ admin:password123 (Frame 1247) [http-post]

FLAGS DISCOVERED:
🏁 flag{network_h4x0r_2023} (Frame 1247) [payload]
```

---

## 🏆 WHY THIS VERSION IS ULTIMATE:

| Feature | Status |
|---------|--------|
| **Instant CTF Answers** | ✅ 10 common questions |
| **Working Credentials** | ✅ With exact packet numbers |
| **Success/Failure Tracking** | ✅ HTTP/FTP/SMTP |
| **Email/Password Detection** | ✅ 5+ sources, 20+ field types |
| **Flag Hunting** | ✅ Auto-regex, multi-source |
| **CVE Detection** | ✅ 5 major vulnerabilities |
| **Attacker/Victim ID** | ✅ Smart heuristic analysis |
| **Port Scan Detection** | ✅ Advanced correlation |

---

## 🚀 ADVANCED USAGE:

```bash
# Custom flag pattern
python3 pcapxploit.py traffic.pcap 'CTF{.*?}'

# Custom output directory  
python3 pcapxploit.py capture.pcap -o my_analysis

# Quick mode (faster analysis)
python3 pcapxploit.py capture.pcap --quick

# Help
python3 pcapxploit.py --help
```

---

## 🎯 CTF WORKFLOW:

1. **Run:** `python3 pcapxploit.py challenge.pcap flag`
2. **Read:** `pcapxp_out/80_answers/ctf_quick_answers.txt` 
3. **Check:** `pcapxp_out/30_creds/successful_authentications.csv`
4. **Investigate:** Jump to packet numbers in Wireshark
5. **Win:** Submit flags and credentials! 🏆

---

## 📋 REQUIREMENTS:

- Python 3.8+
- TShark (from Wireshark)
- Optional: `rich` library for better output

```bash
# Install requirements
pip install rich scapy   # scapy is needed for --carve-files

# Check TShark
tshark -v
```

---

## 🎉 YOU'RE READY!

This tool will give you a **massive advantage** in CTF network forensics challenges. 

**Go dominate those competitions! 🚀**