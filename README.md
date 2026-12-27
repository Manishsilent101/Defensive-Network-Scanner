# 🛡️ Defensive Network Scanner & Rogue Device Detector

A lightweight, Python-based defensive network monitoring tool designed to scan local networks, identify connected devices, and detect unauthorized (rogue) devices by comparing live ARP responses against a trusted MAC address baseline.

---

## 🚀 Key Features

* **Active Network Discovery:** Scans the local subnet using ARP requests to discover all live hosts, their IP addresses, and MAC addresses.
* **Rogue Device Detection:** Cross-references discovered MAC addresses against a `trusted_devices.txt` baseline to flag unknown or unauthorized devices in real time.
* **Vendor Identification:** Resolves MAC address prefixes (OUI) to help identify device manufacturers.
* **Alert & Status Classification:** Clearly separates **Trusted Devices** from **Unknown / Alert Devices** for quick SOC-style triage.
* **Audit Logging:** Saves scan results with timestamps for historical tracking and network monitoring.

---

## 🛠️ Tech Stack & Tools Used

* **Language:** Python 3 (`#!/usr/bin/env python3`)
* **Core Libraries:** `scapy` (packet crafting & ARP scanning), `datetime`, `os`
* **Environment:** Linux / Kali Linux / Windows (with Npcap installed)

---

## ⚙️ Installation & Usage

### 1. Clone the Repository
```bash
git clone https://github.com
cd Defensive-Network-Scanner
```

### 2. Install Dependencies
```bash
pip install scapy
```

### 3. Configure Trusted Baseline
Add your known/authorized MAC addresses to `trusted_devices.txt` (one MAC address per line):
```text
00:1A:2B:3C:4D:5E
AA:BB:CC:11:22:33
```

### 4. Run the Scanner
*(Note: Root/Administrator privileges are required to send raw ARP packets)*
```bash
sudo python3 scanner.py
```

---

## 📁 Project Structure

```text
Defensive-Network-Scanner/
├── scanner.py             # Main Python script for ARP scanning & rogue detection
├── trusted_devices.txt    # Baseline list of authorized MAC addresses
├── scan_reports/          # Directory storing generated network scan logs
└── README.md              # Project documentation
```
