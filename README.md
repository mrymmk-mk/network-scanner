# 🔍 Network Scanner (Python)

A lightweight, multi-threaded network reconnaissance tool built with Python and [Scapy](https://scapy.net/).
It can discover live devices on a LAN, scan them for open TCP ports, grab service banners, and identify device vendors from their MAC address.

> ⚠️ **Legal Notice:** Only scan networks and devices you own or have explicit written permission to test. Unauthorized network scanning may be illegal in your country.

## ✨ Features

- **Host Discovery** — ARP sweep to find every live device on a subnet
- **Threaded Port Scanning** — fast TCP connect scans (200 concurrent threads by default)
- **Service Detection** — maps common ports to services (HTTP, SSH, FTP, etc.) and grabs live banners
- **MAC Vendor Lookup** — resolves device manufacturer using the [macvendors.com](https://macvendors.com) API
- **Simple CLI** — no config files, just flags

## 📦 Installation

```bash
git clone https://github.com/<your-username>/network-scanner.git
cd network-scanner
pip install -r requirements.txt
```

Requires Python 3.8+. ARP scanning needs raw socket access, so run with `sudo` on Linux/macOS or as Administrator on Windows.

## 🚀 Usage

**1. Discover live hosts on your network:**
```bash
sudo python3 network_scanner.py --discover 192.168.1.0/24
```

**2. Port scan a specific target:**
```bash
sudo python3 network_scanner.py --target 192.168.1.5 --ports 1-1000
```

**3. Discover hosts AND port scan every one of them:**
```bash
sudo python3 network_scanner.py --discover 192.168.1.0/24 --scan-ports 1-1024
```

### Sample Output
```
[*] Discovering hosts on 192.168.1.0/24 ...
[+] Found 3 live host(s).

IP Address        MAC Address         Vendor
------------------------------------------------------------
192.168.1.1       aa:bb:cc:dd:ee:ff   TP-Link Technologies
192.168.1.5       11:22:33:44:55:66   Apple, Inc.
192.168.1.9       77:88:99:aa:bb:cc   Samsung Electronics

    Open ports on 192.168.1.1:
    PORT    SERVICE     BANNER
    80      HTTP        -
    443     HTTPS       -
```

## 🛠️ How It Works

| Step | Technique |
|------|-----------|
| Host discovery | Sends broadcast ARP requests (`scapy.ARP` / `scapy.Ether`) and listens for replies |
| Port scanning | TCP `connect()` scan via Python's `socket` module, parallelized with `ThreadPoolExecutor` |
| Service detection | Matches ports against a common-ports dictionary + attempts to read a banner from the open socket |
| Vendor lookup | Queries the free `macvendors.com` REST API with the device's MAC OUI |

## 🗺️ Roadmap

- [ ] Export results to JSON/CSV
- [ ] UDP port scan support
- [ ] OS fingerprinting (TTL-based)
- [ ] Optional GUI (Tkinter/PyQt)

## 📄 License

MIT License — free to use, modify, and distribute.
