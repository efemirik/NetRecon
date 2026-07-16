# NetRecon 🔍

> An advanced, multi-threaded Python network reconnaissance tool with OS fingerprinting and automatic CVE vulnerability detection.

NetRecon is a lightweight yet powerful command-line tool designed for ethical hackers and penetration testers. It rapidly scans target IP addresses, extracts service banners, guesses the target's operating system based on ICMP TTL values, and automatically queries the NIST National Vulnerability Database (NVD) to alert you of potential exploits.

## 🚀 Key Features

* **⚡ Fast Execution:** Utilizes Python's `threading` library to scan multiple ports simultaneously.
* **🕵️ OS Fingerprinting:** Analyzes ICMP TTL (Time to Live) values to guess if the target is running Linux, Windows, or is a Network Device.
* **🎯 Banner Grabbing:** Automatically triggers open ports to capture running software versions (e.g., OpenSSH, Apache).
* **🚨 Auto-CVE Detection:** Integrates with the NIST NVD API to check grabbed banners against global vulnerability databases in real-time.
* **💻 Clean CLI:** Professional command-line interface built with `argparse`.

## 🛠️ Installation

Clone the repository to your local machine and install the required dependencies:

```bash
git clone [https://github.com/SENIN-KULLANICI-ADIN/NetRecon.git](https://github.com/SENIN-KULLANICI-ADIN/NetRecon.git)
cd NetRecon
pip install -r requirements.txt