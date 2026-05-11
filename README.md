# MK Recon

MK Recon is a fully automated reconnaissance pipeline designed for bug bounty hunters and penetration testers.

It combines powerful tools like:

* subfinder
* httpx
* wafw00f
* gobuster

into one clean interactive workflow.

---

# Features

* Automated subdomain enumeration
* Live host detection
* WAF detection
* Directory brute forcing
* Interactive target selection
* Organized output folders
* Clean terminal UI
* Logging system
* Tool auto-checking
* Custom wordlist support
* Colored output and scan summary

---

# Tools Used

* Subfinder
* httpx
* wafw00f
* Gobuster

---

# Installation

## Clone Repository

```bash
git clone https://github.com/YOUR_USERNAME/mk-recon.git
cd mk-recon
```

## Install Required Tools

### Subfinder

```bash
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
```

### httpx

```bash
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
```

### Gobuster

```bash
go install github.com/OJ/gobuster/v3@latest
```

### wafw00f

```bash
pip install wafw00f
```

---

# Usage

```bash
python3 mk_recon.py
```

## Custom Wordlist

```bash
python3 mk_recon.py -w /path/to/wordlist.txt
```

## Custom Threads

```bash
python3 mk_recon.py -t 50
```

## Skip WAF Detection

```bash
python3 mk_recon.py --skip-waf
```

## Skip Gobuster

```bash
python3 mk_recon.py --skip-gobuster
```

## Check Installed Tools

```bash
python3 mk_recon.py --check-tools
```

---

# Output Structure

```text
mk_recon_example.com_20260511_120000/

├── 01_subdomains.txt
├── 02_alive_hosts.txt
├── 02_alive_hosts_detail.txt
├── 03_waf_results.txt
├── gobuster/
│   ├── host1.txt
│   └── host2.txt
└── scan.log
```

---

# Example Workflow

1. Enumerate subdomains
2. Probe alive hosts
3. Detect WAFs
4. Run directory brute force
5. Save organized results

---

# Screenshot

Add screenshots inside:

```text
screenshots/
```

Recommended:

* banner screenshot
* live scan screenshot
* final summary screenshot

---

# Legal Disclaimer

This tool is intended for educational purposes and authorized security testing only.

The author is not responsible for misuse or unauthorized activity.

---

# Author

Muiz Khan

---

# License

MIT License
