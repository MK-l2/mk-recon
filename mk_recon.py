#!/usr/bin/env python3
# ============================================================
#   MK Recon Tool — Full Automated Reconnaissance Pipeline
#   Made by Muiz Khan
# ============================================================

import sys
import subprocess
import shutil
import json
import re
import argparse
import urllib.request
import urllib.error
from datetime import datetime
from pathlib import Path

# ─────────────────────────────────────────────
#  ANSI Colors
# ─────────────────────────────────────────────
class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    MAGENTA = "\033[95m"
    WHITE   = "\033[97m"
    GRAY    = "\033[90m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"

def c(color, text):
    return f"{color}{text}{C.RESET}"

def info(msg):    print(f"  {c(C.CYAN,   '[*]')} {msg}")
def success(msg): print(f"  {c(C.GREEN,  '[+]')} {msg}")
def warn(msg):    print(f"  {c(C.YELLOW, '[!]')} {msg}")
def error(msg):   print(f"  {c(C.RED,    '[-]')} {msg}")

def section(title):
    pad = (58 - len(title) - 2) // 2
    print(f"\n{C.MAGENTA}{'─'*pad} {C.BOLD}{title}{C.RESET}{C.MAGENTA} {'─'*pad}{C.RESET}\n")

def progress(msg):
    print(f"\r  {c(C.CYAN,'[~]')} {msg:<72}", end="", flush=True)

def progress_done():
    print()

def write_log(log_file, text):
    with open(log_file, "a") as f:
        f.write(f"[{datetime.now().strftime('%H:%M:%S')}] {text}\n")

def eta(total_secs):
    s = max(int(total_secs), 1)
    if s < 60:    return f"~{s}s"
    if s < 3600:  return f"~{s//60}m {s%60}s"
    return f"~{s//3600}h {(s%3600)//60}m"

# ─────────────────────────────────────────────
#  Banner
# ─────────────────────────────────────────────
def print_banner():
    print(f"""
{C.RED}{C.BOLD}
  ███╗   ███╗██╗  ██╗    ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗
  ████╗ ████║██║ ██╔╝    ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║
  ██╔████╔██║█████╔╝     ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║
  ██║╚██╔╝██║██╔═██╗     ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║
  ██║ ╚═╝ ██║██║  ██╗    ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║
  ╚═╝     ╚═╝╚═╝  ╚═╝    ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝
{C.RESET}
{C.CYAN}  ┌─────────────────────────────────────────────────────────────────┐
  │  {C.YELLOW}Step 1: subfinder  {C.GRAY}│{C.YELLOW}  Step 2: httpx  {C.GRAY}│{C.YELLOW}  Step 3: wafw00f  {C.CYAN}   │
  │  {C.YELLOW}Step 4: gobuster   {C.GRAY}│{C.MAGENTA}  subfinder · httpx · wafw00f · gobuster  {C.CYAN}  │
  └─────────────────────────────────────────────────────────────────┘{C.RESET}

  {C.GRAY}╔══════════════════════════════════════╗
  ║  {C.WHITE}{C.BOLD}Made by{C.RESET} {C.RED}{C.BOLD}Muiz Khan{C.RESET}  {C.GRAY}({C.CYAN}MK{C.GRAY})              ║
  ╚══════════════════════════════════════╝{C.RESET}
""")

# ─────────────────────────────────────────────
#  Domain prompt
# ─────────────────────────────────────────────
def ask_domain():
    print(f"  {c(C.CYAN,'[?]')} {c(C.WHITE,'Enter target domain')} {c(C.GRAY,'(e.g. example.com)')} : ", end="", flush=True)
    raw = input().strip()
    if not raw:
        error("No domain entered. Exiting.")
        sys.exit(1)
    domain = raw.lower()
    for pre in ("https://", "http://", "www."):
        if domain.startswith(pre):
            domain = domain[len(pre):]
    domain = domain.split("/")[0].strip()
    if not domain or "." not in domain:
        error(f"Invalid domain: '{raw}'")
        sys.exit(1)
    return domain

# ─────────────────────────────────────────────
#  Interactive target selector
#  wafw00f & gobuster use this
# ─────────────────────────────────────────────
def ask_targets(tool_name, alive_hosts, out_dir):
    total = len(alive_hosts)
    print()
    print(f"  {c(C.CYAN,'─'*58)}")
    print(f"  {c(C.YELLOW, f'[{tool_name}]')} {c(C.WHITE, str(total))} alive hosts available")
    print()
    print(f"  {c(C.GREEN,  '[1]')} Scan ALL {total} hosts")
    print(f"  {c(C.YELLOW, '[2]')} Paste specific targets manually")
    print(f"  {c(C.RED,    '[0]')} Skip {tool_name}")
    print(f"  {c(C.CYAN,'─'*58)}")
    print()
    print(f"  {c(C.CYAN,'[?]')} Choice : ", end="", flush=True)
    choice = input().strip()

    if choice == "0":
        warn(f"{tool_name} skipped.")
        return []

    if choice == "2":
        print()
        info(f"Alive hosts file : {c(C.CYAN, str(out_dir / '02_alive_hosts.txt'))}")
        info(f"Copy URLs from that file, paste below one per line.")
        info(f"Press {c(C.YELLOW,'Enter twice')} when done.")
        print()
        pasted = []
        while True:
            try:
                line = input().strip()
            except EOFError:
                break
            if line == "":
                break
            if not line.startswith("http://") and not line.startswith("https://"):
                line = "https://" + line
            pasted.append(line)
        if not pasted:
            warn("No targets pasted — skipping.")
            return []
        print()
        success(f"Selected {c(C.GREEN, str(len(pasted)))} targets for {tool_name}")
        return pasted

    # Default [1] or anything else — scan all
    success(f"Scanning all {c(C.GREEN, str(total))} hosts with {tool_name}")
    return alive_hosts

# ─────────────────────────────────────────────
#  Silent runner
# ─────────────────────────────────────────────
def run_silent(cmd, timeout=300):
    if isinstance(cmd, str):
        cmd = cmd.split()
    lines = []
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            errors="replace",
        )
        for line in proc.stdout:
            line = line.rstrip()
            if line:
                lines.append(line)
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        warn(f"Timed out ({timeout}s).")
        try: proc.kill()
        except: pass
    except FileNotFoundError:
        error(f"Command not found: {cmd[0]}")
    except Exception as e:
        error(f"Unexpected error: {e}")
    return lines

# ─────────────────────────────────────────────
#  Tool check
# ─────────────────────────────────────────────
REQUIRED_TOOLS = {
    "subfinder" : "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    "httpx"     : "go install github.com/projectdiscovery/httpx/cmd/httpx@latest",
    "wafw00f"   : "pip install wafw00f",
    "gobuster"  : "go install github.com/OJ/gobuster/v3@latest",
}

def check_tools():
    section("TOOL CHECK")
    missing = []
    for tool, hint in REQUIRED_TOOLS.items():
        if shutil.which(tool):
            success(f"{c(C.WHITE, tool):<20} {c(C.GREEN, 'found')}")
        else:
            error(f"{c(C.WHITE, tool):<20} {c(C.RED, 'NOT FOUND')}")
            warn(f"  Install: {c(C.GRAY, hint)}")
            missing.append(tool)
    if missing:
        print()
        error(f"Missing: {', '.join(missing)} — install and re-run.")
        sys.exit(1)
    print()
    success("All tools ready. Let's hunt.\n")

# ─────────────────────────────────────────────
#  Wordlist picker
# ─────────────────────────────────────────────
WORDLISTS = [
    "/usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt",
    "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/seclists/Discovery/Web-Content/big.txt",
    "/usr/share/seclists/Discovery/Web-Content/raft-large-words.txt",
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/wordlists/dirb/big.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt",
]

def pick_wordlist(custom=None):
    section("WORDLIST SELECTION")
    if custom and Path(custom).is_file():
        success(f"Using    : {c(C.CYAN, custom)}")
        return custom
    for wl in WORDLISTS:
        if Path(wl).is_file():
            size = Path(wl).stat().st_size
            success(f"Selected : {c(C.CYAN, wl)}")
            info(f"Size     : {c(C.YELLOW, f'{size:,} bytes')}")
            return wl
    error("No wordlist found. Run: sudo apt install seclists")
    sys.exit(1)

# ─────────────────────────────────────────────
#  Scan stats — collected during run, shown at end
# ─────────────────────────────────────────────
SCAN_STATS = {
    "subdomains"  : 0,
    "alive"       : 0,
    "waf_detected": [],   # list of (host, waf_name)
    "waf_clean"   : 0,
    "waf_skipped" : False,
    "gb_paths"    : [],   # list of (host, path)
    "gb_skipped"  : False,
}

# ─────────────────────────────────────────────
#  Output folder
# ─────────────────────────────────────────────
def setup_output_dir(domain):
    ts  = datetime.now().strftime("%Y%m%d_%H%M%S")
    out = Path(f"mk_recon_{domain}_{ts}")
    out.mkdir(parents=True, exist_ok=True)
    (out / "gobuster").mkdir(exist_ok=True)
    success(f"Output   : {c(C.CYAN, str(out))}/")
    return out

# ─────────────────────────────────────────────
#  STEP 1 — Subdomain Enumeration
#  01_subdomains.txt — plain list, only subdomains
# ─────────────────────────────────────────────
def step_subdomains(domain, out_dir, log):
    section("STEP 1 — SUBDOMAIN ENUMERATION (subfinder)")

    info(f"ETA      : {c(C.GRAY, '~1-5 min depending on target')}")
    progress(f"subfinder scanning {domain} ...")

    sf_lines = run_silent(
        ["subfinder", "-d", domain, "-silent", "-all"],
        timeout=600,
    )
    progress_done()

    # Clean output — only valid subdomains, no junk lines
    all_subs = set()
    domain_pattern = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9\-\.]*\.[a-zA-Z]{2,}$')
    for line in sf_lines:
        line = line.strip().lower()
        if line and domain_pattern.match(line) and domain in line:
            all_subs.add(line)
    all_subs.add(domain)

    # Save 01_subdomains.txt — ONLY plain subdomains, no comments, no headers
    save_path = out_dir / "01_subdomains.txt"
    with open(save_path, "w") as f:
        for sub in sorted(all_subs):
            f.write(sub + "\n")

    print()
    success(f"Found    : {c(C.GREEN, str(len(all_subs)))} unique subdomains")
    success(f"Saved    → {c(C.CYAN, '01_subdomains.txt')}  {c(C.GRAY, '(plain list, one per line)')}")
    SCAN_STATS["subdomains"] = len(all_subs)
    write_log(log, f"subfinder: {len(all_subs)} → 01_subdomains.txt")
    return sorted(all_subs), save_path

# ─────────────────────────────────────────────
#  STEP 2 — Live Host Detection (httpx)
#  02_alive_hosts.txt — ONLY alive URLs, one per line
# ─────────────────────────────────────────────
def step_httpx(subdomains_file, out_dir, log):
    section("STEP 2 — LIVE HOST DETECTION (httpx)")

    try:
        sub_count = sum(1 for l in subdomains_file.read_text().splitlines() if l.strip())
    except Exception:
        sub_count = 0

    est = eta(sub_count // 50)
    info(f"Probing  : {c(C.WHITE, str(sub_count))} subdomains  {c(C.GRAY, f'(ETA {est})')}")
    info(f"Checks   : status · title · tech · redirects")
    progress("httpx probing all subdomains ...")

    raw_lines = run_silent(
        ["httpx",
         "-l",             str(subdomains_file),
         "-json",
         "-silent",
         "-status-code",
         "-title",
         "-tech-detect",
         "-follow-redirects",
         "-threads",       "50",
         "-timeout",       "10"],
        timeout=1200,
    )
    progress_done()

    alive_urls   = []   # plain URL list for wafw00f/gobuster
    detail_lines = []   # full details for the detail file

    for line in raw_lines:
        line = line.strip()
        if not line:
            continue
        try:
            e      = json.loads(line)
            url    = (e.get("url") or "").strip()
            status = str(e.get("status-code", "?"))
            title  = (e.get("title") or "").strip()
            tech   = ", ".join(e.get("tech", []))
            if url:
                alive_urls.append(url)
                detail_lines.append((url, status, title, tech))
        except Exception:
            pass

    # 02_alive_hosts.txt — ONLY clean URLs, one per line
    save_path = out_dir / "02_alive_hosts.txt"
    with open(save_path, "w") as f:
        for url in alive_urls:
            f.write(url + "\n")

    # 02_alive_hosts_detail.txt — full table with status/title/tech
    detail_path = out_dir / "02_alive_hosts_detail.txt"
    col_u, col_s, col_t = 60, 8, 40
    with open(detail_path, "w") as f:
        f.write(f"{'URL':<{col_u}} {'STATUS':<{col_s}} {'TITLE':<{col_t}} TECH\n")
        f.write("─" * (col_u + col_s + col_t + 20) + "\n")
        for url, status, title, tech in detail_lines:
            f.write(f"{url:<{col_u}} {status:<{col_s}} {title:<{col_t}} {tech}\n")

    print()
    if not alive_urls:
        warn("0 live hosts found!")
        warn("Fix: go install github.com/projectdiscovery/httpx/cmd/httpx@latest")
        warn(f"Manual test: httpx -l {subdomains_file} -silent -status-code")
    else:
        success(f"Alive    : {c(C.GREEN, str(len(alive_urls)))} hosts")

    success(f"Saved    → {c(C.CYAN, '02_alive_hosts.txt')}  {c(C.GRAY, '(plain URLs only)')}")
    success(f"Saved    → {c(C.CYAN, '02_alive_hosts_detail.txt')}  {c(C.GRAY, '(status/title/tech)')}")
    SCAN_STATS["alive"] = len(alive_urls)
    write_log(log, f"httpx: {len(alive_urls)} alive → 02_alive_hosts.txt")
    return alive_urls

# ─────────────────────────────────────────────
#  STEP 3 — WAF Detection (wafw00f)
#  03_waf_results.txt
# ─────────────────────────────────────────────
def step_waf(alive_hosts, out_dir, log):
    section("STEP 3 — WAF DETECTION (wafw00f)")

    if not alive_hosts:
        warn("No alive hosts — skipping WAF.")
        return {}

    targets = ask_targets("wafw00f", alive_hosts, out_dir)
    if not targets:
        write_log(log, "wafw00f: skipped")
        return {}

    total = len(targets)
    est   = eta(total * 4)
    info(f"Targets  : {c(C.WHITE, str(total))} hosts  {c(C.GRAY, f'(ETA {est})')}")
    print()

    waf_detected = []
    no_waf       = []
    unreachable  = []
    waf_results  = {}

    # wafw00f per-host — most reliable method
    # Batch JSON mode often fails to detect properly
    seen = set()
    for i, host in enumerate(targets, 1):
        if host in seen:
            continue
        seen.add(host)
        progress(f"wafw00f  [{i}/{total}]  scanning ...")

        lines = run_silent(["wafw00f", host, "-a"], timeout=30)

        found_waf = []
        is_down   = False

        for ln in lines:
            ll = ln.lower()
            # Down / unreachable
            if any(k in ll for k in ("appears to be down", "failed to resolve",
                                      "name or service not known", "connection refused",
                                      "max retries exceeded")):
                is_down = True
                break
            # Named WAF detected
            if "is behind" in ll:
                parts = ln.split("is behind")
                if len(parts) > 1:
                    w = parts[1].strip().rstrip(".").split("WAF")[0].strip()
                    if w and w.lower() not in found_waf:
                        found_waf.append(w)
            # Generic WAF/security solution
            if "seems to be behind a waf" in ll or "generic detection" in ll:
                if "Generic WAF/Security" not in found_waf:
                    found_waf.append("Generic WAF/Security")

        if is_down:
            unreachable.append(host)
            waf_results[host] = "unreachable"
        elif found_waf:
            waf_str = " + ".join(found_waf)
            waf_detected.append((host, waf_str))
            waf_results[host] = waf_str
        else:
            no_waf.append(host)
            waf_results[host] = "none"

    progress_done()

    # Save 03_waf_results.txt
    save_path = out_dir / "03_waf_results.txt"
    with open(save_path, "w") as f:
        f.write(f"# MK Recon — WAF Detection Results\n")
        f.write(f"# Generated  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"# WAF Found  : {len(waf_detected)}\n")
        f.write(f"# Clean      : {len(no_waf)}\n")
        f.write(f"# Unreachable: {len(unreachable)}\n")
        f.write("─"*60 + "\n\n")

        f.write("[ WAF PROTECTED ]\n")
        if waf_detected:
            for url, waf in sorted(waf_detected):
                f.write(f"  {url:<65} {waf}\n")
        else:
            f.write("  None detected\n")

        f.write("\n[ NO WAF / CLEAN ]\n")
        for url in sorted(no_waf):
            f.write(f"  {url}\n")

        if unreachable:
            f.write("\n[ UNREACHABLE ]\n")
            for url in sorted(unreachable):
                f.write(f"  {url}\n")

    SCAN_STATS["waf_detected"] = waf_detected
    SCAN_STATS["waf_clean"]    = len(no_waf)
    print()
    success(f"WAF found : {c(C.YELLOW, str(len(waf_detected)))} hosts")
    success(f"Clean     : {c(C.GREEN,  str(len(no_waf)))} hosts")
    if unreachable:
        warn(f"Down      : {len(unreachable)} hosts")
    success(f"Saved     → {c(C.CYAN, '03_waf_results.txt')}")
    write_log(log, f"wafw00f: waf={len(waf_detected)} clean={len(no_waf)} → 03_waf_results.txt")
    return waf_results

# ─────────────────────────────────────────────
#  STEP 4 — Directory Bruteforce (gobuster)
#  gobuster/<host>.txt per host
# ─────────────────────────────────────────────
def step_gobuster(alive_hosts, wordlist, out_dir, log, threads=30):
    section("STEP 4 — DIRECTORY BRUTEFORCE (gobuster)")

    if not alive_hosts:
        warn("No alive hosts — skipping gobuster.")
        return

    targets = ask_targets("gobuster", alive_hosts, out_dir)
    if not targets:
        write_log(log, "gobuster: skipped")
        return

    total  = len(targets)
    gb_dir = out_dir / "gobuster"

    try:
        wl_lines = sum(1 for _ in open(wordlist))
    except Exception:
        wl_lines = 4500

    # Conservative ETA: wl_lines / (threads * 10 req/s)
    secs_per_host = wl_lines / max(threads * 10, 1)
    est = eta(int(total * secs_per_host))

    info(f"Wordlist : {c(C.CYAN, wordlist)}  {c(C.GRAY, f'({wl_lines:,} words)')}")
    info(f"Threads  : {c(C.YELLOW, str(threads))}")
    info(f"Targets  : {c(C.WHITE, str(total))} hosts  {c(C.GRAY, f'(ETA {est})')}")
    print()

    total_paths = 0

    for i, host in enumerate(targets, 1):
        # Ensure full URL
        if not host.startswith("http://") and not host.startswith("https://"):
            host = "https://" + host

        safe_name = (host
                     .replace("https://", "")
                     .replace("http://", "")
                     .replace("/", "_")
                     .replace(":", "_")
                     .strip("_"))

        raw_out  = out_dir / f"_gb_{safe_name}.txt"
        save_out = gb_dir  / f"{safe_name}.txt"

        # Per-host timeout — generous enough to finish
        host_timeout = max(int(secs_per_host * 4), 120)

        progress(f"gobuster  [{i}/{total}]  {host}")

        run_silent(
            ["gobuster", "dir",
             "-u",         host,
             "-w",         wordlist,
             "-o",         str(raw_out),
             "-t",         str(threads),
             "--no-error",
             "-q",
             "-b",         "404,403,429",
             "--timeout",  "15s",
             "--retry",
             "--retry-attempts", "2"],
            timeout=host_timeout,
        )
        progress_done()

        found_paths = []
        if raw_out.is_file():
            found_paths = [l.strip() for l in raw_out.read_text().splitlines() if l.strip()]
            raw_out.unlink()

        with open(save_out, "w") as f:
            f.write(f"# Target    : {host}\n")
            f.write(f"# Wordlist  : {wordlist}\n")
            f.write(f"# Generated : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"# Paths     : {len(found_paths)}\n")
            f.write("─"*55 + "\n\n")
            if found_paths:
                for path in found_paths:
                    f.write(path + "\n")
            else:
                f.write("No paths found.\n")

        total_paths += len(found_paths)
        for p in found_paths:
            SCAN_STATS["gb_paths"].append((host, p))
        if found_paths:
            success(f"[{i}/{total}] {c(C.WHITE, safe_name):<48} {c(C.GREEN, str(len(found_paths)))} paths")
        else:
            warn(f"[{i}/{total}] {c(C.GRAY, safe_name):<48} nothing found")

    print()
    success(f"Total    : {c(C.GREEN, str(total_paths))} paths across {total} hosts")
    success(f"Saved    → {c(C.CYAN, 'gobuster/')} ({total} files)")
    write_log(log, f"gobuster: {total_paths} paths → gobuster/")

# ─────────────────────────────────────────────
#  Final Summary — clean terminal result
# ─────────────────────────────────────────────
def print_summary(domain, out_dir, subdomains, alive_hosts, log):
    write_log(log, f"DONE subs={len(subdomains)} alive={len(alive_hosts)}")

    # Gobuster: group paths by host
    gb_by_host = {}
    for host, path in SCAN_STATS["gb_paths"]:
        clean = host.replace("https://","").replace("http://","")
        gb_by_host.setdefault(clean, []).append(path)

    # ── Header ────────────────────────────────
    print()
    print(f"  {C.MAGENTA}{'═'*60}{C.RESET}")
    print(f"  {C.RED}{C.BOLD}  MK RECON — SCAN COMPLETE{C.RESET}   {c(C.WHITE, domain)}")
    print(f"  {C.MAGENTA}{'═'*60}{C.RESET}")
    print()

    # ── Line 1: Subfinder ─────────────────────
    subs = SCAN_STATS["subdomains"]
    print(f"  {c(C.CYAN,'[1]')} {c(C.WHITE,'Subfinder')}    "
          f"{c(C.GREEN, '✓')}  "
          f"{c(C.GREEN+C.BOLD, str(subs))} subdomains found")

    # ── Line 2: httpx ─────────────────────────
    alive = SCAN_STATS["alive"]
    acol  = C.GREEN if alive > 0 else C.RED
    print(f"  {c(C.CYAN,'[2]')} {c(C.WHITE,'httpx')}        "
          f"{c(C.GREEN, '✓')}  "
          f"{c(acol+C.BOLD, str(alive))} alive hosts")

    # ── Lines 3+: wafw00f ─────────────────────
    if SCAN_STATS["waf_skipped"]:
        print(f"  {c(C.CYAN,'[3]')} {c(C.WHITE,'wafw00f')}      "
              f"{c(C.GRAY, '─')}  skipped")
    else:
        waf_list = SCAN_STATS["waf_detected"]
        waf_clean = SCAN_STATS["waf_clean"]
        if waf_list:
            print(f"  {c(C.CYAN,'[3]')} {c(C.WHITE,'wafw00f')}      "
                  f"{c(C.YELLOW,'⚑')}  "
                  f"{c(C.YELLOW+C.BOLD, str(len(waf_list)))} hosts protected by WAF  "
                  f"{c(C.GRAY, f'({waf_clean} clean)')}")
            for host, waf_name in waf_list[:6]:
                clean = host.replace("https://","").replace("http://","")
                print(f"       {c(C.GRAY,'└─')} "
                      f"{c(C.WHITE, clean):<42} "
                      f"{c(C.YELLOW, waf_name)}")
            if len(waf_list) > 6:
                print(f"       {c(C.GRAY,'└─')} "
                      f"{c(C.GRAY, f'+ {len(waf_list)-6} more  →  03_waf_results.txt')}")
        else:
            print(f"  {c(C.CYAN,'[3]')} {c(C.WHITE,'wafw00f')}      "
                  f"{c(C.GREEN,'✓')}  no WAF detected")

    # ── Lines 4+: gobuster ────────────────────
    if SCAN_STATS["gb_skipped"]:
        print(f"  {c(C.CYAN,'[4]')} {c(C.WHITE,'gobuster')}     "
              f"{c(C.GRAY,'─')}  skipped")
    else:
        total_paths = len(SCAN_STATS["gb_paths"])
        if total_paths > 0:
            print(f"  {c(C.CYAN,'[4]')} {c(C.WHITE,'gobuster')}     "
                  f"{c(C.GREEN,'✓')}  "
                  f"{c(C.GREEN+C.BOLD, str(total_paths))} hidden paths found "
                  f"{c(C.GRAY, f'across {len(gb_by_host)} hosts')}")
            for host, paths in list(gb_by_host.items())[:4]:
                print(f"       {c(C.GRAY,'└─')} {c(C.WHITE, host)}")
                for p in paths[:5]:
                    print(f"            {c(C.GRAY,'·')} {c(C.CYAN, p)}")
                if len(paths) > 5:
                    print(f"            {c(C.GRAY, f'  + {len(paths)-5} more  →  gobuster/{host}.txt')}")
            if len(gb_by_host) > 4:
                print(f"       {c(C.GRAY,'└─')} "
                      f"{c(C.GRAY, f'+ {len(gb_by_host)-4} more hosts  →  gobuster/')}")
        else:
            print(f"  {c(C.CYAN,'[4]')} {c(C.WHITE,'gobuster')}     "
                  f"{c(C.YELLOW,'─')}  no hidden paths found")

    # ── Footer ────────────────────────────────
    print()
    print(f"  {c(C.GRAY,'─'*56)}")
    print(f"  {c(C.GRAY,'Output')} → {c(C.CYAN, str(out_dir) + '/')}")
    print(f"  {c(C.GRAY,'─'*56)}")
    print()
    print(f"  {c(C.RED, C.BOLD+'[ MK Recon Complete ]'+C.RESET)}  "
          f"{c(C.GRAY,'Made by Muiz Khan')}")
    print()

# ─────────────────────────────────────────────
#  Args
# ─────────────────────────────────────────────
def parse_args():
    p = argparse.ArgumentParser(description="MK Recon — by Muiz Khan")
    p.add_argument("-w","--wordlist",   default=None, help="Custom wordlist")
    p.add_argument("-t","--threads",    type=int, default=30, help="gobuster threads")
    p.add_argument("--skip-waf",        action="store_true")
    p.add_argument("--skip-gobuster",   action="store_true")
    p.add_argument("--check-tools",     action="store_true")
    return p.parse_args()

# ─────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────
def main():
    print_banner()
    args = parse_args()

    if args.check_tools:
        check_tools()
        sys.exit(0)

    domain = ask_domain()
    print()
    info(f"Target     : {c(C.WHITE, domain)}")
    info(f"Start time : {c(C.GRAY, datetime.now().strftime('%Y-%m-%d %H:%M:%S'))}")
    print()

    check_tools()

    out_dir = setup_output_dir(domain)
    log     = str(out_dir / "scan.log")
    write_log(log, f"START target={domain}")

    wordlist = pick_wordlist(args.wordlist)
    write_log(log, f"wordlist={wordlist}")

    # Step 1 — subfinder
    subdomains, subs_file = step_subdomains(domain, out_dir, log)

    # Step 2 — httpx
    alive_hosts = step_httpx(subs_file, out_dir, log)

    # Step 3 — wafw00f (user picks targets)
    if not args.skip_waf:
        step_waf(alive_hosts, out_dir, log)
    else:
        SCAN_STATS["waf_skipped"] = True
        warn("WAF skipped (--skip-waf)")

    # Step 4 — gobuster (user picks targets)
    if not args.skip_gobuster:
        step_gobuster(alive_hosts, wordlist, out_dir, log, threads=args.threads)
    else:
        SCAN_STATS["gb_skipped"] = True
        warn("Gobuster skipped (--skip-gobuster)")

    write_log(log, "END")
    print_summary(domain, out_dir, subdomains, alive_hosts, log)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n\n  {c(C.YELLOW,'[!]')} Interrupted. Exiting cleanly.\n")
        sys.exit(0)
