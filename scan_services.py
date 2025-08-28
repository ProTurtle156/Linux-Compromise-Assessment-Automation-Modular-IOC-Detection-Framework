import os
import json
import re
import subprocess
from datetime import datetime

# Suspicious process keywords and patterns
SUSPICIOUS_KEYWORDS = {
    "nc": 3,
    "netcat": 3,
    "ncat": 3,
    "bash -i": 3,
    "sh -i": 3,
    "zsh -i": 3,
    "python -c": 3,
    "perl -e": 3,
    "php -r": 3,
    "ruby -e": 3,
    "curl": 2,
    "wget": 2,
    "telnet": 3,
    "socat": 3,
    "sshpass": 3,
    "nmap": 2,
    "tcpdump": 2,
    "dd if=": 3,
    "/dev/tcp/": 3,
    "/dev/udp/": 3,
    "mkfifo": 3,
    "rev": 2,
    "base64": 2,

    # Suspicious scripting/language uses
    "python3 -c": 3,
    "node -e": 3,
    "osascript": 3,

    # Obfuscation
    "eval": 3,
    "base32": 2,
    "base58": 2,
    "hexdump": 2,
    "xxd": 2,
    "gzip -d": 2,
    "gunzip": 2,

    # Persistence / Execution
    "nohup": 2,
    "setsid": 2,
    "at ": 2,
    "cron": 2,
    "crontab": 2,
    "systemctl": 1,

    # Exfiltration or recon
    "scp": 2,
    "rsync": 2,
    "ftp": 2,
    "wget --post-data": 3,
    "curl -d": 3,

    # Living off the land binaries (LOLBins)
    "python -m SimpleHTTPServer": 3,
    "busybox": 3,
    "awk": 2,
    "sed": 2,
    "tee": 2,
    "strings": 2,

    # Known malware tools/utilities
    "xmrig": 3,
    "xmr-stak": 3,
    "cpuminer": 3,
    "minerd": 3,
    "coinhive": 3,
    "cryptonight": 3,
    "khugepaged": 3,            # Used in stealth malware
    "watchbog": 3,
    "ddg": 3,
    "masscan": 3,               # Often bundled with malware
    "zmap": 3,
    "r77": 3,                   # r77 rootkit
    "libprocesshider": 3,       # Common for hiding malicious processes
    "ld-linux.so": 3,           # Hijacked by malware
    "ld.so.preload": 3,         # Used for process injection
    "tor2web": 3,               # Used for C2 communication
    "shellbot": 3,
    "gandcrab": 3,
    "mirai": 3,
    "mozi": 3,
    "darkcomet": 3,
    "njrat": 3,
    "remcos": 3,
    "quasar": 3,
    "pupy": 3,
    "empire": 3,
    "metasploit": 3,
    "meterpreter": 3,
    "sliver": 3,
    "cobaltstrike": 3
}


def get_running_processes():
    try:
        output = subprocess.check_output(['ps', 'aux'], text=True)
        return output.splitlines()[1:]
    except subprocess.CalledProcessError:
        return []

def score_process(cmdline):
    matched_reasons = []
    score = 0
    for pattern, weight in SUSPICIOUS_KEYWORDS.items():
        if pattern in cmdline:
            matched_reasons.append(f"Keyword Match: {pattern}")
            score += weight
    if re.search(r"\$\((.+)\)", cmdline):
        matched_reasons.append("Pattern Match: Command Substitution")
        score += 2
    if re.search(r"`.+`", cmdline):
        matched_reasons.append("Pattern Match: Backtick Execution")
        score += 2
    return score, matched_reasons

def scan_processes():
    print("[*] Scanning running processes for suspicious activity...\n")
    suspicious = []
    processes = get_running_processes()
    for proc in processes:
        fields = proc.split(None, 10)
        if len(fields) < 11:
            continue
        user, pid, cpu, mem, vsz, rss, tty, stat, start, time, command = fields
        score, reasons = score_process(command)
        if score >= 3:
            print(f"[!] Suspicious process (PID: {pid}, User: {user})")
            print(f"    ↳ {command}")
            for r in reasons:
                print(f"    ⚠  Reason: {r}")
            print()
            suspicious.append({
                "pid": pid,
                "user": user,
                "command": command,
                "score": score,
                "reasons": reasons
            })
    if suspicious:
        output_path = f"/tmp/scan_processes_suspicious_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(output_path, "w") as f:
            json.dump(suspicious, f, indent=2)
        print(f"[✓] Suspicious process results saved to: {output_path}")
    else:
        print("[✓] No suspicious processes detected.")

scan_processes()