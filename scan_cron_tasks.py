import os
import re
import json
from datetime import datetime

# Paths to cron job files and directories
CRON_PATHS = [
    "/etc/crontab",
    "/etc/cron.d/",
    "/etc/cron.daily/",
    "/etc/cron.hourly/",
    "/etc/cron.monthly/",
    "/etc/cron.weekly/"
]

# High-risk keywords and patterns with scoring
SUSPICIOUS_KEYWORDS = {
    "eval": 3,
    "exec": 2,
    "wget": 3,
    "curl": 3,
    "base64": 2,
    "nc": 3,
    "bash -i": 3,
    "python -c": 3,
    "perl -e": 3,
    "dd if=": 3,
    "mkfifo": 3,
    "rev": 3,
    "/dev/tcp/": 3,
    "/dev/udp/": 3,
    "socat": 3,
    "openssl": 2,
    "ncat": 3,
    "netcat": 3,
    "telnet": 2,
    "sshpass": 3,
    "scp": 2,
    "ftp": 2,
    "tftp": 2,
    "at": 2,
    "nohup": 2,
    "disown": 2,
    "setsid": 2,
    "watch": 2,
    "kill": 2,
    "pkill": 2,
    "killall": 2,
    "rm -rf": 3,
    "chmod +s": 3,
    "chown root": 3,
    "setuid": 3,
    "setgid": 3,
    "crontab": 2,
    "useradd": 3,
    "usermod": 3,
    "groupadd": 2,
    "passwd": 3,
    "iptables": 2,
    "firewalld": 2,
    "ufw": 2,
    "systemctl": 2,
    "journalctl": 2,
    "dmesg": 2,
    "strace": 2,
    "lsof": 2,
    "tcpdump": 2,
    "nmap": 2,
    "ifconfig": 2,
    "ip addr": 2,
    "netstat": 2,
    "ss": 2,
    "whoami": 1,
    "id": 1,
    "uname": 1,
    "cat /etc/passwd": 3,
    "cat /etc/shadow": 3,
    "getent": 1,
    "env": 1,
    "export": 1,
    "history": 1,
    "alias": 1,
    "function": 1,
    "find / -name": 2,
    "find / -perm": 2,
    "find / -type f -exec": 2
}

SUSPICIOUS_PATTERNS = {
    r"\|\|": 1,
    r"\&\&": 1,
    r";": 1,
    r"\$\((.+)\)": 2,
    r"`.+`": 2,
    r"\|": 1,
    r"2>\s*/dev/null": 1,
    r"1>\s*/dev/null": 1
}

# Safe command whitelist (reduce false positives)
SAFE_WHITELIST = [
    "run-parts", "anacron", "sessionclean", "sa2", "apt.systemd.daily", "logrotate", "mandb", "plocate"
]

def is_suspicious_line(line):
    reasons = []
    score = 0
    normalized = line.strip().lower()

    if normalized.startswith("path=") or normalized.startswith("#") or not normalized:
        return False, [], 0

    # Skip whitelisted safe utility entries
    if any(safe in normalized for safe in SAFE_WHITELIST):
        return False, [], 0

    for word, s in SUSPICIOUS_KEYWORDS.items():
        if word in normalized:
            reasons.append(f"Keyword: {word}")
            score += s

    for pattern, s in SUSPICIOUS_PATTERNS.items():
        if re.search(pattern, line):
            reasons.append(f"Pattern Match: {pattern}")
            score += s

    return bool(reasons), reasons, score

def scan_cron_jobs():
    findings = []
    print("[*] Scanning cron job files for suspicious tasks...\n")

    for path in CRON_PATHS:
        if os.path.isfile(path):
            files = [path]
        elif os.path.isdir(path):
            files = [os.path.join(path, f) for f in os.listdir(path)]
        else:
            continue

        for file in files:
            if not os.path.isfile(file):
                continue
            try:
                with open(file, "r", encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines()
            except Exception as e:
                continue

            for idx, line in enumerate(lines, 1):
                suspicious, reasons, score = is_suspicious_line(line)
                if suspicious:
                    print(f"[!] Suspicious cron job in {file} (line {idx}):\n    ↳ {line.strip()}")
                    for r in reasons:
                        print(f"    ⚠  Reason: {r}")
                    print()
                    findings.append({
                        "file": file,
                        "line_number": idx,
                        "line_content": line.strip(),
                        "reasons": reasons,
                        "confidence_score": score
                    })

    if findings:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_file = f"/tmp/scan_cron_suspicious_{timestamp}.json"
        with open(output_file, "w") as f:
            json.dump(findings, f, indent=2)
        print(f"[✓] Done. Suspicious cron entries saved to: {output_file}\n")
    else:
        print("[✓] No suspicious cron jobs detected.\n")

scan_cron_jobs()
