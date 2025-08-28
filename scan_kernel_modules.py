# scan_kernel_modules.py

import os
import subprocess
import re
import json
from datetime import datetime

SUSPICIOUS_KERNEL_MODULES = {
    "snd_seq_dummy", "snd_seq_midi", "snd_hrtimer", "snd_seq_midi_event", "snd_seq",
    "rfkill", "qrtr", "pmt_telemetry", "pmt_class", "kvm_intel", "sunrpc", "snd_ens1371",
    "snd_ac97_codec", "binfmt_misc", "rapl", "ac97_bus", "gameport", "snd_rawmidi",
    "snd_seq_device", "vmw_balloon", "nls_ascii", "nls_cp437", "snd_pcm", "fat",
    "pcspkr", "snd_timer", "soundcore", "sg", "ac", "joydev", "evdev", "serio_raw",
    "configfs", "efi_pstore", "nfnetlink", "vsock_loopback", "vmw_vsock_virtio_transport_common",
    "vmw_vsock_vmci_transport", "vsock", "vmw_vmci", "efivarfs", "autofs4", "crc16",
    "mbcache", "jbd2", "crc32c_generic", "sd_mod", "vmwgfx", "sr_mod", "cdrom",
    "drm_ttm_helper", "ttm", "ata_generic", "drm_kms_helper", "ata_piix", "mptspi",
    "crct10dif_pclmul", "psmouse", "libata", "crc32_pclmul", "crc32c_intel", "ghash_clmulni_intel",
    "mptscsih", "mptbase", "sha512_ssse3", "scsi_transport_spi", "sha256_ssse3",
    "sha1_ssse3", "scsi_mod", "i2c_piix4", "scsi_common", "i2c_smbus", "battery",
    "button", "aesni_intel", "gf128mul", "cryptd", "kvm_amd", "vboxguest", "vboxsf",
    "vboxvideo", "vmhgfs", "vmci", "zram", "overlay", "squashfs"
}

SUSPICIOUS_KERNEL_PARAMS = [
    "kernel.modules_disabled=0",
    "kernel.kptr_restrict=0",
    "kernel.dmesg_restrict=0",
    "kernel.unprivileged_bpf_disabled=0",
    "kernel.yama.ptrace_scope=0",
    "fs.suid_dumpable=1",
    "kernel.kexec_load_disabled=0",
    "kernel.core_pattern=core",
    "kernel.perf_event_paranoid=0",
    "debug.exception-trace=1",
    "kernel.hardlockup_panic=0",
    "kernel.panic_on_oops=0",
    "kernel.watchdog=0",
    "kernel.panic=0"
]

SUSPICIOUS_PACKAGE_NAMES = {
    "libprocesshider", "libkeylogger", "libpassword-stealer", "xspy", "sshd-backdoor",
    "rkhunter", "tshark", "netcat", "nmap", "john", "hydra", "sqlmap", "ngrep",
    "chkrootkit", "rootkit", "sliver", "evilginx", "keylogger", "credsnatcher",
    "stealer", "backdoor", "cryptominer", "coinhive", "xmrig", "kworker-mod",
    "htop-patched", "ld-linux-bypass", "custom-payloads", "linux-injector",
    "fake-libssl", "pwnd", "rkit", "stealthmod", "malicious-inject", "injectkit",
    "reptile", "diamorphine", "sebastian", "xhide", "exploit-db", "revsh",
    "sshdoor", "trojanize", "kitten-mod"
}

def scan_kernel_modules():
    print("[*] Scanning kernel modules and parameters...")
    results = {"suspicious_modules": [], "suspicious_params": [], "suspicious_packages": []}

    try:
        lsmod_output = subprocess.check_output(["lsmod"], text=True)
        for line in lsmod_output.strip().split("\n")[1:]:
            module_name = line.split()[0]
            if module_name in SUSPICIOUS_KERNEL_MODULES:
                results["suspicious_modules"].append({
                    "module": module_name,
                    "reason": "Unknown/uncommon kernel module"
                })
    except Exception as e:
        print(f"[!] Failed to list kernel modules: {e}")

    try:
        sysctl_output = subprocess.check_output(["sysctl", "-a"], stderr=subprocess.DEVNULL, text=True)
        for param in SUSPICIOUS_KERNEL_PARAMS:
            if re.search(re.escape(param), sysctl_output):
                results["suspicious_params"].append({"param": param, "reason": "Suspicious kernel parameter"})
    except Exception as e:
        print(f"[!] Failed to read kernel parameters: {e}")

    try:
        if os.path.exists("/usr/bin/dpkg"):
            pkg_output = subprocess.check_output(["dpkg", "-l"], text=True)
        elif os.path.exists("/usr/bin/rpm"):
            pkg_output = subprocess.check_output(["rpm", "-qa"], text=True)
        else:
            pkg_output = ""

        for line in pkg_output.strip().split("\n"):
            for suspicious_name in SUSPICIOUS_PACKAGE_NAMES:
                if suspicious_name in line:
                    results["suspicious_packages"].append({
                        "package": line.strip(),
                        "match": suspicious_name,
                        "reason": "Suspicious or malicious package"
                    })
    except Exception as e:
        print(f"[!] Failed to list installed packages: {e}")

    return results

def save_results(results):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_path = f"/tmp/scan_kernel_modules_{timestamp}.json"
    with open(out_path, "w") as f:
        json.dump(results, f, indent=4)
    print(f"[✓] Results saved to: {out_path}")

def print_results(results):
    for mod in results["suspicious_modules"]:
        print(f"[!] Suspicious module: {mod['module']}\n    ↳ Reason: {mod['reason']}")
    for param in results["suspicious_params"]:
        print(f"[!] Unusual or risky kernel parameter detected:\n    ↳ {param['param']}\n    ↳ Reason: {param['reason']}")
    for pkg in results["suspicious_packages"]:
        print(f"[!] Suspicious package found:\n    ↳ {pkg['package']}\n    ↳ Reason: {pkg['reason']} (matched: {pkg['match']})")

if __name__ == "__main__":
    data = scan_kernel_modules()
    print_results(data)
    save_results(data)
