import os
import hashlib
import json
import requests
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from time import sleep

# --- CONFIG ---
OTX_API_KEY = "1cfa22f3e594f27dff8a672b0d9aef6224d7ca4f49b7953e62efc8df45ce72cc"
OTX_HASH_LOOKUP_URL = "https://otx.alienvault.com/api/v1/indicators/file/{}/general"
MAX_FILE_SIZE = 50 * 1024 * 1024  # 50MB

critical_dirs = [
    "/bin", "/sbin", "/usr/bin", "/usr/sbin"
]

# --- FILE HASHING ---

def hash_file(file_path):
    try:
        path = Path(file_path)
        if not path.is_file():
            return None
        if path.stat().st_size > MAX_FILE_SIZE:
            return {"path": str(path), "error": "File too large"}

        with open(path, 'rb') as f:
            data = f.read()
            return {
                "path": str(path),
                "md5": hashlib.md5(data).hexdigest(),
                "sha256": hashlib.sha256(data).hexdigest()
            }
    except Exception as e:
        return {"path": str(file_path), "error": str(e)}

def get_all_files(directories):
    files = []
    for d in directories:
        for root, _, filenames in os.walk(d):
            for name in filenames:
                full_path = os.path.join(root, name)
                if os.path.isfile(full_path):
                    files.append(full_path)
    return files

def scan_binaries():
    print("[*] Gathering files from critical directories...")
    all_files = get_all_files(critical_dirs)
    print(f"[*] Total files to scan: {len(all_files)}")
    results = []

    with ThreadPoolExecutor(max_workers=8) as executor:
        for result in executor.map(hash_file, all_files):
            if result:
                results.append(result)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_file = f"/tmp/scan_binaries_hashes_{timestamp}.json"

    with open(output_file, "w") as f:
        json.dump(results, f, indent=2)

    print(f"[+] Hashing complete. Results saved to: {output_file}")
    return output_file

# --- OTX LOOKUP ---

def load_hashes(input_file):
    with open(input_file, "r") as f:
        return json.load(f)

def query_otx_file_hash(file_hash):
    headers = {"X-OTX-API-KEY": OTX_API_KEY}
    url = OTX_HASH_LOOKUP_URL.format(file_hash)
    response = requests.get(url, headers=headers)
    if response.status_code == 200:
        return response.json()
    return None

def is_flagged_otx(otx_response):
    return otx_response and otx_response.get("pulse_info", {}).get("count", 0) > 0

def check_against_otx(scan_file):
    scan_results = load_hashes(scan_file)
    flagged = []

    for i, entry in enumerate(scan_results, 1):
        if "sha256" not in entry:
            continue

        sha256 = entry["sha256"]
        print(f"[{i}/{len(scan_results)}] Checking {entry['path']} ... ", end="", flush=True)
        try:
            result = query_otx_file_hash(sha256)
        except Exception as e:
            print(f"✖️  Error: {e}")
            continue

        if is_flagged_otx(result):
            print("⚠️  FLAGGED")
            flagged.append({
                "path": entry["path"],
                "sha256": sha256,
                "otx_count": result["pulse_info"]["count"],
                "otx_names": [p["name"] for p in result["pulse_info"]["pulses"]]
            })
        else:
            print("✔️  Clean")

        sleep(1.5)  # Respect rate limits

    if flagged:
        output_file = Path(scan_file).with_name(f"flagged_hashes_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
        with open(output_file, "w") as f:
            json.dump(flagged, f, indent=2)
        print(f"[+] Flagged hashes saved to: {output_file}")
    else:
        print("[+] No flagged hashes found.")

# --- MAIN ENTRYPOINT ---

def main():
    hash_output = scan_binaries()
    check_against_otx(hash_output)

if __name__ == "__main__":
    main()
