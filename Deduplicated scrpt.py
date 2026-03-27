import os
import requests
import csv
import time
import urllib3
from collections import defaultdict, Counter

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ============ CONFIG ============
OTX_API_KEY = os.getenv("OTX_API_KEY", "")
VT_API_KEY = os.getenv("VT_API_KEY", "")

TOP_PULSES = 100             # pulses to fetch per author
VT_MIN_SCORE = 3            # accept IOCs flagged by at least 3 VT engines
VT_DELAY = 15               # free tier: 4 requests/min → 1 per 15s
# ================================

OTX_HEADERS = {"X-OTX-API-KEY": OTX_API_KEY}
VT_HEADERS = {"x-apikey": VT_API_KEY}

CSV_FIELDS = ["HASH(MD5)", "HASH(SHA256)", "IP", "Domain", "URL", "CVE", "Email"]

# ---------- Helpers ----------

def fetch_top_pulses_by_author(author, limit, retries=3, timeout=60):
    url = "https://otx.alienvault.com/api/v1/search/pulses"
    params = {"q": f'author:"{author}"', "page": 1, "page_size": limit, "sort": "-modified"}

    for attempt in range(1, retries + 1):
        try:
            r = requests.get(url, headers=OTX_HEADERS, params=params, timeout=timeout, verify=False)
            if r.status_code == 200:
                results = r.json().get("results", [])[:limit]
                print(f"[*] {author}: {len(results)} pulses fetched")
                return results
            else:
                print(f"[!] OTX search error {r.status_code} for {author} (attempt {attempt})")
        except requests.exceptions.ReadTimeout:
            print(f"[!] Timeout searching pulses for {author} (attempt {attempt})")
        except requests.exceptions.RequestException as e:
            print(f"[!] OTX search request failed for {author}: {e}")

        time.sleep(3 * attempt)

    print(f"[!] Failed to fetch pulses for {author} after {retries} retries")
    return []

def fetch_pulse_details(pulse_id, retries=3, timeout=60):
    url = f"https://otx.alienvault.com/api/v1/pulses/{pulse_id}"

    for attempt in range(1, retries + 1):
        try:
            r = requests.get(url, headers=OTX_HEADERS, timeout=timeout, verify=False)
            if r.status_code == 200:
                return r.json()
            else:
                print(f"[!] OTX error {r.status_code} for pulse {pulse_id} (attempt {attempt})")
        except requests.exceptions.ReadTimeout:
            print(f"[!] Timeout fetching pulse {pulse_id} (attempt {attempt})")
        except requests.exceptions.RequestException as e:
            print(f"[!] OTX request failed for pulse {pulse_id}: {e}")

        time.sleep(3 * attempt)

    print(f"[!] Skipping pulse {pulse_id} after retries")
    return None

def vt_lookup(ioc, ioc_type):
    try:
        if ioc_type in ["IPv4", "IPv6"]:
            url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}"
            r = requests.get(url, headers=VT_HEADERS, timeout=30, verify=False)
        elif ioc_type == "domain":
            url = f"https://www.virustotal.com/api/v3/domains/{ioc}"
            r = requests.get(url, headers=VT_HEADERS, timeout=30, verify=False)
        elif ioc_type in ["FileHash-MD5", "FileHash-SHA256"]:
            url = f"https://www.virustotal.com/api/v3/files/{ioc}"
            r = requests.get(url, headers=VT_HEADERS, timeout=30, verify=False)
        elif ioc_type == "URL":
            submit = requests.post("https://www.virustotal.com/api/v3/urls", headers=VT_HEADERS, data={"url": ioc}, timeout=30, verify=False)
            if submit.status_code != 200:
                return None
            url_id = submit.json()["data"]["id"]
            r = requests.get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers=VT_HEADERS, timeout=30, verify=False)
        else:
            return None

        if r.status_code != 200:
            return None

        attrs = r.json()["data"]["attributes"]
        stats = attrs["last_analysis_stats"]
        result = {"score": stats.get("malicious", 0)}

        if ioc_type in ["FileHash-MD5", "FileHash-SHA256"]:
            result["md5"]    = attrs.get("md5", "")
            result["sha256"] = attrs.get("sha256", "")

        return result
    except requests.exceptions.RequestException as e:
        print(f"[!] VT lookup failed for {ioc}: {e}")
        return None

def make_csv_row(ioc_type, ioc_value, md5=None, sha256=None):
    row = {col: "" for col in CSV_FIELDS}

    if ioc_type == "FileHash-MD5":
        row["HASH(MD5)"]    = md5    or ioc_value
        row["HASH(SHA256)"] = sha256 or ""
    elif ioc_type == "FileHash-SHA256":
        row["HASH(SHA256)"] = sha256 or ioc_value
        row["HASH(MD5)"]    = md5    or ""
    elif ioc_type in ["IPv4", "IPv6"]:
        row["IP"] = ioc_value
    elif ioc_type == "domain":
        row["Domain"] = ioc_value
    elif ioc_type == "URL":
        row["URL"] = ioc_value
    elif ioc_type == "CVE":
        row["CVE"] = ioc_value
    elif ioc_type == "email":
        row["Email"] = ioc_value

    return row

# ---------- Main ----------

while True:
    try:
        MAX_OUTPUT_IOCS = int(input("How many total IOCs do you want to collect? (max 500 for free VT tier): "))
        if 1 <= MAX_OUTPUT_IOCS <= 500:
            break
        print("[!] Please enter a number between 1 and 500.")
    except ValueError:
        print("[!] Invalid input. Please enter a whole number.")

print("\nSpecify per-type quotas (press Enter to auto-fill from remaining slots):")

def _ask_quota(label):
    while True:
        val = input(f"  {label} [Enter to auto]: ").strip()
        if val == "":
            return None
        try:
            n = int(val)
            if n >= 0:
                return n
            print("[!] Enter a non-negative number.")
        except ValueError:
            print("[!] Invalid input.")

_inputs = {
    "hash":   _ask_quota("Hashes (MD5 / SHA256)"),
    "ip":     _ask_quota("IPs"),
    "domain": _ask_quota("Domains"),
}

quotas = {k: v for k, v in _inputs.items() if v is not None}
specified_sum = sum(quotas.values())

if specified_sum > MAX_OUTPUT_IOCS:
    print(f"[!] Specified counts ({specified_sum}) exceed total ({MAX_OUTPUT_IOCS}). Scaling down proportionally.")
    scale = MAX_OUTPUT_IOCS / specified_sum
    quotas = {k: int(v * scale) for k, v in quotas.items()}
    specified_sum = sum(quotas.values())

unspecified = [k for k in ["hash", "ip", "domain"] if k not in quotas]
remainder = MAX_OUTPUT_IOCS - specified_sum
if unspecified:
    per = remainder // len(unspecified)
    extra = remainder - per * len(unspecified)
    for i, k in enumerate(unspecified):
        quotas[k] = per + (1 if i < extra else 0)

print(f"\n[*] Quota => Hashes: {quotas['hash']} | IPs: {quotas['ip']} | Domains: {quotas['domain']}")

def _ioc_category(ioc_type):
    if ioc_type in ["FileHash-MD5", "FileHash-SHA256"]:
        return "hash"
    if ioc_type in ["IPv4", "IPv6"]:
        return "ip"
    if ioc_type == "domain":
        return "domain"
    return None

print(f"[*] Targeting {MAX_OUTPUT_IOCS} validated IOCs...")
print("[*] Fetching pulses...")
pulses_meta = fetch_top_pulses_by_author("AlienVault", TOP_PULSES) + \
              fetch_top_pulses_by_author("LevelBlue", TOP_PULSES)

ioc_counts = Counter()
ioc_types = {}

for meta in pulses_meta:
    pulse = fetch_pulse_details(meta.get("id"))
    if not pulse:
        continue

    seen = set()
    for ind in pulse.get("indicators", []):
        ioc = ind.get("indicator")
        ioc_type = ind.get("type")

        if ioc_type not in ["IPv4", "IPv6", "domain", "FileHash-MD5", "FileHash-SHA256", "URL", "CVE", "email"]:
            continue

        key = (ioc_type, ioc)
        if key in seen:
            continue

        seen.add(key)
        ioc_counts[key] += 1
        ioc_types[key] = ioc_type

ranked_iocs = sorted(ioc_counts.items(), key=lambda x: x[1], reverse=True)

print(f"[*] Total unique IOCs collected: {len(ranked_iocs)}")

rows = []
seen_md5 = set()
seen_sha256 = set()
collected = {"hash": 0, "ip": 0, "domain": 0}
vt_calls = 0

for (ioc_type, ioc), mentions in ranked_iocs:
    if len(rows) >= MAX_OUTPUT_IOCS:
        break

    cat = _ioc_category(ioc_type)
    if cat is None:
        continue
    if collected[cat] >= quotas[cat]:
        continue

    print(f"[VT] {ioc_type}: {ioc}")
    vt_result = vt_lookup(ioc, ioc_type)
    vt_calls += 1

    if vt_result is None:
        print(f"    [-] VT returned no result")
    elif vt_result["score"] < VT_MIN_SCORE:
        print(f"    [-] Skipped (VT score: {vt_result['score']})")
    if vt_result is not None and vt_result["score"] >= VT_MIN_SCORE:
        row = make_csv_row(ioc_type, ioc,
                           md5=vt_result.get("md5"),
                           sha256=vt_result.get("sha256"))
        md5_val    = row["HASH(MD5)"]
        sha256_val = row["HASH(SHA256)"]

        if (md5_val and md5_val in seen_md5) or (sha256_val and sha256_val in seen_sha256):
            print(f"    [-] Skipped (duplicate hash)")
        else:
            if md5_val:
                seen_md5.add(md5_val)
            if sha256_val:
                seen_sha256.add(sha256_val)
            collected[cat] += 1
            rows.append(row)
            print(f"    [+] Accepted ({cat}) | Quota {collected[cat]}/{quotas[cat]} | Total rows: {len(rows)}")

    time.sleep(VT_DELAY)

with open("levelblue_top150_iocs_custom_columns.csv", "w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
    writer.writeheader()
    writer.writerows(rows)

print(f"\n[✓] Done. Saved {len(rows)} rows to levelblue_top150_iocs_custom_columns.csv")
