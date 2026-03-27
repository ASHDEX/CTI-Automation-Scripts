import os
import requests
import csv
import time
import urllib3
from collections import defaultdict, Counter
from datetime import datetime, timezone, timedelta

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ============ CONFIG ============
OTX_API_KEY = os.getenv("OTX_API_KEY", "")
VT_API_KEY = os.getenv("VT_API_KEY", "")

DAYS_BACK = 3                # only include pulses modified within this many days
TOP_PULSES = 60              # pull more pulses to reach 150 rows
MAX_OUTPUT_IOCS = 500
VT_MIN_SCORE = 4            # accept IOCs flagged by at least 4 VT engines
MAX_VT_QUERIES = 500        # max VT calls to attempt
VT_DELAY = 16               # seconds between VT calls (free tier safe)
# ================================

CUTOFF_DATE = datetime.now(timezone.utc) - timedelta(days=DAYS_BACK)

OTX_HEADERS = {"X-OTX-API-KEY": OTX_API_KEY}
VT_HEADERS = {"x-apikey": VT_API_KEY}

CSV_FIELDS = ["HASH(MD5)", "HASH(SHA256)", "IP", "Domain", "URL", "CVE", "Email"]

# ---------- Helpers ----------

def fetch_top_pulses_by_author(author, limit, retries=3, timeout=60):
    url = "https://otx.alienvault.com/api/v1/search/pulses"
    params = {"q": f'author:"{author}"', "page": 1}

    for attempt in range(1, retries + 1):
        try:
            r = requests.get(url, headers=OTX_HEADERS, params=params, timeout=timeout, verify=False)
            if r.status_code == 200:
                results = r.json().get("results", [])[:limit]
                filtered = []
                for p in results:
                    dt_str = p.get("modified", p.get("created", "1970-01-01T00:00:00")).replace("Z", "+00:00")
                    dt = datetime.fromisoformat(dt_str)
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    if dt >= CUTOFF_DATE:
                        filtered.append(p)
                print(f"[*] {author}: {len(filtered)}/{len(results)} pulses within last {DAYS_BACK} days")
                return filtered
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

# ---------- Helpers (user input) ----------

def prompt_int(msg, default=0, min_val=0):
    while True:
        try:
            raw = input(f"{msg} [default {default}]: ").strip()
            if raw == "":
                return default
            v = int(raw)
            if v < min_val:
                print(f"  Value must be >= {min_val}. Try again.")
                continue
            return v
        except ValueError:
            print("  Please enter a whole number.")

IP_TYPES     = {"IPv4", "IPv6"}
DOMAIN_TYPES = {"domain"}
HASH_TYPES   = {"FileHash-MD5", "FileHash-SHA256"}

def get_category(ioc_type):
    if ioc_type in IP_TYPES:     return "ip"
    if ioc_type in DOMAIN_TYPES: return "domain"
    if ioc_type in HASH_TYPES:   return "hash"
    return "other"

print("=== IOC Output Requirements ===")
print("  Leave blank to use the defaults.")
desired_total = prompt_int("Total IOCs you want in output (max 500)", default=MAX_OUTPUT_IOCS, min_val=1)
MAX_OUTPUT_IOCS = min(desired_total, 500)
MAX_VT_QUERIES  = MAX_OUTPUT_IOCS
min_ips     = prompt_int("Minimum IPs in final output     (0 = no minimum)", default=0)
min_domains = prompt_int("Minimum Domains in final output (0 = no minimum)", default=0)
min_hashes  = prompt_int("Minimum Hashes in final output  (0 = no minimum)", default=0)
print()

# ---------- Main ----------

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

# Sort: IOC types that have a minimum requirement come first (preserving
# mention-count order within each priority tier) so we satisfy minimums early.
def _sort_priority(item):
    (ioc_type, _), mentions = item
    cat = get_category(ioc_type)
    needs_priority = (
        (cat == "ip"     and min_ips     > 0) or
        (cat == "domain" and min_domains > 0) or
        (cat == "hash"   and min_hashes  > 0)
    )
    cat_order = {"ip": 0, "domain": 1, "hash": 2, "other": 3}
    return (0 if needs_priority else 1, cat_order[cat], -mentions)

ranked_iocs = sorted(ioc_counts.items(), key=_sort_priority)

rows = []
vt_calls = 0
counts = {"ip": 0, "domain": 0, "hash": 0, "other": 0}

for (ioc_type, ioc), mentions in ranked_iocs:
    if vt_calls >= MAX_VT_QUERIES or len(rows) >= MAX_OUTPUT_IOCS:
        break

    print(f"[VT] {ioc_type}: {ioc}")
    vt_result = vt_lookup(ioc, ioc_type)
    vt_calls += 1

    if vt_result is not None and vt_result["score"] >= VT_MIN_SCORE:
        rows.append(make_csv_row(ioc_type, ioc,
                                 md5=vt_result.get("md5"),
                                 sha256=vt_result.get("sha256")))
        counts[get_category(ioc_type)] += 1
        print(f"    [+] Accepted | IPs: {counts['ip']}  Domains: {counts['domain']}  Hashes: {counts['hash']}  Total: {len(rows)}")

    time.sleep(VT_DELAY)

# Warn if any minimum requirement could not be satisfied
if min_ips     > 0 and counts["ip"]     < min_ips:
    print(f"[!] Warning: requested min {min_ips} IPs but only {counts['ip']} found in results.")
if min_domains > 0 and counts["domain"] < min_domains:
    print(f"[!] Warning: requested min {min_domains} Domains but only {counts['domain']} found in results.")
if min_hashes  > 0 and counts["hash"]   < min_hashes:
    print(f"[!] Warning: requested min {min_hashes} Hashes but only {counts['hash']} found in results.")

with open("levelblue_top150_iocs_custom_columns.csv", "w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
    writer.writeheader()
    writer.writerows(rows)

print(f"\n[+] Done. Saved {len(rows)}/{MAX_OUTPUT_IOCS} requested rows to levelblue_top150_iocs_custom_columns.csv")
