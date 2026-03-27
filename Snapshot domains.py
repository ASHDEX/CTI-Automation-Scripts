"""
Domain screenshot tool — pure Python standard library, no pip installs needed.
Usage:  python "Snapshot domains.py"
"""
import csv
import os
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed

INPUT_TXT      = "domains3.txt"
OUTPUT_CSV     = "domain_screenshots.csv"
OUTPUT_HTML    = "domain_screenshots.html"
SCREENSHOT_DIR = "screenshots"
CONCURRENCY    = 4    # parallel browser instances
TIMEOUT_S      = 15   # seconds per site

os.makedirs(SCREENSHOT_DIR, exist_ok=True)


def find_browser():
    for path in [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
    ]:
        if os.path.exists(path):
            return path
    return None


BROWSER = find_browser()
if not BROWSER:
    raise SystemExit("ERROR: No Chrome or Edge found on this machine.")


def capture(domain):
    out_path    = os.path.abspath(os.path.join(SCREENSHOT_DIR, f"{domain.replace('.', '_')}.png"))
    profile_dir = os.path.abspath(os.path.join(SCREENSHOT_DIR, f"._tmp_{domain.replace('.', '_')}"))
    final_url   = f"https://{domain}"

    if os.path.exists(out_path):
        print(f"  SKIP    {domain}")
        return domain, final_url, out_path, "SKIPPED"

    status = "ERROR"
    last_err = ""

    for scheme in ("https", "http"):
        url = f"{scheme}://{domain}"
        cmd = [
            BROWSER,
            "--headless",
            f"--screenshot={out_path}",
            "--window-size=1280,800",
            "--no-sandbox",
            "--disable-gpu",
            "--hide-scrollbars",
            "--virtual-time-budget=5000",
            f"--user-data-dir={profile_dir}",
            url,
        ]
        try:
            result = subprocess.run(cmd, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.PIPE, timeout=TIMEOUT_S)
            if os.path.exists(out_path):
                final_url = url
                status = "OK"
                break
            stderr = result.stderr.decode(errors="replace").strip()
            last_err = stderr.splitlines()[-1] if stderr else f"exit {result.returncode}"
        except subprocess.TimeoutExpired:
            last_err = "TIMEOUT"
        except Exception as exc:
            last_err = str(exc)

    shutil.rmtree(profile_dir, ignore_errors=True)

    if status == "OK":
        print(f"  OK      {domain}")
    else:
        out_path = ""
        print(f"  ERROR   {domain}  ({last_err[:100]})")

    return domain, final_url, out_path, status


def write_html(results):
    import base64
    rows = []
    for domain, url, path, status in results:
        if path and os.path.exists(path):
            with open(path, "rb") as f:
                b64 = base64.b64encode(f.read()).decode()
            img = f'<img src="data:image/png;base64,{b64}" style="max-width:400px;max-height:300px;border:1px solid #ccc;">'
        else:
            img = '<span style="color:red;">No screenshot</span>'
        color = {"OK": "green", "SKIPPED": "gray"}.get(status, "red")
        rows.append(f"""
        <tr>
          <td><a href="{url}" target="_blank">{domain}</a></td>
          <td><a href="{url}" target="_blank">{url}</a></td>
          <td style="color:{color};font-weight:bold;">{status}</td>
          <td>{img}</td>
        </tr>""")

    html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>Domain Screenshots</title>
<style>
  body{{font-family:sans-serif;padding:20px}}
  table{{border-collapse:collapse;width:100%}}
  th,td{{border:1px solid #ddd;padding:8px;vertical-align:top}}
  th{{background:#f4f4f4;text-align:left}}
  tr:nth-child(even){{background:#fafafa}}
</style></head><body>
  <h1>Domain Screenshots Report</h1>
  <p>Total: {len(results)} domains</p>
  <table>
    <thead><tr><th>Domain</th><th>Final URL</th><th>Status</th><th>Screenshot</th></tr></thead>
    <tbody>{''.join(rows)}</tbody>
  </table>
</body></html>"""

    with open(OUTPUT_HTML, "w", encoding="utf-8") as f:
        f.write(html)


def main():
    print(f"Browser : {BROWSER}")

    with open(INPUT_TXT, encoding="utf-8") as f:
        domains = [line.strip() for line in f if line.strip()]
    print(f"Domains : {len(domains)}\n")

    results = []
    with ThreadPoolExecutor(max_workers=CONCURRENCY) as pool:
        for future in as_completed(pool.submit(capture, d) for d in domains):
            results.append(future.result())

    with open(OUTPUT_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Domain", "Final_URL", "Screenshot_Path", "Screenshot_Status"])
        writer.writerows(results)

    write_html(results)

    ok      = sum(1 for *_, s in results if s == "OK")
    skipped = sum(1 for *_, s in results if s == "SKIPPED")
    errors  = sum(1 for *_, s in results if s == "ERROR")
    print(f"\nDone — OK:{ok}  SKIPPED:{skipped}  ERROR:{errors}")
    print(f"HTML: {OUTPUT_HTML}")


if __name__ == "__main__":
    main()
