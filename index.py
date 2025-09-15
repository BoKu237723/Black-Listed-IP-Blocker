
"""
ip_watcher.py
- Polls current network connections on the machine
- Checks remote IPs against AbuseIPDB (or any similar API)
- Caches lookups to avoid rate limits
- Optionally logs and blocks flagged IPs via iptables (Linux)
"""

import time
import json
import os
import re
import subprocess
from datetime import datetime, timedelta
from ipaddress import ip_address, IPv4Address, IPv6Address, IPv4Network, IPv6Network # still
import psutil
import requests

# --------- CONFIG ----------
API_KEY = "ABUSEIPDB_API_KEY_GOES_HERE"  # from https://www.abuseipdb.com/ (or change to other API)
API_URL = "https://api.abuseipdb.com/api/v2/check"
CACHE_FILE = "ip_cache.json"
POLL_INTERVAL = 10  # seconds between scans
CACHE_TTL = 24 * 3600  # seconds to keep cached result (1 day)
LOG_FILE = "ip_watcher.log"
AUTO_BLOCK = False  # set True to enable iptables blocking (requires root)
BLOCK_THRESHOLD = 50  # abuse confidence score threshold (0-100)
# ---------------------------

# Private/reserved networks to ignore
PRIVATE_NETWORKS = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
]

def load_cache():
    if not os.path.exists(CACHE_FILE):
        return {}
    with open(CACHE_FILE, "r") as f:
        return json.load(f)

def save_cache(cache):
    with open(CACHE_FILE, "w") as f:
        json.dump(cache, f, indent=2)

def is_private(ip_str):
    try:
        ip = ip_address(ip_str)
        for net in PRIVATE_NETWORKS:
            if ip in ip_address(net.split('/')[0]) or ip in IPv4Network(net) if '/' in net else False:
                pass
        # Better: check using ip_network
    except Exception:
        return True
    # Simpler approach: filter common private IPv4 ranges by regex
    if re.match(r"^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)", ip_str):
        return True
    if ip_str.startswith("127.") or ip_str == "::1":
        return True
    if ip_str.startswith("169.254."):  # link-local
        return True
    return False

def get_remote_ips():
    ip_set = set()
    for conn in psutil.net_connections(kind='inet'):
        # conn.raddr is a tuple (ip, port) or empty
        if not conn.raddr:
            continue
        raddr = conn.raddr[0]
        if not raddr or raddr == "":
            continue
        if is_private(raddr):
            continue
        ip_set.add(raddr)
    return ip_set

def check_abuseipdb(ip):
    """Query AbuseIPDB check endpoint. Returns dict or None on error."""
    headers = {
        "Accept": "application/json",
        "Key": API_KEY
    }
    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90
    }
    try:
        r = requests.get(API_URL, headers=headers, params=params, timeout=10)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        print(f"[!] API error for {ip}: {e}")
        return None

def log(msg):
    ts = datetime.utcnow().isoformat() + "Z"
    line = f"{ts} {msg}"
    print(line)
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")

def block_ip_iptables(ip):
    # WARNING: This runs iptables - requires root and can break networking if misused.
    try:
        subprocess.run(["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"], check=True)
        subprocess.run(["iptables", "-A", "OUTPUT", "-d", ip, "-j", "DROP"], check=True)
        log(f"[BLOCKED] {ip} added to iptables")
    except Exception as e:
        log(f"[ERROR] blocking {ip}: {e}")

def main_loop():
    cache = load_cache()
    while True:
        try:
            ips = get_remote_ips()
            for ip in ips:
                now_ts = int(time.time())
                cached = cache.get(ip)
                if cached:
                    age = now_ts - cached.get("checked_at", 0)
                    if age < CACHE_TTL:
                        # use cached result
                        result = cached
                    else:
                        result = None
                else:
                    result = None

                if result is None:
                    # Query API
                    api_resp = check_abuseipdb(ip)
                    if api_resp is None:
                        # store a temporary negative cache to avoid hammering
                        cache[ip] = {"checked_at": now_ts, "error": True}
                        save_cache(cache)
                        continue
                    # parse relevant data: abuseConfidenceScore is common in AbuseIPDB
                    data = api_resp.get("data", {})
                    entry = {
                        "checked_at": now_ts,
                        "abuse_confidence_score": data.get("abuseConfidenceScore"),
                        "country": data.get("countryCode"),
                        "ip_address": data.get("ipAddress"),
                        "domain": data.get("domain"),
                        "reports": data.get("totalReports", 0),
                        "last_reported_at": data.get("lastReportedAt"),
                        "raw": data
                    }
                    cache[ip] = entry
                    save_cache(cache)
                    result = entry

                score = result.get("abuse_confidence_score")
                reports = result.get("reports", 0)
                if score is not None and score >= BLOCK_THRESHOLD:
                    log(f"[ALERT] {ip} score={score} reports={reports} country={result.get('country')}")
                    if AUTO_BLOCK:
                        block_ip_iptables(ip)
                elif score is not None and score > 0:
                    log(f"[NOTICE] {ip} score={score} reports={reports} country={result.get('country')}")
                else:
                    # score None or 0
                    pass

            time.sleep(POLL_INTERVAL)
        except KeyboardInterrupt:
            print("Stopping...")
            break
        except Exception as e:
            log(f"[ERROR] main loop: {e}")
            time.sleep(5)

if __name__ == "__main__":
    print("Starting ip_watcher. Press Ctrl+C to stop.")
    main_loop()

