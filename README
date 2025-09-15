# IP Watcher

A Python script that monitors network connections, checks remote IP addresses against the AbuseIPDB API, and optionally blocks malicious IPs using iptables.

## Features

* Polls current network connections on the machine

* Checks remote IPs against AbuseIPDB (or similar APIs)

* Caches lookups to avoid API rate limits

* Logs all activities with timestamps

* Optionally blocks flagged IPs via iptables (Linux only)

* Ignores private/reserved IP addresses

* Configurable threshold for blocking decisions

## Requirements

* Python 3.6+

* Required Packages:

  * requests

  * psutil


## Configuration

Edit the following variables in the script to customize behavior:

```python
API_KEY = "ABUSEIPDB_API_KEY_GOES_HERE"
API_URL = "https://api.abuseipdb.com/api/v2/check"
CACHE_FILE = "ip_cache.json"
POLL_INTERVAL = 10
CACHE_TTL = 24 * 3600
LOG_FILE = "ip_watcher.log"
AUTO_BLOCK = False
BLOCK_THRESHOLD = 50
```

## Usage

* Get an API key from AbuseIPDB

* Replace ABUSEIPDB_API_KEY_GOES_HERE with your actual API key

* Run the script


## Important Notes

* The blocking feature uses iptables and requires root privileges.

* Be cautious when enabling AUTO_BLOCK as it can affect network connectivity

* The script maintains a cache file (ip_cache.json) to avoid redundant API calls

* All activities are logged to ip_watcher.log

* Private IP ranges are automatically ignored

## Files Created

* ip_cache.json: Cache of IP lookups to avoid API rate limiting

* ip_watcher.log: Log file with all script activities

## Disclaimer

This tool is provided for educational and security purposes only. Use it responsibly and ensure you have permission to monitor and block network connections on the system where it's deployed. The authors are not responsible for any misuse or damage caused by this script.