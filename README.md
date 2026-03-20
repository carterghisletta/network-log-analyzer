# Network Log Analyzer

A Python script that analyzes network logs for suspicious activity and generates a report highlighting potential security issues.

---

## Features
- Counts **total requests per IP address**
- Detects **suspicious IPs** with multiple failed login attempts
- Flags **high-traffic IPs**
- Generates a **report** in `reports/report.txt`

---

## How It Works

The script reads a network log file line by line, splitting each line into an **IP address** and an **action** (`SUCCESS` or `FAIL`). It keeps track of:

- **Total requests per IP**  
- **Failed login attempts per IP**

IPs with more than **3 failed logins** or more than **5 total requests** are flagged as suspicious. The script prints the results to the console and also saves a report in the `reports` folder.

---

## Usage

1. Make sure **Python 3** is installed.  
2. Place your network log file (e.g., `network_log.txt`) in the project folder.  
3. Run the script from terminal:

```bash
python3 analyzer.py network_log.txt

## Example Output – Network Log Analyzer

--- Network Security Report ---

Suspicious IP: 192.168.1.2 (4 failed logins)
High traffic from 10.0.0.1: 6 requests

Report saved to 'reports/report.txt'


