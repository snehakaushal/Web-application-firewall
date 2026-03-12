import time
from datetime import datetime

blocked_ips = {}
SQL_PATTERNS = ["' or", "select", "union", "--", "1=1"]
XSS_PATTERNS = ["<script", "</script>", "onerror", "alert("]

def log_attack(ip, attack_type, payload):
    with open("logs.txt", "a") as f:
        f.write(f"{datetime.now()} | IP: {ip} | {attack_type} | {payload}\n")

def waf_check(ip, data):
    now = time.time()

    if ip in blocked_ips and blocked_ips[ip] > now:
        return False, "IP temporarily blocked"

    for pattern in SQL_PATTERNS:
        if pattern in data.lower():
            log_attack(ip, "SQL Injection", data)
            blocked_ips[ip] = now + 60
            return False, "SQL Injection detected"

    for pattern in XSS_PATTERNS:
        if pattern in data.lower():
            log_attack(ip, "XSS Attack", data)
            blocked_ips[ip] = now + 60
            return False, "XSS detected"

    return True, "Allowed"
