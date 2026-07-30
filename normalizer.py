import csv
import json
import re
import argparse
from datetime import datetime

# Parse arguments
parser = argparse.ArgumentParser()

parser.add_argument("--input", required=True)
parser.add_argument("--output-csv", required=True)
parser.add_argument("--output-json", required=True)

args = parser.parse_args()

print("Input file:", args.input)
print("CSV output:", args.output_csv)
print("JSON output:", args.output_json)

# Read log file
with open(args.input, "r") as file:
    logs = file.readlines()

print("\nLogs found:")

for log in logs:
    print(log.strip())


# Timestamp normalization function
def normalize_timestamp(timestamp):

    formats = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%SZ",
        "%b %d %H:%M:%S"
    ]

    for fmt in formats:
        try:
            dt = datetime.strptime(timestamp, fmt)

            if fmt == "%b %d %H:%M:%S":
                dt = dt.replace(year=2026)

            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")

        except ValueError:
            continue

    return "INVALID"


# Firewall parser function
def parse_firewall_log(log):

    pattern = r"\[(.*?)\] FIREWALL src=(.*?) dst=(.*?) action=(.*?) port=(\d+) bytes=(\d+)"

    match = re.match(pattern, log)

    if not match:
        return None

    timestamp, src, dst, action, port, bytes_count = match.groups()

    return {
        "timestamp": normalize_timestamp(timestamp),
        "source_ip": src,
        "event_type": "FIREWALL",
        "user": "SYSTEM",
        "action": action.upper(),
        "target": dst,
        "bytes": int(bytes_count),
        "status": "VALID"
    }

def parse_auth_log(log):

    parts = log.strip().split(",")

    if len(parts) != 6:
        return None

    timestamp, server, event, user, source_ip, status = parts

    return {
        "timestamp": normalize_timestamp(timestamp),
        "source_ip": source_ip,
        "event_type": "AUTH",
        "user": user,
        "action": status.upper(),
        "target": server,
        "bytes": 0,
        "status": "VALID"
    }
def parse_dns_log(log):

    pattern = r"(\w+\s+\d+\s+\d+:\d+:\d+).*query:\s+(.*?)\s+IN\s+A\s+from\s+(.*)"

    match = re.search(pattern, log)

    if not match:
        return None

    timestamp, domain, source_ip = match.groups()

    return {
        "timestamp": normalize_timestamp(timestamp),
        "source_ip": source_ip,
        "event_type": "DNS",
        "user": "SYSTEM",
        "action": "QUERY",
        "target": domain,
        "bytes": 0,
        "status": "FLAGGED"
    }
def parse_json_log(log):

    try:

        data = json.loads(log)

        return {
            "timestamp": normalize_timestamp(data["timestamp"]),
            "source_ip": "UNKNOWN",
            "event_type": "FILE",
            "user": data.get("user", "SYSTEM"),
            "action": data.get("action", "UNKNOWN"),
            "target": data.get("file", "UNKNOWN"),
            "bytes": 0,
            "status": "VALID"
        }

    except:
        return None

# Test timestamps
print("\nTesting timestamps:\n")

# Test timestamps
print("\nTesting timestamps:\n")

examples = [
    "2026-07-20 14:23:45",
    "2026-07-20T14:23:45Z",
    "Jul 20 14:23:45"
]

for item in examples:
    print(item, "-->", normalize_timestamp(item))


# Test firewall parser
print("\nFirewall test:\n")

for log in logs:
    if "FIREWALL" in log:
        result = parse_firewall_log(log)
        print(result)
print("\nAuthentication test:\n")

for log in logs:

    if "LOGIN" in log:

        result = parse_auth_log(log)

        print(result)
print("\nDNS test:\n")

for log in logs:

    if "query:" in log:

        result = parse_dns_log(log)

        print(result)
print("\nJSON test:\n")

for log in logs:

    if log.strip().startswith("{"):

        result = parse_json_log(log)

        print(result)
all_logs = []

for log in logs:

    result = None

    if "FIREWALL" in log:
        result = parse_firewall_log(log)

    elif "LOGIN" in log:
        result = parse_auth_log(log)

    elif "query:" in log:
        result = parse_dns_log(log)

    elif log.strip().startswith("{"):
        result = parse_json_log(log)

    if result:
        all_logs.append(result)
with open(args.output_csv, "w", newline="") as csv_file:

    fieldnames = [
        "timestamp",
        "source_ip",
        "event_type",
        "user",
        "action",
        "target",
        "bytes",
        "status"
    ]

    writer = csv.DictWriter(csv_file, fieldnames=fieldnames)

    writer.writeheader()
    writer.writerows(all_logs)

print("CSV file created successfully!")
with open(args.output_json, "w") as json_file:

    json.dump(all_logs, json_file, indent=4)

print("JSON file created successfully!")