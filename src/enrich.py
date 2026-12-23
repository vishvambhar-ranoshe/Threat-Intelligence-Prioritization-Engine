import ipaddress
import json
import sys

from cache import cached_lookup
from detector import detect_type
from sources import abuseipdb, otx, threatfox, virustotal

SOURCES = {"virustotal": virustotal, "abuseipdb": abuseipdb,
           "otx": otx, "threatfox": threatfox}


def enrich(indicator):
    indicator = indicator.strip().lower()
    kind = detect_type(indicator)
    result = {"indicator": indicator, "type": kind, "sources": {}}

    if kind == "invalid":
        return {**result, "skipped": "invalid"}
    if kind == "ip" and not ipaddress.ip_address(indicator).is_global:
        return {**result, "skipped": "non-public IP"}

    for name, source in SOURCES.items():
        result["sources"][name] = cached_lookup(name, source, indicator, kind)
    return result


if __name__ == "__main__":
    with open(sys.argv[1] if len(sys.argv) > 1 else "data/indicators.txt") as file:
        indicators = [line.strip() for line in file if line.strip()]

    results = []
    for indicator in indicators:
        print(f"Checking {indicator} ...", flush=True)
        result = enrich(indicator)
        statuses = {name: data["status"] for name, data in result["sources"].items()}
        print(result["indicator"], result["type"], result.get("skipped") or statuses)
        results.append(result)

    with open("data/results.json", "w") as file:
        json.dump(results, file, indent=2)
