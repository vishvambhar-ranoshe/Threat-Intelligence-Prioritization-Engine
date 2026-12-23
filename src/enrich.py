import ipaddress
import json
import os
import time

import requests
from dotenv import load_dotenv

from detector import detect_type

load_dotenv()
API_KEY = os.getenv("VT_API_KEY")
BASE_URL = "https://www.virustotal.com/api/v3"
ENDPOINTS = {"ip": "ip_addresses", "domain": "domains",
             "md5": "files", "sha1": "files", "sha256": "files"}


def enrich(indicator):
    indicator = indicator.strip().lower()
    kind = detect_type(indicator)
    result = {"indicator": indicator, "type": kind}

    if kind == "invalid":
        return {**result, "status": "skipped: invalid"}
    if kind == "ip" and not ipaddress.ip_address(indicator).is_global:
        return {**result, "status": "skipped: non-public IP"}

    try:
        response = requests.get(
            f"{BASE_URL}/{ENDPOINTS[kind]}/{indicator}",
            headers={"x-apikey": API_KEY},
            timeout=15,
        )
    except requests.RequestException as error:
        return {**result, "status": f"error: {type(error).__name__}"}

    time.sleep(15)  # stay within 4 requests a minute

    if response.status_code == 404:
        return {**result, "status": "not found"}
    if not response.ok:
        return {**result, "status": f"error: HTTP {response.status_code}"}

    data = response.json()["data"]["attributes"]
    return {**result, "status": "ok",
            "stats": data.get("last_analysis_stats", {}),
            "reputation": data.get("reputation"),
            "last_analysis_date": data.get("last_analysis_date")}


if __name__ == "__main__":
    with open("data/indicators.txt") as file:
        indicators = [line.strip() for line in file if line.strip()]

    results = []
    for indicator in indicators:
        result = enrich(indicator)
        print(result["indicator"], result["type"], result["status"], result.get("stats", ""))
        results.append(result)

    with open("data/results.json", "w") as file:
        json.dump(results, file, indent=2)
