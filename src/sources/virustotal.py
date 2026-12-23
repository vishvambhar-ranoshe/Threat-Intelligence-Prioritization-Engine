import os
import time

import requests
from dotenv import load_dotenv

load_dotenv()

ENDPOINTS = {"ip": "ip_addresses", "domain": "domains",
             "md5": "files", "sha1": "files", "sha256": "files"}


def lookup(indicator, kind):
    try:
        response = requests.get(
            f"https://www.virustotal.com/api/v3/{ENDPOINTS[kind]}/{indicator}",
            headers={"x-apikey": os.getenv("VT_API_KEY")},
            timeout=15,
        )
    except requests.RequestException as error:
        return {"status": f"error: {type(error).__name__}"}

    time.sleep(15)  # free tier: 4 requests a minute

    if response.status_code == 404:
        return {"status": "not found"}
    if not response.ok:
        return {"status": f"error: HTTP {response.status_code}"}

    data = response.json()["data"]["attributes"]
    return {"status": "ok",
            "stats": data.get("last_analysis_stats", {}),
            "reputation": data.get("reputation"),
            "last_analysis_date": data.get("last_analysis_date")}
