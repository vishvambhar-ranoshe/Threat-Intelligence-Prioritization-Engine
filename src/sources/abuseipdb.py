import os

import requests
from dotenv import load_dotenv

load_dotenv()


def lookup(indicator, kind):
    if kind != "ip":
        return {"status": "not supported"}

    try:
        response = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": os.getenv("ABUSEIPDB_API_KEY"), "Accept": "application/json"},
            params={"ipAddress": indicator, "maxAgeInDays": 90},
            timeout=15,
        )
    except requests.RequestException as error:
        return {"status": f"error: {type(error).__name__}"}

    if not response.ok:
        return {"status": f"error: HTTP {response.status_code}"}

    data = response.json()["data"]
    return {
        "status": "ok",
        "abuse_score": data.get("abuseConfidenceScore"),
        "total_reports": data.get("totalReports"),
        "last_reported": data.get("lastReportedAt"),
        "allowlisted": data.get("isWhitelisted"),
    }
