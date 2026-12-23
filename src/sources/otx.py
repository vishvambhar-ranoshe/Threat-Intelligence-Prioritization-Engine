import os

import requests
from dotenv import load_dotenv

load_dotenv()


def lookup(indicator, kind):
    if kind == "ip":
        section = "IPv6" if ":" in indicator else "IPv4"
    elif kind == "domain":
        section = "domain"
    else:
        section = "file"

    try:
        response = requests.get(
            f"https://otx.alienvault.com/api/v1/indicators/{section}/{indicator}/general",
            headers={"X-OTX-API-KEY": os.getenv("OTX_API_KEY")},
            timeout=30,
        )
    except requests.RequestException as error:
        return {"status": f"error: {type(error).__name__}"}

    if not response.ok:
        return {"status": f"error: HTTP {response.status_code}"}

    data = response.json()
    pulse_info = data.get("pulse_info", {})
    pulses = pulse_info.get("pulses", [])
    return {
        "status": "ok",
        "pulse_count": pulse_info.get("count", 0),
        "latest_pulse": max((p.get("modified", "") for p in pulses), default=None),
        "pulse_names": [p.get("name") for p in pulses[:3]],
        "allowlisted": any(v.get("source") == "whitelist" for v in data.get("validation", [])),
    }
