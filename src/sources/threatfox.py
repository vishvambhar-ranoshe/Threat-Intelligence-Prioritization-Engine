import os

import requests
from dotenv import load_dotenv

load_dotenv()


def lookup(indicator, kind):
    if kind == "sha1":
        return {"status": "not supported"}

    if kind in ("md5", "sha256"):
        query = {"query": "search_hash", "hash": indicator}
    else:
        query = {"query": "search_ioc", "search_term": indicator, "exact_match": False}

    try:
        response = requests.post(
            "https://threatfox-api.abuse.ch/api/v1/",
            headers={"Auth-Key": os.getenv("THREATFOX_AUTH_KEY")},
            json=query,
            timeout=15,
        )
        response.raise_for_status()
        body = response.json()
    except (requests.RequestException, ValueError) as error:
        return {"status": f"error: {type(error).__name__}"}

    if body.get("query_status") == "no_result":
        return {"status": "ok", "match": False}
    if body.get("query_status") != "ok":
        return {"status": f"error: {body.get('query_status')}"}

    matches = body["data"]
    if kind in ("ip", "domain"):
        # ThreatFox stores many IPs as ip:port
        matches = [m for m in matches
                   if m["ioc"] == indicator or (kind == "ip" and m["ioc"].startswith(indicator + ":"))]
    if not matches:
        return {"status": "ok", "match": False}

    best = max(matches, key=lambda m: m.get("confidence_level", 0))
    return {
        "status": "ok",
        "match": True,
        "malware": best.get("malware_printable"),
        "threat_type": best.get("threat_type"),
        "confidence": best.get("confidence_level"),
        "first_seen": best.get("first_seen"),
        "last_seen": best.get("last_seen"),
    }
