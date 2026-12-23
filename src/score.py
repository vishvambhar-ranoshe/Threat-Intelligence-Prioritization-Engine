import json
from datetime import date


def freshness(seen):
    if not seen:
        return 1.0
    days = (date.today() - date.fromisoformat(seen[:10])).days
    return 1.0 if days <= 30 else 0.7 if days <= 90 else 0.4


def score(result):
    points, possible, flags, reasons = 0, 0, [], []
    sources = {n: d for n, d in result["sources"].items() if d["status"] == "ok"}
    malicious, tf_confidence = 0, 0

    def add(earned, maximum, reason):
        nonlocal points, possible
        points += earned
        possible += maximum
        flags.append(earned > 0)
        reasons.append(reason)

    if "virustotal" in sources:
        stats = sources["virustotal"]["stats"]
        malicious = stats.get("malicious", 0)
        hits = malicious + 0.5 * stats.get("suspicious", 0)
        add(min(hits / 10, 1) * 40, 40, f"VirusTotal: {malicious} engines say malicious")

    if "abuseipdb" in sources:
        abuse = sources["abuseipdb"]["abuse_score"]
        add(abuse * 0.25 * freshness(sources["abuseipdb"]["last_reported"]), 25, f"AbuseIPDB: abuse confidence {abuse}%")

    if "threatfox" in sources:
        data = sources["threatfox"]
        if data["match"]:
            tf_confidence = data.get("confidence") or 0
            add(tf_confidence * 0.25 * freshness(data["last_seen"] or data["first_seen"]), 25, f"ThreatFox: linked to {data['malware']}")
        else:
            reasons.append("ThreatFox: no match (not counted)")

    if "otx" in sources:
        data = sources["otx"]
        count = data["pulse_count"]
        if data["allowlisted"]:
            reasons.append(f"OTX: {count} pulses (allowlisted, not counted)")
        else:
            add(min(count / 5, 1) * 10, 10, f"OTX: {count} pulses")

    if not possible:
        return {"score": None, "priority": "Unknown", "confidence": "Low",
                "reasons": ["No source returned data"]}

    total = round(points / possible * 100)

    # Strong evidence from one source must not be diluted by the others
    strong = malicious >= 15 or tf_confidence >= 75
    if strong and total < 70:
        total = 70
        reasons.append("Strong evidence: score raised to at least 70")

    # Known safe services, unless detections say otherwise
    allowlisted = any(d.get("allowlisted") for d in sources.values())
    if allowlisted and malicious < 5 and tf_confidence < 75:
        total = min(total, 10)
        reasons.append("Allowlisted service: score capped at 10")

    capped = allowlisted and malicious < 5 and tf_confidence < 75
    level = 2 if capped or len(flags) >= 3 else 1 if len(flags) == 2 or strong else 0
    if any(flags) and not all(flags):
        level = max(level - 1, 0)
        reasons.append("Sources disagree: confidence lowered")

    priority = "High" if total >= 70 else "Medium" if total >= 40 else "Low"
    return {"score": total, "priority": priority,
            "confidence": ["Low", "Medium", "High"][level], "reasons": reasons}


if __name__ == "__main__":
    with open("data/results.json") as file:
        results = json.load(file)

    scored = [(r["indicator"], score(r)) for r in results if "skipped" not in r]
    scored.sort(key=lambda item: 50 if item[1]["score"] is None else item[1]["score"], reverse=True)

    for indicator, s in scored:
        print(f"\n{indicator}")
        print(f"  {s['priority']} | score {s['score']} | confidence {s['confidence']}")
        for reason in s["reasons"]:
            print(f"  - {reason}")
