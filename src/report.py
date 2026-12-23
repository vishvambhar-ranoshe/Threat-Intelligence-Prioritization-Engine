import csv
import json

from score import score

with open("data/results.json") as file:
    results = json.load(file)

rows = []
for result in results:
    if "skipped" in result:
        continue
    verdict = score(result)
    rows.append({
        "indicator": result["indicator"],
        "type": result["type"],
        "priority": verdict["priority"],
        "score": verdict["score"],
        "confidence": verdict["confidence"],
        "reasons": "; ".join(verdict["reasons"]),
    })

# Unknown scores sit in the middle so they are not ignored
rows.sort(key=lambda r: 50 if r["score"] is None else r["score"], reverse=True)

with open("data/report.csv", "w", newline="") as file:
    fields = ["indicator", "type", "priority", "score", "confidence", "reasons"]
    writer = csv.DictWriter(file, fieldnames=fields)
    writer.writeheader()
    writer.writerows(rows)

print(f"Saved {len(rows)} indicators to data/report.csv")
