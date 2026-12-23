import os

import requests
from dotenv import load_dotenv

load_dotenv()

response = requests.post(
    "https://threatfox-api.abuse.ch/api/v1/",
    headers={"Auth-Key": os.getenv("THREATFOX_AUTH_KEY")},
    json={"query": "get_iocs", "days": 1},
    timeout=30,
)
response.raise_for_status()

samples = {}
for item in response.json()["data"]:
    kind = item["ioc_type"]
    if kind in ("ip:port", "domain", "sha256_hash") and kind not in samples:
        value = item["ioc"]
        samples[kind] = value.rsplit(":", 1)[0] if kind == "ip:port" else value

with open("data/malicious.txt", "w") as file:
    file.write("\n".join(samples.values()) + "\n")
print(f"Saved {len(samples)} samples")
