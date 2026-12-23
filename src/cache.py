import json
import os
import time

CACHE_FILE = "data/cache.json"
MAX_AGE = 24 * 60 * 60  # seconds


def load():
    try:
        with open(CACHE_FILE) as file:
            return json.load(file)
    except (FileNotFoundError, ValueError):
        return {}


def cached_lookup(name, source, indicator, kind):
    cache = load()
    key = f"{name}:{indicator}"
    entry = cache.get(key)

    if entry and time.time() - entry["saved"] < MAX_AGE:
        return entry["data"]

    data = source.lookup(indicator, kind)

    if data["status"] in ("ok", "not found"):
        cache[key] = {"saved": time.time(), "data": data}
        with open(CACHE_FILE + ".tmp", "w") as file:
            json.dump(cache, file)
        os.replace(CACHE_FILE + ".tmp", CACHE_FILE)

    return data
