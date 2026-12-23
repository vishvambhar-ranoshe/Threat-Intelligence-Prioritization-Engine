import ipaddress
import re

HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}
DOMAIN_PATTERN = re.compile(r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def detect_type(value):
    value = value.strip().lower()

    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        pass

    if len(value) in HASH_TYPES and re.fullmatch(r"[a-f0-9]+", value):
        return HASH_TYPES[len(value)]

    if DOMAIN_PATTERN.match(value):
        return "domain"

    return "invalid"


if __name__ == "__main__":
    with open("data/indicators.txt") as file:
        for line in file:
            indicator = line.strip()
            if indicator:
                print(f"{indicator} -> {detect_type(indicator)}")
