import sys

from enrich import enrich
from score import score


def check(value):
    value = value.replace("[.]", ".")  # accept "defanged" input
    print(f"Checking {value} ... please wait about 15 seconds", flush=True)
    result = enrich(value)

    print(f"\n{result['indicator']} ({result['type']})")
    if "skipped" in result:
        print(f"  Skipped: {result['skipped']}")
        return

    verdict = score(result)
    print(f"  {verdict['priority']} | score {verdict['score']} | confidence {verdict['confidence']}")
    for reason in verdict["reasons"]:
        print(f"  - {reason}")


if __name__ == "__main__":
    values = sys.argv[1:] or input("Enter IPs, domains or hashes: ").split()
    for value in values:
        check(value)
