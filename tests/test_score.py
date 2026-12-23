import unittest
from datetime import date

from score import score


def vt(malicious):
    return {"status": "ok", "stats": {"malicious": malicious}}


def abuse(value, seen, allowlisted=False):
    return {"status": "ok", "abuse_score": value,
            "last_reported": seen, "allowlisted": allowlisted}


def run(**sources):
    return score({"sources": sources})


class ScoreTests(unittest.TestCase):
    def test_many_detections_is_high(self):
        self.assertEqual(run(virustotal=vt(66))["priority"], "High")

    def test_allowlisted_is_low(self):
        result = run(virustotal=vt(0), abuseipdb=abuse(50, None, True))
        self.assertLessEqual(result["score"], 10)

    def test_no_data_is_unknown(self):
        result = run(virustotal={"status": "error: HTTP 429"})
        self.assertEqual(result["priority"], "Unknown")

    def test_threatfox_no_match_is_not_counted(self):
        result = run(virustotal=vt(5), threatfox={"status": "ok", "match": False})
        self.assertEqual(result["score"], 50)

    def test_old_evidence_counts_less(self):
        old = run(abuseipdb=abuse(100, "2020-01-01"))
        new = run(abuseipdb=abuse(100, date.today().isoformat()))
        self.assertLess(old["score"], new["score"])


if __name__ == "__main__":
    unittest.main()
