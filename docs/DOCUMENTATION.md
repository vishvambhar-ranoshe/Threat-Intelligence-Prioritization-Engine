# Threat Intelligence Prioritization Engine: Detailed Documentation

Vishvambhar Ranoshe · December 2026

## 1. Purpose and scope

**Goal:** take suspicious IPs, domains and file hashes, rank which to investigate first, and explain why.

**In scope:** type detection, lookups in four intelligence sources, scoring, confidence, explanations, caching, CSV report, command line and web dashboard.

**Out of scope:** blocking or real-time monitoring, URL or email parsing, scanning files, and proving that an indicator is safe.

**Intended use:** alert triage. An analyst pastes indicators from alerts and starts with the highest ranked ones.

## 2. Key concepts

| Term | Meaning |
|---|---|
| IOC | Indicator of Compromise: a clue such as an IP, domain or file hash. |
| Enrichment | Adding outside intelligence to an indicator. |
| Threat score | 0 to 100: how bad the evidence looks. |
| Confidence | Low, Medium or High: how far to trust the verdict. |
| Allowlisted | Marked by a source as a known legitimate service. |
| Pulse | A community threat report on AlienVault OTX. |

## 3. How the data flows

```
indicators (file, command line or dashboard)
   |
   v
detector.py  -> ip / domain / md5 / sha1 / sha256 / invalid
   |
   v
enrich.py    -> cache.py -> sources/ (VirusTotal, AbuseIPDB, OTX, ThreatFox)
   |
   v
score.py     -> score, priority, confidence, reasons
   |
   +--> check.py   -> terminal output
   +--> report.py  -> data/report.csv
   +--> app.py     -> web dashboard
```

## 4. Module walkthrough

**detector.py** uses Python's ipaddress module for IPs, length and hexadecimal characters for hashes, and a pattern for domains.

**sources/** holds one file per service, each with a `lookup` function that returns a status and its findings. VirusTotal covers all types and pauses 15 seconds per lookup for the free limit. AbuseIPDB covers IPs only. ThreatFox is skipped for SHA-1.

**enrich.py** skips invalid input and non-public IPs, then collects every source's answer.

**cache.py** reuses successful and "not found" answers for 24 hours. Errors are retried.

**score.py** turns the answers into a verdict (section 5).

**check.py, report.py and app.py** show the results in the terminal, as a CSV file and in the browser.

## 5. Scoring method

| Evidence | Maximum points | Rule |
|---|---|---|
| VirusTotal | 40 | Full points at 10 detections; suspicious counts half |
| AbuseIPDB | 25 | Abuse confidence, reduced by age |
| ThreatFox | 25 | Match confidence, reduced by age |
| OTX | 10 | Full points at 5 pulses |

- The score is points earned divided by points possible, times 100.
- A ThreatFox non-match and allowlisted OTX results are not counted.
- Evidence up to 30 days old counts fully, up to 90 days 70%, older 40%.
- 15 or more VirusTotal detections, or ThreatFox confidence of 75 or more, raises the score to at least 70.
- Allowlisted indicators are capped at 10, unless there are 5 or more detections or a strong ThreatFox match.
- **Priority:** High is 70 or more, Medium 40 to 69, Low below 40. Unknown means no usable evidence.
- **Confidence:** based on how many pieces of evidence count, and lowered when they disagree.

## 6. Worked examples

| Indicator | Result | Why |
|---|---|---|
| EICAR test file hash | High, 100, Medium confidence | 66 VirusTotal engines flagged it. ThreatFox had no match and OTX was allowlisted, so neither counted. |
| 8.8.8.8 | Low, 0, High confidence | No detections, abuse confidence 0% and allowlisted. |

**Lesson:** 8.8.8.8 had 274 abuse reports yet an abuse confidence of 0, so report counts alone can mislead.

## 7. Testing

`tests/test_score.py` has 5 tests: many detections give High, allowlisted stays Low, no data gives Unknown, a ThreatFox non-match is not counted, and old evidence counts less. They use made-up data and no API calls.

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

The evidence age test first failed because the age rule was missing from the code. It was then added.

Manual checks covered 8.8.8.8, 1.1.1.1, example.com and the EICAR hash. A small live test used 3 recent ThreatFox samples (IP, domain, SHA-256) and all ranked High. The IP and domain had no VirusTotal or OTX evidence and relied on ThreatFox. ThreatFox search returned no result for the hash, which ranked High from other evidence. This sample is too small and biased to measure accuracy.

## 8. Lessons learned

- Missing evidence is not proof of safety.
- Pulse counts are noisy: example.com and the EICAR hash each had 50 OTX pulses.
- Strong evidence from one source should not be diluted by silent ones.

## 9. Limitations and future work

- Weights and thresholds are our own assumptions and need tuning on a larger labeled set.
- VirusTotal evidence is not reduced by age.
- Free API limits make bulk lookups slow.
- Full URLs are not supported.
- Future: URL support, MISP integration and more scoring tests.

## 10. Safety notes

The tool sends indicators to third-party services and never visits them, so do not submit sensitive internal data. API keys stay in `.env`, which Git ignores. The dashboard should be run on localhost only.
