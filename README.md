# Threat Intelligence Prioritization Engine

Enriches suspicious IPs, domains and file hashes with threat intelligence, scores them by priority and confidence, and explains why each needs investigation.

## Sources
VirusTotal, AbuseIPDB (IPs only), AlienVault OTX and ThreatFox

## Setup
~~~bash
git clone https://github.com/vishvambhar-ranoshe/Threat-Intelligence-Prioritization-Engine.git
cd Threat-Intelligence-Prioritization-Engine
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
~~~

Create a `.env` file with your own API keys:

~~~
VT_API_KEY=
ABUSEIPDB_API_KEY=
OTX_API_KEY=
THREATFOX_AUTH_KEY=
~~~

## Usage
~~~bash
python src/check.py 8.8.8.8 example.com   # quick lookup
python src/enrich.py                      # enrich data/indicators.txt
python src/report.py                      # ranked CSV in data/report.csv
~~~

## Scoring
| Evidence | Maximum points |
|---|---|
| VirusTotal detections | 40 |
| AbuseIPDB confidence | 25 |
| ThreatFox match | 25 |
| OTX pulses | 10 |

- The score is scaled to 100 using only the evidence that counts.
- ThreatFox "no match" and allowlisted OTX results are not counted.
- Older AbuseIPDB and ThreatFox evidence counts less.
- Strong evidence raises the score to at least 70.
- Allowlisted services are capped at 10 unless detections are significant.
- High is 70 or more, Medium is 40 to 69, Low is below 40.

## Limitations
- Weights and thresholds are my own assumptions and need more testing.
- A low score does not prove an indicator is safe.
- Free API limits make bulk lookups slow.
- Indicators are sent to third-party services, so don't submit sensitive data.

## Documentation
See [detailed documentation](docs/DOCUMENTATION.md).

## Tests
~~~bash
PYTHONPATH=src python -m unittest discover -s tests
~~~

## Web dashboard
~~~bash
streamlit run src/app.py --server.address localhost
~~~
