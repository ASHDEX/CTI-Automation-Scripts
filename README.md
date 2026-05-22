# CTI-Automation-Scripts

A collection of Python scripts for automating Cyber Threat Intelligence (CTI) workflows — covering IOC enrichment, threat summarization, domain snapshots, and cyber advisory generation.

## Scripts

| Script | Description |
|--------|-------------|
| `OTXVT.py` | Queries AlienVault OTX and VirusTotal APIs to enrich IOCs with reputation data |
| `Snapshot_domains.py` | Takes domain snapshots for archival and forensic analysis |
| `cti_summarizer.py` | Summarizes threat intelligence reports and feeds into structured output |
| `cyber_advisory_generator.py` | Generates structured cyber advisory documents from threat data |
| `Summary.py` | Produces consolidated threat summaries from multiple CTI sources |
| `Deduplicated_scrpt.py` | Deduplicates IOC lists and normalizes indicator formats |

## Requirements

```
pip install requests python-dotenv
```

API keys required for relevant scripts:
- VirusTotal API key
- AlienVault OTX API key

## Usage

Configure your API keys in a `.env` file or as environment variables, then run the relevant script:

```bash
python OTXVT.py
python cti_summarizer.py
```

## Author

**ASHDEX** — Security Researcher & Architect  
[ashdex.com](https://ashdex.com)
