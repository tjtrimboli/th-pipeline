# Threat Hunting Pipeline

A modular, Python-based pipeline for performing repeatable threat hunting. Analysts can enrich IPs and domains, identify related infrastructure, compute similarity scores, and produce pivot-friendly outputs. The project supports optional third-party modules (e.g., Shodan) while keeping a strong default enrichment layer using public data sources.

---

## Features

- **Default enrichment**: free, public data sources (IP geolocation, RDAP, reverse DNS, crt.sh).
- **Optional enrichment modules**: plug-in integrations (e.g., Shodan, Censys, VirusTotal). Enable via `.env` or CLI.
- **Caching**: SQLite-backed per-source cache with TTL controls.
- **Similarity analysis**: detects related infrastructure using WHOIS, ASN, cert fingerprints, hostnames.
- **Pivoting**: HTML/graph outputs include details to help analysts expand infrastructure investigations.
- **Extensible**: drop new modules into `pipeline/modules/` following a simple interface.

---

## Installation

### 1. Clone and create a venv
```bash
git clone https://github.com/your-org/threat-hunting-pipeline.git
cd threat-hunting-pipeline
python3 -m venv .venv
source .venv/bin/activate
```

### 2. Install dependencies
```bash
pip install --upgrade pip setuptools wheel
pip install -e .
```

This installs the `hunt` CLI command into your virtualenv.

### 3. Verify installation
```bash
which hunt
hunt --help
```

If you prefer not to install editable, you can always run directly:
```bash
python -m pipeline.main --targets targets/targets.txt --outdir outputs
```

---

## Configuration

### Using a `.env` file for API keys

This project supports `.env` files and loads them from common locations (`.`, project root, alongside `config.py`).

1. Copy `.env.example` to `.env`.
2. Fill in API keys/secrets (e.g., `SHODAN_API_KEY`).
3. Install python-dotenv:
   ```bash
   pip install python-dotenv
   ```
4. Run the pipeline. Keys are loaded automatically by `pipeline.config`.

Example `.env`:
```
SHODAN_API_KEY=your_key_here
THREAT_HUNTER_ENABLE_MODULES=shodan
THREAT_HUNTER_ALLOW_ACTIVE=true
LOG_LEVEL=DEBUG
```

---

## Usage

### Prepare a targets file
One domain or IP per line, e.g. `targets/targets.txt`:
```
8.8.8.8
evil-domain.com
```

### Run the pipeline
```bash
hunt -t targets/targets.txt -o outputs
```

Optional arguments:
```bash
hunt --help
hunt -t targets.txt -o outputs --enable-modules shodan --cache-ttl-days 14 --allow-active
```

### Outputs
- `outputs/results.json` – full metadata per entity
- `outputs/results.csv` – similarity scores (pairs)
- `outputs/report.html` – interactive report/graph with pivot links

---

## Notes
- **Caching**: Uses SQLite by default (`threat_hunter.db`). Override with `THREAT_HUNTER_DB` env var.
- **Extensibility**: add new modules in `pipeline/modules/`. Each module can define `enrich_ip`/`enrich_domain`.
- **Performance**: respect third-party rate limits. For heavy jobs, enable stronger caching or queue processing.

---

## Troubleshooting
- If `hunt` is not found, ensure your venv is active and `.venv/bin` is on your PATH.
- If `pip install -e .` fails, upgrade setuptools and wheel:
  ```bash
  pip install --upgrade setuptools wheel
  pip install -e .
  ```
- To bypass install issues, run directly: `python -m pipeline.main --targets targets.txt`.

---

## Roadmap / Next Steps
- Add support for additional enrichments: SecurityTrails, VirusTotal, GreyNoise.
- Swap SQLite for Postgres for larger-scale analysis.
- Integrate a job queue (Celery/RQ) for async/bulk enrichment.
- Expand similarity metrics with ML-based clustering.
