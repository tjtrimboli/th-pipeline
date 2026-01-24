# Threat Hunting Pipeline

A modular, Python-based pipeline for performing repeatable threat hunting. Analysts can enrich IPs and domains, identify related infrastructure, compute similarity scores, and produce pivot-friendly outputs. The project supports optional third-party modules (e.g., Shodan) while keeping a strong default enrichment layer using public data sources.

---

## Features

- **Multi-IOC Support**: Handles IP addresses, domains, URLs, file hashes (MD5/SHA1/SHA256), and email addresses
- **Default enrichment**: free, public data sources (IP geolocation, RDAP, reverse DNS, crt.sh)
- **Optional enrichment modules**: plug-in integrations (Shodan, VirusTotal, URLScan). Enable via `.env` or CLI
- **Caching**: SQLite-backed per-source cache with TTL controls and relationship caching
- **Evidence-based scoring**: Track specific evidence for each IOC relationship with provenance
- **Confidence levels**: Clear confidence tiers (Critical/High/Medium/Low/Very Low) based on evidence quality
- **Intelligent pivoting**: Multiple pivot strategies (certificates, DNS resolution, registrants) with configurable depth
- **Pivot chain tracking**: Visualize how each IOC was discovered through pivot operations
- **Enhanced reporting**: HTML/graph outputs with confidence grouping, evidence details, and pivot chains
- **Extensible**: Drop new modules into `pipeline/modules/` following a simple interface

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

### Module Auto-Detection

By default, the pipeline automatically detects and enables all modules that have API keys configured. You don't need to explicitly enable each module.

**Auto-Detection Behavior:**
- If you have `SHODAN_API_KEY` set, Shodan module is automatically enabled
- If you have `VIRUSTOTAL_API_KEY` set, VirusTotal module is automatically enabled
- If you have `URLSCAN_API_KEY` set, URLScan module is automatically enabled

**Override Options:**
- `--enable-modules shodan,virustotal` - Only enable specific modules
- `--no-modules` - Disable all modules (use core enrichment only)
- `THREAT_HUNTER_ENABLE_MODULES=shodan` in `.env` - Set default modules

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

## Supported IOC Types

The pipeline automatically detects and processes the following IOC types:

| IOC Type | Example | Enrichment Sources |
|----------|---------|--------------------|
| **IP Address** | `8.8.8.8` | IP-API geolocation, RDAP/WHOIS, reverse DNS, TLS certs (if --allow-active), Shodan |
| **Domain** | `example.com` | DNS A records, WHOIS, crt.sh certificates, Shodan DNS |
| **URL** | `https://example.com/path` | Domain extraction + enrichment, VirusTotal, URLScan |
| **MD5 Hash** | `5d41402abc4b2a76b9719d911017c592` | VirusTotal file reports |
| **SHA1 Hash** | `aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d` | VirusTotal file reports |
| **SHA256 Hash** | `2c26b46b68ffc68ff99b453c1d30413413422d706...` | VirusTotal file reports |
| **Email** | `user@example.com` | Domain extraction + enrichment |

## Usage

### Prepare a targets file
One IOC per line (mixed types supported), e.g. `targets/targets.txt`:
```
8.8.8.8
evil-domain.com
https://malicious-site.com/payload
5d41402abc4b2a76b9719d911017c592
attacker@evil.com
```

### Run the pipeline
```bash
hunt -t targets/targets.txt -o outputs
```

Optional arguments:
```bash
hunt --help

# Modules with API keys are auto-detected and enabled
hunt -t targets.txt -o outputs --allow-active

# Explicitly enable specific modules only
hunt -t targets.txt -o outputs --enable-modules shodan,virustotal

# Disable all modules (core enrichment only)
hunt -t targets.txt -o outputs --no-modules

# Other options
hunt -t targets.txt -o outputs --cache-ttl-days 14 --allow-active
```

### Outputs
- `outputs/results.json` – Full metadata per entity with IOC types and pivot chains
- `outputs/results.csv` – Similarity scores (pairs) with confidence levels
- `outputs/results_detailed.csv` – Detailed evidence breakdown for each relationship
- `outputs/report.html` – Interactive report/graph with confidence grouping and pivot visualization

## Confidence Levels

The pipeline assigns confidence levels based on evidence quality and quantity:

- **Critical (90-100)**: Multiple strong indicators (e.g., shared certificates + same IP + timing correlation)
- **High (70-89)**: Strong single indicator (e.g., cert match) or multiple medium indicators
- **Medium (40-69)**: Moderate evidence (e.g., same ASN + similar registrant)
- **Low (20-39)**: Weak evidence (e.g., geographic proximity, similar naming patterns)
- **Very Low (0-19)**: Minimal or circumstantial evidence

## Pivot Strategies

The pipeline supports multiple intelligent pivot strategies:

- **Certificate Pivots**: Find domains/IPs sharing TLS certificates (high priority)
- **Resolution Pivots**: Follow DNS A records and PTR records between domains and IPs (high priority)
- **Registrant Pivots**: Identify domains with similar WHOIS registrant information (medium priority)
- **ASN Pivots**: Discover IPs in the same Autonomous System (low priority)
- **Infrastructure Pivots**: Identify related infrastructure through network analysis (low priority)

Configure pivot behavior:
```bash
hunt -t targets.txt -o outputs --pivot-depth 2 --pivot-strategies cert,resolution
```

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

## Recently Added
- ✅ Multi-IOC type support (hashes, URLs, emails)
- ✅ Evidence-based confidence scoring system
- ✅ Intelligent pivot engine with multiple strategies
- ✅ VirusTotal and URLScan module integration
- ✅ Pivot chain tracking and visualization
- ✅ Enhanced reporting with confidence grouping

## Roadmap / Next Steps
- Add Censys and SecurityTrails module integration
- Implement GreyNoise for IP reputation
- Swap SQLite for Postgres for larger-scale analysis
- Integrate a job queue (Celery/RQ) for async/bulk enrichment
- Expand similarity metrics with ML-based clustering
- Add support for YARA rule matching for file hashes
