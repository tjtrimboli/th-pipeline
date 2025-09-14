Core features:
```bash
# If installed editable or package name is resolvable
python -m pipeline.db


# Or without installing: run the module directly from the project root
python -m pipeline.db
```


4. Prepare a `targets.txt` (one domain or IP per line) in the `targets/` directory or project root.


5. Run the hunter:


```bash
python -m pipeline.main --targets targets/targets.txt --outdir outputs
```


Outputs will be placed in `outputs/` (results.json, results.csv, report.html).


## Notes
- The cache uses SQLite for portability. For scale, swap `DB_PATH` in `pipeline/config.py` to a Postgres URI and update `create_engine(...)` in `pipeline/db.py`.
- The cache is per-source (e.g., `ipapi`, `rdap`, `crtsh`) and TTL-controlled. Use `--cache-ttl-days` in the CLI to override.
- The code uses public endpoints (crt.sh, ip-api). Respect rate limits; enable stronger caching or add a job queue (RQ/Celery) for large lists.
- If you prefer not to install editable, you can always run the package directly from the project root (Python will find the local package on `sys.path`).


## Troubleshooting
- If `pip install -e .` fails with a `pyproject.toml` validation error, make sure your `pyproject.toml` does **not** include a `packages` field under `[project]`. Instead use:


```toml
[tool.setuptools.packages.find]
where = ["."]
include = ["pipeline", "pipeline.*"]
```


- If you still see install errors, upgrade setuptools and wheel, then retry:


```bash
pip install --upgrade setuptools wheel
pip install -e .
```


- As an immediate alternative, run modules directly, for example:


```bash
python -m pipeline.db
python -m pipeline.main --targets targets/targets.txt
```


## Next steps
- For production, add Postgres/Redis, a job queue (RQ/Celery), and integration with paid enrichment sources (Censys, VirusTotal, SecurityTrails).
- If you'd like, I can generate a ready-to-copy `pyproject.toml` that includes a console entry point and dev-dependencies.
