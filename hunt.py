"""Thin wrapper so users can run `python hunt.py` if they didn't install the console script."""

from pipeline.main import main_cli

if __name__ == "__main__":
    raise SystemExit(main_cli())
