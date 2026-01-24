"""Module discovery helper for pipeline modules.

Modules should be located under the `pipeline.modules` package and expose:
- name (str)
- enabled(config, args) -> bool
- enrich_ip(ip, meta, config) -> dict  (optional)
- enrich_domain(domain, meta, config) -> dict (optional)
- enrich_hash(file_hash, meta, config) -> dict (optional)
- enrich_url(url, meta, config) -> dict (optional)
- enrich_email(email, meta, config) -> dict (optional)

Each enrich_* function receives:
- The IOC string to enrich
- Current metadata dict (can be augmented)
- The config object

And should return a dict of additional fields to merge into the metadata.
"""

import importlib
import pkgutil


def discover_modules(package_name: str):
    mods = {}
    try:
        pkg = importlib.import_module(package_name)
    except Exception:
        return mods
    for finder, name, ispkg in pkgutil.iter_modules(pkg.__path__):
        fullname = f"{package_name}.{name}"
        try:
            mod = importlib.import_module(fullname)
            if hasattr(mod, "name"):
                mods[name] = mod
        except Exception:
            # skip broken modules
            continue
    return mods
