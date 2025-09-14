# pipeline/main.py (excerpted/replace relevant functions)
import argparse
import importlib
from .config import MODULES_PACKAGE, CACHE_TTL_DAYS, ALLOW_ACTIVE_PROBES
from .core_enrichment import enrich_ip as core_enrich_ip, enrich_domain as core_enrich_domain
from .db import init_db, save_cache, get_cached
from .modules import discover_modules
import pkgutil

def process_targets(targets, args):
    # discover and load modules
    modules = discover_modules(MODULES_PACKAGE)
    enabled_modules = {}
    for name, mod in modules.items():
        try:
            if getattr(mod, 'enabled')(config, args):
                enabled_modules[name] = mod
        except Exception:
            # ignore modules that fail enable check
            continue

    metas = {}
    # core enrichment
    for i, t in enumerate(targets):
        key = f"{i}:{t}"
        if core_enrich_ip.__name__ and is_ip(t):
            meta = core_enrich_ip(t, cache_ttl_days=args.cache_ttl_days or CACHE_TTL_DAYS,
                                  allow_active=(args.allow_active or ALLOW_ACTIVE_PROBES))
        else:
            meta = core_enrich_domain(t, cache_ttl_days=args.cache_ttl_days or CACHE_TTL_DAYS)
        meta['_id'] = key
        metas[key] = meta

    # run optional modules per-entity
    for modname, mod in enabled_modules.items():
        for k, m in list(metas.items()):
            if m.get('type') == 'ip' and hasattr(mod, 'enrich_ip'):
                # check cache for this module
                cached = get_cached(m['query'], modname, ttl_days=args.cache_ttl_days)
                if cached is not None:
                    # merge cached
                    m.update(cached)
                    continue
                # do enrichment
                out = mod.enrich_ip(m['query'], m, config)
                if out:
                    # merge results into meta
                    m.update(out)
                    # save module-level cache
                    save_cache(m['query'], modname, out)
            elif m.get('type') == 'domain' and hasattr(mod, 'enrich_domain'):
                cached = get_cached(m['query'], modname, ttl_days=args.cache_ttl_days)
                if cached is not None:
                    m.update(cached)
                    continue
                out = mod.enrich_domain(m['query'], m, config)
                if out:
                    m.update(out)
                    save_cache(m['query'], modname, out)
    return metas
