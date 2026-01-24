# Full, self-contained main entrypoint with CLI
from __future__ import annotations

import argparse
import logging
import os
from typing import Dict, List

from . import config
from .config import CACHE_TTL_DAYS, ALLOW_ACTIVE_PROBES, MODULES_PACKAGE
from .core_enrichment import (
    enrich_ip as core_enrich_ip,
    enrich_domain as core_enrich_domain,
    enrich_hash,
    enrich_url,
    enrich_email,
)
from .ioc_types import (
    detect_ioc_type,
    normalize_ioc,
    IOC_TYPE_IP,
    IOC_TYPE_DOMAIN,
    IOC_TYPE_URL,
    IOC_TYPE_HASH_MD5,
    IOC_TYPE_HASH_SHA1,
    IOC_TYPE_HASH_SHA256,
    IOC_TYPE_EMAIL,
    IOC_TYPE_UNKNOWN,
)
from .db import init_db, save_cache, get_cached
from .similarity import build_domain_tfidf, compute_pair_score
from .presentation import generate_report
from .modules import discover_modules
from .pivot_engine import PivotEngine, PivotStrategy, parse_strategy_list

# configure simple logging
LOG = logging.getLogger("threat_hunter")
handler = logging.StreamHandler()
formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
handler.setFormatter(formatter)
LOG.addHandler(handler)
LOG.setLevel(getattr(logging, config.LOG_LEVEL, logging.INFO))


def process_targets(targets: List[str], args) -> Dict[str, dict]:
    LOG.info("Discovering optional modules from %s", MODULES_PACKAGE)
    modules = discover_modules(MODULES_PACKAGE)
    LOG.debug("Discovered modules: %s", list(modules.keys()))

    # Check if user wants to disable all modules
    no_modules = getattr(args, "no_modules", False)
    if no_modules:
        LOG.info("--no-modules flag set, skipping all enrichment modules")
        enabled_modules = {}
    else:
        # Auto-detect mode: check which modules have credentials configured
        # Unless user explicitly specifies modules to use
        cli_requested = set()
        if getattr(args, "enable_modules", None):
            cli_requested = set(
                [x.strip().lower() for x in args.enable_modules.split(",") if x.strip()]
            )
        
        env_requested = set(
            [
                x.strip().lower()
                for x in (config.DEFAULT_ENABLED_MODULES or "").split(",")
                if x.strip()
            ]
        )
        
        # If user explicitly requested specific modules, use those
        # Otherwise, auto-detect all modules with credentials
        explicit_request = cli_requested or env_requested
        
        enabled_modules = {}
        for name, mod in modules.items():
            try:
                # If user made explicit request, only check those modules
                if explicit_request and name not in explicit_request:
                    LOG.debug("Module %s not in explicit request; skipping", name)
                    continue
                
                # Check if module can be enabled (has credentials, etc.)
                ok = True
                if hasattr(mod, "enabled"):
                    try:
                        ok = bool(mod.enabled(config, args))
                    except Exception as e:
                        LOG.warning("Module %s enabled() check failed: %s", name, e)
                        ok = False
                
                if ok:
                    enabled_modules[name] = mod
                    if explicit_request:
                        LOG.info("Module enabled (explicit): %s", name)
                    else:
                        LOG.info("Module enabled (auto-detected): %s", name)
                elif not explicit_request:
                    LOG.debug("Module %s not auto-enabled (missing credentials?)", name)
            except Exception as e:
                LOG.exception("Error when evaluating module %s: %s", name, e)
                continue

    metas = {}
    LOG.info("Starting core enrichment for %d targets", len(targets))
    for i, t in enumerate(targets):
        t = t.strip()
        if not t:
            continue
        
        # Detect IOC type
        ioc_type = detect_ioc_type(t)
        normalized_ioc = normalize_ioc(t, ioc_type)
        key = f"{i}:{normalized_ioc}"
        
        LOG.debug("Processing IOC %s (type: %s)", normalized_ioc, ioc_type)
        
        try:
            # Route to appropriate enrichment function based on type
            if ioc_type == IOC_TYPE_IP:
                meta = core_enrich_ip(
                    normalized_ioc,
                    cache_ttl_days=args.cache_ttl_days or CACHE_TTL_DAYS,
                    allow_active=(args.allow_active or ALLOW_ACTIVE_PROBES),
                )
            elif ioc_type == IOC_TYPE_DOMAIN:
                meta = core_enrich_domain(
                    normalized_ioc,
                    cache_ttl_days=args.cache_ttl_days or CACHE_TTL_DAYS
                )
            elif ioc_type in (IOC_TYPE_HASH_MD5, IOC_TYPE_HASH_SHA1, IOC_TYPE_HASH_SHA256):
                meta = enrich_hash(
                    normalized_ioc,
                    cache_ttl_days=args.cache_ttl_days or CACHE_TTL_DAYS
                )
            elif ioc_type == IOC_TYPE_URL:
                meta = enrich_url(
                    normalized_ioc,
                    cache_ttl_days=args.cache_ttl_days or CACHE_TTL_DAYS
                )
            elif ioc_type == IOC_TYPE_EMAIL:
                meta = enrich_email(
                    normalized_ioc,
                    cache_ttl_days=args.cache_ttl_days or CACHE_TTL_DAYS
                )
            else:
                LOG.warning("Unknown IOC type for %s", t)
                meta = {"type": IOC_TYPE_UNKNOWN, "query": normalized_ioc, "errors": ["Unknown IOC type"]}
        except Exception as e:
            LOG.exception("Core enrichment failed for %s: %s", t, e)
            meta = {"type": ioc_type, "query": normalized_ioc, "errors": [str(e)]}
        
        meta["_id"] = key
        meta["original_input"] = t
        metas[key] = meta

    # Initialize pivot engine with configuration
    pivot_depth = getattr(args, "pivot_depth", None) or config.PIVOT_MAX_DEPTH
    pivot_max_per_strategy = getattr(args, "pivot_max_per_strategy", None) or config.PIVOT_MAX_PER_STRATEGY
    
    # Parse pivot strategies
    pivot_strategy_str = getattr(args, "pivot_strategies", None) or config.PIVOT_STRATEGIES
    enabled_strategies = parse_strategy_list(pivot_strategy_str)
    
    # For backward compatibility with --max-auto-pivots
    max_auto_pivots = int(getattr(args, "max_auto_pivots", 0) or 0)
    if max_auto_pivots > 0:
        pivot_max_per_strategy = max_auto_pivots
        LOG.info("Using legacy --max-auto-pivots=%d", max_auto_pivots)
    
    # Only pivot if we have strategies enabled
    if enabled_strategies and pivot_depth > 0:
        LOG.info("Initializing pivot engine (depth=%d, strategies=%s)", 
                 pivot_depth, [s.value for s in enabled_strategies])
        
        pivot_engine = PivotEngine(
            max_depth=pivot_depth,
            max_per_strategy=pivot_max_per_strategy,
            enabled_strategies=enabled_strategies
        )
        
        # Add seed IOCs
        for key, meta in metas.items():
            pivot_engine.add_seed_ioc(meta["query"])
        
        # Discover and process pivots
        pivot_queue = []
        for key, meta in list(metas.items()):
            candidates = pivot_engine.discover_pivots_from_metadata(meta, current_depth=0)
            pivot_queue.extend(candidates)
        
        LOG.info("Found %d pivot candidates", len(pivot_queue))
        
        # Process pivots by priority
        pivot_queue.sort()
        for candidate in pivot_queue:
            if not pivot_engine.should_continue_pivoting():
                LOG.info("Pivot limits reached, stopping")
                break
            
            # Execute pivot based on strategy
            if candidate.strategy == PivotStrategy.CERT:
                # Certificate pivot
                pivot_results = pivot_engine.execute_cert_pivot(candidate.ioc)
                for ioc, ioc_type in pivot_results:
                    if ioc in pivot_engine.discovered_iocs:
                        continue
                    
                    # Enrich the pivoted IOC
                    nk = f"{len(metas)}:{ioc}"
                    try:
                        if ioc_type == IOC_TYPE_DOMAIN:
                            meta = core_enrich_domain(
                                ioc,
                                cache_ttl_days=args.cache_ttl_days or CACHE_TTL_DAYS
                            )
                        elif ioc_type == IOC_TYPE_IP:
                            meta = core_enrich_ip(
                                ioc,
                                cache_ttl_days=args.cache_ttl_days or CACHE_TTL_DAYS,
                                allow_active=(args.allow_active or ALLOW_ACTIVE_PROBES)
                            )
                        else:
                            continue
                        
                        meta["_id"] = nk
                        meta["original_input"] = ioc
                        meta["pivot_info"] = {
                            "parent": candidate.parent_ioc,
                            "strategy": candidate.strategy.value,
                            "depth": candidate.depth
                        }
                        metas[nk] = meta
                        pivot_engine.record_pivot(ioc, candidate)
                        LOG.info("Pivot: %s -> %s via %s", 
                                candidate.parent_ioc, ioc, candidate.strategy.value)
                    except Exception as e:
                        LOG.warning("Failed to enrich pivot IOC %s: %s", ioc, e)
            
            elif candidate.strategy == PivotStrategy.RESOLUTION:
                # Direct resolution pivot (already in metadata)
                if candidate.ioc in pivot_engine.discovered_iocs:
                    continue
                
                nk = f"{len(metas)}:{candidate.ioc}"
                try:
                    if candidate.ioc_type == IOC_TYPE_DOMAIN:
                        meta = core_enrich_domain(
                            candidate.ioc,
                            cache_ttl_days=args.cache_ttl_days or CACHE_TTL_DAYS
                        )
                    elif candidate.ioc_type == IOC_TYPE_IP:
                        meta = core_enrich_ip(
                            candidate.ioc,
                            cache_ttl_days=args.cache_ttl_days or CACHE_TTL_DAYS,
                            allow_active=(args.allow_active or ALLOW_ACTIVE_PROBES)
                        )
                    else:
                        continue
                    
                    meta["_id"] = nk
                    meta["original_input"] = candidate.ioc
                    meta["pivot_info"] = {
                        "parent": candidate.parent_ioc,
                        "strategy": candidate.strategy.value,
                        "depth": candidate.depth
                    }
                    metas[nk] = meta
                    pivot_engine.record_pivot(candidate.ioc, candidate)
                    LOG.info("Pivot: %s -> %s via %s", 
                            candidate.parent_ioc, candidate.ioc, candidate.strategy.value)
                except Exception as e:
                    LOG.warning("Failed to enrich pivot IOC %s: %s", candidate.ioc, e)
        
        # Log pivot statistics
        stats = pivot_engine.get_pivot_stats()
        LOG.info("Pivot complete: discovered %d total IOCs", stats["total_discovered"])
        LOG.info("Pivot counts by strategy: %s", stats["pivot_counts"])

    LOG.info("Running optional modules on %d entities", len(metas))
    for modname, mod in enabled_modules.items():
        LOG.info("Running module %s", modname)
        for k, m in list(metas.items()):
            ioc_type = m.get("type")
            query = m["query"]
            
            try:
                # Check cache first
                cached = get_cached(query, modname, ttl_days=args.cache_ttl_days)
                if cached is not None:
                    LOG.debug("Module %s cache hit for %s", modname, query)
                    m.update(cached)
                    continue
                
                # Route to appropriate module method based on IOC type
                out = None
                if ioc_type == IOC_TYPE_IP and hasattr(mod, "enrich_ip"):
                    out = mod.enrich_ip(query, m, config)
                elif ioc_type == IOC_TYPE_DOMAIN and hasattr(mod, "enrich_domain"):
                    out = mod.enrich_domain(query, m, config)
                elif ioc_type in (IOC_TYPE_HASH_MD5, IOC_TYPE_HASH_SHA1, IOC_TYPE_HASH_SHA256) and hasattr(mod, "enrich_hash"):
                    out = mod.enrich_hash(query, m, config)
                elif ioc_type == IOC_TYPE_URL and hasattr(mod, "enrich_url"):
                    out = mod.enrich_url(query, m, config)
                elif ioc_type == IOC_TYPE_EMAIL and hasattr(mod, "enrich_email"):
                    out = mod.enrich_email(query, m, config)
                
                if out:
                    m.update(out)
                    save_cache(query, modname, out)
            except Exception as e:
                LOG.exception("Module %s error on %s: %s", modname, k, e)
                m.setdefault("module_errors", []).append({modname: str(e)})

    return metas


def compute_pairs(metas: Dict[str, dict], min_score: float = 10.0):
    """Compute similarity pairs with evidence-based scoring.
    
    Args:
        metas: Dictionary of enriched IOC metadata
        min_score: Minimum score threshold to include pair (default 10.0)
        
    Returns:
        List of pairs sorted by score (descending)
    """
    LOG.info("Building domain TF-IDF vectors")
    domain_vecs, _ = build_domain_tfidf(metas)
    keys = list(metas.keys())
    pairs = []
    
    LOG.info("Computing similarity for %d IOC pairs", len(keys) * (len(keys) - 1) // 2)
    
    for i in range(len(keys)):
        for j in range(i + 1, len(keys)):
            a = keys[i]
            b = keys[j]
            try:
                s, breakdown = compute_pair_score(metas[a], metas[b], domain_vecs)
                
                # Get confidence from breakdown (already calculated by evidence system)
                conf = breakdown.get("confidence", "Very Low")
                
                # Skip pairs below minimum score threshold
                if s < min_score:
                    continue
                
                # Extract evidence collection if available
                evidence_coll = breakdown.pop("_evidence_collection", None)
                
                pair = {
                    "a": a,
                    "b": b,
                    "query_a": metas[a].get("query"),
                    "query_b": metas[b].get("query"),
                    "type_a": metas[a].get("type"),
                    "type_b": metas[b].get("type"),
                    "score": s,
                    "breakdown": breakdown,
                    "confidence": conf,
                }
                
                # Add evidence summary if available
                if evidence_coll:
                    pair["evidence_count"] = len(evidence_coll.evidence_items)
                    pair["evidence_summary"] = evidence_coll.get_summary()
                
                pairs.append(pair)
                
            except Exception as e:
                LOG.exception("Similarity computation failed for %s vs %s: %s", a, b, e)
    
    pairs = sorted(pairs, key=lambda x: x["score"], reverse=True)
    LOG.info("Found %d relationships above threshold (score >= %.1f)", len(pairs), min_score)
    return pairs


def main_cli(argv=None):
    parser = argparse.ArgumentParser(
        prog="hunt", description="Threat Hunting Pipeline CLI"
    )
    parser.add_argument(
        "--targets", "-t", required=True, help="File with targets (one per line)"
    )
    parser.add_argument("--outdir", "-o", default="outputs", help="Output directory")
    parser.add_argument(
        "--init-db", action="store_true", help="Initialize the local SQLite DB and exit"
    )
    parser.add_argument(
        "--enable-modules",
        type=str,
        default=None,
        help="Comma-separated modules to enable (default: auto-detect all with credentials)",
    )
    parser.add_argument(
        "--no-modules",
        action="store_true",
        help="Disable all enrichment modules (use only core enrichment)",
    )
    parser.add_argument(
        "--cache-ttl-days", type=int, default=None, help="Override cache TTL (days)"
    )
    parser.add_argument(
        "--allow-active",
        action="store_true",
        help="Allow active probes (TLS harvest, etc.)",
    )
    parser.add_argument(
        "--max-auto-pivots",
        type=int,
        default=0,
        help="Max auto-pivots from cert fingerprints",
    )
    parser.add_argument(
        "--version", "-V", action="version", version="threat-hunting-pipeline 0.0.1"
    )
    args = parser.parse_args(argv)

    if args.init_db:
        LOG.info("Initializing DB at %s", config.DB_PATH)
        init_db()
        return 0

    # If targets path is just a filename (no directory separator), look in targets/ directory
    targets_path = args.targets
    if not os.path.dirname(targets_path) and not os.path.isabs(targets_path):
        targets_path = os.path.join("targets", targets_path)
        LOG.debug("Using targets directory: %s", targets_path)
    
    if not os.path.exists(targets_path):
        LOG.error("Targets file not found: %s", targets_path)
        return 2
    with open(targets_path) as fh:
        targets = [l.strip() for l in fh if l.strip()]

    metas = process_targets(targets, args)
    pairs = compute_pairs(metas)
    out_html = generate_report(metas, pairs, outdir=args.outdir)
    LOG.info("Report written to %s", out_html)
    return 0


if __name__ == "__main__":
    raise SystemExit(main_cli())
