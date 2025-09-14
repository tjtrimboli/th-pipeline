import argparse
import os
from .enrichment import enrich_ip, enrich_domain, is_ip, pivot_on_cert_sha256
from .similarity import build_domain_tfidf, compute_pair_score
from .presentation import generate_report
from .db import init_db
from .config import CACHE_TTL_DAYS


def process_targets(targets, cache_ttl_days=None, max_auto_pivots=50):
    metas = {}
    for i, t in enumerate(targets):
        t = t.strip()
        if not t:
            continue
        key = f"{i}:{t}"
        if is_ip(t):
            m = enrich_ip(t, cache_ttl_days)
        else:
            m = enrich_domain(t, cache_ttl_days)
            # optional: if domain has A records, populate a quick geo via ip-api (already cached in enrichment)
        m['_id'] = key
        metas[key] = m

    # Auto-pivot on cert SHA256 fingerprints (optional). We'll discover additional domains that share certs
    # Use a simple capped expansion to avoid runaway growth.
    seen_fps = set()
    next_index = len(metas)
    added = 0
    keys = list(metas.keys())
    for k in keys:
        m = metas[k]
        fps = m.get('cert_fingerprints') or []
        for fp in fps:
            if added >= max_auto_pivots:
                break
            if not fp or fp in seen_fps:
                continue
            seen_fps.add(fp)
            domains = pivot_on_cert_sha256(fp)
            # add new domains discovered by cert pivot
            for d in domains:
                # skip if already present
                if any(md.get('query') == d for md in metas.values()):
                    continue
                nk = f"{next_index}:{d}"
                next_index += 1
                dm = enrich_domain(d, cache_ttl_days)
                dm['_id'] = nk
                metas[nk] = dm
                added += 1
                if added >= max_auto_pivots:
                    break
        if added >= max_auto_pivots:
            break

    return metas


def compute_pairs(metas):
    domain_vecs, _ = build_domain_tfidf(metas)
    keys = list(metas.keys())
    pairs = []
    for i in range(len(keys)):
        for j in range(i+1, len(keys)):
            a = keys[i]; b = keys[j]
            s, breakdown = compute_pair_score(metas[a], metas[b], domain_vecs)
            # confidence label
            if s >= 70:
                conf = 'High'
            elif s >= 40:
                conf = 'Medium'
            elif s >= 20:
                conf = 'Low'
            else:
                conf = 'Very Low'
            pairs.append({'a': a, 'b': b, 'score': s, 'breakdown': breakdown, 'confidence': conf})
    pairs = sorted(pairs, key=lambda x: x['score'], reverse=True)
    return pairs


def main_cli():
    parser = argparse.ArgumentParser(description='Threat Hunter — modular pipeline')
    parser.add_argument('--targets', '-t', help='File with targets (one per line)', required=True)
    parser.add_argument('--outdir', '-o', default='outputs')
    parser.add_argument('--init-db', action='store_true', help='Initialise the sqlite DB')
    parser.add_argument('--cache-ttl-days', type=int, default=None, help='Override cache TTL (days)')
    parser.add_argument('--max-auto-pivots', type=int, default=50, help='Max auto-pivots from cert fingerprints')
    args = parser.parse_args()

    if args.init_db:
        init_db()

    with open(args.targets) as fh:
        targets = [l.strip() for l in fh if l.strip()]

    metas = process_targets(targets, cache_ttl_days=args.cache_ttl_days or CACHE_TTL_DAYS, max_auto_pivots=args.max_auto_pivots)
    pairs = compute_pairs(metas)
    out_html = generate_report(metas, pairs, outdir=args.outdir)
    print('Report written to', out_html)

if __name__ == '__main__':
    main_cli()
