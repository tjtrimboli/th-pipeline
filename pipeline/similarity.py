# pipeline/similarity.py
import math
import jellyfish
from sklearn.feature_extraction.text import TfidfVectorizer
from .core_enrichment import is_ip

def registrant_similarity(a, b):
    if not a or not b:
        return 0.0
    return jellyfish.jaro_winkler(a.lower(), b.lower())

def geo_distance_km(lat1, lon1, lat2, lon2):
    if None in (lat1, lon1, lat2, lon2):
        return None
    R = 6371.0
    lat1, lon1, lat2, lon2 = map(math.radians, [lat1, lon1, lat2, lon2])
    dlat = lat2 - lat1
    dlon = lon2 - lon1
    a = math.sin(dlat/2)**2 + math.cos(lat1)*math.cos(lat2)*math.sin(dlon/2)**2
    c = 2 * math.atan2(math.sqrt(a), math.sqrt(1-a))
    return R * c

def build_domain_tfidf(metas):
    docs = []
    keys = []
    for k, m in metas.items():
        if m.get('type') == 'domain':
            docs.append(m.get('query'))
            keys.append(k)
    if not docs:
        return {}, None
    vec = TfidfVectorizer(analyzer='char_wb', ngram_range=(3,5))
    X = vec.fit_transform(docs)
    mapping = {}
    for i, key in enumerate(keys):
        mapping[key] = X[i]
    return mapping, X

def _best_token_jaro(list_a, list_b):
    """Return best Jaro-Winkler similarity between any tokens in two lists."""
    if not list_a or not list_b:
        return 0.0
    best = 0.0
    for a in list_a:
        for b in list_b:
            try:
                s = jellyfish.jaro_winkler(a.lower(), b.lower())
                if s > best:
                    best = s
            except Exception:
                continue
    return best

def compute_pair_score(m1, m2, domain_vecs=None):
    """
    Compute similarity score and return (score, breakdown_dict)
    breakdown_dict contains each signal, its boolean/value and its contribution.
    """
    score = 0.0
    max_score = 100.0
    breakdown = {
        "cert_match": False, "cert_contrib": 0.0,
        "same_ip": False, "same_ip_contrib": 0.0,
        "same_asn": False, "same_asn_contrib": 0.0,
        "registrant_similarity": 0.0, "registrant_contrib": 0.0,
        "domain_similarity": 0.0, "domain_contrib": 0.0,
        "ptr_similarity": 0.0, "ptr_contrib": 0.0,
        "shodan_hostname_similarity": 0.0, "shodan_hostname_contrib": 0.0,
        "geo_km": None, "geo_contrib": 0.0,
        "total": 0.0
    }

    # 1) Certificate fingerprint exact (strong)
    f1 = set(m1.get('cert_fingerprints', []) or [])
    f2 = set(m2.get('cert_fingerprints', []) or [])
    if f1 and f2 and (f1 & f2):
        breakdown["cert_match"] = True
        breakdown["cert_contrib"] = 40.0
        score += 40.0

    # 2) Same IP (strong)
    ips1 = set(m1.get('A', []) if m1.get('type')=='domain' else [m1.get('query')])
    ips2 = set(m2.get('A', []) if m2.get('type')=='domain' else [m2.get('query')])
    if ips1 & ips2:
        breakdown["same_ip"] = True
        breakdown["same_ip_contrib"] = 30.0
        score += 30.0

    # 3) Same ASN
    asn1 = (m1.get('rdap') or {}).get('asn') or m1.get('as')
    asn2 = (m2.get('rdap') or {}).get('asn') or m2.get('as')
    if asn1 and asn2 and asn1 == asn2:
        breakdown["same_asn"] = True
        breakdown["same_asn_contrib"] = 15.0
        score += 15.0

    # 4) Registrant (fuzzy) similarity (domain whois OR rdap network_name fallback)
    r1 = (m1.get('whois') or {}).get('org') or (m1.get('whois') or {}).get('name') or (m1.get('rdap') or {}).get('network_name') or ""
    r2 = (m2.get('whois') or {}).get('org') or (m2.get('whois') or {}).get('name') or (m2.get('rdap') or {}).get('network_name') or ""
    reg_sim = 0.0
    try:
        if r1 and r2:
            reg_sim = registrant_similarity(r1, r2)  # 0..1
    except Exception:
        reg_sim = 0.0
    breakdown["registrant_similarity"] = round(reg_sim, 4)
    reg_contrib = reg_sim * 10.0  # up to 10
    breakdown["registrant_contrib"] = round(reg_contrib, 3)
    score += reg_contrib

    # 5) PTR similarity (if available) — token-level Jaro between PTR hostnames
    ptrs1 = m1.get('ptr') or []
    ptrs2 = m2.get('ptr') or []
    ptr_sim = _best_token_jaro(ptrs1, ptrs2)
    breakdown["ptr_similarity"] = round(ptr_sim, 4)
    ptr_contrib = ptr_sim * 10.0
    breakdown["ptr_contrib"] = round(ptr_contrib, 3)
    score += ptr_contrib

    # 6) Shodan hostname similarity (if present) — best match against PTRs/hostnames
    sh1 = m1.get('shodan_hostnames') or []
    sh2 = m2.get('shodan_hostnames') or []
    sh_sim = 0.0
    # compare shodan hostnames between each other and to ptrs
    sh_best = _best_token_jaro(sh1, sh2)
    sh_ptr_best = max(_best_token_jaro(sh1, ptrs2), _best_token_jaro(sh2, ptrs1))
    sh_sim = max(sh_best, sh_ptr_best)
    breakdown["shodan_hostname_similarity"] = round(sh_sim, 4)
    sh_contrib = sh_sim * 10.0
    breakdown["shodan_hostname_contrib"] = round(sh_contrib, 3)
    score += sh_contrib

    # 7) Domain name similarity via TF-IDF (for domain-domain pairs)
    domain_sim = 0.0
    try:
        if m1.get('type')=='domain' and m2.get('type')=='domain' and domain_vecs:
            v1 = domain_vecs.get(m1.get('_id'))
            v2 = domain_vecs.get(m2.get('_id'))
            if v1 is not None and v2 is not None:
                cos = float((v1 @ v2.T).toarray()[0][0])
                domain_sim = max(0.0, min(1.0, cos))
    except Exception:
        domain_sim = 0.0
    breakdown["domain_similarity"] = round(domain_sim, 4)
    dom_contrib = domain_sim * 20.0
    breakdown["domain_contrib"] = round(dom_contrib, 3)
    score += dom_contrib

    # 8) Geolocation proximity (weak signal)
    lat1 = m1.get('lat'); lon1 = m1.get('lon')
    lat2 = m2.get('lat'); lon2 = m2.get('lon')
    if lat1 and lon1 and lat2 and lon2:
        dist = geo_distance_km(lat1, lon1, lat2, lon2)
        breakdown["geo_km"] = None if dist is None else round(dist, 2)
        if dist is not None and dist < 200:
            breakdown["geo_contrib"] = 5.0
            score += 5.0

    # cap and return
    if score > max_score:
        score = max_score
    breakdown["total"] = round(score, 3)
    return round(score,2), breakdown
