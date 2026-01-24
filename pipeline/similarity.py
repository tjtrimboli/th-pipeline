import math

try:
    import jellyfish
except Exception:
    jellyfish = None
try:
    from sklearn.feature_extraction.text import TfidfVectorizer
except Exception:
    TfidfVectorizer = None


def registrant_similarity(a, b):
    if not a or not b or not jellyfish:
        return 0.0
    return jellyfish.jaro_winkler(a.lower(), b.lower())


def geo_distance_km(lat1, lon1, lat2, lon2):
    if None in (lat1, lon1, lat2, lon2):
        return None
    R = 6371.0
    lat1, lon1, lat2, lon2 = map(math.radians, [lat1, lon1, lat2, lon2])
    dlat = lat2 - lat1
    dlon = lon2 - lon1
    a = (
        math.sin(dlat / 2) ** 2
        + math.cos(lat1) * math.cos(lat2) * math.sin(dlon / 2) ** 2
    )
    c = 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))
    return R * c


def build_domain_tfidf(metas):
    if TfidfVectorizer is None:
        return {}, None
    docs = []
    keys = []
    for k, m in metas.items():
        if m.get("type") == "domain":
            docs.append(m.get("query"))
            keys.append(k)
    if not docs:
        return {}, None
    vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5))
    X = vec.fit_transform(docs)
    mapping = {}
    for i, key in enumerate(keys):
        mapping[key] = X[i]
    return mapping, X


def _best_token_jaro(list_a, list_b):
    if not list_a or not list_b or not jellyfish:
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
    """Compute similarity score between two IOCs using evidence system.
    
    This function now uses the evidence-based scoring system while maintaining
    backward compatibility with the old breakdown format.
    
    Args:
        m1: First IOC metadata
        m2: Second IOC metadata
        domain_vecs: Optional domain TF-IDF vectors
        
    Returns:
        Tuple of (score, breakdown_dict)
    """
    from .evidence import create_evidence_from_similarity_data
    
    # Use new evidence-based system
    evidence_collection = create_evidence_from_similarity_data(m1, m2, domain_vecs)
    
    # Get score and confidence
    score = evidence_collection.get_total_score()
    confidence = evidence_collection.get_confidence_level()
    
    # Get breakdown for backward compatibility
    breakdown = evidence_collection.get_breakdown()
    
    # Add PTR similarity (not yet in evidence system)
    ptrs1 = m1.get("ptr") or []
    ptrs2 = m2.get("ptr") or []
    if ptrs1 and ptrs2:
        ptr_sim = _best_token_jaro(ptrs1, ptrs2)
        if ptr_sim > 0.7:
            from .evidence import Evidence, EvidenceType
            evidence_collection.add_evidence(Evidence(
                EvidenceType.PTR_SIMILARITY,
                weight=ptr_sim * 10.0,
                details={"similarity": round(ptr_sim, 4)},
                source="core_enrichment"
            ))
            breakdown["ptr_similarity"] = round(ptr_sim, 4)
            breakdown["ptr_contrib"] = round(ptr_sim * 10.0, 3)
    
    # Add Shodan hostname similarity (not yet in evidence system)
    sh1 = m1.get("shodan_hostnames") or []
    sh2 = m2.get("shodan_hostnames") or []
    if sh1 or sh2:
        sh_best = _best_token_jaro(sh1, sh2)
        sh_ptr_best = max(_best_token_jaro(sh1, ptrs2), _best_token_jaro(sh2, ptrs1))
        sh_sim = max(sh_best, sh_ptr_best)
        if sh_sim > 0.7:
            from .evidence import Evidence, EvidenceType
            evidence_collection.add_evidence(Evidence(
                EvidenceType.SHODAN_HOSTNAME,
                weight=sh_sim * 10.0,
                details={"similarity": round(sh_sim, 4)},
                source="shodan"
            ))
            breakdown["shodan_hostname_similarity"] = round(sh_sim, 4)
            breakdown["shodan_hostname_contrib"] = round(sh_sim * 10.0, 3)
    
    # Recalculate final score and confidence
    score = evidence_collection.get_total_score()
    confidence = evidence_collection.get_confidence_level()
    breakdown["total"] = round(score, 3)
    breakdown["confidence"] = confidence
    
    # Store evidence collection in breakdown for later use
    breakdown["_evidence_collection"] = evidence_collection
    
    return round(score, 2), breakdown
