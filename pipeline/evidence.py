"""Evidence tracking and confidence assessment for IOC relationships.

This module provides:
- Evidence type definitions and weights
- Evidence aggregation and scoring
- Confidence level calculation
- Human-readable evidence summaries
"""

from typing import Dict, List, Any, Optional
from enum import Enum


class EvidenceType(Enum):
    """Types of evidence for IOC relationships."""
    SHARED_CERT = "shared_cert"
    SAME_IP = "same_ip"
    SAME_ASN = "same_asn"
    SAME_REGISTRANT = "same_registrant"
    SIMILAR_DOMAIN = "similar_domain"
    PTR_SIMILARITY = "ptr_similarity"
    SHODAN_HOSTNAME = "shodan_hostname"
    GEO_PROXIMITY = "geo_proximity"
    SHARED_HASH_FAMILY = "shared_hash_family"
    SAME_URL_DOMAIN = "same_url_domain"
    SAME_EMAIL_DOMAIN = "same_email_domain"
    TIMING_CORRELATION = "timing_correlation"


# Base confidence weights for each evidence type
EVIDENCE_WEIGHTS = {
    EvidenceType.SHARED_CERT: 40.0,
    EvidenceType.SAME_IP: 30.0,
    EvidenceType.SAME_ASN: 15.0,
    EvidenceType.SAME_REGISTRANT: 10.0,
    EvidenceType.SIMILAR_DOMAIN: 20.0,
    EvidenceType.PTR_SIMILARITY: 10.0,
    EvidenceType.SHODAN_HOSTNAME: 10.0,
    EvidenceType.GEO_PROXIMITY: 5.0,
    EvidenceType.SHARED_HASH_FAMILY: 35.0,
    EvidenceType.SAME_URL_DOMAIN: 25.0,
    EvidenceType.SAME_EMAIL_DOMAIN: 20.0,
    EvidenceType.TIMING_CORRELATION: 8.0,
}


# Confidence level thresholds
CONFIDENCE_CRITICAL = 90
CONFIDENCE_HIGH = 70
CONFIDENCE_MEDIUM = 40
CONFIDENCE_LOW = 20


class Evidence:
    """Represents a piece of evidence linking two IOCs."""
    
    def __init__(
        self,
        evidence_type: EvidenceType,
        weight: Optional[float] = None,
        details: Optional[Dict[str, Any]] = None,
        source: Optional[str] = None
    ):
        """Initialize evidence.
        
        Args:
            evidence_type: Type of evidence
            weight: Override default weight (uses EVIDENCE_WEIGHTS if None)
            details: Additional details about the evidence
            source: Source of the evidence (e.g., enrichment module name)
        """
        self.evidence_type = evidence_type
        self.weight = weight if weight is not None else EVIDENCE_WEIGHTS.get(evidence_type, 0.0)
        self.details = details or {}
        self.source = source
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert evidence to dictionary."""
        return {
            "type": self.evidence_type.value,
            "weight": self.weight,
            "details": self.details,
            "source": self.source,
        }
    
    def __repr__(self) -> str:
        return f"Evidence({self.evidence_type.value}, weight={self.weight})"


class EvidenceCollection:
    """Collection of evidence items for a relationship between two IOCs."""
    
    def __init__(self, ioc_a: str, ioc_b: str):
        """Initialize evidence collection.
        
        Args:
            ioc_a: First IOC
            ioc_b: Second IOC
        """
        self.ioc_a = ioc_a
        self.ioc_b = ioc_b
        self.evidence_items: List[Evidence] = []
    
    def add_evidence(self, evidence: Evidence):
        """Add evidence to the collection."""
        self.evidence_items.append(evidence)
    
    def get_total_score(self, max_score: float = 100.0) -> float:
        """Calculate total score from all evidence.
        
        Args:
            max_score: Maximum possible score (default 100)
            
        Returns:
            Total score, capped at max_score
        """
        total = sum(e.weight for e in self.evidence_items)
        return min(total, max_score)
    
    def get_confidence_level(self) -> str:
        """Get confidence level based on total score.
        
        Returns:
            Confidence level string: Critical, High, Medium, Low, or Very Low
        """
        score = self.get_total_score()
        if score >= CONFIDENCE_CRITICAL:
            return "Critical"
        elif score >= CONFIDENCE_HIGH:
            return "High"
        elif score >= CONFIDENCE_MEDIUM:
            return "Medium"
        elif score >= CONFIDENCE_LOW:
            return "Low"
        else:
            return "Very Low"
    
    def get_evidence_by_type(self, evidence_type: EvidenceType) -> List[Evidence]:
        """Get all evidence of a specific type."""
        return [e for e in self.evidence_items if e.evidence_type == evidence_type]
    
    def has_evidence_type(self, evidence_type: EvidenceType) -> bool:
        """Check if collection contains evidence of a specific type."""
        return any(e.evidence_type == evidence_type for e in self.evidence_items)
    
    def get_summary(self) -> str:
        """Generate human-readable summary of evidence.
        
        Returns:
            Multi-line string describing the evidence
        """
        if not self.evidence_items:
            return "No evidence found"
        
        lines = [
            f"Evidence for relationship between {self.ioc_a} and {self.ioc_b}:",
            f"Total Score: {self.get_total_score():.2f}",
            f"Confidence: {self.get_confidence_level()}",
            "",
            "Evidence Items:"
        ]
        
        for evidence in sorted(self.evidence_items, key=lambda e: e.weight, reverse=True):
            line = f"  - {evidence.evidence_type.value}: +{evidence.weight:.1f}"
            if evidence.details:
                detail_str = ", ".join(f"{k}={v}" for k, v in evidence.details.items())
                line += f" ({detail_str})"
            lines.append(line)
        
        return "\n".join(lines)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert evidence collection to dictionary."""
        return {
            "ioc_a": self.ioc_a,
            "ioc_b": self.ioc_b,
            "total_score": self.get_total_score(),
            "confidence": self.get_confidence_level(),
            "evidence_items": [e.to_dict() for e in self.evidence_items],
        }
    
    def get_breakdown(self) -> Dict[str, Any]:
        """Get detailed breakdown of evidence (backward compatible with old format).
        
        Returns:
            Dictionary with evidence details and contributions
        """
        breakdown = {
            "total": self.get_total_score(),
            "confidence": self.get_confidence_level(),
        }
        
        # Add per-type breakdowns for backward compatibility
        for evidence in self.evidence_items:
            etype = evidence.evidence_type.value
            
            # Boolean flag for presence
            breakdown[f"{etype}_present"] = True
            
            # Contribution to score
            breakdown[f"{etype}_contrib"] = evidence.weight
            
            # Details if available
            if evidence.details:
                for key, value in evidence.details.items():
                    breakdown[f"{etype}_{key}"] = value
        
        return breakdown


def create_evidence_from_similarity_data(
    m1: Dict[str, Any],
    m2: Dict[str, Any],
    domain_vecs: Optional[Dict] = None
) -> EvidenceCollection:
    """Create evidence collection from entity metadata (compatibility wrapper).
    
    This function bridges the old similarity scoring system with the new evidence system.
    
    Args:
        m1: First entity metadata
        m2: Second entity metadata
        domain_vecs: Optional domain TF-IDF vectors
        
    Returns:
        EvidenceCollection with discovered evidence
    """
    ioc_a = m1.get("_id", m1.get("query", "unknown"))
    ioc_b = m2.get("_id", m2.get("query", "unknown"))
    
    collection = EvidenceCollection(ioc_a, ioc_b)
    
    # Check for shared certificates
    f1 = set(m1.get("cert_fingerprints", []) or [])
    f2 = set(m2.get("cert_fingerprints", []) or [])
    if f1 and f2 and (f1 & f2):
        shared_certs = f1 & f2
        collection.add_evidence(Evidence(
            EvidenceType.SHARED_CERT,
            details={"count": len(shared_certs), "fingerprints": list(shared_certs)[:3]},
            source="core_enrichment"
        ))
    
    # Check for same IP
    ips1 = set(m1.get("A", []) if m1.get("type") == "domain" else [m1.get("query")])
    ips2 = set(m2.get("A", []) if m2.get("type") == "domain" else [m2.get("query")])
    if ips1 & ips2:
        shared_ips = ips1 & ips2
        collection.add_evidence(Evidence(
            EvidenceType.SAME_IP,
            details={"ips": list(shared_ips)},
            source="core_enrichment"
        ))
    
    # Check for same ASN
    asn1 = (m1.get("rdap") or {}).get("asn") or m1.get("as")
    asn2 = (m2.get("rdap") or {}).get("asn") or m2.get("as")
    if asn1 and asn2 and asn1 == asn2:
        collection.add_evidence(Evidence(
            EvidenceType.SAME_ASN,
            details={"asn": asn1},
            source="core_enrichment"
        ))
    
    # Check for registrant similarity
    try:
        import jellyfish
        r1 = (
            (m1.get("whois") or {}).get("org")
            or (m1.get("whois") or {}).get("name")
            or (m1.get("rdap") or {}).get("network_name")
            or ""
        )
        r2 = (
            (m2.get("whois") or {}).get("org")
            or (m2.get("whois") or {}).get("name")
            or (m2.get("rdap") or {}).get("network_name")
            or ""
        )
        if r1 and r2:
            reg_sim = jellyfish.jaro_winkler(r1.lower(), r2.lower())
            if reg_sim > 0.7:  # Threshold for significant similarity
                collection.add_evidence(Evidence(
                    EvidenceType.SAME_REGISTRANT,
                    weight=reg_sim * 10.0,  # Scale to weight
                    details={"similarity": round(reg_sim, 4), "name1": r1, "name2": r2},
                    source="core_enrichment"
                ))
    except Exception:
        pass
    
    # Check for domain similarity
    if m1.get("type") == "domain" and m2.get("type") == "domain" and domain_vecs:
        try:
            v1 = domain_vecs.get(m1.get("_id"))
            v2 = domain_vecs.get(m2.get("_id"))
            if v1 is not None and v2 is not None:
                cos = float((v1 @ v2.T).toarray()[0][0])
                domain_sim = max(0.0, min(1.0, cos))
                if domain_sim > 0.5:  # Threshold
                    collection.add_evidence(Evidence(
                        EvidenceType.SIMILAR_DOMAIN,
                        weight=domain_sim * 20.0,
                        details={"similarity": round(domain_sim, 4)},
                        source="core_enrichment"
                    ))
        except Exception:
            pass
    
    # Geographic proximity
    lat1, lon1 = m1.get("lat"), m1.get("lon")
    lat2, lon2 = m2.get("lat"), m2.get("lon")
    if lat1 and lon1 and lat2 and lon2:
        try:
            from .similarity import geo_distance_km
            dist = geo_distance_km(lat1, lon1, lat2, lon2)
            if dist is not None and dist < 200:  # Within 200km
                collection.add_evidence(Evidence(
                    EvidenceType.GEO_PROXIMITY,
                    details={"distance_km": round(dist, 2)},
                    source="core_enrichment"
                ))
        except Exception:
            pass
    
    return collection
