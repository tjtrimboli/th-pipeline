"""Pivot engine for intelligent IOC discovery.

This module provides:
- Multiple pivot strategies (cert, resolution, registrant, etc.)
- Priority-based pivot selection
- Pivot chain tracking
- Configurable depth and limits
"""

import logging
from typing import Dict, List, Set, Tuple, Optional, Any
from collections import deque
from enum import Enum

LOG = logging.getLogger("threat_hunter.pivot_engine")


class PivotStrategy(Enum):
    """Available pivot strategies."""
    CERT = "cert"
    RESOLUTION = "resolution"
    REGISTRANT = "registrant"
    ASN = "asn"
    INFRASTRUCTURE = "infrastructure"
    
    @classmethod
    def from_string(cls, s: str):
        """Get strategy from string."""
        s = s.lower().strip()
        for strategy in cls:
            if strategy.value == s:
                return strategy
        return None


# Priority weights for pivot strategies (higher = more important)
STRATEGY_PRIORITIES = {
    PivotStrategy.CERT: 100,
    PivotStrategy.RESOLUTION: 80,
    PivotStrategy.REGISTRANT: 60,
    PivotStrategy.ASN: 40,
    PivotStrategy.INFRASTRUCTURE: 30,
}


class PivotCandidate:
    """Represents a potential pivot target."""
    
    def __init__(
        self,
        ioc: str,
        ioc_type: str,
        strategy: PivotStrategy,
        parent_ioc: str,
        depth: int,
        priority: int = 0,
        metadata: Optional[Dict] = None
    ):
        self.ioc = ioc
        self.ioc_type = ioc_type
        self.strategy = strategy
        self.parent_ioc = parent_ioc
        self.depth = depth
        self.priority = priority
        self.metadata = metadata or {}
    
    def __lt__(self, other):
        """Compare candidates by priority (for priority queue)."""
        return self.priority > other.priority  # Higher priority first
    
    def __repr__(self):
        return f"PivotCandidate({self.ioc}, strategy={self.strategy.value}, depth={self.depth}, priority={self.priority})"


class PivotEngine:
    """Engine for discovering related IOCs through various strategies."""
    
    def __init__(
        self,
        max_depth: int = 2,
        max_per_strategy: int = 10,
        enabled_strategies: Optional[List[PivotStrategy]] = None
    ):
        """Initialize pivot engine.
        
        Args:
            max_depth: Maximum pivot chain depth
            max_per_strategy: Max pivots to perform per strategy
            enabled_strategies: List of enabled strategies (all if None)
        """
        self.max_depth = max_depth
        self.max_per_strategy = max_per_strategy
        self.enabled_strategies = enabled_strategies or list(PivotStrategy)
        
        # Tracking
        self.discovered_iocs: Set[str] = set()
        self.pivot_counts: Dict[PivotStrategy, int] = {s: 0 for s in PivotStrategy}
        self.pivot_chains: Dict[str, List[Dict]] = {}  # IOC -> chain of parent pivots
    
    def add_seed_ioc(self, ioc: str):
        """Add a seed IOC (won't be pivoted from, just tracked)."""
        self.discovered_iocs.add(ioc)
        self.pivot_chains[ioc] = []
    
    def discover_pivots_from_metadata(
        self,
        meta: Dict[str, Any],
        current_depth: int = 0
    ) -> List[PivotCandidate]:
        """Discover pivot candidates from enriched metadata.
        
        Args:
            meta: Enriched metadata for an IOC
            current_depth: Current pivot depth
            
        Returns:
            List of pivot candidates
        """
        if current_depth >= self.max_depth:
            return []
        
        candidates = []
        parent_ioc = meta.get("query", "unknown")
        
        # Certificate pivots
        if PivotStrategy.CERT in self.enabled_strategies:
            if self.pivot_counts[PivotStrategy.CERT] < self.max_per_strategy:
                cert_fps = meta.get("cert_fingerprints", [])
                if cert_fps:
                    # Use first cert fingerprint to find related domains
                    for fp in cert_fps[:1]:  # Limit to avoid explosion
                        candidates.append(PivotCandidate(
                            ioc=fp,
                            ioc_type="cert_fingerprint",
                            strategy=PivotStrategy.CERT,
                            parent_ioc=parent_ioc,
                            depth=current_depth + 1,
                            priority=STRATEGY_PRIORITIES[PivotStrategy.CERT],
                            metadata={"fingerprint": fp}
                        ))
        
        # Resolution pivots (domains from IPs, IPs from domains)
        if PivotStrategy.RESOLUTION in self.enabled_strategies:
            if self.pivot_counts[PivotStrategy.RESOLUTION] < self.max_per_strategy:
                # PTR records from IPs
                ptrs = meta.get("ptr", [])
                for ptr in ptrs[:3]:  # Limit pivots
                    if ptr and ptr not in self.discovered_iocs:
                        from .ioc_types import IOC_TYPE_DOMAIN
                        candidates.append(PivotCandidate(
                            ioc=ptr,
                            ioc_type=IOC_TYPE_DOMAIN,
                            strategy=PivotStrategy.RESOLUTION,
                            parent_ioc=parent_ioc,
                            depth=current_depth + 1,
                            priority=STRATEGY_PRIORITIES[PivotStrategy.RESOLUTION]
                        ))
                
                # A records from domains
                a_records = meta.get("A", [])
                for ip in a_records[:3]:
                    if ip and ip not in self.discovered_iocs:
                        from .ioc_types import IOC_TYPE_IP
                        candidates.append(PivotCandidate(
                            ioc=ip,
                            ioc_type=IOC_TYPE_IP,
                            strategy=PivotStrategy.RESOLUTION,
                            parent_ioc=parent_ioc,
                            depth=current_depth + 1,
                            priority=STRATEGY_PRIORITIES[PivotStrategy.RESOLUTION]
                        ))
        
        # Registrant pivots (similar WHOIS registrants)
        if PivotStrategy.REGISTRANT in self.enabled_strategies:
            # This requires external data - typically done via enrichment modules
            # We'll skip direct pivoting here and rely on similarity scoring
            pass
        
        # ASN pivots (other IPs in same ASN)
        if PivotStrategy.ASN in self.enabled_strategies:
            # This typically requires external data (Shodan, Censys, etc.)
            # Skip for now, can be added via modules
            pass
        
        return candidates
    
    def execute_cert_pivot(self, fp: str) -> List[Tuple[str, str]]:
        """Execute certificate fingerprint pivot.
        
        Args:
            fp: Certificate SHA256 fingerprint
            
        Returns:
            List of (domain, ioc_type) tuples
        """
        from .core_enrichment import pivot_on_cert_sha256
        from .ioc_types import IOC_TYPE_DOMAIN
        
        try:
            domains = pivot_on_cert_sha256(fp)
            return [(d, IOC_TYPE_DOMAIN) for d in domains if d not in self.discovered_iocs]
        except Exception as e:
            LOG.warning("Certificate pivot failed for %s: %s", fp, e)
            return []
    
    def record_pivot(self, ioc: str, candidate: PivotCandidate):
        """Record a successful pivot.
        
        Args:
            ioc: The IOC that was discovered
            candidate: The pivot candidate that led to discovery
        """
        self.discovered_iocs.add(ioc)
        self.pivot_counts[candidate.strategy] += 1
        
        # Build pivot chain
        parent_chain = self.pivot_chains.get(candidate.parent_ioc, [])
        self.pivot_chains[ioc] = parent_chain + [{
            "parent": candidate.parent_ioc,
            "strategy": candidate.strategy.value,
            "depth": candidate.depth
        }]
    
    def should_continue_pivoting(self) -> bool:
        """Check if pivoting should continue based on limits."""
        # Check if any strategy still has quota
        for strategy in self.enabled_strategies:
            if self.pivot_counts[strategy] < self.max_per_strategy:
                return True
        return False
    
    def get_pivot_stats(self) -> Dict[str, Any]:
        """Get statistics about pivot operations.
        
        Returns:
            Dictionary with pivot statistics
        """
        return {
            "total_discovered": len(self.discovered_iocs),
            "pivot_counts": {s.value: count for s, count in self.pivot_counts.items()},
            "chains": self.pivot_chains,
        }


def parse_strategy_list(strategy_str: str) -> List[PivotStrategy]:
    """Parse comma-separated strategy string.
    
    Args:
        strategy_str: Comma-separated strategy names
        
    Returns:
        List of PivotStrategy enums
    """
    strategies = []
    for s in strategy_str.split(","):
        s = s.strip().lower()
        if s:
            strategy = PivotStrategy.from_string(s)
            if strategy:
                strategies.append(strategy)
    return strategies
