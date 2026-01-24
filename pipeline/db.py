"""A lightweight sqlite-backed cache for per-source enrichment results.

This module exposes:
- init_db(db_path=None)
- get_cached(entity, source, ttl_days)
- save_cache(entity, source, response_json, entity_type=None)

It stores results in a simple table `enrichment_records`.
"""

import sqlite3
import json
import datetime
import os
import threading
from typing import Optional

from .config import DB_PATH

_DB_LOCK = threading.Lock()

_create_sql = """
CREATE TABLE IF NOT EXISTS enrichment_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entity TEXT NOT NULL,
    entity_type TEXT,
    source TEXT NOT NULL,
    response TEXT NOT NULL,
    fetched_at TEXT NOT NULL,
    pivot_parent TEXT,
    pivot_strategy TEXT
);
CREATE INDEX IF NOT EXISTS idx_entity_source ON enrichment_records(entity, source);
CREATE INDEX IF NOT EXISTS idx_entity_type ON enrichment_records(entity_type);
CREATE INDEX IF NOT EXISTS idx_pivot_parent ON enrichment_records(pivot_parent);

CREATE TABLE IF NOT EXISTS relationship_cache (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_a TEXT NOT NULL,
    entity_b TEXT NOT NULL,
    score REAL NOT NULL,
    evidence TEXT NOT NULL,
    confidence TEXT NOT NULL,
    computed_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_relationship ON relationship_cache(entity_a, entity_b);
"""


def _get_conn(db_path: Optional[str] = None):
    path = db_path or DB_PATH
    os.makedirs(os.path.dirname(path), exist_ok=True) if os.path.dirname(path) else None
    conn = sqlite3.connect(path, check_same_thread=False)
    return conn


def init_db(db_path: Optional[str] = None):
    conn = _get_conn(db_path)
    cur = conn.cursor()
    cur.executescript(_create_sql)
    conn.commit()
    conn.close()


def save_cache(
    entity, source, response_json, entity_type=None, db_path: Optional[str] = None,
    pivot_parent=None, pivot_strategy=None
):
    """Save response_json (JSON-serializable) into the enrichment_records table.

    Backwards-compatible signature: save_cache(entity, source, response_json[, entity_type])
    
    Args:
        entity: The IOC being cached
        source: The enrichment source name
        response_json: The data to cache
        entity_type: Type of IOC (ip, domain, hash, etc.)
        db_path: Optional database path override
        pivot_parent: Parent IOC if this was discovered via pivoting
        pivot_strategy: Strategy used to discover this IOC
    """
    try:
        payload = json.dumps(response_json)
    except Exception:
        payload = json.dumps({"_repr": str(response_json)})

    ts = datetime.datetime.utcnow().isoformat() + "Z"
    conn = _get_conn(db_path)
    try:
        with _DB_LOCK:
            cur = conn.cursor()
            if entity_type is None:
                # simple guess
                if (
                    isinstance(entity, str)
                    and all(p.isdigit() for p in entity.split("."))
                    and len(entity.split(".")) == 4
                ):
                    entity_type = "ip"
                else:
                    entity_type = "domain"
            cur.execute(
                "INSERT INTO enrichment_records (entity, entity_type, source, response, fetched_at, pivot_parent, pivot_strategy) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (entity, entity_type, source, payload, ts, pivot_parent, pivot_strategy),
            )
            conn.commit()
            # small diagnostic print
            print(
                f"[cache saved] entity={entity} source={source} entity_type={entity_type} len={len(payload)}"
            )
    except Exception as e:
        conn.rollback()
        print(f"[cache save ERROR] entity={entity} source={source} error={e}")
        raise
    finally:
        conn.close()


def get_cached(entity, source, ttl_days=7, db_path: Optional[str] = None):
    """Return parsed JSON if a cached entry exists for (entity, source) and is within TTL, else None."""
    conn = _get_conn(db_path)
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT response, fetched_at FROM enrichment_records WHERE entity=? AND source=? ORDER BY fetched_at DESC LIMIT 1",
            (entity, source),
        )
        row = cur.fetchone()
        if not row:
            return None
        resp_txt, fetched_at = row
        # parse date
        try:
            fetched = datetime.datetime.fromisoformat(fetched_at.replace("Z", ""))
        except Exception:
            fetched = None
        if fetched and ttl_days is not None:
            age = (datetime.datetime.utcnow() - fetched).days
            if age > ttl_days:
                return None
        try:
            return json.loads(resp_txt)
        except Exception:
            return None
    finally:
        conn.close()


def save_relationship(
    entity_a, entity_b, score, evidence, confidence, db_path: Optional[str] = None
):
    """Save a computed relationship to the cache.
    
    Args:
        entity_a: First IOC in the relationship
        entity_b: Second IOC in the relationship
        score: Similarity score
        evidence: Evidence JSON (will be serialized)
        confidence: Confidence level string
        db_path: Optional database path override
    """
    try:
        evidence_json = json.dumps(evidence)
    except Exception:
        evidence_json = json.dumps({"_repr": str(evidence)})
    
    ts = datetime.datetime.utcnow().isoformat() + "Z"
    conn = _get_conn(db_path)
    try:
        with _DB_LOCK:
            cur = conn.cursor()
            cur.execute(
                "INSERT INTO relationship_cache (entity_a, entity_b, score, evidence, confidence, computed_at) VALUES (?, ?, ?, ?, ?, ?)",
                (entity_a, entity_b, score, evidence_json, confidence, ts),
            )
            conn.commit()
    except Exception as e:
        conn.rollback()
        print(f"[relationship cache save ERROR] {entity_a} <-> {entity_b}: {e}")
        raise
    finally:
        conn.close()


def get_cached_relationship(entity_a, entity_b, ttl_days=7, db_path: Optional[str] = None):
    """Get a cached relationship if it exists and is within TTL.
    
    Args:
        entity_a: First IOC
        entity_b: Second IOC
        ttl_days: Cache TTL in days
        db_path: Optional database path override
        
    Returns:
        Dict with score, evidence, confidence, or None
    """
    conn = _get_conn(db_path)
    try:
        cur = conn.cursor()
        # Try both orderings
        cur.execute(
            "SELECT score, evidence, confidence, computed_at FROM relationship_cache WHERE (entity_a=? AND entity_b=?) OR (entity_a=? AND entity_b=?) ORDER BY computed_at DESC LIMIT 1",
            (entity_a, entity_b, entity_b, entity_a),
        )
        row = cur.fetchone()
        if not row:
            return None
        score, evidence_txt, confidence, computed_at = row
        # Check TTL
        try:
            computed = datetime.datetime.fromisoformat(computed_at.replace("Z", ""))
        except Exception:
            computed = None
        if computed and ttl_days is not None:
            age = (datetime.datetime.utcnow() - computed).days
            if age > ttl_days:
                return None
        try:
            evidence = json.loads(evidence_txt)
        except Exception:
            evidence = {}
        return {
            "score": score,
            "evidence": evidence,
            "confidence": confidence,
        }
    finally:
        conn.close()


def get_pivot_chain(entity, db_path: Optional[str] = None):
    """Get the pivot chain for an entity.
    
    Args:
        entity: The IOC to trace
        db_path: Optional database path override
        
    Returns:
        List of dicts with pivot_parent and pivot_strategy, or empty list
    """
    conn = _get_conn(db_path)
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT DISTINCT pivot_parent, pivot_strategy FROM enrichment_records WHERE entity=? AND pivot_parent IS NOT NULL",
            (entity,),
        )
        rows = cur.fetchall()
        return [
            {"pivot_parent": row[0], "pivot_strategy": row[1]}
            for row in rows
            if row[0]
        ]
    finally:
        conn.close()
