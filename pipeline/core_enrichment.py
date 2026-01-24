"""Core enrichment functions that do not require API keys.

Provides:
- enrich_ip(ip, cache_ttl_days, allow_active)
- enrich_domain(domain, cache_ttl_days)
- pivot_on_cert_sha256(sha256_fp)
"""

import time
import dns.resolver
import dns.reversename
import requests
import socket
import ssl
import hashlib
from ipwhois import IPWhois
import whois
import os

from .config import CRT_SH_URL, IPAPI_URL, REQUESTS_PAUSE, CACHE_TTL_DAYS
from .db import get_cached, save_cache

# cryptography optional
try:
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.x509.oid import NameOID

    CRYPTO_AVAILABLE = True
except Exception:
    CRYPTO_AVAILABLE = False


def safe_get_json(url, params=None, headers=None, timeout=15):
    try:
        r = requests.get(url, params=params, headers=headers, timeout=timeout)
        if r.status_code == 200:
            return r.json()
    except Exception:
        return None
    return None


def is_ip(s):
    parts = s.split(".")
    if len(parts) == 4:
        try:
            return all(0 <= int(p) < 256 for p in parts)
        except:
            return False
    return False


def _get_cert_from_ip(ip, port=443, timeout=2):
    out = {"cert_fingerprints": [], "cert_names": []}
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=ip) as ssock:
                der = ssock.getpeercert(binary_form=True)
                if not der:
                    return out
                sha256 = hashlib.sha256(der).hexdigest()
                out["cert_fingerprints"].append(sha256)
                if CRYPTO_AVAILABLE:
                    pem = ssl.DER_cert_to_PEM_cert(der)
                    cert_obj = x509.load_pem_x509_certificate(
                        pem.encode(), default_backend()
                    )
                    try:
                        san = cert_obj.extensions.get_extension_for_class(
                            x509.SubjectAlternativeName
                        )
                        names = san.value.get_values_for_type(x509.DNSName)
                        out["cert_names"].extend(names or [])
                    except Exception:
                        pass
                    try:
                        cn = cert_obj.subject.get_attributes_for_oid(
                            NameOID.COMMON_NAME
                        )[0].value
                        if cn:
                            out["cert_names"].append(cn)
                    except Exception:
                        pass
    except Exception:
        return out
    out["cert_fingerprints"] = sorted(set(out["cert_fingerprints"]))
    out["cert_names"] = sorted(set(out["cert_names"]))
    return out


def enrich_ip(ip, cache_ttl_days=CACHE_TTL_DAYS, allow_active=False):
    meta = {"type": "ip", "query": ip}
    # ip-api
    cached = get_cached(ip, "ipapi", ttl_days=cache_ttl_days)
    if cached is not None:
        meta.update(cached)
    else:
        time.sleep(REQUESTS_PAUSE)
        j = safe_get_json(IPAPI_URL.format(ip=ip))
        if j:
            short = {
                k: j.get(k)
                for k in (
                    "country",
                    "regionName",
                    "city",
                    "lat",
                    "lon",
                    "isp",
                    "org",
                    "as",
                )
            }
            meta.update(short)
            save_cache(ip, "ipapi", short)

    # RDAP
    cached_rdap = get_cached(ip, "rdap", ttl_days=cache_ttl_days)
    if cached_rdap is not None:
        meta["rdap"] = cached_rdap
    else:
        try:
            obj = IPWhois(ip)
            res = obj.lookup_rdap(depth=1)
            rd = {
                "asn": res.get("asn"),
                "asn_cidr": res.get("asn_cidr"),
                "network_name": (res.get("network") or {}).get("name"),
                "network_range": (res.get("network") or {}).get("cidr"),
            }
            meta["rdap"] = rd
            save_cache(ip, "rdap", rd)
        except Exception as e:
            meta.setdefault("errors", []).append(f"rdap:{e}")

    # PTR
    cached_ptr = get_cached(ip, "ptr", ttl_days=cache_ttl_days)
    if cached_ptr is not None:
        meta["ptr"] = cached_ptr
    else:
        try:
            rev = dns.reversename.from_address(ip)
            ptrs = dns.resolver.resolve(rev, "PTR")
            ptr_list = [str(x).rstrip(".") for x in ptrs]
            meta["ptr"] = ptr_list
            save_cache(ip, "ptr", ptr_list)
        except Exception:
            meta["ptr"] = []

    # TLS harvest (optional)
    if allow_active:
        cached_tls = get_cached(ip, "ip_tls", ttl_days=cache_ttl_days)
        if cached_tls is not None:
            meta.setdefault("cert_fingerprints", []).extend(
                cached_tls.get("cert_fingerprints", [])
            )
            meta.setdefault("cert_names", []).extend(cached_tls.get("cert_names", []))
        else:
            cert_info = _get_cert_from_ip(ip, port=443, timeout=2)
            if cert_info.get("cert_fingerprints") or cert_info.get("cert_names"):
                meta.setdefault("cert_fingerprints", []).extend(
                    cert_info.get("cert_fingerprints", [])
                )
                meta.setdefault("cert_names", []).extend(
                    cert_info.get("cert_names", [])
                )
                save_cache(ip, "ip_tls", cert_info)

    # dedupe
    if meta.get("cert_fingerprints"):
        meta["cert_fingerprints"] = sorted(set(meta["cert_fingerprints"]))
    if meta.get("cert_names"):
        meta["cert_names"] = sorted(set(meta["cert_names"]))
    return meta


def enrich_domain(domain, cache_ttl_days=CACHE_TTL_DAYS):
    meta = {"type": "domain", "query": domain}
    # DNS A records
    cached_a = get_cached(domain, "dns_a", ttl_days=cache_ttl_days)
    if cached_a is not None:
        meta["A"] = cached_a
    else:
        try:
            answers = dns.resolver.resolve(domain, "A")
            a_list = [str(a) for a in answers]
            meta["A"] = a_list
            save_cache(domain, "dns_a", a_list)
        except Exception:
            meta["A"] = []

    # WHOIS
    cached_w = get_cached(domain, "whois", ttl_days=cache_ttl_days)
    if cached_w is not None:
        meta["whois"] = cached_w
    else:
        try:
            w = whois.whois(domain)
            who = {
                "registrar": w.registrar,
                "creation_date": str(w.creation_date),
                "expiration_date": str(w.expiration_date),
                "name": getattr(w, "name", None),
                "org": getattr(w, "org", None),
                "emails": w.emails,
            }
            meta["whois"] = who
            save_cache(domain, "whois", who)
        except Exception as e:
            meta.setdefault("errors", []).append(f"whois:{e}")

    # crt.sh certificates
    cached_cert = get_cached(domain, "crtsh", ttl_days=cache_ttl_days)
    if cached_cert is not None:
        meta.update(cached_cert)
    else:
        try:
            time.sleep(REQUESTS_PAUSE)
            params = {"q": f"%.{domain}", "output": "json"}
            r = requests.get(CRT_SH_URL, params=params, timeout=15)
            if r.status_code == 200:
                certs = r.json()
                name_values = set()
                fingerprints = set()
                for c in certs:
                    name_values.update(
                        [
                            n.strip()
                            for n in c.get("name_value", "").split("")
                            if n.strip()
                        ]
                    )
                    if "sha256" in c:
                        fingerprints.add(c["sha256"])
                    elif "fingerprint" in c:
                        fingerprints.add(c["fingerprint"])
                cert_meta = {
                    "cert_names": sorted(name_values),
                    "cert_fingerprints": sorted(fingerprints),
                }
                meta.update(cert_meta)
                save_cache(domain, "crtsh", cert_meta)
        except Exception as e:
            meta.setdefault("errors", []).append(f"crtsh:{e}")

    return meta


def pivot_on_cert_sha256(sha256_fp):
    """Query crt.sh for a certificate SHA256 fingerprint and return a list of unique domains found."""
    if not sha256_fp:
        return []
    try:
        params = {"q": f"sha256:{sha256_fp}", "output": "json"}
        r = requests.get(CRT_SH_URL, params=params, timeout=15)
        if r.status_code != 200:
            return []
        certs = r.json()
        domains = set()
        for c in certs:
            nv = c.get("name_value", "")
            for d in nv.split(""):
                d = d.strip()
                if d:
                    domains.add(d)
        return sorted(domains)
    except Exception:
        return []


def enrich_hash(file_hash, cache_ttl_days=CACHE_TTL_DAYS):
    """Enrich a file hash (MD5, SHA1, or SHA256).
    
    Core enrichment for hashes is minimal - mostly metadata.
    External modules (e.g., VirusTotal) provide the real value.
    
    Args:
        file_hash: The hash string
        cache_ttl_days: Cache TTL in days
        
    Returns:
        Metadata dict with type=hash_*
    """
    from .ioc_types import get_hash_type
    
    hash_type = get_hash_type(file_hash)
    if not hash_type:
        return {"type": "unknown", "query": file_hash, "errors": ["Invalid hash format"]}
    
    meta = {
        "type": f"hash_{hash_type}",
        "query": file_hash.lower(),
        "hash_algorithm": hash_type,
    }
    
    # Core enrichment for hashes is limited without API access
    # Modules like VirusTotal will provide the actual enrichment
    return meta


def enrich_url(url, cache_ttl_days=CACHE_TTL_DAYS):
    """Enrich a URL.
    
    Extracts domain and enriches it. Additional enrichment from modules.
    
    Args:
        url: The URL string
        cache_ttl_days: Cache TTL in days
        
    Returns:
        Metadata dict with type=url
    """
    from .ioc_types import extract_sub_indicators
    from urllib.parse import urlparse
    
    meta = {"type": "url", "query": url}
    
    try:
        parsed = urlparse(url)
        meta["scheme"] = parsed.scheme
        meta["netloc"] = parsed.netloc
        meta["path"] = parsed.path
        meta["domain"] = parsed.netloc.split(':')[0] if ':' in parsed.netloc else parsed.netloc
    except Exception as e:
        meta.setdefault("errors", []).append(f"url_parse:{e}")
        return meta
    
    # Extract and enrich the domain component
    sub_indicators = extract_sub_indicators(url, "url")
    if "domain" in sub_indicators and sub_indicators["domain"]:
        domain = sub_indicators["domain"][0]
        meta["extracted_domain"] = domain
        
        # Enrich the domain
        try:
            domain_meta = enrich_domain(domain, cache_ttl_days=cache_ttl_days)
            # Merge domain enrichment with url metadata
            meta["domain_enrichment"] = domain_meta
            # Lift some useful fields to top level
            if "A" in domain_meta:
                meta["resolved_ips"] = domain_meta["A"]
            if "cert_fingerprints" in domain_meta:
                meta["cert_fingerprints"] = domain_meta["cert_fingerprints"]
        except Exception as e:
            meta.setdefault("errors", []).append(f"domain_enrichment:{e}")
    
    return meta


def enrich_email(email, cache_ttl_days=CACHE_TTL_DAYS):
    """Enrich an email address.
    
    Extracts domain and enriches it.
    
    Args:
        email: The email address
        cache_ttl_days: Cache TTL in days
        
    Returns:
        Metadata dict with type=email
    """
    from .ioc_types import extract_sub_indicators
    
    meta = {"type": "email", "query": email.lower()}
    
    # Extract domain
    sub_indicators = extract_sub_indicators(email, "email")
    if "domain" in sub_indicators and sub_indicators["domain"]:
        domain = sub_indicators["domain"][0]
        meta["domain"] = domain
        
        # Enrich the domain
        try:
            domain_meta = enrich_domain(domain, cache_ttl_days=cache_ttl_days)
            meta["domain_enrichment"] = domain_meta
            # Lift some useful fields
            if "A" in domain_meta:
                meta["resolved_ips"] = domain_meta["A"]
            if "whois" in domain_meta:
                meta["domain_whois"] = domain_meta["whois"]
        except Exception as e:
            meta.setdefault("errors", []).append(f"domain_enrichment:{e}")
    
    return meta
