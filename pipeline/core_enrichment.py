# pipeline/core_enrichment.py
import time
import dns.resolver
import requests
import socket
import ssl
import hashlib

from ipwhois import IPWhois
from .config import CRT_SH_URL, IPAPI_URL, REQUESTS_PAUSE, CACHE_TTL_DAYS
from .db import get_cached, save_cache

# Optional cryptography for SAN extraction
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
    parts = s.split('.')
    if len(parts) == 4:
        try:
            return all(0 <= int(p) < 256 for p in parts)
        except:
            return False
    return False

# TLS harvest helper (conservative short timeout)
def _get_cert_from_ip(ip, port=443, timeout=2):
    out = {'cert_fingerprints': [], 'cert_names': []}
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
                out['cert_fingerprints'].append(sha256)
                if CRYPTO_AVAILABLE:
                    pem = ssl.DER_cert_to_PEM_cert(der)
                    cert_obj = x509.load_pem_x509_certificate(pem.encode(), default_backend())
                    try:
                        san = cert_obj.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                        names = san.value.get_values_for_type(x509.DNSName)
                        out['cert_names'].extend(names or [])
                    except Exception:
                        pass
                    try:
                        cn = cert_obj.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
                        if cn:
                            out['cert_names'].append(cn)
                    except Exception:
                        pass
    except Exception:
        return out
    out['cert_fingerprints'] = sorted(set(out['cert_fingerprints']))
    out['cert_names'] = sorted(set(out['cert_names']))
    return out

# Core IP enrichment (public sources only)
def enrich_ip(ip, cache_ttl_days=CACHE_TTL_DAYS, allow_active=False):
    meta = {"type": "ip", "query": ip}
    # ip-api (geo/ASN)
    cached = get_cached(ip, 'ipapi', ttl_days=cache_ttl_days)
    if cached is not None:
        meta.update(cached)
    else:
        time.sleep(REQUESTS_PAUSE)
        j = safe_get_json(IPAPI_URL.format(ip=ip))
        if j:
            short = {k: j.get(k) for k in ('country', 'regionName', 'city', 'lat', 'lon', 'isp', 'org', 'as')}
            meta.update(short)
            save_cache(ip, 'ipapi', short)

    # RDAP
    cached_rdap = get_cached(ip, 'rdap', ttl_days=cache_ttl_days)
    if cached_rdap is not None:
        meta['rdap'] = cached_rdap
    else:
        try:
            obj = IPWhois(ip)
            res = obj.lookup_rdap(depth=1)
            rd = {
                'asn': res.get('asn'),
                'asn_cidr': res.get('asn_cidr'),
                'network_name': (res.get('network') or {}).get('name'),
                'network_range': (res.get('network') or {}).get('cidr')
            }
            meta['rdap'] = rd
            save_cache(ip, 'rdap', rd)
        except Exception as e:
            meta.setdefault('errors', []).append(f'rdap:{e}')

    # PTR
    cached_ptr = get_cached(ip, 'ptr', ttl_days=cache_ttl_days)
    if cached_ptr is not None:
        meta['ptr'] = cached_ptr
    else:
        try:
            rev = dns.reversename.from_address(ip)
            ptrs = dns.resolver.resolve(rev, 'PTR')
            ptr_list = [str(x).rstrip('.') for x in ptrs]
            meta['ptr'] = ptr_list
            save_cache(ip, 'ptr', ptr_list)
        except Exception:
            meta['ptr'] = []

    # TLS harvest (optional active probe)
    if allow_active:
        cached_tls = get_cached(ip, 'ip_tls', ttl_days=cache_ttl_days)
        if cached_tls is not None:
            meta.setdefault('cert_fingerprints', []).extend(cached_tls.get('cert_fingerprints', []))
            meta.setdefault('cert_names', []).extend(cached_tls.get('cert_names', []))
        else:
            cert_info = _get_cert_from_ip(ip, port=443, timeout=2)
            if cert_info.get('cert_fingerprints') or cert_info.get('cert_names'):
                meta.setdefault('cert_fingerprints', []).extend(cert_info.get('cert_fingerprints', []))
                meta.setdefault('cert_names', []).extend(cert_info.get('cert_names', []))
                save_cache(ip, 'ip_tls', cert_info)

    # dedupe
    if meta.get('cert_fingerprints'):
        meta['cert_fingerprints'] = sorted(set(meta['cert_fingerprints']))
    if meta.get('cert_names'):
        meta['cert_names'] = sorted(set(meta['cert_names']))

    return meta

# Core domain enrichment
def enrich_domain(domain, cache_ttl_days=CACHE_TTL_DAYS):
    meta = {"type": "domain", "query": domain}
    # minimal domain enrichment (DNS A, whois, crt.sh) — keep as before or reuse existing code
    # For brevity, call out to the original domain enrichment or implement here
    # ... implement DNS A, whois, crt.sh similar to prior pipeline.enrichment.enrich_domain ...
    return meta
