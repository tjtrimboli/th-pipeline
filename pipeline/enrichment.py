# pipeline/enrichment.py
import time
import dns.resolver
import requests
from ipwhois import IPWhois
import whois
import socket
import ssl
import hashlib
from datetime import datetime

from .config import CRT_SH_URL, IPAPI_URL, REQUESTS_PAUSE, CACHE_TTL_DAYS, SHODAN_API_KEY
from .db import get_cached, save_cache

# Optional imports
try:
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.x509.oid import NameOID
    CRYPTO_AVAILABLE = True
except Exception:
    CRYPTO_AVAILABLE = False

# optional shodan import
try:
    import shodan
    SHODAN_AVAILABLE = True
except Exception:
    SHODAN_AVAILABLE = False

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

# -------------------------
# TLS harvesting helpers
# -------------------------
def _get_cert_from_ip(ip, port=443, timeout=3):
    """Return dict with cert_fingerprints (sha256) and cert_names (SANs/commonName)."""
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
                    # parse SANs and CN using cryptography
                    pem = ssl.DER_cert_to_PEM_cert(der)
                    cert_obj = x509.load_pem_x509_certificate(pem.encode(), default_backend())
                    # SANs
                    try:
                        san = cert_obj.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                        names = san.value.get_values_for_type(x509.DNSName)
                        out['cert_names'].extend(names or [])
                    except Exception:
                        pass
                    # common name
                    try:
                        cn = cert_obj.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
                        if cn:
                            out['cert_names'].append(cn)
                    except Exception:
                        pass
    except Exception:
        # timeouts, no TLS, connection refused, etc.
        return out
    out['cert_fingerprints'] = sorted(set(out['cert_fingerprints']))
    out['cert_names'] = sorted(set(out['cert_names']))
    return out

# -------------------------
# Shodan helper
# -------------------------
def query_shodan_ip(ip):
    """
    Query Shodan for an IP and return a dict with:
      - hostnames: list
      - ports: list of ints
      - banners: list of service banner summaries (truncated)
      - tls_cert_fingerprints: list of sha256 if present in data
    Caches results under source 'shodan' via save_cache/get_cached in calling code.
    """
    # return early if no API key or shodan package missing
    cached = get_cached(ip, 'shodan', ttl_days=CACHE_TTL_DAYS)
    if cached is not None:
        return cached

    result = {'hostnames': [], 'ports': [], 'banners': [], 'tls_cert_fingerprints': []}
    if not SHODAN_API_KEY or not SHODAN_AVAILABLE:
        # save empty result to cache to avoid repeated checks
        save_cache(ip, 'shodan', result)
        return result

    try:
        api = shodan.Shodan(SHODAN_API_KEY)
        # basic host lookup
        host = api.host(ip)
        # hostnames often under 'hostnames'
        result['hostnames'] = host.get('hostnames') or []
        # open ports and services
        ports = host.get('ports') or []
        result['ports'] = ports
        banners = []
        cert_fps = set()
        for service in host.get('data', []) or []:
            # create a short banner summary
            try:
                proto = service.get('transport') or service.get('product') or ''
                banner = service.get('data') or ''
                banner_short = (banner[:300] + '...') if banner and len(banner) > 300 else banner
                banners.append({'port': service.get('port'), 'summary': banner_short})
            except Exception:
                pass
            # TLS cert fingerprint (many Shodan entries include ssl cert info)
            try:
                ssl_info = service.get('ssl') or {}
                # some entries contain 'fingerprint' or 'cert' fields
                # prefer sha256 if present
                fp = ssl_info.get('chain', None)
                # chain may be list; if 'fingerprint' field exists:
                if isinstance(ssl_info, dict) and 'fingerprint' in ssl_info:
                    fp_val = ssl_info.get('fingerprint')
                    if fp_val:
                        cert_fps.add(fp_val)
                # Newer Shodan versions may include cert info
                # handle certs in 'cert' dict (PEM) or 'x509' fields
                if isinstance(ssl_info, dict) and 'cert' in ssl_info:
                    # 'cert' may contain 'fingerprint' or 'sha256'
                    try:
                        c = ssl_info.get('cert') or {}
                        if isinstance(c, dict):
                            if c.get('fingerprint'):
                                cert_fps.add(c.get('fingerprint'))
                            if c.get('fingerprint_sha256'):
                                cert_fps.add(c.get('fingerprint_sha256'))
                            if c.get('sha256'):
                                cert_fps.add(c.get('sha256'))
                    except Exception:
                        pass
            except Exception:
                pass

        result['banners'] = banners
        result['tls_cert_fingerprints'] = sorted(cert_fps)
    except shodan.APIError as e:
        # record API errors
        result['error'] = str(e)
    except Exception as e:
        result['error'] = str(e)

    # cache it
    save_cache(ip, 'shodan', result)
    return result

# -------------------------
# Main enrichment functions
# -------------------------
def enrich_ip(ip, cache_ttl_days=CACHE_TTL_DAYS):
    """Enrich an IP. Uses DB cache keyed by source: 'ipapi' and 'rdap' and 'ptr' and 'shodan'."""
    meta = {"type": "ip", "query": ip}
    # ip-api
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

    # Try TLS harvest (fast)
    cached_tls = get_cached(ip, 'ip_tls', ttl_days=cache_ttl_days)
    if cached_tls is not None:
        meta.setdefault('cert_fingerprints', []).extend(cached_tls.get('cert_fingerprints', []))
        meta.setdefault('cert_names', []).extend(cached_tls.get('cert_names', []))
    else:
        try:
            cert_info = _get_cert_from_ip(ip, port=443, timeout=2)
            if cert_info.get('cert_fingerprints') or cert_info.get('cert_names'):
                # merge
                meta.setdefault('cert_fingerprints', []).extend(cert_info.get('cert_fingerprints', []))
                meta.setdefault('cert_names', []).extend(cert_info.get('cert_names', []))
                save_cache(ip, 'ip_tls', cert_info)
        except Exception:
            pass

    # Shodan enrichment (optional)
    try:
        sh = query_shodan_ip(ip)
        if sh:
            # merge shodan hostnames and tls fingerprints into meta
            if sh.get('hostnames'):
                meta.setdefault('shodan_hostnames', []).extend(sh.get('hostnames', []))
            if sh.get('tls_cert_fingerprints'):
                meta.setdefault('cert_fingerprints', []).extend(sh.get('tls_cert_fingerprints', []))
            # store other shodan info
            meta['shodan'] = sh
    except Exception:
        pass

    # dedupe lists
    if meta.get('cert_fingerprints'):
        meta['cert_fingerprints'] = sorted(set(meta['cert_fingerprints']))
    if meta.get('cert_names'):
        meta['cert_names'] = sorted(set(meta['cert_names']))
    if meta.get('shodan_hostnames'):
        meta['shodan_hostnames'] = sorted(set(meta['shodan_hostnames']))
    return meta

def enrich_domain(domain, cache_ttl_days=CACHE_TTL_DAYS):
    meta = {"type": "domain", "query": domain}
    # DNS A records
    cached_a = get_cached(domain, 'dns_a', ttl_days=cache_ttl_days)
    if cached_a is not None:
        meta['A'] = cached_a
    else:
        try:
            answers = dns.resolver.resolve(domain, 'A')
            a_list = [str(a) for a in answers]
            meta['A'] = a_list
            save_cache(domain, 'dns_a', a_list)
        except Exception:
            meta['A'] = []

    # WHOIS
    cached_w = get_cached(domain, 'whois', ttl_days=cache_ttl_days)
    if cached_w is not None:
        meta['whois'] = cached_w
    else:
        try:
            w = whois.whois(domain)
            who = {
                'registrar': w.registrar,
                'creation_date': str(w.creation_date),
                'expiration_date': str(w.expiration_date),
                'name': getattr(w, 'name', None),
                'org': getattr(w, 'org', None),
                'emails': w.emails
            }
            meta['whois'] = who
            save_cache(domain, 'whois', who)
        except Exception as e:
            meta.setdefault('errors', []).append(f'whois:{e}')

    # crt.sh certificates
    cached_cert = get_cached(domain, 'crtsh', ttl_days=cache_ttl_days)
    if cached_cert is not None:
        meta.update(cached_cert)
    else:
        try:
            time.sleep(REQUESTS_PAUSE)
            params = {'q': f'%.{domain}', 'output': 'json'}
            r = requests.get(CRT_SH_URL, params=params, timeout=15)
            if r.status_code == 200:
                certs = r.json()
                name_values = set()
                fingerprints = set()
                for c in certs:
                    name_values.update([n.strip() for n in c.get('name_value', '').split('\n') if n.strip()])
                    if 'sha256' in c:
                        fingerprints.add(c['sha256'])
                    elif 'fingerprint' in c:
                        fingerprints.add(c['fingerprint'])
                cert_meta = {'cert_names': sorted(name_values), 'cert_fingerprints': sorted(fingerprints)}
                meta.update(cert_meta)
                save_cache(domain, 'crtsh', cert_meta)
        except Exception as e:
            meta.setdefault('errors', []).append(f'crtsh:{e}')

    return meta

def pivot_on_cert_sha256(sha256_fp):
    """Query crt.sh for a certificate SHA256 fingerprint and return a list of unique domains found."""
    if not sha256_fp:
        return []
    try:
        params = {'q': f'sha256:{sha256_fp}', 'output': 'json'}
        r = requests.get(CRT_SH_URL, params=params, timeout=15)
        if r.status_code != 200:
            return []
        certs = r.json()
        domains = set()
        for c in certs:
            nv = c.get('name_value', '')
            for d in nv.split('\n'):
                d = d.strip()
                if d:
                    domains.add(d)
        return sorted(domains)
    except Exception:
        return []
