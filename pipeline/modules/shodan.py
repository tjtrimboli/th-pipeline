# pipeline/modules/shodan.py
name = "shodan"
requires_api_key = True
requires_active_probe = False  # Shodan is passive

# Optional configuration: env var names expected
API_KEY_ENV = "SHODAN_API_KEY"

def enabled(config, args):
    """Return True if we should run this module (config + CLI flags)."""
    # Enabled if the module is requested in CLI or present in DEFAULT_ENABLED_MODULES and key exists
    requested = set()
    if args and getattr(args, 'enable_modules', None):
        requested = set([x.strip().lower() for x in args.enable_modules.split(',') if x.strip()])
    env_requested = set([x.strip().lower() for x in (config.DEFAULT_ENABLED_MODULES or "").split(',') if x.strip()])
    chosen = requested | env_requested
    if name not in chosen:
        return False
    # require key present
    key = getattr(config, 'SHODAN_API_KEY', None)
    return bool(key)

def enrich_ip(ip, meta, config):
    """Query the Shodan API using the shodan package and return a dict to merge into meta."""
    try:
        import shodan
    except Exception as e:
        return {'error': 'shodan_package_missing'}
    api_key = getattr(config, 'SHODAN_API_KEY', None)
    if not api_key:
        return {'error': 'shodan_api_key_missing'}
    try:
        api = shodan.Shodan(api_key)
        host = api.host(ip)
        hostnames = host.get('hostnames') or []
        ports = host.get('ports') or []
        banners = []
        cert_fps = set()
        for s in host.get('data', []) or []:
            banners.append({'port': s.get('port'), 'summary': (s.get('data') or '')[:300]})
            ssl_info = s.get('ssl') or {}
            # extract fingerprint fields if present
            if isinstance(ssl_info, dict):
                for f in ('fingerprint', 'fingerprint_sha256', 'sha256'):
                    v = ssl_info.get(f)
                    if v:
                        cert_fps.add(v)
                # cert dict nested
                cert = ssl_info.get('cert') or {}
                if isinstance(cert, dict):
                    for f in ('fingerprint','fingerprint_sha256','sha256'):
                        v = cert.get(f)
                        if v:
                            cert_fps.add(v)
        return {
            'shodan_hostnames': sorted(set(hostnames)),
            'shodan_ports': ports,
            'shodan_banners': banners,
            'tls_cert_fingerprints': sorted(cert_fps)
        }
    except Exception as e:
        return {'error': str(e)}
