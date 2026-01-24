name = "shodan"
requires_api_key = True
requires_active_probe = False

API_KEY_ENV = "SHODAN_API_KEY"


def enabled(config, args):
    """Check if module can be enabled (has API key)."""
    key = getattr(config, "SHODAN_API_KEY", None)
    return bool(key)


def enrich_ip(ip, meta, config):
    try:
        import shodan
    except Exception:
        return {"error": "shodan_package_missing"}
    api_key = getattr(config, "SHODAN_API_KEY", None)
    if not api_key:
        return {"error": "shodan_api_key_missing"}
    try:
        api = shodan.Shodan(api_key)
        host = api.host(ip)
        hostnames = host.get("hostnames") or []
        ports = host.get("ports") or []
        banners = []
        cert_fps = set()
        for s in host.get("data", []) or []:
            banners.append(
                {"port": s.get("port"), "summary": (s.get("data") or "")[:300]}
            )
            ssl_info = s.get("ssl") or {}
            if isinstance(ssl_info, dict):
                for f in ("fingerprint", "fingerprint_sha256", "sha256"):
                    v = ssl_info.get(f)
                    if v:
                        cert_fps.add(v)
                cert = ssl_info.get("cert") or {}
                if isinstance(cert, dict):
                    for f in ("fingerprint", "fingerprint_sha256", "sha256"):
                        v = cert.get(f)
                        if v:
                            cert_fps.add(v)
        return {
            "shodan_hostnames": sorted(set(hostnames)),
            "shodan_ports": ports,
            "shodan_banners": banners,
            "tls_cert_fingerprints": sorted(cert_fps),
        }
    except Exception as e:
        return {"error": str(e)}
