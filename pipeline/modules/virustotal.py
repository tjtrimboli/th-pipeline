"""VirusTotal module for hash and URL enrichment.

Requires VIRUSTOTAL_API_KEY environment variable.
"""

name = "virustotal"
requires_api_key = True
requires_active_probe = False

API_KEY_ENV = "VIRUSTOTAL_API_KEY"


def enabled(config, args):
    """Check if module can be enabled (has API key)."""
    key = getattr(config, "VIRUSTOTAL_API_KEY", None)
    return bool(key)


def enrich_hash(file_hash, meta, config):
    """Enrich a file hash using VirusTotal.
    
    Args:
        file_hash: The hash to enrich
        meta: Current metadata
        config: Configuration object
        
    Returns:
        Dict with VT enrichment data
    """
    try:
        import requests
        import time
    except Exception:
        return {"error": "requests_package_missing"}
    
    api_key = getattr(config, "VIRUSTOTAL_API_KEY", None)
    if not api_key:
        return {"error": "virustotal_api_key_missing"}
    
    try:
        url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
        headers = {"x-apikey": api_key}
        
        time.sleep(0.25)  # Rate limiting
        response = requests.get(url, headers=headers, timeout=15)
        
        if response.status_code == 404:
            return {"vt_found": False}
        elif response.status_code != 200:
            return {"error": f"vt_http_{response.status_code}"}
        
        data = response.json()
        attributes = data.get("data", {}).get("attributes", {})
        
        # Extract key fields
        result = {
            "vt_found": True,
            "vt_malicious": attributes.get("last_analysis_stats", {}).get("malicious", 0),
            "vt_suspicious": attributes.get("last_analysis_stats", {}).get("suspicious", 0),
            "vt_undetected": attributes.get("last_analysis_stats", {}).get("undetected", 0),
            "vt_names": attributes.get("names", [])[:10],  # Limit names
            "vt_size": attributes.get("size"),
            "vt_type": attributes.get("type_description"),
        }
        
        # Extract related domains and IPs
        contacted_domains = attributes.get("contacted_domains", [])[:10]
        contacted_ips = attributes.get("contacted_ips", [])[:10]
        
        if contacted_domains:
            result["vt_contacted_domains"] = contacted_domains
        if contacted_ips:
            result["vt_contacted_ips"] = contacted_ips
        
        return result
        
    except Exception as e:
        return {"error": f"vt_exception:{str(e)}"}


def enrich_url(url, meta, config):
    """Enrich a URL using VirusTotal.
    
    Args:
        url: The URL to enrich
        meta: Current metadata
        config: Configuration object
        
    Returns:
        Dict with VT enrichment data
    """
    try:
        import requests
        import time
        import base64
    except Exception:
        return {"error": "requests_package_missing"}
    
    api_key = getattr(config, "VIRUSTOTAL_API_KEY", None)
    if not api_key:
        return {"error": "virustotal_api_key_missing"}
    
    try:
        # URL endpoint requires base64 URL encoding (without padding)
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        vt_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        headers = {"x-apikey": api_key}
        
        time.sleep(0.25)  # Rate limiting
        response = requests.get(vt_url, headers=headers, timeout=15)
        
        if response.status_code == 404:
            return {"vt_url_found": False}
        elif response.status_code != 200:
            return {"error": f"vt_http_{response.status_code}"}
        
        data = response.json()
        attributes = data.get("data", {}).get("attributes", {})
        
        result = {
            "vt_url_found": True,
            "vt_url_malicious": attributes.get("last_analysis_stats", {}).get("malicious", 0),
            "vt_url_suspicious": attributes.get("last_analysis_stats", {}).get("suspicious", 0),
            "vt_url_categories": attributes.get("categories", {}),
        }
        
        return result
        
    except Exception as e:
        return {"error": f"vt_exception:{str(e)}"}
