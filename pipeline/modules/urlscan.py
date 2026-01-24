"""URLScan.io module for URL enrichment.

Requires URLSCAN_API_KEY environment variable.
"""

name = "urlscan"
requires_api_key = True
requires_active_probe = False

API_KEY_ENV = "URLSCAN_API_KEY"


def enabled(config, args):
    """Check if module can be enabled (has API key)."""
    key = getattr(config, "URLSCAN_API_KEY", None)
    return bool(key)


def enrich_url(url, meta, config):
    """Enrich a URL using URLScan.io.
    
    Args:
        url: The URL to enrich
        meta: Current metadata
        config: Configuration object
        
    Returns:
        Dict with URLScan enrichment data
    """
    try:
        import requests
        import time
    except Exception:
        return {"error": "requests_package_missing"}
    
    api_key = getattr(config, "URLSCAN_API_KEY", None)
    if not api_key:
        return {"error": "urlscan_api_key_missing"}
    
    try:
        # Search for existing scans first
        search_url = f"https://urlscan.io/api/v1/search/?q=page.url:{url}"
        headers = {"API-Key": api_key}
        
        time.sleep(1)  # Rate limiting - URLScan has strict limits
        response = requests.get(search_url, headers=headers, timeout=15)
        
        if response.status_code != 200:
            return {"error": f"urlscan_http_{response.status_code}"}
        
        data = response.json()
        results = data.get("results", [])
        
        if not results:
            return {
                "urlscan_found": False,
                "urlscan_note": "No existing scans found. You may submit a new scan manually."
            }
        
        # Get most recent scan
        latest = results[0]
        task = latest.get("task", {})
        page = latest.get("page", {})
        stats = latest.get("stats", {})
        
        result = {
            "urlscan_found": True,
            "urlscan_url": task.get("url"),
            "urlscan_result_url": latest.get("result"),
            "urlscan_screenshot": latest.get("screenshot"),
            "urlscan_domain": page.get("domain"),
            "urlscan_ip": page.get("ip"),
            "urlscan_country": page.get("country"),
            "urlscan_server": page.get("server"),
            "urlscan_malicious": stats.get("malicious", 0),
            "urlscan_requests": stats.get("requests", 0),
        }
        
        # Extract contacted domains and IPs
        if "uniq" in stats:
            uniq = stats["uniq"]
            domains = uniq.get("domains", [])[:10]
            ips = uniq.get("ips", [])[:10]
            if domains:
                result["urlscan_contacted_domains"] = domains
            if ips:
                result["urlscan_contacted_ips"] = ips
        
        return result
        
    except Exception as e:
        return {"error": f"urlscan_exception:{str(e)}"}
