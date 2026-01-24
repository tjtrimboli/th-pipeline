"""IOC type detection, normalization, and sub-indicator extraction.

This module provides utilities for:
- Detecting IOC types from input strings
- Normalizing IOCs to canonical formats
- Extracting sub-indicators (e.g., domain from URL)
- Validating IOC formats
"""

import re
from typing import Optional, Dict, List, Tuple
from urllib.parse import urlparse

# IOC Type Constants
IOC_TYPE_IP = "ip"
IOC_TYPE_DOMAIN = "domain"
IOC_TYPE_URL = "url"
IOC_TYPE_HASH_MD5 = "hash_md5"
IOC_TYPE_HASH_SHA1 = "hash_sha1"
IOC_TYPE_HASH_SHA256 = "hash_sha256"
IOC_TYPE_EMAIL = "email"
IOC_TYPE_UNKNOWN = "unknown"

# Regex patterns
IPV4_PATTERN = re.compile(r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$')
MD5_PATTERN = re.compile(r'^[a-fA-F0-9]{32}$')
SHA1_PATTERN = re.compile(r'^[a-fA-F0-9]{40}$')
SHA256_PATTERN = re.compile(r'^[a-fA-F0-9]{64}$')
EMAIL_PATTERN = re.compile(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')
DOMAIN_PATTERN = re.compile(r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$')


def is_ipv4(s: str) -> bool:
    """Check if string is a valid IPv4 address."""
    return bool(IPV4_PATTERN.match(s.strip()))


def is_domain(s: str) -> bool:
    """Check if string is a valid domain name."""
    s = s.strip().lower()
    # Remove trailing dot if present
    if s.endswith('.'):
        s = s[:-1]
    return bool(DOMAIN_PATTERN.match(s)) and '.' in s


def is_url(s: str) -> bool:
    """Check if string is a URL."""
    s = s.strip()
    try:
        result = urlparse(s)
        return all([result.scheme in ('http', 'https', 'ftp'), result.netloc])
    except Exception:
        return False


def is_hash(s: str) -> Optional[str]:
    """Check if string is a hash and return hash type.
    
    Returns:
        Hash type (hash_md5, hash_sha1, hash_sha256) or None
    """
    s = s.strip()
    if MD5_PATTERN.match(s):
        return IOC_TYPE_HASH_MD5
    elif SHA1_PATTERN.match(s):
        return IOC_TYPE_HASH_SHA1
    elif SHA256_PATTERN.match(s):
        return IOC_TYPE_HASH_SHA256
    return None


def is_email(s: str) -> bool:
    """Check if string is an email address."""
    return bool(EMAIL_PATTERN.match(s.strip()))


def detect_ioc_type(ioc: str) -> str:
    """Detect the type of an IOC.
    
    Args:
        ioc: The IOC string to classify
        
    Returns:
        IOC type constant (IOC_TYPE_*)
    """
    ioc = ioc.strip()
    
    if not ioc:
        return IOC_TYPE_UNKNOWN
    
    # Check URL first (before domain, as URLs contain domains)
    if is_url(ioc):
        return IOC_TYPE_URL
    
    # Check hash
    hash_type = is_hash(ioc)
    if hash_type:
        return hash_type
    
    # Check email
    if is_email(ioc):
        return IOC_TYPE_EMAIL
    
    # Check IP
    if is_ipv4(ioc):
        return IOC_TYPE_IP
    
    # Check domain
    if is_domain(ioc):
        return IOC_TYPE_DOMAIN
    
    return IOC_TYPE_UNKNOWN


def normalize_ioc(ioc: str, ioc_type: Optional[str] = None) -> str:
    """Normalize an IOC to canonical format.
    
    Args:
        ioc: The IOC string to normalize
        ioc_type: Optional IOC type (will be detected if not provided)
        
    Returns:
        Normalized IOC string
    """
    ioc = ioc.strip()
    
    if not ioc_type:
        ioc_type = detect_ioc_type(ioc)
    
    # Normalize based on type
    if ioc_type == IOC_TYPE_DOMAIN:
        # Lowercase, remove trailing dot
        ioc = ioc.lower()
        if ioc.endswith('.'):
            ioc = ioc[:-1]
    
    elif ioc_type == IOC_TYPE_EMAIL:
        # Lowercase
        ioc = ioc.lower()
    
    elif ioc_type in (IOC_TYPE_HASH_MD5, IOC_TYPE_HASH_SHA1, IOC_TYPE_HASH_SHA256):
        # Lowercase hash
        ioc = ioc.lower()
    
    elif ioc_type == IOC_TYPE_URL:
        # Lowercase scheme and domain, preserve path case
        try:
            parsed = urlparse(ioc)
            # Reconstruct with normalized scheme and netloc
            scheme = parsed.scheme.lower()
            netloc = parsed.netloc.lower()
            ioc = f"{scheme}://{netloc}{parsed.path}"
            if parsed.params:
                ioc += f";{parsed.params}"
            if parsed.query:
                ioc += f"?{parsed.query}"
            if parsed.fragment:
                ioc += f"#{parsed.fragment}"
        except Exception:
            pass
    
    return ioc


def extract_sub_indicators(ioc: str, ioc_type: Optional[str] = None) -> Dict[str, List[str]]:
    """Extract sub-indicators from an IOC.
    
    For example:
    - URL -> domain
    - Email -> domain
    - Domain -> (future: IPs via resolution)
    
    Args:
        ioc: The IOC string
        ioc_type: Optional IOC type (will be detected if not provided)
        
    Returns:
        Dictionary mapping sub-indicator type to list of values
    """
    if not ioc_type:
        ioc_type = detect_ioc_type(ioc)
    
    sub_indicators = {}
    
    if ioc_type == IOC_TYPE_URL:
        try:
            parsed = urlparse(ioc)
            domain = parsed.netloc
            # Remove port if present
            if ':' in domain:
                domain = domain.split(':')[0]
            if domain and is_domain(domain):
                sub_indicators['domain'] = [domain.lower()]
        except Exception:
            pass
    
    elif ioc_type == IOC_TYPE_EMAIL:
        try:
            parts = ioc.split('@')
            if len(parts) == 2:
                domain = parts[1].lower()
                if is_domain(domain):
                    sub_indicators['domain'] = [domain]
        except Exception:
            pass
    
    return sub_indicators


def get_hash_type(ioc: str) -> Optional[str]:
    """Get the specific hash algorithm for a hash IOC.
    
    Returns:
        'md5', 'sha1', 'sha256', or None
    """
    hash_type = is_hash(ioc)
    if hash_type == IOC_TYPE_HASH_MD5:
        return 'md5'
    elif hash_type == IOC_TYPE_HASH_SHA1:
        return 'sha1'
    elif hash_type == IOC_TYPE_HASH_SHA256:
        return 'sha256'
    return None


def validate_ioc(ioc: str, expected_type: Optional[str] = None) -> Tuple[bool, str]:
    """Validate an IOC and optionally check against expected type.
    
    Args:
        ioc: The IOC string to validate
        expected_type: Optional expected IOC type to validate against
        
    Returns:
        Tuple of (is_valid, error_message)
    """
    ioc = ioc.strip()
    
    if not ioc:
        return False, "Empty IOC"
    
    detected_type = detect_ioc_type(ioc)
    
    if detected_type == IOC_TYPE_UNKNOWN:
        return False, "Unknown IOC type"
    
    if expected_type and detected_type != expected_type:
        return False, f"Expected {expected_type}, got {detected_type}"
    
    return True, ""


def format_ioc_for_display(ioc: str, ioc_type: str) -> str:
    """Format an IOC for display purposes.
    
    Args:
        ioc: The IOC string
        ioc_type: The IOC type
        
    Returns:
        Formatted IOC string with type indicator
    """
    type_labels = {
        IOC_TYPE_IP: "IP",
        IOC_TYPE_DOMAIN: "Domain",
        IOC_TYPE_URL: "URL",
        IOC_TYPE_HASH_MD5: "MD5",
        IOC_TYPE_HASH_SHA1: "SHA1",
        IOC_TYPE_HASH_SHA256: "SHA256",
        IOC_TYPE_EMAIL: "Email",
        IOC_TYPE_UNKNOWN: "Unknown",
    }
    
    label = type_labels.get(ioc_type, ioc_type)
    return f"[{label}] {ioc}"
