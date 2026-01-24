from pathlib import Path
import os


# Enhanced dotenv loading with multiple fallback locations
def load_environment():
    """Load environment variables with fallback locations and validation.

    Tries multiple .env file locations in order and returns True if any .env
    is successfully loaded. If python-dotenv is not installed, prints a
    warning and returns False.
    """
    try:
        from dotenv import load_dotenv
    except ImportError:
        # Not fatal: inform user to install python-dotenv for .env support
        print(
            "WARNING: python-dotenv not installed. Install with: pip install python-dotenv"
        )
        return False

    # Candidate .env locations (in order of preference)
    env_locations = [
        Path(".env"),  # Current working directory (invocation dir)
        Path.cwd() / ".env",  # CWD fallback
        Path(__file__).parent / ".env",  # Same directory as this config.py
        Path(__file__).parent.parent
        / ".env",  # Project root (if config.py is in a package dir)
    ]

    loaded = False
    for env_path in env_locations:
        try:
            if env_path.exists():
                # override=True to ensure .env values overwrite environment for dev convenience
                result = load_dotenv(env_path, override=True)
                if result:
                    loaded = True
                    if os.getenv("LOG_LEVEL", "").upper() == "DEBUG":
                        print(f"DEBUG: Loaded environment from {env_path.absolute()}")
                    break
        except Exception as e:
            # Non-fatal — continue trying other locations; print debug if requested
            if os.getenv("LOG_LEVEL", "").upper() == "DEBUG":
                print(f"DEBUG: Failed to load {env_path}: {e}")
            continue

    return loaded


# Load environment variables first (so subsequent os.getenv picks up .env values)
env_loaded = load_environment()

# === Configuration values (read from environment after .env load) ===

# Base / DB
BASE_DIR = os.path.abspath(os.path.dirname(os.path.dirname(__file__)))
DB_PATH = os.environ.get("THREAT_HUNTER_DB") or os.path.join(
    BASE_DIR, "threat_hunter.db"
)

# External endpoints / timeouts
CRT_SH_URL = os.environ.get("CRT_SH_URL", "https://crt.sh/")
IPAPI_URL = os.environ.get("IPAPI_URL", "http://ip-api.com/json/{ip}")
REQUESTS_PAUSE = float(os.environ.get("THREAT_HUNTER_PAUSE", "0.35"))
CACHE_TTL_DAYS = int(os.environ.get("THREAT_HUNTER_CACHE_TTL_DAYS", "7"))

# Optional third-party API keys (read from env / .env)
SHODAN_API_KEY = os.environ.get("SHODAN_API_KEY")
CENSYS_API_ID = os.environ.get("CENSYS_API_ID")
CENSYS_API_SECRET = os.environ.get("CENSYS_API_SECRET")
VIRUSTOTAL_API_KEY = os.environ.get("VIRUSTOTAL_API_KEY")
SECURITYTRAILS_KEY = os.environ.get("SECURITYTRAILS_KEY")
URLSCAN_API_KEY = os.environ.get("URLSCAN_API_KEY")

# Module control: comma-separated list or use CLI flags
DEFAULT_ENABLED_MODULES = os.environ.get(
    "THREAT_HUNTER_ENABLE_MODULES", ""
)  # e.g. "shodan,censys"

# Active-probe guard: modules that actively probe (TLS harvest, port scan) should only run if allowed
ALLOW_ACTIVE_PROBES = os.environ.get("THREAT_HUNTER_ALLOW_ACTIVE", "").lower() in (
    "1",
    "true",
    "yes",
)

# Module discover path (package where optional modules live)
MODULES_PACKAGE = os.environ.get("THREAT_HUNTER_MODULES_PACKAGE", "pipeline.modules")

# Pivot engine settings
PIVOT_MAX_DEPTH = int(os.environ.get("PIVOT_MAX_DEPTH", "2"))
PIVOT_STRATEGIES = os.environ.get(
    "PIVOT_STRATEGIES", "cert,resolution,registrant"
)  # Comma-separated list
PIVOT_MAX_PER_STRATEGY = int(os.environ.get("PIVOT_MAX_PER_STRATEGY", "10"))

# Confidence and filtering
MIN_CONFIDENCE_THRESHOLD = int(os.environ.get("MIN_CONFIDENCE_THRESHOLD", "20"))

# Optional logging config default (used elsewhere if you wire logging)
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()
