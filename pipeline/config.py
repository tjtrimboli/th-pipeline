from pathlib import Path
import os


# Enhanced dotenv loading with multiple fallback locations
def load_environment():
    """Load environment variables with fallback locations and validation"""
    try:
        from dotenv import load_dotenv
    except ImportError:
        print("WARNING: python-dotenv not installed. Install with: pip install python-dotenv")
        return False
    
    # Try multiple .env file locations
    env_locations = [
        Path(".env"),                          # Current directory
        Path.cwd() / ".env",                   # Current working directory  
        Path(__file__).parent / ".env",        # Same directory as config.py
        Path(__file__).parent.parent / ".env", # Project root (if config.py is in src/)
    ]
    
    loaded = False
    for env_path in env_locations:
        if env_path.exists():
            try:
                result = load_dotenv(env_path, override=True)  # override=True to reload values
                if result:
                    loaded = True
                    if os.getenv("LOG_LEVEL", "").upper() == "DEBUG":
                        print(f"DEBUG: Loaded environment from {env_path.absolute()}")
                    break
            except Exception as e:
                if os.getenv("LOG_LEVEL", "").upper() == "DEBUG":
                    print(f"DEBUG: Failed to load {env_path}: {e}")
                continue
    
    return loaded

# Load environment variables first
env_loaded = load_environment()

# ===== CORE CONFIGURATION =====

# Optional third-party API keys
SHODAN_API_KEY = os.getenv("SHODAN_API_KEY", "")

def safe_float(value, default, name=""):
    """Safely convert environment variable to float"""
    try:
        return float(value) if value else default
    except (ValueError, TypeError):
        if name and os.getenv("LOG_LEVEL", "").upper() == "DEBUG":
            print(f"DEBUG: Invalid {name} value '{value}', using default {default}")
        return default

def safe_int(value, default, name=""):
    """Safely convert environment variable to int"""
    try:
        return int(value) if value else default
    except (ValueError, TypeError):
        if name and os.getenv("LOG_LEVEL", "").upper() == "DEBUG":
            print(f"DEBUG: Invalid {name} value '{value}', using default {default}")
        return default
    
BASE_DIR = os.path.abspath(os.path.dirname(os.path.dirname(__file__)))
DB_PATH = os.environ.get("THREAT_HUNTER_DB") or os.path.join(BASE_DIR, "threat_hunter.db")

CRT_SH_URL = "https://crt.sh/"
IPAPI_URL = "http://ip-api.com/json/{ip}"
REQUESTS_PAUSE = float(os.environ.get("THREAT_HUNTER_PAUSE", "0.35"))
CACHE_TTL_DAYS = int(os.environ.get("THREAT_HUNTER_CACHE_TTL_DAYS", "7"))
