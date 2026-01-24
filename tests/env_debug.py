#!/usr/bin/env python3
"""
Debug configuration loading for Domain Squatting Pipeline

Run this script to diagnose configuration loading issues.
"""

import os
import sys
from pathlib import Path

def check_env_file():
    """Check .env file location and content"""
    print("=== ENVIRONMENT FILE CHECK ===")
    
    # Check current directory
    current_dir = Path.cwd()
    print(f"Current working directory: {current_dir}")
    
    # Look for .env files
    env_locations = [
        Path(".env"),
        Path.cwd() / ".env",
        Path(__file__).parent / ".env",
        Path(__file__).parent.parent / ".env"
    ]
    
    print("\nLooking for .env files...")
    found_env = None
    for env_path in env_locations:
        if env_path.exists():
            print(f"✓ Found: {env_path.absolute()}")
            if found_env is None:
                found_env = env_path
        else:
            print(f"✗ Not found: {env_path.absolute()}")
    
    if not found_env:
        print("ERROR: No .env file found!")
        return False
    
    # Check .env content
    print(f"\n=== CONTENT OF {found_env.absolute()} ===")
    try:
        content = found_env.read_text()
        lines = content.split('\n')
        
        vt_batch_line = None
        for i, line in enumerate(lines, 1):
            line = line.strip()
            if line.startswith('VT_BATCH_MAX'):
                vt_batch_line = line
                print(f"Line {i}: {line}")
                break
        
        if not vt_batch_line:
            print("ERROR: VT_BATCH_MAX not found in .env file!")
            return False
        
        # Check for common issues
        if '=' not in vt_batch_line:
            print("ERROR: Missing '=' in VT_BATCH_MAX line")
            return False
        
        key, value = vt_batch_line.split('=', 1)
        print(f"Parsed - Key: '{key.strip()}', Value: '{value.strip()}'")
        
        if key.strip() != 'VT_BATCH_MAX':
            print(f"ERROR: Key mismatch. Expected 'VT_BATCH_MAX', got '{key.strip()}'")
            return False
        
        try:
            int_value = int(value.strip())
            print(f"✓ Valid integer value: {int_value}")
        except ValueError:
            print(f"ERROR: '{value.strip()}' is not a valid integer")
            return False
            
    except Exception as e:
        print(f"ERROR reading .env file: {e}")
        return False
    
    return True

def check_environment_loading():
    """Check how environment variables are being loaded"""
    print("\n=== ENVIRONMENT VARIABLE CHECK ===")
    
    # Direct OS environment check
    vt_batch_os = os.getenv("VT_BATCH_MAX")
    print(f"os.getenv('VT_BATCH_MAX'): {vt_batch_os}")
    
    # Try loading dotenv manually
    try:
        from dotenv import load_dotenv
        print("✓ python-dotenv is available")
        
        # Load from current directory
        result = load_dotenv()
        print(f"load_dotenv() result: {result}")
        
        # Check after loading
        vt_batch_after = os.getenv("VT_BATCH_MAX")
        print(f"After load_dotenv(): {vt_batch_after}")
        
    except ImportError:
        print("ERROR: python-dotenv not installed")
        print("Run: pip install python-dotenv")
        return False
    
    return True

from pathlib import Path
import sys

def check_config_import():
    """Check configuration import"""
    print("\n=== CONFIG IMPORT CHECK ===")

    try:
        # Go up one directory (from tests/ → project root), then into src/
        src_path = (Path(__file__).parent.parent / "src").resolve()
        if src_path.exists() and str(src_path) not in sys.path:
            sys.path.insert(0, str(src_path))
            print(f"Added to path: {src_path}")

        import config  # now should work
        print(f"✓ Config imported successfully")
        print(f"VT_BATCH_MAX from config: {config.VT_BATCH_MAX}")
        print(f"VT_API_KEY set: {'Yes' if config.VT_API_KEY else 'No'}")
        print(f"BRAND_ROOTS: {config.BRAND_ROOTS}")

        return True

    except ImportError as e:
        print(f"ERROR importing config: {e}")
        return False
    except Exception as e:
        print(f"ERROR in config: {e}")
        return False

def test_manual_load():
    """Test manual environment loading"""
    print("\n=== MANUAL LOAD TEST ===")
    
    try:
        from dotenv import load_dotenv
        
        # Try different .env file locations
        env_files = [".env", "src/.env", "../.env"]
        
        for env_file in env_files:
            env_path = Path(env_file)
            if env_path.exists():
                print(f"Testing {env_path.absolute()}...")
                
                # Clear any existing value
                if "VT_BATCH_MAX" in os.environ:
                    del os.environ["VT_BATCH_MAX"]
                
                # Load specific file
                load_result = load_dotenv(env_path)
                print(f"  load_dotenv result: {load_result}")
                
                # Check value
                value = os.getenv("VT_BATCH_MAX")
                print(f"  VT_BATCH_MAX: {value}")
                
                if value:
                    try:
                        int_val = int(value)
                        print(f"  ✓ Successfully loaded: {int_val}")
                        return True
                    except ValueError:
                        print(f"  ✗ Invalid integer: {value}")
                else:
                    print(f"  ✗ No value loaded")
        
        return False
        
    except Exception as e:
        print(f"ERROR in manual load test: {e}")
        return False

def main():
    """Run all configuration diagnostics"""
    print("Domain Squatting Pipeline - Configuration Diagnostics")
    print("=" * 60)
    
    results = []
    
    # Run all checks
    results.append(("Environment File", check_env_file()))
    results.append(("Environment Loading", check_environment_loading()))
    results.append(("Config Import", check_config_import()))
    results.append(("Manual Load Test", test_manual_load()))
    
    # Summary
    print("\n" + "=" * 60)
    print("DIAGNOSTIC SUMMARY")
    print("=" * 60)
    
    all_passed = True
    for check_name, passed in results:
        status = "✓ PASS" if passed else "✗ FAIL"
        print(f"{check_name:20} {status}")
        if not passed:
            all_passed = False
    
    print("\nRECOMMENDATIONS:")
    if not all_passed:
        print("1. Ensure .env file is in the project root directory")
        print("2. Check .env file format: VT_BATCH_MAX=1000 (no spaces around =)")
        print("3. Restart your Python interpreter to clear import cache")
        print("4. Run scripts from the project root directory")
        print("5. Reinstall python-dotenv: pip install --upgrade python-dotenv")
    else:
        print("✓ Configuration appears to be working correctly")
        print("If you're still seeing issues:")
        print("1. Restart your Python interpreter")
        print("2. Delete any .pyc files: find . -name '*.pyc' -delete")
        print("3. Run from project root directory")

if __name__ == "__main__":
    main()
