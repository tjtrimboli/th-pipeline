# Module Auto-Detection Update

## Changes Implemented

### 1. Automatic Module Detection
**Before:** Users had to explicitly enable each module via `--enable-modules` or `THREAT_HUNTER_ENABLE_MODULES`

**After:** Modules are automatically detected and enabled if they have API keys configured

### 2. Updated Module Logic

**Modified Files:**
- `pipeline/main.py` - Updated module enablement logic
- `pipeline/modules/shodan.py` - Simplified enabled() function
- `pipeline/modules/virustotal.py` - Simplified enabled() function  
- `pipeline/modules/urlscan.py` - Simplified enabled() function
- `README.md` - Added auto-detection documentation
- `.env.example` - Updated with auto-detection notes

### 3. New CLI Option

Added `--no-modules` flag to disable all enrichment modules:
```bash
hunt -t targets.txt -o outputs --no-modules
```

## Usage Examples

### Auto-Detection (Default Behavior)
```bash
# Automatically enables all modules with API keys configured
hunt -t targets.txt -o outputs --allow-active
```

**Output:**
```
Module enabled (auto-detected): shodan
Module enabled (auto-detected): virustotal
```

### Explicit Module Selection
```bash
# Only enable specific modules
hunt -t targets.txt -o outputs --enable-modules shodan
```

**Output:**
```
Module enabled (explicit): shodan
```

### Disable All Modules
```bash
# Use core enrichment only, no API modules
hunt -t targets.txt -o outputs --no-modules
```

**Output:**
```
--no-modules flag set, skipping all enrichment modules
```

## How It Works

1. **Auto-Detection Mode (default):**
   - Pipeline discovers all available modules
   - Checks each module's `enabled()` function
   - Module returns `True` if it has credentials configured
   - All modules with credentials are automatically enabled

2. **Explicit Mode:**
   - User specifies modules via `--enable-modules` or `THREAT_HUNTER_ENABLE_MODULES`
   - Only those modules are checked for credentials
   - Other modules are skipped

3. **No Modules Mode:**
   - `--no-modules` flag bypasses all module checks
   - Only core enrichment is performed

## Module enabled() Function

**Before:**
```python
def enabled(config, args):
    # Check if explicitly requested
    requested = ...check CLI and env...
    if name not in requested:
        return False
    # Then check credentials
    key = getattr(config, "SHODAN_API_KEY", None)
    return bool(key)
```

**After:**
```python
def enabled(config, args):
    """Check if module can be enabled (has API key)."""
    key = getattr(config, "SHODAN_API_KEY", None)
    return bool(key)
```

The logic is now much simpler - modules just report if they can be enabled, and the main pipeline decides whether to use them.

## Benefits

✅ **Easier to use** - No need to explicitly enable each module
✅ **Automatic detection** - Modules work as soon as you add API keys
✅ **Still flexible** - Can explicitly choose modules or disable all
✅ **Cleaner code** - Simpler module interface

## Configuration

In `.env`:
```bash
# Just add your API keys - modules auto-enable
SHODAN_API_KEY=your_key_here
VIRUSTOTAL_API_KEY=your_key_here
URLSCAN_API_KEY=your_key_here

# Optional: Explicitly set default modules (overrides auto-detection)
# THREAT_HUNTER_ENABLE_MODULES=shodan,virustotal
```

## Testing Results

✅ Auto-detection: Shodan and VirusTotal enabled automatically
✅ Explicit selection: Only Shodan enabled when specified
✅ No modules: All modules skipped with `--no-modules`
