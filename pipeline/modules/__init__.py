# pipeline/modules/__init__.py
import importlib
import pkgutil
import inspect
from . import  # package context

def discover_modules(package_name):
    """Discover modules in the package (pipeline.modules) and return module objects keyed by name."""
    mods = {}
    pkg = importlib.import_module(package_name)
    for finder, name, ispkg in pkgutil.iter_modules(pkg.__path__):
        fullname = f"{package_name}.{name}"
        try:
            mod = importlib.import_module(fullname)
            # validate interface
            if hasattr(mod, 'name') and (hasattr(mod, 'enrich_ip') or hasattr(mod, 'enrich_domain')):
                mods[name] = mod
        except Exception:
            # skip broken modules silently (or log)
            continue
    return mods
