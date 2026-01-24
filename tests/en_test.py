from ..pipeline import config

print("env_loaded:", getattr(config, 'env_loaded', None))
print("SHODAN_API_KEY:", bool(config.SHODAN_API_KEY))
print("DB_PATH:", config.DB_PATH)
print("MODULES_PACKAGE:", config.MODULES_PACKAGE)
print("ALLOW_ACTIVE_PROBES:", config.ALLOW_ACTIVE_PROBES)
