# diagnose_shodan.py
import os, json, sqlite3, time
from pipeline.core_enrichment import query_shodan_ip  # update path if your package name differs

TEST_IP = os.environ.get('TEST_SHODAN_IP') or '8.8.8.8'

print("Using Python:", os.sys.executable)
print("SHODAN_API_KEY present:", bool(os.environ.get('SHODAN_API_KEY')))
print("Test IP:", TEST_IP)
print("Calling query_shodan_ip()... (this will use your pipeline's function and also cache results)")

res = None
try:
    res = query_shodan_ip(TEST_IP)
    print("Returned object keys:", list(res.keys()))
    print("Sample summary:")
    for k in ('hostnames','ports','tls_cert_fingerprints','banners','error'):
        if k in res:
            v = res[k]
            if isinstance(v, list):
                print(f" - {k}: {len(v)} items; sample: {v[:3]}")
            else:
                print(f" - {k}: {v}")
except Exception as e:
    print("query_shodan_ip threw:", type(e).__name__, e)

# Now inspect DB for cached result
DB = 'threat_hunter.db'
conn = sqlite3.connect(DB)
cur = conn.cursor()
cur.execute("SELECT id, entity, source, fetched_at FROM enrichment_records WHERE entity=? AND source='shodan' ORDER BY fetched_at DESC LIMIT 1", (TEST_IP,))
row = cur.fetchone()
print("\nCached DB row for shodan (latest):", row)
if row:
    cur.execute("SELECT response FROM enrichment_records WHERE id=?", (row[0],))
    resp = cur.fetchone()[0]
    try:
        parsed = json.loads(resp)
        print("Cached response keys:", list(parsed.keys()))
    except Exception as e:
        print("Cached response JSON parse error:", e)
conn.close()
