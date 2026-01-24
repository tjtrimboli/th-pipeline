import os
import json
import pandas as pd
import networkx as nx

# pyvis import is optional at runtime; we'll import inside the function to allow fallback if it's broken


def ensure_outdir(outdir):
    if not os.path.exists(outdir):
        os.makedirs(outdir, exist_ok=True)


def _safe_json(obj):
    try:
        return json.dumps(obj, indent=2)
    except Exception:
        return str(obj)


def _write_fallback_html(metas, pairs, out_html):
    """Write a simple static HTML report that includes pivot links for each entity and a summary table of pairs."""
    rows = []
    for k, v in metas.items():
        rows.append(
            {
                "id": k,
                "query": v.get("query"),
                "type": v.get("type"),
                "summary": _safe_json(
                    {
                        "A": v.get("A"),
                        "whois": v.get("whois"),
                        "rdap": v.get("rdap"),
                        "certs": v.get("cert_fingerprints"),
                    }
                ),
            }
        )

    html = []
    html.append(
        "<!doctype html><html><head><meta charset='utf-8'><title>Threat Hunter - Fallback Report</title>"
    )
    html.append(
        "<style>body{font-family:Arial,Helvetica,sans-serif} table{border-collapse:collapse;width:100%} th,td{border:1px solid #ddd;padding:8px} th{background:#f3f3f3;text-align:left} .piv{margin-right:8px}</style>"
    )
    html.append("</head><body>")
    html.append("<h1>Threat Hunter — Fallback Report</h1>")
    html.append("<h2>Entities</h2>")
    html.append(
        "<table><thead><tr><th>ID</th><th>Query</th><th>Type</th><th>Summary</th><th>Pivots</th></tr></thead><tbody>"
    )

    for r in rows:
        q = r["query"]
        if r["type"] == "ip":
            rdap = f"https://rdap.arin.net/registry/ip/{q}"
            ptr_link = f"https://dns.google/resolve?name={q}&type=PTR"
            bing = f"https://www.bing.com/search?q=ip%3A{q}"
            pivots_html = (
                f"<a class='piv' target='_blank' href='{rdap}'>RDAP</a>"
                f"<a class='piv' target='_blank' href='{ptr_link}'>Reverse DNS</a>"
                f"<a class='piv' target='_blank' href='{bing}'>Bing IP search</a>"
            )
        else:
            crt = f"https://crt.sh/?q=%25.{q}"
            whois_link = f"https://whois.domaintools.com/{q}"
            search = f"https://www.bing.com/search?q=site%3A{q}"
            pivots_html = (
                f"<a class='piv' target='_blank' href='{crt}'>crt.sh</a>"
                f"<a class='piv' target='_blank' href='{whois_link}'>Whois</a>"
                f"<a class='piv' target='_blank' href='{search}'>Search</a>"
            )
        html.append(
            f"<tr><td>{r['id']}</td><td>{r['query']}</td><td>{r['type']}</td><td><pre>{r['summary']}</pre></td><td>{pivots_html}</td></tr>"
        )

    html.append("</tbody></table>")

    html.append("<h2>Pairwise Similarity (top first)</h2>")
    html.append(
        "<table><thead><tr><th>A</th><th>B</th><th>Score</th><th>Confidence</th><th>Breakdown</th></tr></thead><tbody>"
    )

    for p in sorted(pairs, key=lambda x: x.get("score", 0), reverse=True):
        br = p.get("breakdown", {})
        br_summary = (
            f"Cert:{br.get('cert_match')} ASN:{br.get('same_asn')} "
            f"RegSim:{br.get('registrant_similarity')} DomSim:{br.get('domain_similarity')} GeoKm:{br.get('geo_km')}"
        )
        html.append(
            f"<tr><td>{p.get('a')}</td><td>{p.get('b')}</td><td>{p.get('score')}</td><td>{p.get('confidence')}</td><td>{br_summary}</td></tr>"
        )

    html.append("</tbody></table>")
    html.append("</body></html>")

    with open(out_html, "w", encoding="utf-8") as fh:
        fh.write("".join(html))


def generate_report(metas, pairs, outdir="outputs"):
    """Generate JSON/CSV and an interactive HTML report (pyvis). Falls back to static HTML if pyvis/Jinja2 fail."""
    ensure_outdir(outdir)

    # write JSON
    with open(os.path.join(outdir, "results.json"), "w", encoding="utf-8") as f:
        json.dump({"meta": metas, "pairs": pairs}, f, indent=2)

    # High-level CSV
    df = pd.DataFrame(
        [
            {
                "a": p["a"],
                "b": p["b"],
                "score": p["score"],
                "confidence": p.get("confidence"),
            }
            for p in pairs
        ]
    )
    df.to_csv(os.path.join(outdir, "results.csv"), index=False)

    # Detailed CSV for triage
    rows = []
    for p in pairs:
        brk = p.get("breakdown", {})
        rows.append(
            {
                "a": p["a"],
                "b": p["b"],
                "score": p["score"],
                "confidence": p.get("confidence"),
                "cert_match": brk.get("cert_match"),
                "cert_contrib": brk.get("cert_contrib"),
                "same_ip": brk.get("same_ip"),
                "same_ip_contrib": brk.get("same_ip_contrib"),
                "same_asn": brk.get("same_asn"),
                "same_asn_contrib": brk.get("same_asn_contrib"),
                "registrant_similarity": brk.get("registrant_similarity"),
                "registrant_contrib": brk.get("registrant_contrib"),
                "domain_similarity": brk.get("domain_similarity"),
                "domain_contrib": brk.get("domain_contrib"),
                "geo_km": brk.get("geo_km"),
                "geo_contrib": brk.get("geo_contrib"),
                "ptr_similarity": brk.get("ptr_similarity"),
                "ptr_contrib": brk.get("ptr_contrib"),
                "shodan_hostname_similarity": brk.get("shodan_hostname_similarity"),
                "shodan_hostname_contrib": brk.get("shodan_hostname_contrib"),
            }
        )
    df2 = pd.DataFrame(rows)
    df2.to_csv(os.path.join(outdir, "results_detailed.csv"), index=False)

    out_html = os.path.join(outdir, "report.html")

    # Try to create an interactive pyvis graph; if anything fails, fall back to static HTML
    try:
        from pyvis.network import Network

        G = nx.Graph()
        # add nodes
        for k, v in metas.items():
            title = _safe_json(v)
            G.add_node(k, label=v.get("query"), title=title)

        # add edges using pairs (so we keep the hover text coherent)
        for p in pairs:
            a = p["a"]
            b = p["b"]
            score = p["score"]
            brk = p.get("breakdown", {})
            parts = []
            parts.append(f"Score: {score} ({p.get('confidence')})")
            parts.append(
                f"Cert match: {brk.get('cert_match')} (+{brk.get('cert_contrib',0)})"
            )
            parts.append(
                f"Same IP: {brk.get('same_ip')} (+{brk.get('same_ip_contrib',0)})"
            )
            parts.append(
                f"Same ASN: {brk.get('same_asn')} (+{brk.get('same_asn_contrib',0)})"
            )
            parts.append(
                f"Registrant sim: {brk.get('registrant_similarity')} (+{brk.get('registrant_contrib',0)})"
            )
            parts.append(
                f"Domain sim: {brk.get('domain_similarity')} (+{brk.get('domain_contrib',0)})"
            )
            parts.append(f"Geo km: {brk.get('geo_km')} (+{brk.get('geo_contrib',0)})")
            hover = "\n".join(parts)

            # only add visually-significant edges to the graph (adjust threshold as needed)
            if score >= 20:
                G.add_edge(a, b, weight=score, title=hover)

        net = Network(height="800px", width="100%", notebook=False)
        for n, d in G.nodes(data=True):
            net.add_node(n, label=d.get("label"), title=d.get("title"), shape="dot")
        for u, v, d in G.edges(data=True):
            net.add_edge(u, v, value=d.get("weight", 1), title=d.get("title", ""))

        # Use generate_html instead of show to avoid template rendering issues
        html_content = net.generate_html()
        with open(out_html, "w", encoding="utf-8") as f:
            f.write(html_content)
        return out_html

    except Exception as exc:
        print("Warning: pyvis rendering failed — writing fallback HTML. Error:", exc)
        _write_fallback_html(metas, pairs, out_html)
        return out_html
