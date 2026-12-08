#!/usr/bin/env python3
"""Convert a DAST SARIF file so GitHub code scanning accepts it.

  sarif-for-github.py IN.sarif OUT.sarif

Code scanning only accepts file locations and rejects http(s) URIs
("SARIF URI scheme "http" did not match the checkout URI scheme "file"").
This rewrites each URL location into a pseudo path under dast/, e.g.
  http://127.0.0.1:3000/rest/products/search?q=x  ->  dast/127.0.0.1-3000/rest/products/search
and adds the full URL to the result message so nothing is lost.
The original file is left unchanged for the gate. Run with `python3 -I`.
"""
import json
import re
import sys
import urllib.parse


def url_to_path(url):
    u = urllib.parse.urlsplit(url)
    host = u.netloc.replace(":", "-") or "unknown-host"
    path = re.sub(r"[^A-Za-z0-9._/~-]", "_", u.path.strip("/")) or "_root"
    return f"dast/{host}/{path}"


def main():
    src, dst = sys.argv[1], sys.argv[2]
    doc = json.load(open(src))
    for run in doc.get("runs", []):
        run.pop("originalUriBaseIds", None)
        for res in run.get("results", []) or []:
            urls = []
            for loc in res.get("locations") or []:
                art = (loc.get("physicalLocation") or {}).get("artifactLocation") or {}
                uri = art.get("uri", "")
                if re.match(r"^https?://", uri):
                    urls.append(uri)
                    art["uri"] = url_to_path(uri)
                    art.pop("uriBaseId", None)
            if urls:
                msg = res.setdefault("message", {})
                msg["text"] = (msg.get("text") or "").rstrip() + "\n\nURL: " + ", ".join(sorted(set(urls)))
        # Artifacts listed at run level carry URLs too
        for art in run.get("artifacts", []) or []:
            loc = art.get("location") or {}
            if re.match(r"^https?://", loc.get("uri", "")):
                loc["uri"] = url_to_path(loc["uri"])
                loc.pop("uriBaseId", None)
    json.dump(doc, open(dst, "w"), indent=1)


if __name__ == "__main__":
    main()
