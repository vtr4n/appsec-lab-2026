#!/usr/bin/env python3
"""Prefix every location in a SARIF file with a label, in place.

  sarif-tag.py FILE.sarif PREFIX

Used for image scans: the same package path (say usr/lib/libssl.so) can appear
in several images, and the gate fingerprints by location, so each image's
findings get "image/<name>/" in front of their location. Run with `python3 -I`.
"""
import json
import sys

path, prefix = sys.argv[1], sys.argv[2].rstrip("/") + "/"
doc = json.load(open(path))
for run in doc.get("runs", []):
    run.pop("originalUriBaseIds", None)
    for res in run.get("results", []) or []:
        for loc in res.get("locations") or []:
            art = (loc.get("physicalLocation") or {}).setdefault("artifactLocation", {})
            art["uri"] = prefix + art.get("uri", "").lstrip("/")
            art.pop("uriBaseId", None)
json.dump(doc, open(path, "w"), indent=1)
