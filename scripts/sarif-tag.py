#!/usr/bin/env python3
"""Prefix every location in a SARIF file with a label, in place.

  sarif-tag.py FILE.sarif PREFIX [IMAGE_REF]

Used for image scans: the same package path (say usr/lib/libssl.so) can appear
in several images, and the gate fingerprints by location, so each image's
findings get "image/<name>/" in front of their location. Run with `python3 -I`.

Trivy gives OS package findings the image's repository as their location
(say "bkimminich/juice-shop"), so renaming or moving the image would change
every OS finding's fingerprint. With IMAGE_REF, that location becomes
"os-packages" instead.
"""
import json
import re
import sys

path, prefix = sys.argv[1], sys.argv[2].rstrip("/") + "/"
repo_names = set()
if len(sys.argv) > 3:
    # registry/owner/name:tag@sha256:... -> owner/name, and the full form too
    repo = re.sub(r"@.*$", "", sys.argv[3])
    repo = re.sub(r":[^/]*$", "", repo)
    repo_names = {repo, repo.split("/", 1)[1] if "/" in repo and "." in repo.split("/")[0] else repo}
    repo_names |= {r.removeprefix("library/") for r in repo_names}
doc = json.load(open(path))
for run in doc.get("runs", []):
    run.pop("originalUriBaseIds", None)
    for res in run.get("results", []) or []:
        for loc in res.get("locations") or []:
            art = (loc.get("physicalLocation") or {}).setdefault("artifactLocation", {})
            uri = art.get("uri", "").lstrip("/")
            art["uri"] = prefix + ("os-packages" if uri in repo_names else uri)
            art.pop("uriBaseId", None)
json.dump(doc, open(path, "w"), indent=1)
