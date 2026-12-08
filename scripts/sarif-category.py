#!/usr/bin/env python3
"""Give every SARIF run in a directory its own code scanning category.

  sarif-category.py DIR

GitHub code scanning rejects an upload with several runs from the same tool
in the same category (since July 2025). The lab has two Trivy reports
(config and image) and two Grype reports (source and image), so each file's
runs get automationDetails.id = "<file stem>/", which the upload uses as the
category. Run with `python3 -I`.
"""
import json
import pathlib
import sys

for p in sorted(pathlib.Path(sys.argv[1]).glob("*.sarif")):
    doc = json.loads(p.read_text())
    runs = doc.get("runs", [])
    for i, run in enumerate(runs):
        cat = p.stem if len(runs) == 1 else f"{p.stem}-{i}"
        run["automationDetails"] = {"id": f"{cat}/"}
    p.write_text(json.dumps(doc))
    print(f"{p.name}: category {p.stem}")
