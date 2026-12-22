#!/usr/bin/env python3
"""Refresh the sample findings on the project page and the sample report.

Runs the Raqib engine over the exposed account of each cloud in samples/ and writes
the findings into docs/index.html, then writes the AWS one as docs/report.html, in
the same form as `raqib.py audit --html`. Run it after a change to the checks:

    python3 docs/build_explorer.py
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from raqib import audit  # noqa: E402
from raqib.lib import report  # noqa: E402

CLOUDS = ["aws", "azure", "gcp", "k8s"]
SEVERITY = ["critical", "high", "medium", "low"]
DATA = re.compile(r'(<script type="application/json" id="sample">)(.*?)(</script>)', re.S)


def read_sample(cloud):
    with open(os.path.join(ROOT, "samples", cloud, "vulnerable.json"), encoding="utf-8") as fh:
        return audit(json.load(fh), cloud=cloud)


def sample():
    """Every finding of the four accounts, worst first, with what the page shows of it."""
    out = []
    for cloud in CLOUDS:
        for f in read_sample(cloud)[0]:
            who = f.get("principal") or {}
            tech = f.get("technique") or {}
            out.append({
                "cloud": cloud, "tactic": f["tactic"], "severity": f["severity"], "title": f["title"],
                "kind": who.get("kind", ""), "who": who.get("name", ""), "detail": f["detail"], "fix": f["fix"],
                "technique": (tech.get("id", "") + " " + tech.get("name", "")).strip(),
            })
    out.sort(key=lambda f: SEVERITY.index(f["severity"]))
    return out


def write_page(findings):
    path = os.path.join(HERE, "index.html")
    with open(path, encoding="utf-8") as fh:
        page = fh.read()
    rows = ",\n".join(json.dumps(f, ensure_ascii=False).replace("</", "<\\/") for f in findings)
    page, n = DATA.subn(lambda m: m[1] + "[\n" + rows + "\n]" + m[3], page)
    if n != 1:
        sys.exit("docs/index.html has no place for the sample")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(page)


def write_report():
    findings, summary, _ = read_sample("aws")
    meta = {"title": "AWS exposure report, sample account", "source": "samples/aws/vulnerable.json", "cloud": "aws"}
    page = report.html_report(findings, summary, meta)
    home = '<p>What <code>raqib.py audit --html</code> writes for a made up account. <a href="./" style="color: inherit">Back to Raqib</a></p>\n</div></header>'
    page = page.replace("</div></header>", home, 1)
    with open(os.path.join(HERE, "report.html"), "w", encoding="utf-8") as fh:
        fh.write(page + "\n")


if __name__ == "__main__":
    found = sample()
    write_page(found)
    write_report()
    print(len(found), "findings written to docs/index.html, and docs/report.html")
