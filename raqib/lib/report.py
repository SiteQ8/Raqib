"""Turn findings into something to read: a terminal report, a JSON document, or a
self-contained HTML page. The HTML is one file with no assets, so it can be
attached to a ticket or opened anywhere.

The report is deliberately plain about what it is. A finding says what a permission
would allow. It is not proof the permission was used, and a clean report means the
export named nothing these rules look for, not that the account is secure.
"""

import html
import json

SEV_ORDER = ["critical", "high", "medium", "low"]
SEV_TERMINAL = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW"}


def _use_color(stream):
    try:
        return stream.isatty()
    except Exception:
        return False


COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[90m", "reset": "\033[0m", "dim": "\033[90m", "bold": "\033[1m"}


def terminal(findings, summary, meta, stream):
    color = _use_color(stream)

    def c(key, text):
        return (COLORS.get(key, "") + text + COLORS["reset"]) if color else text

    lines = []
    title = meta.get("title") or "IAM exposure report"
    lines.append(c("bold", title))
    lines.append("")
    if not findings:
        lines.append("  nothing to flag by the rules Raqib checks")
    else:
        for f in findings:
            who = ""
            if f.get("principal"):
                who = "  " + f["principal"]["kind"] + " " + f["principal"]["name"]
            lines.append("  " + c(f["severity"], SEV_TERMINAL[f["severity"]].ljust(9)) + f["title"] + who)
            lines.append("          " + f["detail"])
            lines.append(c("dim", "          fix: " + f["fix"]))
            tech = f.get("technique")
            tline = "          defends against: " + f.get("tactic", "")
            if tech:
                tline += "  " + tech["id"] + " " + tech["name"]
            lines.append(c("dim", tline))
            lines.append("")
    cc = summary["counts"]
    lines.append("  " + ", ".join(str(cc[s]) + " " + s for s in SEV_ORDER))
    lines.append("  " + str(summary["principals_with_findings"]) + " of " + str(summary["principals"]) + " principals have a finding")
    lines.append("")
    lines.append(c("dim", "  A finding says what a permission would allow, not that it was used. A clean"))
    lines.append(c("dim", "  report means the export named nothing these rules look for."))
    stream.write("\n".join(lines) + "\n")


def as_json(findings, summary, meta):
    return json.dumps({
        "title": meta.get("title"),
        "source": meta.get("source"),
        "summary": summary,
        "findings": findings,
    }, indent=2)


# the page an export turns into: one file, no assets, and it prints as it looks
_PAGE_STYLE = """
:root { --ground: #ffffff; --panel: #ffffff; --deep: #13294b; --ink: #10203a; --soft: #4a5a70; --line: #d5dce6; --edge: #8694a8;
  --critical: #a8241b; --high: #97480a; --medium: #6b5710; --low: #46617a; }
* { box-sizing: border-box; }
body { margin: 0; background: var(--ground); color: var(--ink); font: 400 16px/1.6 system-ui, -apple-system, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif; }
h1, h2, p, dl, dd { margin: 0; }
header { background: var(--deep); color: var(--panel); }
.wrap { width: min(980px, 100% - 40px); margin-inline: auto; }
header .wrap { padding-block: 34px 30px; }
h1 { font-size: 28px; line-height: 1.25; }
header p { margin-top: 6px; }
.counts { display: flex; flex-wrap: wrap; gap: 14px 44px; padding-block: 26px 8px; }
.counts div { display: flex; flex-direction: column-reverse; }
.counts dt { color: var(--soft); font-size: 15px; }
.counts dd { font-weight: 700; font-size: 32px; line-height: 1.15; }
.finding { padding-block: 22px; border-top: 1px solid var(--line); break-inside: avoid; }
.finding:first-of-type { border-top-color: var(--edge); }
.head { display: flex; flex-wrap: wrap; align-items: baseline; gap: 2px 14px; }
h2 { font-size: 18px; line-height: 1.4; }
.level { font-weight: 700; font-size: 15px; }
.critical { color: var(--critical); } .high { color: var(--high); } .medium { color: var(--medium); } .low { color: var(--low); }
.who { color: var(--soft); font-size: 15px; overflow-wrap: anywhere; }
.finding p { max-width: 76ch; margin-top: 8px; }
.meta { color: var(--soft); font-size: 14px; overflow-wrap: anywhere; }
.clean, .note { padding-block: 22px; border-top: 1px solid var(--edge); }
.note { margin-top: 10px; padding-bottom: 48px; color: var(--soft); font-size: 15px; }
@media (max-width: 640px) { .level, .who { flex-basis: 100%; } .counts { gap: 14px 32px; } }
@media print { body { background: none; } header { background: none; color: var(--ink); border-bottom: 2px solid var(--ink); } }
"""


def html_report(findings, summary, meta):
    e = html.escape
    title = meta.get("title") or "IAM exposure report"
    counts = "".join(
        f'<div><dt>{s.capitalize()}</dt><dd class="{s}">{summary["counts"][s]}</dd></div>' for s in SEV_ORDER
    )
    rows = []
    for f in findings:
        who = f.get("principal")
        tech = f.get("technique")
        about = [f.get("tactic", "").capitalize()]
        if tech:
            about.append("ATT&CK " + tech["id"] + " " + tech["name"])
        refs = "".join(f'<p class="meta">{e(r[:1].upper() + r[1:])}</p>' for r in f.get("refs") or [])
        rows.append(
            '<section class="finding">'
            f'<div class="head"><span class="level {f["severity"]}">{f["severity"].capitalize()}</span>'
            f'<h2>{e(f["title"])}</h2>'
            + (f'<span class="who">{e(who["kind"])} {e(who["name"])}</span>' if who else "")
            + f'</div><p>{e(f["detail"][:1].upper() + f["detail"][1:])}</p><p><b>How to close it:</b> {e(f["fix"])}</p>'
            f'<p class="meta">{e(", ".join(a for a in about if a))}</p>{refs}</section>'
        )
    if not rows:
        rows.append('<p class="clean">None of the checks matched this export.</p>')
    source = f', read from {e(meta["source"])}' if meta.get("source") else ""

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)}</title>
<style>{_PAGE_STYLE}</style>
</head>
<body>
<header><div class="wrap">
<h1>{e(title)}</h1>
<p>{summary["principals_with_findings"]} of {summary["principals"]} principals have a finding{source}</p>
</div></header>
<main class="wrap">
<dl class="counts">{counts}</dl>
{"".join(rows)}
<p class="note">A finding says what a permission would allow, not that it was used. A report with no findings means that none of the checks matched, not that the account is secure. Written by Raqib, which only reads.</p>
</main>
</body>
</html>"""


def sarif(findings, meta):
    """Emit SARIF 2.1.0 so findings can be uploaded to code scanning.

    There is no source line to point at, so every result is attached to the export
    file, which lets a security tab group them under the audited account.
    """
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    source = meta.get("source") or "iam-export.json"
    rules_seen = {}
    results = []
    for f in findings:
        rule_id = "raqib/" + f.get("tactic", "finding").replace(" ", "-") + "/" + f["id"]
        tech = f.get("technique") or {}
        if rule_id not in rules_seen:
            rules_seen[rule_id] = {
                "id": rule_id,
                "name": f["title"],
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": f["fix"]},
                "properties": {"tags": [t for t in [f.get("tactic"), tech.get("id")] if t]},
            }
        who = ""
        if f.get("principal"):
            who = f["principal"]["kind"] + " " + f["principal"]["name"] + ": "
        results.append({
            "ruleId": rule_id,
            "level": level.get(f["severity"], "warning"),
            "message": {"text": who + f["detail"] + " Fix: " + f["fix"]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": source},
                    "region": {"startLine": 1},
                }
            }],
            "properties": {"severity": f["severity"], "tactic": f.get("tactic"), "technique": tech.get("id")},
            "partialFingerprints": {"raqib": rule_id + "|" + (f.get("principal") or {}).get("arn", "")},
        })
    doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Raqib",
                "informationUri": "https://github.com/SiteQ8/Raqib",
                "rules": list(rules_seen.values()),
            }},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2)
