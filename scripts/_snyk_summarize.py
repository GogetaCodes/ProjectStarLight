"""Quick summarizer for snyk JSON output."""
import json, sys
path = sys.argv[1]
sev_filter = sys.argv[2] if len(sys.argv) > 2 else "high"
with open(path, encoding="utf-8") as f:
    raw = json.load(f)
projects = raw if isinstance(raw, list) else [raw]
for p in projects:
    name = p.get("projectName") or p.get("displayTargetFile") or "?"
    vulns = [v for v in p.get("vulnerabilities", []) if v.get("severity") == sev_filter]
    if not vulns:
        continue
    print(f"\n== {name} ({len(vulns)} {sev_filter}) ==")
    seen = set()
    for v in vulns:
        key = (v["packageName"], v["version"], v["id"])
        if key in seen:
            continue
        seen.add(key)
        fix = v.get("fixedIn") or ["NO FIX"]
        intro = " > ".join(v.get("from", [])[1:]) or "direct"
        print(f"  {v['packageName']}@{v['version']}  fix={fix}  via [{intro}]  | {v['title']} ({v['id']})")
