"""Summarize a bandit JSON report."""
import json, sys
path = sys.argv[1] if len(sys.argv) > 1 else "bandit-results.json"
with open(path, encoding="utf-8") as f:
    d = json.load(f)
totals = d.get("metrics", {}).get("_totals", {})
print(f"LOC scanned: {int(totals.get('loc',0))}")
print(f"Severity  HIGH={int(totals.get('SEVERITY.HIGH',0))}  "
      f"MED={int(totals.get('SEVERITY.MEDIUM',0))}  "
      f"LOW={int(totals.get('SEVERITY.LOW',0))}")
print(f"Confidence HIGH={int(totals.get('CONFIDENCE.HIGH',0))}  "
      f"MED={int(totals.get('CONFIDENCE.MEDIUM',0))}  "
      f"LOW={int(totals.get('CONFIDENCE.LOW',0))}")
results = d.get("results", [])
order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
results.sort(key=lambda r: (order.get(r["issue_severity"], 9),
                            order.get(r["issue_confidence"], 9)))
for r in results:
    print(f"  [{r['issue_severity']:<6}/{r['issue_confidence']:<6}] "
          f"{r['test_id']} {r['filename']}:{r['line_number']} - "
          f"{r['issue_text'][:120]}")
print(f"TOTAL findings: {len(results)}")
