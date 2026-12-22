#!/bin/bash
# Compares authenticated and unauthenticated ZAP JSON reports.

set -e

NOAUTH="${1:-labs/lab5/results/baseline-report.json}"
AUTH="${2:-labs/lab5/results/auth-report.json}"
OUT="${3:-labs/lab5/results/zap-comparison.txt}"

mkdir -p "$(dirname "$OUT")"

parse_report() {
    local file="$1"
    local label="$2"

    if [ ! -f "$file" ]; then
        echo "$label: report not found ($file)"
        return 1
    fi

    echo "$label:"
    python3 - "$file" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as f:
    data = json.load(f)

sites = data.get("site", [])
by_risk = {"3": 0, "2": 0, "1": 0, "0": 0}
risk_names = {
    "3": "High",
    "2": "Medium",
    "1": "Low",
    "0": "Info"
}
urls = set()
total_alerts = 0

for site in sites:
    for alert in site.get("alerts", []):
        risk = str(alert.get("riskcode", "0"))
        by_risk[risk] = by_risk.get(risk, 0) + 1
        total_alerts += 1

        for instance in alert.get("instances", []):
            uri = instance.get("uri")
            if uri:
                urls.add(uri)

print(f"  Total alerts: {total_alerts}")
for code in ["3", "2", "1", "0"]:
    print(f"  {risk_names[code]}: {by_risk.get(code, 0)}")
print(f"  Unique URLs with findings: {len(urls)}")
PY
}

{
    echo "ZAP Scan Comparison: Authenticated vs Unauthenticated"
    echo "Generated: $(date)"
    echo
    parse_report "$NOAUTH" "Unauthenticated Scan"
    echo
    parse_report "$AUTH" "Authenticated Scan"
} | tee "$OUT"

echo
echo "Saved to: $OUT"
