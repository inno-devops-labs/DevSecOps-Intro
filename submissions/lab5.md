# Lab 5 — SAST + DAST

## Task 1

### ZAP Scan Comparison: Unauthenticated Baseline vs. Authenticated Active Scan (5.1 – 5.3)

```text
ZAP Scan Comparison: Authenticated vs Unauthenticated
Generated: Sat Nov 28 20:56:13 UTC 2026

Unauthenticated Scan:
  Total alerts: 10
  High: 0
  Medium: 2
  Low: 5
  Info: 3
  Unique URLs with findings: 14

Authenticated Scan:
  Total alerts: 13
  High: 2
  Medium: 4
  Low: 3
  Info: 4
  Unique URLs with findings: 21
```

- **Which run reported more alerts and higher severity:** The **authenticated scan** reported both more total alerts (**13** vs. **10**) and all the highest-severity findings (**2 `High`** and **4 `Medium`**, compared to **0 `High`** and **2 `Medium`** in the unauthenticated baseline).

### Two Alerts Found Only in the Authenticated Run
1. **`High` — `SQL Injection` (`http://juice-shop:3000/rest/products/search?q=%27%28`):** The unauthenticated `zap-baseline.py` run is strictly passive and never injects malicious payloads into query parameters, whereas the authenticated active scan actively fuzzed the product search endpoint with SQL syntax (`'(`) and confirmed a `High`-risk SQL injection flaw.
2. **`Medium` — `Session ID in URL Rewrite` (`http://juice-shop:3000/socket.io/?EIO=4&transport=polling&t=Q8Zvzxw&sid=WOd_3zfsiNPB4rxTAAHC`):** An anonymous visitor never logs in to establish an authenticated application and real-time Socket.IO session, so the authenticated session identifier (`sid`) is never issued or exposed in URL query strings during unauthenticated browsing.

### Why Raw Alert Count Misleads & CI/CD Pipeline Implications
Comparing two scans by raw alert count (`10` vs. `13`) treats low-impact informational notices the same as exploitable critical flaws, hiding the jump from **0 `High`** to **2 `High`** vulnerabilities. To a team lead, I would report the **severity breakdown (`High`/`Medium`/`Low`)**, **authenticated endpoint coverage (`21` vs. `14` unique URLs)**, and **concrete exploitability** (such as confirmed SQL Injection). Relying solely on `zap-baseline.py` in a CI/CD pipeline creates a dangerous blind spot: it neither authenticates past the login screen nor performs active fuzzing, letting severe vulnerabilities behind authentication ship undetected.
