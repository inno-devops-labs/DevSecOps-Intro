# Lab 7 — Container & Kubernetes Security

## Task 1
* **Counts:** 15 CRITICAL (12 fixable), 128 HIGH (127 fixable).
* **Grype vs Trivy:** Lab 4 Grype totals were not kept. Differences arise because Trivy and Grype match different vulnerability feeds and advisory metadata.
* **Top 10 Fixable:**
  1. CRITICAL CVE-2026-137199 cross-spawn 7.0.6 -> 7.1.0, 6.0.7
  2. CRITICAL CVE-2023-46233 crypto-js 3.3.0 -> 4.2.0
  3. CRITICAL CVE-2026-71851 crypto-js 3.3.0 -> 4.0.0
  4. CRITICAL CVE-2026-106445 handlebars 4.7.9 -> 4.7.10
  5. CRITICAL CVE-2026-106446 handlebars 4.7.9 -> 4.7.10
  6. CRITICAL CVE-2015-9235 jsonwebtoken 0.1.0 -> 4.2.2
  7. CRITICAL CVE-2015-9235 jsonwebtoken 0.4.0 -> 4.2.2
  8. CRITICAL CVE-2019-10744 lodash 2.4.2 -> 4.17.12
  9. CRITICAL CVE-2026-90711 proxy-addr 2.0.7 -> 2.0.8
  10. CRITICAL CVE-2026-59873 tar 4.4.19 -> 7.5.19
* **Dockerfile Findings:** DS-0001 (latest tag allows unpinned builds), DS-0002 (root user gives full container privileges on compromise), DS-0004 (exposed port 22 invites brute-force), DS-0026 (missing HEALTHCHECK hides hung processes).
* **Unfixable CVEs:** Apply compensating controls like network policies, WAF rules, and read-only filesystems, and verify reachability. Tell management zero CVEs is unrealistic in large dependency trees, so risk is managed by isolating unpatchable components.

## Task 2
* **Namespace & SecurityContext:** Enforced `restricted` labels; pod runs as `runAsNonRoot: true`, `runAsUser: 65532`, `seccompProfile: RuntimeDefault`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`.
* **Running Proof:** Pod `juice-shop-6976b987d5-s72cd` is `1/1 Running` with UID `65532` verified via `kubectl get pod -o jsonpath`.
* **Trivy Comparison:** `juice-plain` had 15C/128H vulns and 3H misconfigs; `juice-shop` had 15C/128H vulns and 1H misconfig. Vulnerabilities match because the image is identical, while misconfigs dropped due to hardening.
* **Controls:** `restricted` blocked running without `seccompProfile` and `drop: ["ALL"]`; voluntarily added `NetworkPolicy` and pinned image digest.

## Bonus
* **Write Paths (`docker diff`):** `/juice-shop/data`, `/juice-shop/logs`, `/juice-shop/ftp`, `/juice-shop/frontend/dist/frontend`, `/juice-shop/.well-known`, plus `/tmp`.
* **Volume Layout & Seeded Dirs:** Used `emptyDir` mounts for all writable paths and a Node `initContainer` (`fs.cpSync`) to pre-populate `data`, `ftp`, `frontend`, and `.well-known` so shipped assets are not hidden.
* **Proof:** Pod `juice-shop-6976b987d5-s72cd` is `1/1 Running` with `readOnlyRootFilesystem: true` and returned `HTTP Status: 200` via `kubectl port-forward`.
