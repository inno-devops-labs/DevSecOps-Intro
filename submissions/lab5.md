# Lab 5 — SAST and DAST: Reading the Code, Then Watching It Run

## Environment and scope

- **Application:** OWASP Juice Shop v20.0.0
- **DAST tool:** OWASP ZAP 2.17.1
- **SAST tool:** Semgrep
- **Branch:** `feature/lab5`
- **Target:** `http://juice-shop:3000`

The baseline ZAP scan was unauthenticated and passive, with a short spider. The authenticated scan used spidering, AJAX spidering, passive scanning, and active scanning. Because the scans used different coverage and scan techniques, differences between their findings cannot be attributed to authentication alone.

---

## Task 1 — ZAP results

### 1.1 Severity counts

| Risk level | Baseline scan | Authenticated scan |
|---|---:|---:|
| High | 0 | 2 |
| Medium | 2 | 4 |
| Low | 5 | 3 |
| Informational | 3 | 3 |
| **Total alert groups** | **10** | **12** |

The baseline report contained findings on 14 unique URLs. The authenticated report contained findings on 21 unique URLs.

**Scan duration:** The actual elapsed duration for either scan was not captured in the available logs. The report-generation timestamps are not reliable measurements of scan duration, so no duration is claimed here. The lab instructions estimate approximately 2–3 minutes for the baseline scan and 10–20 minutes for the authenticated scan; these are expected durations, not measured results.

### 1.2 Comparison

The authenticated report contained more alert groups overall: 12 compared with 10 in the baseline report. It also identified the more serious findings because it reported two High-risk findings, while the baseline reported none. Those High-risk findings were SQL Injection and Vulnerable JS Library.

Alert count alone is a poor measure of security because it does not communicate severity, exploitability, impact, duplicate instances, or the amount of application coverage. A team lead should receive a risk-ranked report showing the affected component and URL, reproducible evidence, business impact, confidence, and recommended remediation. A pipeline whose only DAST step is `zap-baseline.py` against staging may miss issues that require active testing, AJAX coverage, or authenticated workflows. The pipeline should therefore supplement baseline scanning with appropriate authenticated and active testing.

### 1.3 Findings present in the authenticated report but absent from baseline

The following are examples of findings reported by the authenticated scan but not by the baseline report:

| Finding | Risk | Reported URL |
|---|---|---|
| SQL Injection | High | `GET /rest/products/search?q=%27%28` |
| Vulnerable JS Library | High | `GET /chunk-GJJPXCX3.js` |

**Authentication limitation:** These are findings present only in the authenticated-scan report; the available evidence does not establish that anonymous users are unable to reach the associated resources. The authenticated scan also performed active scanning and AJAX spidering, unlike the passive baseline scan. Therefore, it would be inaccurate to claim that these findings were discovered only because authentication granted access.

Unauthenticated requests were tested directly:

- `GET /rest/products/search?q=test` returned `HTTP 200 OK`.
- `GET /rest/admin/application-configuration` returned `HTTP 200 OK`.
- `GET /rest/continue-code` returned `HTTP 200 OK`.

These tests demonstrate that the tested endpoints were reachable without authentication in this environment. The requested explanation of why anonymous users cannot reach two authenticated-only findings cannot be supported by the current evidence. Additional scan evidence or a controlled access test would be required to make that claim.

---

## Task 2 — Semgrep results

### 2.1 Severity and scan errors

The Semgrep JSON report contained 27 raw findings:

| Severity | Finding count |
|---|---:|
| ERROR | 13 |
| WARNING | 14 |
| **Total** | **27** |

The report also recorded **42 scan/parser errors**. These errors should be considered when interpreting the results because they may indicate files or portions of the source that were not analyzed successfully.

Four of the six SQL injection findings were located under `data/static/codefixes/`, which contains teaching examples. Those examples were excluded from the application-level analysis below.

### 2.2 Rule counts

| Semgrep rule | Raw findings |
|---|---:|
| `javascript.sequelize.security.audit.sequelize-injection-express.express-sequelize-injection` | 6 |
| `yaml.github-actions.security.run-shell-injection.run-shell-injection` | 5 |
| `yaml.github-actions.security.github-actions-mutable-action-tag.github-actions-mutable-action-tag` | 4 |
| `javascript.express.security.audit.express-res-sendfile.express-res-sendfile` | 4 |
| `javascript.express.security.audit.express-check-directory-listing.express-check-directory-listing` | 4 |
| `yaml.github-actions.security.gha-curl-pipe-shell.gha-curl-pipe-shell` | 1 |
| `javascript.jsonwebtoken.security.jwt-hardcode.hardcoded-jwt-secret` | 1 |
| `javascript.express.security.audit.express-open-redirect.express-open-redirect` | 1 |
| `javascript.lang.security.audit.code-string-concat.code-string-concat` | 1 |
| **Total** | **27** |

### 2.3 Application and workflow findings after excluding teaching snippets

The following locations identify the findings relevant to the application and its workflows:

| File and line | Finding | Severity |
|---|---|---|
| `.github/workflows/ci.yml:202` | Mutable GitHub Actions tag | WARNING |
| `.github/workflows/ci.yml:372` | Downloaded script piped to shell | ERROR |0
| `.github/workflows/codeql-analysis.yml:23` | Mutable GitHub Actions tag | WARNING |
| `.github/workflows/codeql-analysis.yml:34` | Mutable GitHub Actions tag | WARNING |
| `.github/workflows/codeql-analysis.yml:36` | Mutable GitHub Actions tag | WARNING |
| `.github/workflows/update-challenges-ebook.yml:22` | Shell injection risk | ERROR |
| `.github/workflows/update-challenges-www-legacy.yml:27` | Shell injection risk | ERROR |
| `.github/workflows/update-challenges-www-legacy.yml:36` | Shell injection risk | ERROR |
| `.github/workflows/update-challenges-www.yml:27` | Shell injection risk | ERROR |
| `.github/workflows/update-challenges-www.yml:36` | Shell injection risk | ERROR |
| `lib/insecurity.ts:56` | Hardcoded JWT secret | WARNING |
| `routes/fileServer.ts:33` | `res.sendFile` path handling | WARNING |
| `routes/keyServer.ts:14` | `res.sendFile` path handling | WARNING |
| `routes/logfileServer.ts:14` | `res.sendFile` path handling | WARNING |
| `routes/login.ts:34` | SQL injection | ERROR |
| `routes/search.ts:23` | SQL injection | ERROR |
| `routes/redirect.ts:19` | Open redirect | WARNING |
| `routes/userProfile.ts:61` | Code string concatenation | ERROR |
| `server.ts:269` | Directory listing | WARNING |
| `server.ts:273` | Directory listing | WARNING |
| `server.ts:277` | Directory listing | WARNING |
| `server.ts:281` | Directory listing | WARNING |

### 2.4 CI/CD security finding

One important workflow finding is `.github/workflows/ci.yml:372`, identified by the rule:

`yaml.github-actions.security.gha-curl-pipe-shell.gha-curl-pipe-shell`

Piping a remotely downloaded script directly into a shell can execute unreviewed code in the CI runner. This creates a software supply-chain risk because a compromised or changed remote script could execute with the permissions available to the workflow. A safer approach is to download the script as a separate artifact, verify its integrity using a trusted checksum or signature, review the source, and only then execute it. GitHub Actions dependencies should also be pinned to full commit SHAs rather than mutable version tags.

This connects to secure CI/CD practices: the workflow itself is part of the software supply chain and must be protected against untrusted code and mutable dependencies.

### 2.5 False-positive analysis

**Candidate finding:** `routes/fileServer.ts:33`

**Rule:** `javascript.express.security.audit.express-res-sendfile.express-res-sendfile`

**Severity:** WARNING

The rule warns that user-controlled input reaches `res.sendFile`, potentially allowing path traversal. The surrounding implementation applies several restrictions before sending the file:

- It rejects file names containing a forward slash.
- It allows only `.md` and `.pdf` extensions, or the exact filename `incident-support.kdbx`.
- It removes poison null bytes before resolving the path.
- The inspected FTP directory contained no symbolic links.

These controls make the reported path-traversal scenario less straightforward in the inspected environment and make this a reasonable candidate for a context-dependent false positive. However, these checks do not prove that every path manipulation or filesystem edge case is safe. The finding should be validated with targeted tests before it is suppressed or closed.

### 2.6 Rule selected for remediation

The SQL injection rule should be prioritized for this sprint:

`javascript.sequelize.security.audit.sequelize-injection-express.express-sequelize-injection`

The application has two relevant findings:

- `routes/login.ts:34`
- `routes/search.ts:23`

Both routes construct SQL statements using interpolated values. The search route inserts the user-provided search criteria directly into the SQL query. The login route also interpolates the submitted email address into its query. These are application-level findings rather than teaching examples, and ZAP independently reported SQL Injection.

Using Sequelize bind parameters or replacements would separate user data from SQL syntax and address the root cause. The search route could use a parameterized replacement such as:

```javascript
const pattern = `%${criteria}%`

models.sequelize.query(
  `SELECT * FROM Products
   WHERE ((name LIKE :pattern OR description LIKE :pattern)
     AND deletedAt IS NULL)
   ORDER BY name`,
  { replacements: { pattern } }
)
```

The login query should also be changed to use parameterized values rather than string interpolation.

---

## Bonus — Cross-tool finding

### OWASP mapping

| OWASP category | ZAP finding and URL | Semgrep rule and location |
|---|---|---|
| A05:2025 Injection | SQL Injection — `GET /rest/products/search?q=%27%28` | `express-sequelize-injection` — `routes/search.ts:23` |

### Strongest finding evidence

**Vulnerable source:** `routes/search.ts:23`

The search route builds a SQL statement by interpolating the request-controlled `criteria` value into the query. This means the input is treated as part of the SQL statement rather than strictly as data.

**ZAP request:**

```http
GET /rest/products/search?q=%27%28
```

ZAP reported a High-risk SQL Injection alert for this endpoint. Semgrep independently identified the unsafe Sequelize query construction at `routes/search.ts:23`.

**Proposed pull-request fix:** Replace direct string interpolation with Sequelize bind parameters or replacements. Apply the same parameterization approach to the login query at `routes/login.ts:34`, then retest both routes with normal and adversarial input.

### Recommended PR-description priority

Lead the PR description with SQL injection because ZAP and Semgrep independently identify unsafe SQL construction in the application's search and login routes. Parameterized Sequelize queries address the root cause instead of merely suppressing scanner output. Follow with the CI workflow supply-chain findings because executing unverified downloaded code or relying on mutable action references can expose the CI runner to untrusted code.

---

## Evidence limitations and follow-up

1. **Scan durations:** Actual elapsed scan times were not captured. The report timestamps show report-generation times, not scan durations.
2. **Authenticated-only access:** The current reports do not prove that two findings are inaccessible to anonymous users. Direct anonymous requests to the three tested endpoints returned HTTP 200.
3. **Scan coverage:** The baseline and authenticated scans used different scanning techniques. Their results should not be treated as a controlled authentication-only comparison.
4. **Semgrep errors:** The scan reported 42 errors. These should be reviewed before treating the scan as complete.
5. **False-positive validation:** The `routes/fileServer.ts:33` finding is a candidate for context-dependent false-positive classification, not a confirmed safe condition.

## Conclusion

The strongest cross-tool result is SQL injection in the Juice Shop search and login routes. ZAP reported High-risk SQL Injection, while Semgrep identified unsafe query construction in the corresponding source code. The most direct remediation is to parameterize both queries and verify the fix with regression tests and repeat scans. The CI workflow findings should also be tracked because they affect the integrity of the software delivery process.
