# Lab 2 — Threat Modeling: STRIDE on Juice Shop with Threagile

## Task 1 — Baseline Threat Model

### 1. Baseline Severity Counts

The baseline Threagile report contains 23 risks.

| Severity | Number of Risks |
|---|---:|
| Critical | 0 |
| High | 0 |
| Elevated | 4 |
| Medium | 14 |
| Low | 5 |
| **Total** | **23** |

### 2. Top Five Risks

The following risks were ranked using the required severity order: critical, high, elevated, medium, and low.

| Rank | Severity | Risk Category | Most Relevant Technical Asset |
|---:|---|---|---|
| 1 | Elevated | Unencrypted Communication | User Browser |
| 2 | Elevated | Unencrypted Communication | Reverse Proxy |
| 3 | Elevated | Missing Authentication | Juice Shop Application |
| 4 | Elevated | Cross-Site Scripting (XSS) | Juice Shop Application |
| 5 | Medium | Unencrypted Asset | Juice Shop Application |

### 3. STRIDE Classification

1. **Unencrypted Communication — User Browser to Juice Shop Application (I — Information Disclosure):** The direct HTTP connection can expose authentication credentials, session identifiers, and other sensitive information to an attacker monitoring the communication.

2. **Unencrypted Communication — Reverse Proxy to Juice Shop Application (I — Information Disclosure):** Unencrypted internal communication can expose application data and authentication information to an attacker with access to the network path.

3. **Missing Authentication — Reverse Proxy to Juice Shop Application (S — Spoofing):** Without authentication on this communication link, an unauthorized component may impersonate a trusted communicating system.

4. **Cross-Site Scripting (XSS) — Juice Shop Application (T — Tampering):** An attacker may inject malicious scripts that alter the content or behavior presented in a user's browser.

5. **Unencrypted Asset — Juice Shop Application (I — Information Disclosure):** Sensitive application data stored without encryption may be exposed if an unauthorized party gains access to the asset.

### 4. Data-Flow Diagram and Trust Boundary

The selected data-flow arrow is **User Browser → Juice Shop Application**, labeled `http` in the baseline data-flow diagram.

This communication crosses two nested trust boundaries:

- Internet → Host
- Host → Container Network

The User Browser is located inside the Internet trust boundary. The Juice Shop Application is located inside the Container Network trust boundary, which is nested within the Host boundary.

This HTTP connection is associated with the elevated `unencrypted-communication` risk. An attacker who can monitor or interfere with the communication may be able to capture or manipulate sensitive information, including credentials and session tokens. This makes the direct application connection an important attack path to address.

---

## Task 2 — Secure Model and Risk Comparison

### 1. Security Improvements

The secure model was saved as:

`labs/lab2/threagile-model-secure.yaml`

The following changes were made:

| Component or Communication Link | Baseline Setting | Secure Setting |
|---|---|---|
| Browser to Juice Shop direct connection | HTTP | HTTPS |
| Reverse Proxy to Juice Shop | HTTP | HTTPS |
| Reverse Proxy to Juice Shop authentication | None | Session ID |
| Juice Shop Application encryption | None | Data with symmetric shared key |
| Persistent Storage encryption | None | Data with symmetric shared key |

The secure model was validated using the Threagile 0.9.1 Docker image and its generated report was saved in `labs/lab2/output-secure/`.

### 2. Baseline Versus Secure Severity Counts

| Severity | Baseline | Secure | Change |
|---|---:|---:|---:|
| Critical | 0 | 0 | 0 |
| High | 0 | 0 | 0 |
| Elevated | 4 | 1 | -3 |
| Medium | 14 | 12 | -2 |
| Low | 5 | 5 | 0 |
| **Total** | **23** | **18** | **-5** |

The secure model reduced the total number of reported risks from 23 to 18, a reduction of approximately 21.7%. The most significant improvement was the reduction of elevated risks from four to one.

### 3. Risks Removed by the Secure Model

The following five risk IDs appeared in the baseline report but no longer appeared in the secure report.

| Removed Risk ID | Model Field Changed |
|---|---|
| `unencrypted-communication@user-browser>direct-to-app-no-proxy@user-browser@juice-shop` | Direct Browser-to-App communication: `protocol` changed from `http` to `https`. |
| `unencrypted-communication@reverse-proxy>to-app@reverse-proxy@juice-shop` | Reverse Proxy-to-App communication: `protocol` changed from `http` to `https`. |
| `missing-authentication@reverse-proxy>to-app@reverse-proxy@juice-shop` | Reverse Proxy-to-App communication: `authentication` changed from `none` to `session-id`. |
| `unencrypted-asset@juice-shop` | Juice Shop Application: `encryption` changed from `none` to `data-with-symmetric-shared-key`. |
| `unencrypted-asset@persistent-storage` | Persistent Storage: `encryption` changed from `none` to `data-with-symmetric-shared-key`. |

These changes address the modeled communication encryption, authentication, and encryption-at-rest weaknesses.

### 4. Two Risks That Remain

**Risk 1: Server-Side Request Forgery (SSRF)**

The secure report still identifies server-side request forgery risks. Changing communication protocols to HTTPS does not prevent an application from making requests to attacker-influenced destinations. Addressing this requires application-level URL validation and allowlisting, together with restrictions on outbound network access.

**Risk 2: Cross-Site Scripting (XSS)**

The secure report still identifies the `cross-site-scripting@juice-shop` risk. Encrypting communications and stored data does not correct unsafe handling of untrusted input in application code. This requires appropriate input validation, output encoding, sanitization, and security testing.

### 5. Residual Risk

The secure model reduces exposure from unencrypted communication, missing authentication on the proxy-to-application link, and unencrypted application and storage assets. However, application-level vulnerabilities and infrastructure weaknesses remain. SSRF requires strict destination validation and outbound network restrictions, while XSS requires secure application coding practices and testing. No change to the threat-model YAML alone can repair vulnerable application logic; the XSS issue requires an application code-level fix.
