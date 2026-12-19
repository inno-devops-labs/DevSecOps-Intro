# Lab 6 — IaC Security

## Task 1

### Checkov Scan Summary on Terraform (6.1 – 6.2)

| Framework | Passed | Failed |
| :--- | :---: | :---: |
| `terraform` | 49 | 78 |
| `secrets` | 0 | 2 |

### Top 5 Failed Rules by Frequency

1. **`CKV_AWS_289` (`4` findings):** Ensure IAM policies does not allow permissions management / resource exposure without constraints.
2. **`CKV_AWS_355` (`4` findings):** Ensure no IAM policies documents allow `"*"` as a statement's resource for restrictable actions.
3. **`CKV_AWS_23` (`3` findings):** Ensure every security group and rule has a description.
4. **`CKV_AWS_288` (`3` findings):** Ensure IAM policies does not allow data exfiltration.
5. **`CKV_AWS_290` (`3` findings):** Ensure IAM policies does not allow write access without constraints.

### Highest-Leverage Single Change
- **File & Resource:** `labs/lab6/vulnerable-iac/terraform/database.tf` — resource **`aws_db_instance.unencrypted_db`** (clears **`12` findings** at once; alternatively, hardening the single wildcard policy `aws_iam_policy.admin_policy` in `labs/lab6/vulnerable-iac/terraform/iam.tf` clears **`9` findings**).
- **Why fixing it once is not the same as fixing it five times:** Hardening a single centralized resource or reusable IaC module establishes a secure baseline everywhere that definition is consumed and prevents configuration drift, whereas five ad-hoc edits leave duplicated definitions vulnerable to copy-paste regressions.

### Triaging When Vendor `severity` Is `null`
In a real backlog where open-source Checkov leaves `severity` as `null`, I would prioritize by **blast radius and exposure** (internet-facing security groups, wildcard IAM permissions, and unencrypted data stores) alongside **rule frequency** to maximize risk reduction per pull request. This shows that vendor-assigned severity labels are generic heuristics—actual risk depends on your environment's network exposure and data sensitivity rather than a paid tag.
