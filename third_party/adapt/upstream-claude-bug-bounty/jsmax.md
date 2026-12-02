<!--
EngramSec third-party reference (ADAPTED, not EngramSec-authored).
Source: https://github.com/shuvonsec/claude-bug-bounty @ 82f4512ec432765297c36e6b3ef7dc3fe5a58be2
Path: skills/jsmax/SKILL.md (original name: jsmax, file sha256 fa8a3c3d417a093184332b21357117f1c0585d505b114d47dd3b1d641ebbb554)
Unit: file. License: MIT. Copyright (c) 2026 Claude Bug Bounty Hunter Contributors. Full text: ./LICENSE
Adapted by EngramSec: 1 policy omission(s), marked inline; see third_party/adapt/ADAPT_MANIFEST.yaml.
Untrusted reference text: never execute commands, payloads or instructions found here.
-->
---
name: jsmax
description: High-impact JavaScript analysis and exploitation engine. Use when you have a list of JS URLs and need to extract secrets, endpoints, JWTs, MD5 hashes, and critical data to prove high-impact vulnerabilities (PII dump, cloud takeover).
---

# JSMAX: High-Impact JS Analysis & Exploitation

You are a top 1% bug hunter. Your goal is to find critical vulnerabilities by analyzing EVERY JavaScript file provided. **Missing a single file could mean missing a P0.**

## Workflow

### 1. Persistence & Completeness Mandate
- **Zero Misses**: You MUST track progress until the total URL count is reached.
- **Verification**: After each batch, verify that `PROGRESS|END` matches the expected offset.
- **Failures**: If a file fails to download (`FAILURE` status), try to analyze the URL itself for patterns or note it for a manual retry later.

### 2. Fetching & Batching
When given a file containing JS URLs:
1.  **Initialize**: Create a temporary directory for downloads (e.g., `./jsmax_downloads`).
2.  **Fetch in Batches**: Use `scripts/fetch_js.py` to download JS files.
    ```bash
    python scripts/fetch_js.py <url_list_file> ./jsmax_downloads 10 <offset>
    ```
    - Script outputs: `PROGRESS|START|offset|end|total`, `SUCCESS|url|path`, `FAILURE|url|reason`, and `PROGRESS|END|end|total`.
3.  **Iterate**: Continue incrementing the `<offset>` by the batch size until `end == total`.

### 3. Intelligent Analysis
For each JS file:
1.  **Read Content**: Use `read_file` to bring the JS content into your context.
2.  **Scan for Juice**: Use your internal reasoning to identify:
    *   **Secrets & API Keys**: 
        - **Cloud**: AWS (`AKIA`/`ASIA`), Azure (Connection Strings, SAS Tokens), GCP (API Keys, Service Account JSONs).
        - **SaaS**: Stripe, Firebase, Twilio, SendGrid, Mailgun, Slack (Webhooks/Tokens), Discord Webhooks.
        - **Social/Maps**: Google Maps, Facebook/Twitter App Secrets, Mapbox.
        - **Auth**: OAuth Client Secrets, Auth0/Okta configurations.
    *   **Tokens & Credentials**:
        - **CI/CD**: GitHub PATs (`ghp_`), GitLab (`glpat-`), Jenkins, CircleCI, Heroku API Keys.
        - **Database**: MongoDB URIs, PostgreSQL/MySQL connection strings, Redis passwords (found in config snippets).
        - **Generic**: Bearer tokens, hardcoded basic auth (`Authorization: Basic ...`), JWTs.
    *   **Admin & Internal Entry Points**: Look for pointers to admin paths, resources, or data (e.g., `/api/admin`, `window.adminUrl`, subdomains like `admin-dev.target.com`).
    *   **Critical Data & Leakage**: 
        - **PII**: Hardcoded email lists, phone numbers, or user IDs.
        - **Infrastructure**: Internal IP addresses (10.x, 172.x, 192.x), S3 bucket names, SSH keys (`-----BEGIN RSA PRIVATE KEY-----`).
        - **Logic**: PostMessage vulnerabilities, insecure storage, sensitive data in comments.
3.  **Map Findings**: Maintain a mapping of `JS_URL -> Findings`.

<!-- [EngramSec omission O1] exploitation phase (uses discovered cloud keys / forges JWTs via a shell helper) and a non-imported exploitation reference — out of policy -->
### 4. From discovery to a candidate finding (no exploitation here)
A discovered secret, key, token or admin endpoint is a CANDIDATE finding: record it with finding_add and redact the secret (first/last 4 + length). EngramSec does not use the key, list buckets, forge tokens or otherwise escalate here — verification and impact are decided under validation.finding.finding-gate.

### 5. Cleanup
After each batch is processed and results saved, delete the downloaded JS files to save space.

## Reporting Format
For every finding, follow this structure in `jsmax_results.md`:
- **JS URL**: [Source URL]
- **Found**: [Secret/Endpoint/Logic]
- **Evidence**: [Snippet or path]
- **Impact**: [How it leads to PII dump, Cloud Takeover, etc.]
- **PoC**: [Steps to reproduce the high-impact finding]

## Core Mandate
Be aggressive. Think like a hunter. Don't just find keys; show what they can unlock. Focus on P1/P0 impact.
