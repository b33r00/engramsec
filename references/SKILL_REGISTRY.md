# Native skill registry (architecture Step 5)

Source of truth: `methodology/native_skills.yaml` (mapping) + `.claude/skills/<name>/SKILL.md`
(thin entry points). Detailed testing knowledge stays in `methodology/` (P8); this registry adds
no methodology content.

| Native skill | Modes | Activation signals (from real engagement state) | Methodology ids (mode-filtered) | Trees | Reuse-first tools |
|---|---|---|---|---|---|
| engagement-manager | ctf, bugbounty | no_engagement, fresh_engagement, resume, scope_missing | — | initial-recon | — |
| ctf-investigator | ctf | mode_ctf (+ methodology_next) | ctf.initial-recon.port-scan, findings-tracking, linux/windows host enumeration, local-privilege-enumeration | initial-recon | scan_* / nmap_scan |
| bugbounty-recon | bugbounty | mode_bugbounty, scope_missing | bugbounty.reconnaissance.scope-review, asset-discovery | initial-recon | subdomain_enum, dns_*, http_probe |
| network-enumeration | ctf | service_smb/ftp/ssh/smtp/snmp/rdp/dns, no_services | ctf.network.* , ctf.initial-recon.port-scan | network-services | scans + *_enum |
| web-enumeration | ctf, bugbounty | service_http, web_endpoints | ctf.web.*, bugbounty.web.* | web-enumeration | http_probe, web_dir_scan, sitemap_build, vhost_enum, … |
| api-security | ctf, bugbounty | api_endpoints, jwt_seen, auth_endpoints | bugbounty.api/authentication/authorization/input-validation/business-logic (bug bounty only) | api-testing, authentication, authorization (bug bounty) | jwt_analyze, http_repeat, http_diff |
| active-directory | ctf | service_ldap, service_kerberos, smb_domain | ctf.active-directory.ad-read-only-enumeration, windows host enumeration | active-directory | ldap_enum, smb_enum, dns_lookup |
| finding-validation | ctf, bugbounty | candidate_findings, open_output_flags | — | vulnerability-verification | — |
| evidence-management | ctf, bugbounty | findings_without_evidence, integrity_issues, open_output_flags | ctf.initial-recon.findings-tracking (ctf) | — | — |
| reporting | ctf, bugbounty | verified_findings | bugbounty.reporting.finding-documentation / ctf findings-tracking | finding-documentation | — |

## Flow
`skill_suggest()` (signals + `methodology_next` + artifact index) → Claude Code loads the native
skill → `skill_context(name)` (relevant methodology ids + reference *names*, matching
`methodology_next` steps, trees, `reuse_first` artifacts) → `methodology_show(id[, section|reference])`
for the current step only → existing MCP tool (scope gate, scan cache) → artifacts/findings.

## Rules
* Mode separation: a skill outside its modes returns `not_applicable`; methodology ids and trees are
  filtered by the current mode (CTF never loads bug-bounty methods and vice versa).
* Bug bounty without scope: only engagement-manager / bugbounty-recon are suggested (fail closed).
* Nothing is executed by suggestion or context; loads are metered (`skill_context` events:
  suggested | unnecessary | wrong_mode).
* Validation: `ctf-recon skills validate` — registry ↔ files ↔ catalog ↔ MCP tool names, frontmatter
  name/description, body budget (3.5 KB), entry call `skill_context(name)`, modes, ids, trees.

## Adding a skill
1. Add the entry to `methodology/native_skills.yaml` (only existing methodology/tree ids).
2. Create `.claude/skills/<name>/SKILL.md` with `name` + `description` ("Use when …", "Do NOT use …")
   and the sections: Context needed, Workflow (starting with `skill_context('<name>')`), Tools,
   Interpreting results, Evidence to keep, Stop / ask.
3. `ctf-recon skills validate` and `tests/test_native_skills.py`.
