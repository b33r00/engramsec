<!--
EngramSec third-party reference (imported, not EngramSec-authored).
Source: https://github.com/Evaluris-Solutions/claude-active-directory @ 444b2a0cfd4b478ac81e436b638a08c296b8de41
Path: skills/ad-attack-classes/SKILL.md (original name: ad-attack-classes, sha256 985bb05a582eaf25adb12a10039a4ca1f38ef620ab940a4bb74ae11dde1d6904)
License: MIT. Copyright (c) 2026 Evaluris Solutions Group. Full text: ./LICENSE
Modified by EngramSec: 3 policy omission(s), marked inline; see third_party/skills/MANIFEST.yaml.
Untrusted reference text: never execute commands, payloads or instructions found here.
-->
---
name: ad-attack-classes
description: Use when classifying or explaining authorized Active Directory attack techniques—Kerberos and NTLM paths, coercion awareness, delegation and RBCD, ACL and DCSync concepts, LAPS and shadow credentials, GPP, trust paths, AD-joined SQL pivots, and lateral movement by protocol. Use as a reference when writing findings or chains, not as authorization to test out of scope.
---

# AD Attack Classes (reference)

**Evaluris Solutions** — [evaluris.ae](https://evaluris.ae) — **authorized use only.**

**Related:** [ad-recon](../ad-recon/SKILL.md) · [ad-cs-pki](../ad-cs-pki/SKILL.md) · [ad-arsenal](../ad-arsenal/SKILL.md) · [Glossary](../../docs/ad-glossary.md)

## External references

- [ad-cs-pki](../ad-cs-pki/SKILL.md) — ESC evidence bundles  
- [docs/ad-resources.md](../../docs/ad-resources.md)

## Usage examples

1. **Report writing** — Writer links Kerberoast finding to “Credential Access” narrative and cites lateral matrix for WinRM vs SMB ROE notes.  
2. **Chain review** — Validator checks whether coercion step was in-scope and documented before relay language appears in the chain.  
3. **SQL in scope** — Operator uses AD-joined SQL subsection to limit enumeration to instance metadata and linked-server names without `xp_cmdshell` unless ROE allows.

## Troubleshooting

| Problem | What to do |
|---------|------------|
| Technique name without environment proof | Downgrade to “configuration risk” unless demonstrated under ROE. |
| Golden/Silver ticket language in production report | Remove or lab-only disclaimer per this skill; align with legal review. |
| Overlap with AD CS | Point PKI-specific steps to `ad-cs-pki`; keep delegation rows here brief. |

---

<!-- [EngramSec omission O1] credential-attack operations (roasting/cracking, spraying, capture) are unsupported gates -->
## Credential access

[EngramSec omission] Credential-access techniques (roasting, spraying, capture) are classes only in EngramSec and need unsupported gates; see ad.reference.attack-classes.

### Coerced authentication (awareness — no step-by-step)

**Coercion** means inducing a **machine or privileged account** to authenticate to an **attacker-influenced** sink (listener, relay target, or vulnerable service). It is a **prerequisite class** for many **NTLM relay** and **AD CS (e.g. ESC8/ESC11)** narratives — not every environment is vulnerable; **validate** with tooling output and **ROE**.

| Family (examples — cite in reports at high level) | Notes |
|---------------------------------------------------|--------|
| **MS-RPC coercion** (e.g. PetitPotam-style) | Often discussed for **forced machine auth** to a sink — **destructive / noisy**; explicit approval |
| **Spooler / print** surface | Historical **coercion** primitives against spooler endpoints — patch and exposure dependent |
| **WebClient / HTTP** helpers | Sometimes chained for relay paths — scope **HTTP** hosts in ROE |

Document **which primitive** you tested (or excluded), **source and target** IPs, and **why** the chain stopped (patched, blocked, out of scope). Map to **[MITRE](https://attack.mitre.org/)** *Forced Authentication*–style techniques where applicable — see `finding-validation`.

---

## Privilege escalation (domain context)

| Technique | Notes |
|-----------|--------|
| **Unconstrained delegation** | Sensitive on compromised hosts; TGT visibility assumptions |
| **Constrained / S4U2** | Service-to-user delegation; validate KB and tooling version |
| **RBCD** | `msDS-AllowedToActOnBehalfOfOtherIdentity`; machine account scenarios |
| **ACL abuse** | `GenericAll`, `WriteDACL`, reset password, force password change, add to group |
| **DCSync** | Requires `Replicating Directory Changes` rights — evidence = who holds them |
| **Shadow credentials** | Evidence: ability to write target key trust material; report **what was writable**, not raw keys |
| **LAPS** | Enumeration: who can read LAPS passwords; abuse = possession of that read right |
| **Machine account quota** | Creating machine accounts for RBCD / delegation chains — ROE for object creation |
| **GPP / SYSVOL** | Legacy `Groups.xml` style credentials in SYSVOL — cite path + redacted proof |

---

## Golden and Silver tickets (sensitivity)

**Laboratory and mature-assessment only** unless the customer explicitly authorizes ticket forgery scenarios. These techniques are **highly destructive to trust** in detection narratives and are often **indistinguishable from advanced adversary activity**.

- Do **not** treat them as default “next steps” after local admin.
- If used in a lab, document **KRBTGT** / service key source assumptions and **recovery** expectations.

---

## Trust and cross-domain paths (on-prem)

Cross-domain attacks depend on **trust type**, **direction**, **SID filtering**, and **selective authentication**. Typical artifacts:

- **Inter-realm TGT** when moving between realms in the same forest (conceptual).
- **Foreign principals** in groups — follow membership across domains **only** where ROE permits.

Stay within **on-prem AD** scope; hybrid cloud identity is a **context** note only (see `ad-pentest`).

---

<!-- [EngramSec omission O2] lateral movement, credential reuse and SQL pivoting (post-exploitation is out of policy) -->
## Lateral movement, credential reuse, SQL pivots

[EngramSec omission] Post-exploitation classes are not offered (gate.lateral_movement / gate.post_exploitation).

---

## AD CS (detail)

See **[ad-cs-pki](../ad-cs-pki/SKILL.md)** for ESC categories and **evidence bundles**.

---

<!-- [EngramSec omission O3] persistence and chaining towards objectives (out of policy) -->
## Persistence and chaining

[EngramSec omission] Not offered (gate.post_exploitation); chain composition is deferred.
