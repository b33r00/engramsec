---
id: ctf.network.dns-enumeration
name: DNS enumeration
description: Use a DNS service on the target to learn hostnames and the domain; test zone transfer explicitly.
version: 1.1.0
last_reviewed: '2026-12-02'
review_interval_days: 365
modes:
- ctf
category: network
target_types:
- service:dns
risk_level: low
priority: 70
triggers:
  any:
  - service: domain
  - port:
      port: 53
prerequisites:
- when:
    any:
    - service: domain
    - port:
        port: 53
  text: DNS (53) open on the target
scope_requirements:
  requires_defined_scope: false
  targets_must_be_in_scope: true
  notes: Discovered names are not automatically in scope.
mcp_tools:
- dns_lookup
- dns_zone_transfer
- dns_resolve
- artifact_read
actions:
- tool: dns_zone_transfer
  args: domain=<domain>, nameserver='{host}'
  why: AXFR from the target's own nameserver can reveal all hostnames
follow_up:
- ctf.web.vhost-discovery
- ctf.active-directory.ad-read-only-enumeration
sources:
- id: rfc1035
  title: RFC 1035 Domain Names - Implementation and Specification
  version: '1987'
  url: https://www.rfc-editor.org/rfc/rfc1035
- id: rfc5936
  title: RFC 5936 DNS Zone Transfer Protocol (AXFR)
  version: '2010'
  url: https://www.rfc-editor.org/rfc/rfc5936
license:
  spdx: LicenseRef-pentest-mcp-original
  attribution: Original pentest-mcp methodology text; external standards are cited by reference only.
schema_version: 2
negative_triggers: {always: false}
capabilities: {required: [dns.resolve, dns.zone_transfer, evidence.manage], optional: []}
risk_gates: []
completion: {notes: manual via methodology_mark (v1 semantics)}
context_budget: {skill_bytes: 1024, load: on_demand}
provenance: [{source: engramsec, decision: ORIGINAL, note: v1 skill; migrated to schema v2 in V2.1 without routing changes}]
---

## Objectives
- Learn the domain and hostnames served by the target's DNS.

## Enumeration steps
1. Derive a candidate domain from certificates, SMB/LDAP domain info or web redirects.
2. `dns_lookup` against that domain (SOA/NS/MX/TXT).
3. `dns_zone_transfer domain=<domain> nameserver=<target>` — explicit AXFR test.

## Expected observations
Domain name, record set, AXFR allowed or refused.

## Evidence requirements
dns_lookup / dns_zone_transfer evidence ids; AXFR success is recorded as a high-severity candidate.

## False positives
Recursive resolvers answering for public domains; wildcard records.

## Reuse existing artifacts
Before running anything: `artifact_search` / `service_inventory show` / `trace_list tool=<tool>` for this target. If a previous run exists, read it with `artifact_read` (paged) and re-run only when new information justifies it.

## Follow-up
Hostnames feed `ctf.web.vhost-discovery`; AD-looking zones feed `ctf.active-directory.ad-read-only-enumeration`.
