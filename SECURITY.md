# EngramSec security model

EngramSec is for **authorized** CTF labs and bug-bounty programs only. This document
describes what the platform enforces, and where enforcement stops. It was revised for
v1.0.1 after the first external validation (a HackMyVM lab) exposed two P0 gaps:
CTF scope was not enforced, and a password could reach the execution trace.

## 1. Scope enforcement (both modes, since v1.0.1)

One policy engine (`scope.py`, called through `Config.scope_check` / `Config.authorize`)
decides for every active operation.

| | CTF | Bug bounty |
|---|---|---|
| Source of authorization | `session_start(target, scope=[...])` or a scope file | scope file or explicit inline list |
| No scope at all | **denied** (fail-closed) | denied (fail-closed) |
| Bare hostname | exactly that host (no subdomains) | historical meaning: host + subdomains (files: strict) |
| `host:5000` | TCP/5000 only | port 5000 |
| `host:5000/udp`, `{target, ports, protocols}` | that protocol only | that protocol only |
| Exclusions | always win | always win |

**CTF details.**
- With no `scope=`, the effective scope is exactly the supplied target (`/32`, `/128`
  or the exact hostname). With `scope=[...]`, the list **is** the scope. The bare
  target is no longer added silently, so `host:5000` really means TCP/5000. The
  target must be covered by the list; invalid entries are refused, never dropped.
- Resuming with `session_start` without `scope=` keeps the persisted scope. It never
  broadens back to the bare target.
- **Name resolution only restricts.** At `session_start`, every hostname in scope is
  resolved once and recorded (`state.json: scope_resolution`). An unresolvable scope
  hostname fails the start. At every execution boundary a hostname target must still
  resolve, and every address it resolves to must be either the recorded one or itself
  in scope for the same port and protocol. A resolved IP is never authorized for direct
  use unless it is listed.
- Discovered names (vhosts, subdomains, CNAMEs, redirects) are recorded and labelled
  `out_of_scope`. Discovery never authorizes them.

**Execution boundaries (each one re-checks the scope).**
- `tools/runner.py` re-checks every subprocess. This covers the explicit target, every
  IPv4 literal in the argv, and the ports and protocols the command really touches:
  - an explicit `port`/`protocol` from the calling tool;
  - the target's own port;
  - nmap/rustscan/masscan `-p`/`-sU`/`T:`/`U:`.

  A port-restricted host is refused when the command's ports cannot be determined
  (nmap's implicit top-1000, `-p-`, `enum4linux-ng -A`).
- Service enumerators gate host + port + protocol before any packet (UDP for SNMP).
- The web stack gates every request and every redirect hop. The scope proxy does the
  same for browsers.
- `ssh_authenticated_enum` checks the gate before the host-key fetch, and the runner
  checks again before `ssh` runs.
- The opt-in local shell (`shell_send`) applies the same policy to IPv4 literals in a
  line. It is not a sandbox (see §4).

`scope_check(target, port, protocol, resolve=True)` shows the exact decision a tool will
get.

## 2. Secret lifecycle

**Registration.** Credentials explicitly supplied to a tool are registered in an
**ephemeral, memory-only registry** (`redaction.py`) *before* the tool body runs:
- `password`, `community`, `v3_auth_pass`, `v3_priv_pass`, `passphrase` arguments of
  any MCP tool;
- SSH password files;
- `secret_register(value)`.

The registered value is redacted, together with its URL-encoded, JSON-escaped and
HTTP-Basic forms.

**Pattern redaction** covers secrets that were never registered:
- URL userinfo;
- `sshpass -p` / `-pX`;
- `SSHPASS=`, `*_PASSWORD=`, `*_TOKEN=`, `*_SECRET=`;
- `password=` / `"password": "…"` / `Password: …` (same line only);
- `--password X`;
- `smbclient -U user%pw`, `curl -u user:pw`, `mysql -pX`;
- Bearer tokens.

Ordinary values are preserved:
- `nmap -p 5000`, `ssh -p 5000`, `smbclient -p 445`;
- `ffuf -u http://h:80/…`;
- `PasswordAuthentication yes`.

`redact_argv` knows which programs use `-p` for a password and which use it for a port.

| Persistent or outgoing surface | Redaction |
|---|---|
| Execution trace (args, command, target, reasons, notes) | full (registered + patterns), final guard in `trace.record` |
| Raw evidence | registered secrets everywhere + argv redaction of `command`; target output otherwise verbatim |
| Findings (title, notes, dedup key, before the id is derived) | full |
| Journal, `state.json` (incl. credential notes) | full |
| Checkpoint / `resume.md` | full |
| `logs/activity.ndjson` | full |
| MCP responses | registered secrets + command argv |
| Exceptions returned by MCP tools | full; the exception chain is not propagated |

**Limitations.**
- A **bare password that was never registered cannot be recognised** in free text.
  Register it (`secret_register`), or pass it through a tool's credential parameter.
- Raw evidence keeps secrets *discovered on the target* (they are the evidence of a
  finding). It is a local file only.
- The registry is per server process. Re-register after a restart. Everything already
  written stays redacted.

## 3. Authenticated SSH

See [references/SSH_INTEGRATION.md](references/SSH_INTEGRATION.md). Summary:
- read-only check catalog only, with no free-form commands;
- strict host key (operator-confirmed SHA256 fingerprint);
- the password goes through a private askpass helper and never appears on argv, in
  results or in any store;
- `sudo -n -l` only.

## 4. Local shell (opt-in since v1.0.1)

`shell_open` / `shell_send` / `shell_read` / `shell_list` / `shell_close` control a
**local** tmux shell with the operator's privileges. They are registered only with
`PENTEST_MCP_TOOL_GROUPS=shell`.

**Why opt-in.** The local shell can reach anything the operator can. Scope is enforced
only for IPv4 literals in a line; hostnames inside arbitrary shell text cannot be
policed reliably. Use the dedicated tools (including `ssh_authenticated_enum`) instead.

**What still applies when enabled.**
- Input is redacted before it reaches the trace.
- Output returned to Claude has registered secrets removed.
- The pane registry stores only a line hash, never pane text.

## 5. Unchanged hard rules

- No spraying, brute force, cracking, relaying, exploitation, lateral movement,
  escalation or WAF/EDR evasion.
- Recommendations are never executed automatically.
- Scanner output is a candidate, never a verified finding.

## 6. Integrity is not authenticity

The evidence hash chain detects modification. Someone with write access can rebuild it;
only an anchor exported elsewhere (`evidence_anchor`) reveals that.
