# Authenticated SSH integration (`ssh_authenticated_enum`, v1.0.1)

Status: **implemented and supported for read-only Linux enumeration**.
- Verified against an isolated local OpenSSH daemon (key authentication) and a mocked
  password transport.
- Not yet re-validated against an external lab.

The adapter is `tools/services/ssh_remote.py`. It is deliberately **separate** from the
local tmux shell (`shell.py`): it is not a renamed `shell_send`, and it accepts no
free-form commands.

## Why it exists

In the first external validation (a HackMyVM lab) no authenticated SSH tool existed.
Authenticated enumeration had to go through the local shell and `sshpass`, and two
problems followed:
- The password would have landed in the execution trace. The sanitizer did not redact it.
- The commands ran with the operator's local privileges, with no scope or host-key policy.

## Call

```
ssh_authenticated_enum(
    host="target.example", port=5000, username="labuser",
    host_key_fingerprint="SHA256:…",           # from ssh_enum, confirmed by the operator
    password_file="/path/0600-file",           # or password=…, or identity_file=…
    profile="basic")                           # or checks=[…] from the catalog
```

## Flow

1. **Secret first.**
   - A `password` argument is registered in the ephemeral redaction registry before
     anything else. The MCP boundary does the same for every tool's `password`.
   - A `password_file` must be a regular file, owned by the operator, with mode `0600`.
     Symlinks are refused. Its content is registered too.
2. **Input validation.** Exactly one credential, a known profile or catalog checks only,
   a strict username/host format and an active engagement are required.
3. **Scope gate:** host + port + TCP, plus the CTF hostname→address association.
   - An unauthorized port or host is refused with **zero traffic**. The tests check this
     against the local sshd's connection log.
4. **Strict host key.**
   - `ssh-keyscan` fetches the server keys, through the runner, scope-checked.
   - The key whose SHA256 fingerprint equals `host_key_fingerprint` is pinned into
     `sessions/<engagement>/ssh/known_hosts`.
   - No match means **no login**: `status=error`, `host_key_verified=false`, and the
     presented fingerprints are listed.
5. **One connection, fixed script.** `ssh -F /dev/null -T` runs with these settings:
   - host keys: `StrictHostKeyChecking=yes`, the pinned `UserKnownHostsFile`, a
     `HostKeyAlgorithms` of the pinned key type, `GlobalKnownHostsFile=/dev/null`;
   - no agent, no forwarding: `IdentityAgent=none`, `ClearAllForwardings=yes`,
     `ForwardAgent=no`, `ForwardX11=no`, `PermitLocalCommand=no`;
   - no multiplexing, no PTY: `ControlMaster=no`, `RequestTTY=no`;
   - timeouts: `ConnectTimeout`, `ServerAliveInterval`.
6. **Password delivery.**
   - The password goes through `SSH_ASKPASS` (`SSH_ASKPASS_REQUIRE=force`).
   - A helper in a private `0700` temporary directory reads a `0600` file.
   - Both are deleted when the call ends, including on error.
   - The password is never on argv, in results, in evidence or in the trace.
7. **Evidence and trace.**
   - The redacted transcript is stored as immutable evidence.
   - One trace event (`ssh_authenticated_enum`) is linked to the canonical service
     record.
   - Candidate observations are created: an enumeration record, and a lead when
     `sudo -n -l` lists NOPASSWD entries. Nothing is ever executed with sudo.

## Read-only catalog

| Profile | Checks |
|---|---|
| `identity` | whoami, id, groups, hostname |
| `basic` | identity + uname, os_release, pwd, shell, passwd_entry, uptime, sudo_list |
| `system` | uname, os_release, uptime, nproc, memory, disk_home, shells, logged_in |
| `home` | pwd, home_listing (`ls -la ~`), home_tree (`find ~ -maxdepth 2`, own home only) |
| `full` | all of the above |

- `sudo_list` is `sudo -n -l`. It is non-interactive and never sends a password.
- No check reads other users' files, `/etc/shadow`, private keys or credential stores.
- No check writes, redirects into files, installs, or changes permissions.
- A test asserts this against the catalog.

## Methodology

`ctf.linux.linux-host-enumeration` (v1.1.0) recommends this tool instead of the local
shell. Completion is derived from the trace:
- an identity-only run is `partially_completed`;
- a run covering the `basic` profile completes it;
- `ssh_enum` (the supporting tool) never completes it.

## Limitations

- Linux targets only. There is no WinRM or Windows equivalent; Windows host enumeration
  still references the opt-in local shell.
- Password authentication was verified with a mocked transport. An unprivileged test
  sshd cannot check passwords. Key authentication ran end-to-end against a real sshd.
- No free-form commands by design. New checks need a code change and a catalog review.
- The host key must be confirmed by the operator. A fingerprint copied from `ssh_enum`
  without out-of-band confirmation is trust-on-first-use.
