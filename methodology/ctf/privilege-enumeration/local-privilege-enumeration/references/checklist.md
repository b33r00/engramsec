# Local privilege configuration checklist (enumeration only)

License: original pentest-mcp text. Sources: sudoers(5), capabilities(7), Microsoft "User Rights Assignment" documentation (cited by reference).

## Linux — what to look at
- Identity and groups: `id`; membership in administrative or device groups (docker, lxd, disk, adm).
- Sudo rules for the current user: `sudo -l` (note NOPASSWD entries and allowed commands).
- SUID/SGID binaries: `find / -perm -4000 -type f 2>/dev/null` — compare against the distribution's defaults.
- File capabilities: `getcap -r / 2>/dev/null`.
- Scheduled jobs: `/etc/crontab`, `/etc/cron.*`, systemd timers (`systemctl list-timers`) and the permissions of the scripts they run.
- Services: unit files and the writability of their binaries/working directories.
- Credentials references: readable configuration/backup files, history files, environment variables.

## Windows — what to look at
- `whoami /priv` and `whoami /groups`: enabled privileges and integrity level.
- Services: `sc qc <name>` binary path (quoting) and `icacls` on the binary/directory.
- Scheduled tasks: `schtasks /query /fo LIST /v` — run-as account and action path permissions.
- Stored configuration: unattended setup files, application config files with connection strings.
- Installed software and patch level: `systeminfo`, `wmic qfe` (where available).

## Recording
Every observation: the command, its output reference and why it matters → `finding_add` as a candidate. Exploitation is outside this toolkit.
