# Security policy

## Reporting a vulnerability
Please **do not open a public issue** for security problems. Use GitHub's
private vulnerability reporting: *Security* tab → *Report a vulnerability*
on [amindarwishorg/Vaslid-Panel](https://github.com/amindarwishorg/Vaslid-Panel/security/advisories/new).
Include the version (`vaslid-panel version` / `vaslid-agent version`), what
an attacker can do, and steps to reproduce. Never include real credentials,
subscription links or private keys.

## Supported versions
Only the latest release receives fixes while the project is in alpha.

## Scope and design
- Panel ⇄ node traffic: mutual TLS with a private CA; the agent port is
  firewalled to the panel.
- Secrets at rest are sealed (AES-256-GCM, key in `/etc/vaslid/master.key`).
  Backups contain that key and the database: treat them as secrets.
- Installers verify sha256 checksums pinned in each release.
- PPTP is insecure by design (MS-CHAPv2/MPPE) and only offered for legacy
  devices; reports about PPTP's protocol weaknesses are known issues.
