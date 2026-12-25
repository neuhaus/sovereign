# Modernization status

Working notes for the Debian 13 / Testing rebuild of Sovereign (branch
`trixie`): state per phase, decisions beyond the plan, findings and open
points. The plan itself is [PLAN.md](PLAN.md); history is in the commit messages.

## Phases

| Phase | State | Notes |
|---|---|---|
| 0 Foundation | done | Molecule + incus, scenarios `trixie`, `testing` and `minimal`, GitHub Actions |
| 1 Bloat removal | done | non-mail roles, EncFS, Tarsnap, ufw, Vagrant, legacy tests removed |
| 2.1 Base system | done | nftables, fail2ban (journald), unattended-upgrades, systemd timers, node exporter |
| 2.2 Unbound | done | DNSSEC-validating resolver, `trust-ad` in resolv.conf |
| 2.5 core (moved ahead) | done | nginx (ACME on port 80), certbot with `--reuse-key` |
| 2.3 Mail transport | done | SQLite mail DB, Postfix, Dovecot 2.4, postsrsd |
| 2.4 Rspamd | done | milter, DKIM/ARC, rate limit, attachment policy, IMAPSieve learning |
| 2.5 rest | done | MTA-STS policy, autoconfig/autodiscover, outbound MTA-STS with DANE precedence (`sovereign-tls-policy`) |
| 2.6 Webmail/groupware | done | Roundcube behind mandatory basic auth, Radicale, password self-service |
| 2.7 Backups | done | Restic: daily backup, weekly prune, restore tested through Dovecot, success metric, optional append-only target |
| 3 GitOps admin | done | `maildb` mirrors the inventory, keeps passwords changed by users, a new hash resets; several mail domains |
| 4 Extended tests | done | DANE, disaster recovery onto an empty instance, weekly run against Testing |
| 5 Documentation | done | README, INSTALL.md, `docs/ADMINISTRATION.md`, `docs/DISK-ENCRYPTION.md`, `docs/BACKUP.md`, `docs/MIGRATION.md`, `docs/ROLES.md` |
| 5.5 Operational readiness | in progress | steps 1-3 done, tested on Debian 13: migration guide fixed (`imapc:` location, `sync -1 -R`) and `test_migration.py`; backups fail on incomplete snapshots, export last attempt/exit code, weekly `restic check`; one revocation path ending Dovecot sessions; quotas enforced (`quota_mb`); certbot hook fails on failed reloads; SSH key and `sshd -T` checks; DANE over MTA-STS only if every MX has usable TLSA; password service `sovereign-passwd` instead of Roundcube writing the DB; CI pinned (`constraints.txt`, `.github/collections-ci.yml`). Step 4 (pilot on Debian 13) in progress on a hardware server, see "Open". Step 5: optional `roundcube`, `radicale` and `restic` with single `*_enabled` flags, and `clamav_mode` local/remote/disabled; nginx stays required |
| 6 Split setup | open | VPS gateway + home server over WireGuard; first check what the OpenVZ VPS allows (DNAT) |

## Roles in `site.yml` (in order)

preflight, kernel, logging, openssh, timesyncd, unbound, nftables, nginx, certbot, maildb, mta_sts, autoconfig, rspamd, clamav, postfix, dovecot, radicale, roundcube, migration, restic, fail2ban, unattended_upgrades, systemd_timers, node_exporter, sandbox_refresh, integrity.

## Decisions (beyond the plan)

| Topic | Decision | Why |
|---|---|---|
| Mail database | SQLite (not PostgreSQL) | no extra daemon, no DB credentials, one file to back up |
| App passwords | 8-character id prefix + secret, e.g. `PhOnE001-...` | Dovecot 2.4 fails a passdb lookup that returns several rows |
| Password hashes | Argon2id only (`tools/hash-password`) | |
| Antivirus | `clamav_mode`: `local` by default, `remote` (streaming to another host over TCP), or `disabled`; the attachment policy always applies | local avoids a network scan endpoint; remote saves clamd's 1 to 1.2 GB memory and its signature updates; disabled is an explicit choice for servers that accept mail without virus scanning; see ROLES.md, clamav |
| Rspamd | Debian packages as they are (3.12 on 13, 4.1 on Testing) | no backport exists; same config works for both |
| postsrsd | 2.x from `trixie-backports` on Debian 13 | Debian 13 ships 1.x with a different interface; Testing has 2.x |
| OpenSSH | >= 10.6 from `trixie-backports` on Debian 13 | Debian 13 ships 10.0; Testing has 10.6 |
| Mail exporters | Dovecot's own OpenMetrics endpoint (port 9900) instead of mtail | no syslog files on Debian 13; Postfix exporter differs widely between releases |
| Rspamd web UI | localhost only (SSH tunnel), Debian's default password `q1` replaced by a random hash | |
| Outbound MTA-STS | small socketmap shim: DANE (TLSA via DNSSEC) first, else postfix-mta-sts-resolver | the resolver alone lets MTA-STS override DANE (against RFC 8461) |
| User admin | Ansible mirrors `group_vars`; users change their own main password in Roundcube; a new hash in the inventory resets it once and kicks open sessions; app passwords admin-only | no flag to clean up afterwards |
| Webmail exposure | mandatory HTTP basic auth in front of Roundcube; the credentials are not passed to PHP | Roundcube is not trusted, users in general are |
| Password changes | Roundcube asks `sovereign-passwd` (socket-activated, `/run/sovereign-passwd.sock`, group `sovereign-passwd`), which checks the current password and writes only that account's hash | a compromised Roundcube can't rewrite other accounts; Roundcube has no database access |
| Quotas | Dovecot quota plugin, `quota_storage_size` from `quota_mb` in the userdb, `imap_quota` | |
| Supported releases | Debian 13 is the target; Testing is an early warning, fixed but not release-blocking | |
| Basic auth hashes | SHA-512 crypt only | nginx verifies in its event loop on every request; slow hashes would stall it |
| App passwords in webmail | refused from loopback by Dovecot | Roundcube accepts the session password as "current password"; an app password must not be enough to change the main password |
| Radicale auth | own plugin `sovereign_radicale_auth` | see findings; neither the built-in type nor `python3-radicale-dovecot-auth` is usable |
| Dovecot auth socket | `/run/dovecot/auth-external`, group `dovecot-auth`, mode 0660 | services join the group; Dovecot need not know them, and no role order depends on it |
| Backups required | `restic_enabled: true` by default; the role fails without repository and password | no server without backups by accident; `restic_enabled: false` is an explicit choice that backups happen elsewhere |
| Optional components | `roundcube_enabled`, `radicale_enabled`, `restic_enabled`, all `true` by default; nginx is always installed | installs may omit webmail and its PHP runtime, calendars, or local backups with one flag each; disabling removes local packages, configs, services and credentials, but never mail, calendar data or backup repositories |
| Mail database location | `/var/lib/sovereign/maildb/`, owned by the password service's user `maildb-passwd` | the rollback journal needs a writable directory, and root runs scripts from `/var/lib/sovereign` |
| Target hardware | about 3 GB RAM with local ClamAV; about 2 GB with remote or disabled ClamAV | see ROLES.md, clamav |

## Findings worth knowing

- mail_crypt encrypts message files only; Dovecot's index cache and the FTS
  index contain header fields/terms in plaintext. Disk encryption (LUKS)
  covers those.
- Dovecot treats connections from its own address as secure (plaintext login
  allowed), so login tests must run from another host.
- Dovecot's SQLite defaults (read-write, WAL) break Postfix's read-only
  access; Dovecot opens the DB read-only, the schema forces journal mode
  DELETE.
- Dovecot 2.4 tools (sievec, doveadm) take the configuration of the running
  Dovecot unless `-c` is given.
- With the full configuration, Dovecot 2.4.5 tools refuse to act as the vmail
  system user if its UID is below `first_valid_uid` (default 500); the role sets
  first/last_valid_uid to exactly that UID. System UIDs differ between hosts
  (999 in the chroots, 101 in CI).
- Debian Testing changed Postfix's chroot default (13: chroot, Testing: none);
  the role keeps Debian's master.cf and only adds the submission service.
- Debian's OpenSSH 10.6 creates a fourth host key, the post-quantum hybrid
  `ssh-mldsa44-ed25519` (ML-DSA-44 with Ed25519), and offers it. Kept: both
  halves are at the ~128-bit level, but a host key signature only has to hold
  during the connection.
- Replacing the ECDSA and RSA host keys and no longer offering Ed25519 makes
  existing clients ask again (another key type) or warn of a changed RSA key;
  compare the fingerprints on the server.
- OpenSSH >= 10.1 throttles failed logins itself ("drop connection ...
  penalty"); the fail2ban role counts those lines too.
- postsrsd via socketmap rewrites the envelope sender of all foreign mail,
  also when delivered locally (Return-Path shows the SRS address). Its milter
  mode would skip mail to local domains, but decides before alias expansion,
  so forwarding aliases would lose SRS; not used.
- Outbound MTA-STS: `sovereign-tls-policy` (roles/mta_sts) answers Postfix's
  TLS policy lookups. Authenticated MX + TLSA: no entry (Postfix verifies
  DANE); otherwise postfix-mta-sts-resolver's answer; DNS failure or resolver
  down: TEMP (mail deferred, not sent with weaker protection).
- nginx refuses POST to static files (405); autodiscover uses
  `error_page 405 =200` to answer Outlook's POST with the static XML.
- The MTA-STS policy id (`_mta-sts` TXT record) is derived from the policy
  content and written to /var/lib/sovereign/mta-sts-id.
- Molecule expands `$VAR` in its configuration: dollar signs in hashes are
  doubled in `.config/molecule/config.yml`; `molecule list` in CI catches it.

- Dovecot 2.4 requires `dovecot_config_version` as the first setting of every
  file it reads, also one that only adds to `!include /etc/dovecot/dovecot.conf`.
- `doveadm backup` copies the source's UIDVALIDITY and UID numbering. Without
  sync state, a later `sync -1 -R` sees the same UID on both sides with
  different messages and keeps the local one; the remote message is silently
  skipped, exit code 0. With the state from the first run (`-s`) both are kept.
- argon2-cffi 21.1 (Debian 13) has `exceptions.InvalidHash`, renamed
  `InvalidHashError` in 23.1.

- Roundcube's database layer sets `journal_mode = WAL` on every SQLite
  connection. Pointed at the mail database, it would break Postfix and Dovecot;
  the password driver only talks to `sovereign-passwd` and never opens it.
- Dovecot's auth penalty is keyed by client address. Radicale's logins carry
  none, so they would share one penalty: a single wrong password would delay
  every user's next login by up to 15 seconds, past the 5 second timeout of
  Radicale's built-in client. The plugin sends `no-penalty` and a per-thread CPID, and
  speaks Dovecot 2.4's handshake (the server waits for the client's VERSION).
- nginx `return` runs before the access phase, so it answers without basic
  auth; the webmail's catch-all uses `try_files` instead.
- fail2ban's journal backend prefixes lines with `host unit[pid]:`; own filters
  need `%(__prefix_line)s`.
- Debian 13 ships `/var/lib/radicale/collections` owned by root (Testing: by
  radicale); the role sets the owner.
- Roundcube's maintenance runs from Debian's own timers (`roundcube-gc`, `roundcube-cleandb`).
- Dovecot 2.4.1 (Debian 13, not 2.4.5) fails the first query after a schema
  change on its open SQLite connection ("SQL logic error"); schema migrations
  must restart it. Ordinary writes are not affected.
- Settings live in `inventory/group_vars/`, not `group_vars/` next to `site.yml`:
  playbook-adjacent variables take precedence over Molecule's inventory and
  would silently change what the tests run with.
- Several mail domains share one certificate, so its name list shows which
  domains share a server. Unlinkable domains would need separate certificates or
  servers; not planned.
- `restic restore` exits with an error when the target has security labels the
  snapshot lacks (SELinux), although all data arrived; a recovery uses
  `--exclude-xattr 'security.*'`.
- Molecule finds `.config/molecule/config.yml` via the VCS root: without `.git`
  it silently ignores it and reports "Missing playbook".

## Open

- **Roundcube is not in Debian Testing:** it was removed on 2026-12-15
  because updating it would introduce bug #1150492; 1.6.22+dfsg-1 is in
  unstable only (checked 2026-12-25). The `testing` scenario sets the normal
  `roundcube_enabled: false`; its webmail tests skip and restic omits the
  Roundcube database. Remove that line once `apt-cache policy roundcube-core`
  on Testing shows a candidate again.
- **clamav role:** CI passes on both releases. On the pilot server AppArmor
  enforces both profiles with the local additions (reads from home
  directories refused, no DENIED entries otherwise), clamd runs with
  `MemoryDenyWriteExecute` and finds EICAR through the socket; idle it holds
  about 1 GB. In a VM with 4 GiB on Debian 13 all 617 tests pass, including
  the memory peak under concurrent load (`test_load.py`), reboot and time sync.
- **certbot_challenge: dns untested:** CI, and once against Let's Encrypt's
  staging server from a real server.
- **systemd-resolved sockets on Testing:** systemd 262 adds
  `systemd-resolved-varlink.socket` and `systemd-resolved-monitor.socket`, which
  fail with the service masked; the `unbound` role masks all
  `systemd-resolved*` sockets. Only a VM shows it; not yet run there.
- Roundcube connects from loopback, so all webmail logins share one Dovecot auth
  penalty: a wrong password can delay other users' webmail logins by up to 15
  seconds. Accepted, since only holders of the basic auth credentials get that
  far.
- **Real servers:** a Debian 13 LXC, and the pilot: a Debian 13 server on
  hardware (no VM) with 32 GB, a non-standard SSH port, a sudo user for Ansible, ClamAV, and
  restic repository and password sent by the backup host. Passed on the
  pilot: full runs without changes (about 280 s with pipelining, 570 s
  without), SSH port detection with `--tags`, SPF, DKIM, DMARC and reverse
  DNS at external verifiers (port25, mxtoolbox), inbound checks by Rspamd,
  lazy expunge including autoexpunge, listening ports and Unix sockets
  against the documentation (closed: Dovecot's default LMTP and indexer
  sockets, open to every local user), running processes (Dovecot's auth
  workers no longer as root), file modes in `/var` (nginx's access log was
  world-readable until its first rotation). Found there: the kernel settings were written
  but never applied, because the first run failed before its handlers ran;
  the role now compares them with the running kernel on every run, and
  `force_handlers` runs handlers after a failed task. Reboot: back in 60 s
  with every service running and the kernel settings applied; freshclam's
  first update failed before Unbound answered, so it now waits for
  `nss-lookup.target`. Webmail login and reading mail work. Second mailbox
  added with `tools/hash-password` and `--tags maildb,dovecot`: mail both
  ways, and a sender address of the other mailbox is refused (553); found
  there that re-indenting `passwords.yml` gave every password a new hash,
  now matched by nesting order. Autoconfig, autodiscover (POST) and the
  MTA-STS policy answer correctly from outside. Unattended upgrades run
  twice a day with the intended origins; nothing was pending yet, so an
  actual upgrade is still to be seen. `monitoring/alerts.yml` in a Prometheus
  scraping the pilot through an SSH tunnel: every metric the rules use exists,
  and the only alert firing was a real finding: `screen`'s postinst creates an
  unowned `screen-cleanup.service` link in `/usr/lib`, now expected (deployed,
  the alert cleared). Backup
  through the reverse tunnel with repository and password sent on standard
  input (the trigger script run through sudo, against a throwaway append-only
  rest-server): first run creates the repository, `run` and `check` exit 0,
  the metrics follow and the backup alerts clear; a wrong password ends with
  exit code 12 and "cannot read the repository", before the job, so the
  metrics keep the last attempt and only the backup host sees it at once.
  Restored on the server into a scratch directory: `/var/vmail` identical to
  the live one except the excluded FTS indexes, the database copies pass
  `quick_check`. Webmail CSP reports (still report-only): Roundcube's
  `eval` of AJAX responses, now allowed; two `connect-src` reports from the
  401 page, which has no script, so from the test browser's automation.
  Dovecot's LMTP `Received` header showed the system hostname; it now uses
  the mail hostname.
  Radicale's placeholder page ("Radicale works!" at `/.web`, where `/`
  redirects) answered without login; nginx now answers GET on both with 404.
  CalDAV and CardDAV from outside: discovery through `.well-known`, creating
  a calendar and an address book, writing, reading and querying an event and
  a contact, deleting both; another user gets 403 for reading and writing.
  One wrong password banned the client at once (radicale jail), as intended.
  Spamhaus refused the pilot's lookups over IPv6 (127.255.255.254, Rspamd's
  `DBL_BLOCKED_OPENRESOLVER`) and answered over IPv4; Unbound now prefers
  IPv4 upstream.
  Webmail in a browser: 246 requests without basic auth (41 paths, six
  methods) all 401; sending to port25's verifier: SPF, iprev, DKIM and DMARC
  pass, TLS 1.3 with X25519MLKEM768 both ways, outbound over IPv6 with a
  matching PTR; sender addresses of another mailbox or domain refused (553);
  a Sieve rule from the webmail filed a test mail; moving to Junk and back
  learned spam and ham. Password change in the webmail: written by
  `sovereign-passwd`; the new password works in the webmail and from outside
  for IMAPS, SMTPS (TLS 1.3) and CalDAV/CardDAV, the old one is refused.
  An external post-quantum TLS scanner (gotpqc.com) rates the web endpoint
  as post-quantum ready.
  From outside with OpenSSL 3.5, on 443, 993, 143, 465, 587 and 25: TLS 1.3,
  AES-256-GCM, `X25519MLKEM768` by default and each other hybrid when offered
  alone, `secp384r1` as the classic fallback, ECDSA P-384 signatures, plain
  X25519 refused. ManageSieve (4190) is closed from outside, as configured. Roundcube lets users add identities with any
  address; Postfix refuses them when sending, and limiting identities would
  also stop users from adding their aliases.
  A webmail session (mail, search, compose, address book, settings) gave
  no CSP reports, so the policy is now enforced by default (deployed there).
  The deployment of schema version 3 left `domain_names` empty: the role
  synchronises only when the database differs from the inventory, and that
  comparison didn't cover the new table, so Postfix and Dovecot found no
  domain for about 6 minutes (nothing was rejected in that time). The
  comparison now covers every table, and a test empties the table and
  expects the next run to fill it. Basic auth is asked for again after a mistyped webmail
  password: Roundcube answers a failed login with 401, and the browser then
  drops the basic auth credentials; accepted.
  Still to check there: that a playbook run keeps the changed
  password (check mode skips the comparison); an app password (and that it can't change the
  main one), a second domain, the migration guide. LUKS remote unlock
  can't be tested there (no encrypted disk).
- **Encrypted hardware test (`hau`):** on 2026-12-22 a Supermicro server was
  reinstalled with the manual rescue layout from
  [DISK-ENCRYPTION.md](DISK-ENCRYPTION.md): Debian 13.8, LUKS2/AES-256-XTS
  (512-bit key)/Argon2id, root and swap inside `cryptroot`, separate `/boot`
  and ESP. Remote unlock via dropbear on port 2222 worked. The first
  Sovereign run passed (`ok=369 changed=243 failed=0`). The install had
  `dhcpcd-base`; after removing `isc-dhcp-client` and rebooting, `dhcpcd`
  was running but the next run reported `changed=1`: `dhcpcd` had replaced
  `/etc/resolv.conf` with the provider's DNS servers, since the unbound role
  only protected `dhclient`. It now also puts a marked `nohook resolv.conf`
  block into `/etc/dhcpcd.conf` when that file exists (and
  `test_dhcpcd_leaves_resolv_conf_to_unbound` in `test_unbound.py`). The
  following run made only that change (`changed=1`), and the next full run
  reported `ok=308 changed=0 failed=0 skipped=40`. A first backup through
  the reverse tunnel from a temporary append-only rest-server on the backup
  host also passed, including `restic check` and the backup metrics.
- **clamd on Testing in a VM:** with clamav 1.4.7 (Testing), kernel 7.3 and
  AppArmor 5, socket-activated clamd exits at once ("Not listening on any
  interfaces") and the converge hangs at the signature-age handler. Not
  AppArmor (same in complain mode), and the socket path is right; CI's
  Testing containers pass. Debian 13 in a VM is fine. Cause open; the VMs
  are kept stopped on the lab host for debugging.
- **Outbound TLS policy, untested failure cases:** `sovereign-tls-policy`
  answers TEMP for DNS failures and for an unreachable
  postfix-mta-sts-resolver, and the resolver handles expired policies, as
  ROLES.md describes; tests cover mixed MX sets, unusable TLSA records and
  unsigned domains, but none of these three.
- **Blocklist check (planned):** a daily timer that looks up the server's
  sending addresses (IPv4 and IPv6) in DNSBLs: Spamhaus ZEN, SpamCop, PSBL,
  Mailspike, UCEPROTECT level 1 (not 2 and 3: those list the provider's
  network), list configurable. Own script with dnspython (already installed),
  not Debian's `rblcheck`: that counts any answer as a listing, also the error
  codes 127.255.255.x ("query refused"), which gives false alarms. Mail to root
  only when the result changes; a metric for the node exporter. Test with
  Spamhaus' test entry 127.0.0.2.
- **EAI (SMTPUTF8):** mail from UTF-8 addresses with raw UTF-8 headers is
  delivered, read over IMAP with UTF8=ACCEPT, forwarded through postsrsd and
  sent on with a valid DKIM signature (tested on the Debian 13 VM; not yet
  on Testing). Rspamd scores it high; the defaults stay Rspamd's, and
  `rspamd_symbol_scores` changes them (ROLES.md, rspamd).
- **IDN domains:** written in Unicode in the inventory and converted to
  IDNA2008 A-labels by preflight (Debian's python3-idna). Tested on the
  Debian 13 VM with `grüße.example.com`, not yet on Testing: delivery to the
  A-label and, with SMTPUTF8, the U-label; IMAP, webmail and CalDAV login in
  both forms; aliases; the certificate; DKIM for `From:` in either form. The
  IDNA2003 form is refused. Postfix also accepts the `ss` spelling, see
  ROLES.md (maildb). Full test run on that VM: all passed apart from test
  state left by earlier runs (a changed password, a kernel update waiting
  for a reboot).
- Shared mail folders: not scheduled, see "Later" in [PLAN.md](PLAN.md).
- Optional components are implemented as `roundcube_enabled`,
  `radicale_enabled` and `restic_enabled` (all default `true`); nginx remains
  required. Dependent roles read the same flags: restic omits the Roundcube
  database or Radicale directory while that component is disabled, and
  fail2ban omits the corresponding jails. Disabling Roundcube removes its PHP
  packages and PHP-FPM with it, so no PHP remains installed. Cleanup runs on
  every disabled converge, both on fresh installs and when a component is
  removed later.
- ClamAV uses `clamav_mode`: `local` (the default), `remote` or `disabled`.
  Remote mode removes every local ClamAV package, signature directory,
  service, timer and metric, points Rspamd at `clamav_remote_host`:
  `clamav_remote_port` over TCP, and keeps the failed-scan rule that defers
  mail when the scanner is unreachable or times out. Disabled mode also
  removes Rspamd's antivirus and virus-failure configuration; the separate
  attachment policy remains. The new `remote-clamav` Molecule scenario uses
  a real clamd on the `dns` instance; `minimal` checks disabled-mode cleanup.
  In the remote scenario on 2026-12-25, after converge and idempotence, the
  mail container's cgroup showed 1.2 GiB current and 1.3 GiB peak; the remote
  clamd held about 956 MiB on `dns`. This is a container measurement, not the
  VM load test: it supports the 2 GB target for remote mode, while local mode
  remains about 3 GB with clamd's signatures and update headroom.
- Unbound: systemd-resolved is masked when present; check on real servers.
- BSI TR-03116-4 (Stand 2025) compared with the TLS settings: signature
  algorithms need no pin; TLS 1.3 only for clients stays a deliberate
  deviation; port 25 has the Brainpool curves for TLS 1.2 (CI passes on
  Debian 13 and Testing in containers; deployed on the pilot: no failed
  units, kernel settings applied, no AppArmor denials, Brainpool and
  X25519MLKEM768 on port 25 from outside; passes in the Debian 13 VM).
  Details and the remaining TR-03108 steps (`testssl.sh` scan as a test, TLS-RPT, `2 1 1`
  TLSA, MTA-STS fetch without wildcards) in
  [BSI-TR-03108.md](BSI-TR-03108.md#next-steps).

## Testing

- CI: `.github/workflows/ci.yml` (lint, `molecule list`, Molecule matrix with
  Debian 13, Testing, the `minimal` scenario without webmail, calendars,
  local backups or ClamAV, and `remote-clamav` using another host for scanning).
  Pushes and pull requests run only `minimal`; release-candidate tags and
  manual dispatches run all four scenarios. Manual dispatch can select x64
  (`ubuntu-24.04`) or ARM64 (`ubuntu-24.04-arm`). The weekly run against
  Testing fires only from the default branch, `master`, which has no workflow
  yet: it hasn't run.
- VM check by hand, not in CI: `mail` created with `incus init --vm` and 4 GiB
  of RAM. Needed for kernel settings, IP filters, AppArmor and the memory test
  (`test_load.py`).
- Where direct DNS to the internet is blocked, Unbound cannot recurse: after
  `molecule prepare`, add a `.` forward zone in the instance's
  `/etc/unbound/unbound.conf.d/` (test only, not part of the roles).
