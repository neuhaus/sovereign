# Roles

How each role works and why, in the order `site.yml` runs them. This covers decisions and tradeoffs; settings are explained in each role's `defaults/main.yml`.

A few rules apply throughout: Debian packages only, every handler checks the configuration before it restarts a service, Debian's conffiles stay as shipped, and each role is named after the software it configures, or after the mechanism if it is not one package. **Every service gets the same hardening** (systemd sandbox, fewest capabilities, read restrictions, network limits, tests); this applies to any service added later as well, see [Hardening in CONTRIBUTING.md](../CONTRIBUTING.md#hardening).

## preflight

Stops early on anything unsupported: an old ansible-core, or a system other than Debian 13 or Testing. It sets the `sovereign_debian_track` fact, which is the only place the release is determined. Testing is recognised by `/sid` in `/etc/debian_version`, which it shares with unstable, because Testing has no stable version number to test for. On Debian 13 it also adds `trixie-backports`. Backports stay pinned below stable, so only the two roles that explicitly select the suite install from it; the [openssh](#openssh) and [postfix](#postfix) sections explain why.

**Domain names in Unicode (IDN)** are converted here, once, to their ASCII form (A-label, IDNA2008): `grüße.example.org` becomes `xn--gre-6ka8l.example.org`. This applies to the domains in `mail_domains`, `certbot_domains`, mailbox and alias addresses and the members of shared collections; the later roles see only A-labels. The conversion runs on the server with Debian's `python3-idna`, because Python's built-in codec implements the older IDNA2003, which turns `ß` into `ss` and so gives a different domain (`xn--grsse-lva.example.org`). Names that IDNA2008 doesn't allow, upper case among them, stop the run. The role also passes on the other spellings of each domain (`sovereign_domain_spellings`, `sovereign_domain_unicode`) to maildb and rspamd. Variables given with `-e` rank above the converted values, so mail settings must not be passed that way.

## kernel

Kernel settings that close the usual paths from a taken-over service into the kernel: no BPF, user namespaces, io_uring, userfaultfd or performance events for normal users, kernel addresses and log only for root, no ptrace even between processes of the same user, no loading another kernel at runtime, no ICMP redirects or source routing. Several of these differ from Debian's defaults (`ptrace_scope`, `kptr_restrict`, user namespaces, io_uring, redirects); the rest are set anyway, so a change of default can't undo them. systemd sets up the sandboxes and IP filters as root, so they still work. Network protocols and file systems no mail server needs (DCCP, SCTP, RDS, TIPC, HFS, UDF and others) can't be loaded, also not on demand.

Every run compares the running kernel's values with the list and loads the file when one differs, rather than a handler after writing it: a run that failed after the write would never apply it, and later runs would find the file unchanged. A key the running kernel doesn't know fails the run, instead of being skipped silently; on a provider's own kernel, adjust `kernel_sysctl`. In a container only the files are written, since it shares the host's kernel. Boot parameters (`init_on_free`, `lockdown`) are not set: a wrong kernel command line can keep a server with a remote disk unlock from booting, and some providers ignore it anyway. With Secure Boot, Debian's kernel enables lockdown itself.

## logging

All services log to the journal except Sovereign's nginx sites. The journal keeps 30 days and at most 1 GB (`logging_journal_max_retention`, `logging_journal_max_use`); mail logs hold addresses and client IPs, so the retention is a privacy decision as well. Rspamd and fail2ban are switched from their own files to the journal (the file of Rspamd's first start, before the switch, is removed), so one setting covers them all, and `journalctl` shows Postfix, Dovecot and Rspamd lines for a message together. The journal can't compress by age: journald compresses larger entries as it writes them.

logrotate is installed explicitly. Debian marks it "important", but minimal images such as the incus ones leave it out, and then nothing in `/var/log` is rotated. A test checks that every file in `/var/log` is covered by a rule, apart from a short list of exceptions with their reasons.

nginx logs to `/var/log/nginx/sovereign/` with its own rule (daily, 30 days, compressed from the second day on, `nginx_log_keep_days`). The files are `0640 www-data:adm` from the start: the access log holds client addresses and URLs with mail addresses. Debian's `/etc/logrotate.d/nginx` stays untouched: it is a conffile, and unattended-upgrades skips packages whose changed conffile an update replaces, so editing it could quietly stop nginx security updates. Roundcube's site additionally sends its errors to syslog, where fail2ban reads them.

## openssh

**Ports:** the role doesn't set one. It records the ports sshd listens on (`sshd -T`, and `ssh.socket` where a cloud image starts sshd that way) for the firewall and fail2ban's `sshd` jail, so a server on another port stays reachable and its jail bans the right one. Ansible's own port is `ansible_port` in the inventory, which can differ, e.g. behind NAT.

OpenSSH 10.6 or newer (`openssh_min_version`): on Debian 13 from `trixie-backports`, as Debian 13 itself ships 10.0. The role upgrades the openssh-server already installed and stops if the version is still lower afterwards.

Algorithms are OpenSSH's defaults, minus some MACs: HMAC-SHA-1 (BSI TR-02102-4 dropped it in 2020), UMAC-64 (a 64-bit tag is below BSI's 120-bit level) and every MAC without ETM. RSA keys need at least 3072 bits (`openssh_required_rsa_size`); the role stops first if the login user would be left without an accepted key. OpenSSH 10's defaults deviate from TR-02102-4 2026-01 on purpose: the post-quantum hybrid `mlkem768x25519` key exchange, ChaCha20-Poly1305, UMAC and Ed25519 keys aren't on BSI's list. Of BSI's planned hybrids, OpenSSH has `mlkem768nistp256` (not enabled by default, and on P-256) but not `mlkem1024nistp384`.

The server avoids 256-bit elliptic curves (P-256 and Curve25519, about 128 bits of security) for itself. Key exchange: no `curve25519-sha256` and no `ecdh-sha2-nistp256`; what remains are P-384, P-521 and the post-quantum hybrids `mlkem768x25519` and `sntrup761x25519`, whose post-quantum half carries the strength. Host keys: the ECDSA key is on P-384 (`openssh_ecdsa_host_key_bits`, 384 or 521) instead of Debian's P-256 key, and the RSA key has 4096 bits (`openssh_rsa_host_key_bits`) instead of Debian's 3072; next to them stays the post-quantum hybrid `ssh-mldsa44-ed25519` key that OpenSSH 10.6 creates (the reason for `openssh_min_version`), and the Ed25519 host key is no longer offered. The role replaces the ECDSA and RSA keys once. A client that knew only the old ECDSA or the Ed25519 host key sees a key of another type and asks before connecting, and one that knew the old RSA key warns that the host key changed; compare the new fingerprints (`ssh-keygen -l -f /etc/ssh/ssh_host_ecdsa_key.pub`, likewise `_rsa_`, on the server). Users' keys on 256-bit curves (Ed25519, P-256, every FIDO security key) are still accepted, because refusing them would lock out working setups; [INSTALL.md](../INSTALL.md) uses P-521 for new keys.

Key logins only, through a drop-in that sorts first, because the first value of a setting wins in `sshd_config` and this way it also beats files such as cloud-init's.

The risk with this role is locking the admin out of a remote server, so it first checks that the connecting user has a key, and stops if not. The check can only show that a key file has content, not that the key is the right one, so INSTALL.md also asks you to test your key first.

Root logins with a key stay as Debian sets them. The goal here is that no password can be guessed; whether root logs in directly is a separate matter.

## timesyncd

`systemd-timesyncd` rather than chrony or ntpd: a server that only needs correct time for certificates and DKIM has no use for serving time, and this is the lightest option. The role installs it, because a minimal Debian image (checked with the Debian 13 VM image from the incus image server) has no time client at all. `ntp_servers` selects the servers; without it, Debian's default pool applies. In a container the unit does not run, since the host keeps the time.

## unbound

A local DNSSEC-validating resolver, because Postfix needs validated answers for DANE, and because public resolvers often rate-limit or filter DNS blocklist queries. It asks authoritative servers over IPv4 where it can (`prefer-ip4`): blocklists judge IPv6 clients by their /64, which hosting providers share, and Spamhaus refuses those as an "open resolver" (Rspamd's `DBL_BLOCKED_OPENRESOLVER`), so its lists would silently stop working.

The package's AppArmor profile, in enforce mode, confines Unbound's file access; a systemd drop-in adds the rest: no new privileges, no writable executable memory, a system call filter, kernel and namespace protections, and of the eight capabilities the profile allows only four. Unbound starts as root to bind port 53 and create its control socket, which Debian's `remote-control.conf` (a conffile) puts directly into `/run`, and switches to the `unbound` user before it handles any DNS traffic. Starting it as `unbound` would need that socket elsewhere, or no `unbound-control`.

`/etc/resolv.conf` carries `options trust-ad`, because otherwise glibc removes the AD flag that tells Postfix an answer was validated, and DANE silently stops working. The resolver must be running before the system points at it, or the rest of the playbook loses name resolution. The role keeps DHCP clients from replacing it: a `make_resolv_conf` no-op hook for `dhclient`, and a marked `nohook resolv.conf` block in `/etc/dhcpcd.conf` when that file exists. `dhcpcd` has no drop-in directory for this, so it is the one conffile a role edits on purpose; `unattended-upgrades` keeps it with `--force-confold`, and the integrity check leaves conffiles to dpkg. Without it, switching from `isc-dhcp-client` to `dhcpcd-base` (see [unattended_upgrades](#unattended_upgrades)) would put the provider's DNS servers into `/etc/resolv.conf` on the next lease.

Unbound always recurses by itself; there is no forwarder setting. A network that blocks outgoing DNS would need one (tests on such a network add it by hand).

## nftables

Only Sovereign's own table is replaced on reload, not the whole ruleset, because `flush ruleset` would also remove fail2ban's table and with it all bans. Exporter ports open only for `monitoring_sources`; with an empty list no rule is rendered at all.

**Who may reach a loopback port:** roles add rules to the output chain (`/etc/nftables.d/sovereign-output/*.nft`, with numeric user IDs, because nftables resolves names only when it loads the rules, before later roles create their users). Radicale's port is only for nginx: fail2ban trusts the address nginx puts in `X-Forwarded-For`, which another local process could otherwise fake to get innocent addresses banned. Rspamd's controller, which trusts local connections without a password, is only for the spam training scripts (`vmail`), Rspamd itself and the admin user (`dovecot_rspamd_controller_users`); otherwise any local process, a taken-over Roundcube for instance, could train the spam filter.

The open ports are listed in the [INSTALL.md](../INSTALL.md#network-ports).

## fail2ban

Reads from journald, because Debian 13 has no syslog files to tail. Bans go into nftables. The sshd filter also counts OpenSSH's own penalty drops: since OpenSSH 10.1, sshd throttles a source itself and logs something else than a failed login.

Web logins reach Dovecot from loopback, where the dovecot jail cannot ban anyone. So basic auth, Roundcube and Radicale have jails of their own, which read the real client address from those services' logs. The webmail jails are omitted when Roundcube is disabled, and the Radicale jail when Radicale is disabled. The Radicale filter trusts `X-Forwarded-For` because nginx always overwrites that header. fail2ban's journal backend prefixes each line with `host unit[pid]:`, which filters must allow for. Debian's dovecot filter only knows Dovecot 2.3's wording for failed logins; `dovecot.local` adds 2.4's ("Login aborted: … (auth failed …)"), without which the dovecot jail never saw a failure.

**One failure is enough** where clients use stored passwords or keys: IMAP and ManageSieve, SMTP AUTH (`postfix-sasl`), CalDAV/CardDAV and SSH. The webmail and its basic auth, where people type passwords, allow three; other SMTP rejections, which other mail servers cause too (a mistyped address), five. The first ban lasts 10 minutes, every further ban of the same address in any jail doubles it, up to a day (`fail2ban_bantime`, `fail2ban_bantime_max`). The price: after a password change, every device still using the old one gets its network banned, for longer with every retry, and one device behind a shared address (an office, mobile carrier NAT) locks out everyone behind it. The cap of a day bounds that.

**Sandboxed**, because it runs regular expressions over text attackers choose (user names, client strings): of root's capabilities it keeps only `CAP_NET_ADMIN` for its nftables table, under `/var` it sees only its database and the journal, other services' secrets are hidden, and it can't connect anywhere but loopback (DNS through Unbound). What stays: that capability can't be limited to fail2ban's own table, so a taken-over fail2ban could change the whole firewall; most internal services only listen on loopback anyway. `NoNewPrivileges` also rules out mail actions (`action_mw` and the like), which go through Postfix's setgid `postdrop`; Sovereign uses none.

## nginx

Only the shared parts: port 80 for ACME challenges and redirects, and a TLS snippet with the same policy as Postfix and Dovecot. Roles that need a site add it themselves and notify this role's handler.

Runs in a systemd sandbox (`nginx.service.d/sovereign-hardening.conf`): the master keeps only the capabilities for ports 80 and 443, starting and signalling its workers, its temp directories and reopening the logs; no new privileges, no writable executable memory, a system call filter. Under `/var` it sees only the webroots (read-only), its logs and temp files, so mail, the mail database, calendars and Roundcube's sessions don't exist for it; in `/etc` other services' secrets are hidden (`nginx_inaccessible_paths`). It keeps `/etc/letsencrypt`: the workers are forked from the master and can't get a narrower view, so the TLS keys stay readable to them. A reload keeps the old mount namespace, so sandbox changes, and the Roundcube install that adds `/var/lib/roundcube`, restart nginx.

Every HTTPS site serves `/.well-known/security.txt` (contact `nginx_security_contact`, by default `postmaster@` the first mail domain) and a `robots.txt` that disallows everything, and sends `X-Robots-Tag: noindex`: nothing on this server belongs in a search engine. `security.txt` must carry an expiry date; it is set a year ahead whenever the playbook runs, so a server left alone for a year serves an expired one. The optional DNS-based counterpart at `_security.<domain>` is managed in the external DNS zone; [INSTALL.md](../INSTALL.md#dns-security-txt-optional) shows the records and their expiry rules.

A catch for sites with basic auth: `return` runs before the access phase, so `return 404` answers without asking for credentials. Such sites use `try_files` instead.

## certbot

The key is ECDSA on P-384 (`certbot_elliptic_curve`, or `secp521r1`); 256-bit curves are no longer considered strong enough. `--reuse-key` keeps the private key across renewals, because the DANE TLSA record (`3 1 1`) pins it. Rotating the key is therefore a deliberate step: the role keeps an existing key on another curve and only points it out (certbot would refuse `--reuse-key` with another curve anyway). A changed list of names reissues the certificate with the same key.

The deploy hook reloads the services that use the certificate. It fails if a reload fails, so certbot reports it, and only then writes `/run/sovereign/certbot-deployed`: a new certificate on disk and services actually using it are different things.

One certificate covers all names and all domains. That is simple and needs no per-domain configuration in Postfix and Dovecot, but its public name list shows which domains share a server. **Challenge:** HTTP-01 through nginx by default, which needs the names to point to the server. `certbot_challenge: dns` uses DNS-01 instead, answered by the server itself: Debian's `certbot-dns-standalone` runs a DNS responder for the duration of the request, reached through a delegated subdomain and one CNAME per name (INSTALL.md). That covers a move, where the names still point to the old server when the new one is set up, whatever software the old one runs. No DNS provider credentials end up on the server, unlike the provider plugins, which need a key that can change the whole zone. The responder binds the server's own addresses (`certbot_dns_address`, `certbot_dns_ipv6_address`), since Unbound holds port 53 on loopback, and certbot's pre and post hooks add port 53 to an nftables set and empty it again, so it is closed between runs. The responder answers every TXT query with all pending tokens, which is harmless for the few seconds it runs. Changing the method reissues the certificate with the same key, because certbot saves the method for the renewals only when it issues one.

**The TLSA check** (`sovereign-dane-check`) runs daily and from the deploy hook after each new certificate. For every MX of the mail domains that the certificate covers, it looks up `_25._tcp.<mx>` TLSA through Unbound and compares the records with the certificate (usage 3) and its chain (usage 2). A validated record set that doesn't match means senders using DANE defer every mail to this server, while the server itself sees nothing; so the first mismatch mails `root` (the postmaster) with the hash to publish, once until it is fixed, and sets `sovereign_dane_tlsa_state{state="mismatch"}`. Records without DNSSEC (`insecure`), none at all (`absent`) and DNS errors are only exported. If the certificate comes before Postfix on a first run, the mail waits for the next run.

## maildb

SQLite, with no database server: one file to back up, and no credentials to manage. It mirrors the inventory exactly and reverts manual changes, with one exception: passwords.

Every mail domain must have `postmaster@` and `abuse@` (`maildb_required_localparts`); the check runs before the database changes.

**Domains are stored as A-labels,** with every spelling a lookup may use in `domain_names`: the A-label, the U-label, and the U-label case-folded the way Postfix folds lookup keys (`ß` becomes `ss`). Postfix and Dovecot resolve a domain through that table, so `user@grüße.example.org` and `user@xn--gre-6ka8l.example.org` are the same mailbox, for delivery and for login. Since Postfix folds `grüße` to `grüsse` before it looks the name up, the folded name has to be stored, which means mail to `grüsse.example.org` (to IDNA2008 another domain) is accepted too. It reaches this server only if that domain's MX points here, and it gets no DKIM signature.

Users change their password in Roundcube, so the role cannot simply compare hashes. It stores the hash last taken from the inventory (`inventory_password`) and compares that. A changed hash there means an admin reset, which applies once, so no flag has to be removed afterwards. The rejected alternative was a `reset_password: true` flag, which overwrites the user's password on every run until someone removes it.

**Revoking access ends open sessions.** A database change alone only stops new logins, so the role compares the database with the inventory before syncing and the dovecot role kicks every mailbox whose password is reset, that is removed or disabled, or that loses or changes an app password. Sessions can't be matched to the app password they used, so that last case ends all of the mailbox's sessions.

**The rollback journal is required, not WAL.** In WAL mode every reader must be able to write the `-shm` file, and Postfix and Dovecot only read. Dovecot's defaults (read-write, WAL) would switch the file to WAL, so it is explicitly opened read-only.

**The database has its own directory,** owned by the password service's user (`maildb-passwd`), because SQLite creates its journal next to the database. It must not be `/var/lib/sovereign`: root runs `sync.sql` from there, and write access to that directory would be a way to root.

**Password changes go through a small service,** `sovereign-passwd`, not through Roundcube. Roundcube's password plugin sends the user name, the current and the new password over a local socket only Roundcube's PHP user can open. The service, started by systemd per connection as `maildb-passwd` with no network and a read-only system, checks the current main password against the stored hash and updates only that row, and only if it is still the hash it checked. So a compromised Roundcube can change only passwords it already knows, instead of every account, forwarding and alias. App passwords don't count as the current password. It uses plain SQLite with the rollback journal; Roundcube's database layer would have switched the file to WAL.

The password service is installed only while Roundcube is enabled. With `roundcube_enabled: false` its socket, units, program and client group are removed; the mail database and its writer remain.

Schema changes need a Dovecot restart: Dovecot 2.4.1 fails the first query after one on its open connection.

## mta_sts

Inbound, it serves the policy for each domain. The `_mta-sts` id is derived from the policy's content, so it changes exactly when the policy does.

Outbound, `postfix-mta-sts-resolver` alone is not enough, because it answers any domain with a policy with `secure`, which overrides Postfix's DANE verification, against RFC 8461. So a small socketmap (`sovereign-tls-policy`) sits in front. An authenticated MX set where every host has an authenticated TLSA record Postfix can use: no entry, so Postfix verifies DANE. Otherwise, including mixed MX sets: the resolver's answer. In a mixed set Postfix's DANE level would fall back to unauthenticated TLS for the hosts without TLSA, so the domain's MTA-STS policy, where it has one, is the stronger protection; the DANE hosts are then checked against the policy's names instead. More than 10 MX hosts count as mixed. DNS failures or a resolver that is down: a temporary error, so mail is deferred instead of being sent with weaker protection.

## autoconfig

Like the MTA-STS site, it sends a strict `Content-Security-Policy` (`default-src 'none'`, from the nginx role's `sovereign-static-headers.conf`): it serves only text and XML.

Static files for Thunderbird's autoconfig and Outlook's autodiscover. Outlook POSTs its request, and nginx refuses POST to static files, so `error_page 405 =200` answers it with the static XML. Generating replies per user would need a script for no real gain.

Apple devices get a configuration profile per domain at `https://autoconfig.<domain>/mail.mobileconfig`. They never fetch it on their own; users open it in Safari. It contains no address, user name or password, so iOS and macOS ask for them on installation and one file serves every user. Its identifiers and UUIDs come from the domain: installing it again replaces the account instead of adding a second one. It is signed with the server certificate, so the device shows it as verified. `sovereign-sign-mobileconfig` signs it from Ansible and, as a certbot deploy hook, after every renewal. A signed file stays as long as it holds the current profile and the current certificate, because signatures differ on every run. nginx maps each autoconfig host name to its file explicitly, so the `Host` header never becomes part of a path. The profile's location sets no headers of its own: an `add_header` there would drop HSTS.

## rspamd

Runs in a systemd sandbox (`rspamd.service.d/sovereign-hardening.conf`): read-only system, no capabilities, a system call filter. Under `/var` it sees only its state directory (an allowlist: an empty `/var` with that one directory mounted in), so mail, the mail database, calendars, backups and Roundcube's sessions are invisible to it; in `/etc` the keys and other services' secrets are hidden (`rspamd_inaccessible_paths`). Rspamd parses untrusted mail and attachments, which makes it the most exposed service after Postfix. LuaJIT needs writable and executable memory, so `MemoryDenyWriteExecute` stays off.

The Debian packages as they are (3.12 and 4.1), since no backport exists and one configuration works for both. Used as a milter, and mail is deferred while it is down rather than passed unfiltered.

When ClamAV is configured, local or remote (see [clamav](#clamav)), attachments go to it and a virus rejects the message. A failed scan defers it (4xx, `force_actions`), because Rspamd would otherwise pass it unscanned. A scan may take 20 seconds without retries, and Rspamd's time per message is raised to 30: a scan still running when that ends would count as clean. With `clamav_mode: disabled`, Rspamd has no antivirus module or scan-failure rule. The attachment policy still rejects executables and scripts, also inside archives and with double extensions, since new malware arrives before its signature does.

Redis (Bayes data, rate limits) listens only on a Unix socket (`rspamd_redis_socket`, mode 0770, group `redis`, which `_rspamd` joins), no TCP port: other local users can't reach it. Its settings are in `/etc/redis/sovereign.conf`, which includes Debian's `redis.conf` and overrides parts of it; a drop-in starts Redis with that file. `redis.conf` itself is a conffile and stays Debian's.

**Scores** are Rspamd's own. `rspamd_symbol_scores` replaces the weight of single symbols (symbol name: weight; 0 keeps the rule but gives it no score), for example:

```yaml
rspamd_symbol_scores:
  R_MIXED_CHARSET: 1.0
  FROM_NEEDS_ENCODING: 0
  SUBJECT_NEEDS_ENCODING: 0
  TO_NEEDS_ENCODING: 0
```

These are the symbols that internationalised mail hits. Measured with Rspamd 3.12: `R_MIXED_CHARSET` (weight 5.0) gives 1.25 to 5.0 for any umlaut in the subject, also in ordinary German mail with encoded words, the more such words the higher; it is meant for words mixing scripts, such as Latin with Cyrillic look-alikes. `FROM_NEEDS_ENCODING`, `SUBJECT_NEEDS_ENCODING` and `TO_NEEDS_ENCODING` (1.0 each) count raw UTF-8 in headers, which RFC 6532 allows in mail sent with SMTPUTF8; Rspamd doesn't check whether it was. A test message from a UTF-8 address with a German subject reached "add header" (`X-Spam-Status: Yes`), which many mail clients show as spam. Setting the three to 0 also stops them scoring raw 8-bit headers in mail sent without SMTPUTF8.

One DKIM key per domain (RSA, 3072 bits: `rspamd_dkim_key_bits`), generated once and never replaced. Rspamd signs with the domain written in `From:` and looks for the key under that name. For an IDN domain, the key file is named after the A-label, with a link from the U-label. Mail with the A-label in `From:` is signed with `d=` as A-label. Mail with the U-label in `From:` (sent with SMTPUTF8) gets `d=` as U-label, as RFC 8616 recommends. Verifiers must then convert that name to the A-label before the DNS lookup; one that doesn't implement RFC 8616 (dkimpy, for example) can't find the key, and the signature fails there. `use_esld = false` signs with the full domain's key, not the registered domain's (Rspamd's default). RSA rather than Ed25519, which Gmail and Microsoft don't verify (RFC 8463 would need both signatures). The web interface is reachable from localhost only, and Debian's default controller password is replaced.

## clamav

**Three modes, one setting:** `clamav_mode` is `local` (default), `remote`, or `disabled`.

- **`local`** installs ClamAV from Debian for Rspamd: clamd scans what Rspamd streams to it and never opens mail files, freshclam keeps the signatures current. It runs after the rspamd role, whose group owns the socket, and before postfix, so that no mail arrives before the scanner is ready.
- **`remote`** installs no ClamAV packages and runs no local scanner, signature updater, timer or signature metric. Rspamd streams each attachment over TCP to `clamav_remote_host` on `clamav_remote_port` (3310 by default), using the same timeout and fail-closed rule: if the remote daemon cannot be reached or does not answer in time, mail is deferred rather than delivered unscanned. A virus rejection comes from the remote daemon just as in local mode. Switching from local to remote removes the local packages, signatures, configuration, service and metric; the role never changes the remote host.
- **`disabled`** behaves like the cleanup part of `remote`, and also removes Rspamd's `antivirus.conf` and `force_actions.conf`. No attachment is virus-scanned; the separate attachment policy still applies. There is no local signature metric or its alerts. Sending a test EICAR file is then delivered unless another rule rejects it.

**Running the remote scanner:** on the other host, configure clamd to listen on TCP (`TCPSocket` and the address it should bind with `TCPAddr`), with `StreamMaxLength` at least `clamav_stream_max_length` (64M by default). Allow port 3310 only from the mail server. ClamAV's stream protocol has no authentication or transport encryption here: use a trusted private network or VPN, not the public Internet. The remote host owns signature updates and its own monitoring; Sovereign only monitors whether scanning succeeds through Rspamd's deferrals. A local `clamav_private_mirror` setting is irrelevant in remote and disabled modes.

**Memory in local mode: about 3 GB in total.** Everything else fits in about 2 GB (one search indexer, Redis capped at 256 MB, PHP workers on demand). clamd holds the signatures in memory, about 1 to 1.2 GB. `ConcurrentDatabaseReload` (Debian's default, `clamav_concurrent_reload: true`) loads an update next to the old copy, so scanning never pauses, at the price of about twice that while the update loads; a database that fails to load leaves the old one in use. Loading takes about 10 seconds on a fast server and a minute or more on a small one, several times a day. freshclam's own test load of each update (`TestDatabases`) is off: it would hold another copy, and clamd's reload already checks it.

On a server with about 2 GB, set `clamav_concurrent_reload: false`: clamd then frees the old copy first and scans nothing while the update loads. Rspamd gives up after `rspamd_clamav_timeout` (20 seconds) and defers the message (451), so mail arriving then comes again a few minutes later, and a message sent from a mail client in that moment fails temporarily. An update that fails to load leaves clamd without signatures, so every message is deferred until the next good one; freshclam checks the updates' signatures, which makes that unlikely.

**Own configuration files** in `/etc/clamav/sovereign/`, passed with `--config-file` in drop-ins. Debian's `clamd.conf` and `freshclam.conf` are no conffiles but generated from debconf answers and merged with `ucf` on every update, which asks once they have been edited. The packages' AppArmor profiles (enforce mode) only allow Debian's paths, so the role adds its directory in `/etc/apparmor.d/local/`. There it also takes back, with `deny` rules (which override the profile's allow rules), what the profiles grant for other setups: capabilities, home directories, log files, and for clamd the network, other scanners' mail spools and writing to the signatures; for freshclam the hook scripts. This repeats the systemd sandbox below as a second layer. The packages are installed with `policy-rc.d` blocking service starts, or Debian's freshclam would fetch the signatures as root with Debian's settings before the role's are in place; the role downloads them once itself, because clamd only starts once they exist (a condition in Debian's units).

**Socket:** systemd's (`clamav-daemon.socket`), with mode 0660 and group `_rspamd` instead of Debian's 0666: clamd scans whatever any local user sends, and each scan costs CPU and memory. freshclam reaches it as the owner (`NotifyClamd`). The socket outlives a clamd restart, so Rspamd's connections wait instead of failing at once.

Both run in a systemd sandbox as `clamav` from the start (Debian starts them as root and lets them switch), with no capabilities, a read-only system, no writable executable memory (Debian builds the bytecode engine as an interpreter) and a system call filter. Under `/var` they see only `/var/lib/clamav` (read-only for clamd); in `/etc` other services' secrets are hidden (`clamav_inaccessible_paths`). clamd, which unpacks hostile archives and documents all day, has no network at all (`PrivateNetwork`, only `AF_UNIX`): its socket comes from systemd and it logs through `/dev/log`. freshclam needs HTTPS to a CDN whose addresses change, so it has no IP filter.

**Updates:** 12 checks a day (ClamAV's mirrors ask for at most one an hour). `clamav_private_mirror` points freshclam at a mirror of your own instead; the tests use one on the `dns` instance, so that each run fetches the signatures from ClamAV's CDN once rather than once per instance. Debian ships new ClamAV versions through `stable-updates`, which the unattended_upgrades role includes, since ClamAV's mirrors stop serving signatures to versions past their end of life. `sovereign-clamav-metrics` asks clamd hourly for the build time of the signatures it has loaded, so a failing download and a missed reload both show up (`SovereignVirusSignaturesOld`).

## postfix

Debian's `master.cf` is kept, with the submission services (587 with STARTTLS, 465 with implicit TLS, same rules) added through `postconf`, because the chroot default differs between Debian 13 and Testing and keeping theirs works for both. Lookup tables use lmdb, since Postfix 3.11 deprecates hash and btree. Mail lookups go through proxymap.

**postsrsd** separates itself: its main process (root) only accepts connections on its socket, and a child per connection switches to the `postsrsd` user in the chroot `/var/lib/postsrsd` before it reads any address. A drop-in adds what Debian's sandbox leaves out: no network at all (it talks only through the Unix socket), three capabilities instead of five, a system call filter, and write access only to its socket directory (`/var/spool/postfix/postsrsd`) instead of the whole spool with the mail queue in it.

postsrsd 2 comes from `trixie-backports` on Debian 13, whose own 1.x has a different interface. Through the socketmap it rewrites the envelope sender of all foreign mail, also when delivered locally, so `Return-Path` shows the SRS address. That is harmless: replies and bounces to it are mapped back. Its milter mode, which skips mail whose recipients are all in local domains, is not used: it judges by the recipients before alias expansion, so mail to an alias forwarding to another domain, the case SRS is for, would leave unrewritten.

**Blocklist monitoring** (`sovereign-blocklist-check`) runs daily against DNSBLs for each sending address, IPv4 and IPv6 (reversed nibbles for IPv6). `postfix_blocklist_addresses` defaults to the local addresses of the default routes; a NATed server must list its public sending addresses. `postfix_blocklist_lists` defaults to Spamhaus ZEN, SpamCop, PSBL, Mailspike and UCEPROTECT level 1 (not levels 2 and 3, which list the provider's network). A lookup goes through the local Unbound resolver. Only an A answer in `127.0.0.0/8` outside the reserved error range `127.255.255.0/24` is a listing; Debian's `rblcheck` counts error codes such as 127.255.255.254 ("query refused") as listings, so Sovereign uses its own small script with dnspython instead. NXDOMAIN and no A record are clear; timeouts, other failures and unexpected answers are errors. `root` gets one mail for all changes when an address becomes listed or is confirmed clear again, never for an unchanged result or a failed lookup. The last confirmed state per address and list survives errors and is only advanced after a successful mail, so a failed notification is retried on the next run. `sovereign_blocklist_state{address,list,state="clear|listed|error"}` and `sovereign_blocklist_check_last_run_timestamp_seconds` go to node_exporter.

**Deviations from RFC 5321** (unchanged in its successor, draft-ietf-emailcore-rfc5321bis), each deliberate:

- **VRFY** is disabled and answered with 502, not the 252 the RFC asks for. Postfix can't answer 252 for every address; with VRFY on it answers 550 for unknown ones, which lets anyone collect valid addresses.
- **Retries** start after 5 minutes and back off to about 67 (`minimal_backoff_time`, `maximal_backoff_time`), where the RFC recommends at least 30. Postfix's default: mail delayed by greylisting arrives sooner. Undeliverable mail is returned after 5 days.
- **Command timeout under load:** Postfix shortens the 5 minutes to 10 seconds when it runs out of processes (`smtpd_timeout` in stress mode), so that idle connections can't block it.

## dovecot

Dovecot 2.4's configuration is largely incompatible with 2.3, so the whole configuration is one file written against the 2.4 documentation, and Debian's `conf.d` is not used. Dovecot 2.4 tools use the configuration of the running Dovecot unless given `-c`, which matters during a run.

Runs in a systemd sandbox (`dovecot.service.d/sovereign-hardening.conf`) on top of its own separation: the login processes, which handle everything sent before a login, already run as `dovenull` in an empty chroot. The master keeps only the capabilities to bind its ports, start processes as `vmail`, `dovecot` and `dovenull`, chroot, set socket owners, signal its children, and create its sockets in Postfix's private spool directory; no new privileges, no writable executable memory, a system call filter. Under `/var` it sees only the mail, its state, that spool directory and the mail database (an allowlist); in `/etc` other services' secrets are hidden (`dovecot_inaccessible_paths`). What no sandbox changes: all mailboxes belong to `vmail`, so a process taken over after a login can read every mailbox.

The metrics port (9900) listens only on loopback without `monitoring_sources`, and on all addresses with them, limited by the firewall. It can't get the node exporter's systemd IP filter, because it belongs to the Dovecot unit, which serves IMAP to everyone; if the monitoring host comes over a private network or VPN, `dovecot_metrics_listen` binds it to that address as a second layer.

**App passwords** start with an 8-character id that selects the row, because 2.4 fails a passdb lookup returning several rows. They are refused from loopback, which in practice means from Roundcube: its session password counts as the current password when changing the main password, and an app password must not be enough for that.

**mail_crypt** with one global key pair encrypts message files only. The index cache and the search index hold headers and terms in plaintext, which disk encryption has to cover. A per-user key would protect more only with a design where the server does not always have the key, which conflicts with delivery and search.

**At most 4 auth workers** (`dovecot_auth_worker_limit`) check passwords, as `dovecot` with the mail database's group instead of Dovecot's default root, which only PAM and `/etc/shadow` need. Each Argon2id check takes 64 MiB for about 55 ms, so Dovecot's default of one worker per waiting login let a burst of logins start 20 and more, over 1 GB. With 4, the peak stays near 250 MB; further logins wait in line; the CPU is the limit anyway (about 36 checks per second on the two-core test VM).

**Lazy expunge** (`dovecot_lazy_expunge_days`) catches what the backups miss, mail that arrived and was deleted between two of them, and restores without restic. A deleted message is kept once even if it was copied (`lazy_expunge_only_last_instance`; Maildir hard-links copies). `EXPUNGED` has no lookup right, so clients do not list it, and does not count against the quota. Its saved date is the moment of deletion, so the retention starts then; Dovecot expunges older mail when the user's next IMAP or POP3 session ends or after the next delivery to them, so mail stays at least the retention and longer for a user who is idle. Users should know that deleted mail is kept that long.

**Local sockets:** Dovecot's defaults open several sockets in `/run/dovecot` to every local user. Two of them are closed: the default LMTP listener (root only), through which any local process could deliver into any mailbox past Rspamd and ClamAV, while Postfix uses its own in its chroot; and the indexer (the mail user only). The others stay as they are: Dovecot itself refuses userdb lookups and listings to clients it did not start (`auth-userdb`), and the rest answer only DNS lookups or unused URLAUTH requests.

**Internationalised mail (EAI):** `mail_utf8_extensions` turns on SMTPUTF8 in LMTP and UTF8=ACCEPT in IMAP. Postfix has SMTPUTF8 on by default (`compatibility_level`), but without it in LMTP it bounces mail from a UTF-8 address (5.6.7) instead of delivering it. Mailboxes with UTF-8 addresses are not supported (see "Later" in [PLAN.md](PLAN.md)). Dovecot sends the raw UTF-8 headers also to clients that didn't enable UTF8=ACCEPT.

**A generic authentication socket** (`auth-external`, group `dovecot-auth`) lets local services check logins by joining the group. Dovecot does not need to know about them, and no role order depends on it.

## radicale

Behind nginx, on its own host name, because it stores data users upload, and that should not share an origin with the webmail.

`radicale_enabled: false` removes the Radicale package, service and integration, including its configuration directory, authentication plugin, nginx site, nftables output rule and fail2ban jail and filter. `/var/lib/radicale/collections` is kept: calendars and address books are user data.

Debian's unit already sandboxes Radicale (own user, read-only system, no new privileges); a drop-in adds the rest: no capabilities, no writable executable memory, a system call filter, no view of other processes, and under `/var` only its own data (an allowlist); in `/etc` other services' secrets are hidden, the TLS keys too, since it speaks plain HTTP to nginx. **It can't connect anywhere but loopback** (`IPAddressDeny=any`, `IPAddressAllow=localhost`): a taken-over Radicale can't send data out or attack other servers. Only nginx (and root) may connect to its port, see nftables. What no sandbox changes: all calendars and address books belong to the `radicale` user.

Its web interface is off, and nginx answers `GET` on `/` and `/.web` with 404: it would be a login form on a public name without the webmail's basic auth in front, for what clients do anyway (creating and deleting collections), and the redirect and placeholder page would name the server software. Calendars and address books are used through CalDAV/CardDAV clients.

It has its own small authentication plugin. Both Radicale's built-in `dovecot` type and `python3-radicale-dovecot-auth` send no client address, so Dovecot keeps one auth penalty for all of them: one wrong password from anyone delays every user's login by up to 15 seconds, past their timeout, so a stranger could lock out everybody. They also use the process ID as `CPID`, which must be unique per connection although Radicale uses threads, and the built-in type reads Dovecot 2.4's handshake with a timing-dependent read. The plugin sends `no-penalty`; brute force is handled by Radicale's delay and the fail2ban jail.

Shared collections are created by Ansible and access follows the inventory. Removing one revokes access but keeps the data, since it is user data.

## roundcube

Webmail is optional: `roundcube_enabled: false` stops and disables PHP-FPM, purges Roundcube and PHP-FPM with automatic removal of their PHP dependencies, removes Roundcube's database, user, temp directory, password driver, nginx site, basic-auth file and the password service, and deletes its fail2ban jails. nginx stays installed for the other sites. The tests that use Roundcube skip when it is disabled; the rest of the suite still runs.

**Roundcube is not trusted.** Mandatory basic auth covers the whole site, so nothing reaches its PHP code without it, and those credentials are not passed to PHP. Nginx runs only the front controller and serves only static files of listed types. Only SHA-512 crypt hashes are accepted for basic auth, because nginx checks them in its event loop on every request, including each static file, and a slow hash would stall it.

PHP runs as its own user, not nginx's `www-data`, and only that user may use the password service. Roundcube has no access to the mail database: password changes go through `sovereign-passwd` (see maildb), which checks the current password. Before that, Roundcube wrote the database directly, so a code execution bug in it could have changed every account; an external review in November 2026 led to the change.

PHP-FPM runs in a systemd sandbox as well: read-only system; under `/var` it sees only Roundcube's code links, temp directory and database and the PHP sessions (an allowlist), so mail, the mail database, calendars and backups don't exist for it; in `/etc` keys and other services' secrets are hidden (`roundcube_fpm_inaccessible_paths`); and it keeps only the capabilities the master needs to switch to the pool users. Debian gives `/run/php` to `www-data`, where the master writes its PID file and the pool sockets; that would need `CAP_DAC_OVERRIDE`. As the service's `RuntimeDirectory`, systemd hands it to root on every start instead. Roundcube sends over SMTP rather than `sendmail`, so `NoNewPrivileges` doesn't get in the way.

**Contacts** in the webmail are Roundcube's own address book, in its database, not the CardDAV address books in Radicale. Connecting them needs the RCMCardDAV plugin, which Debian doesn't package; a third-party PHP plugin inside the service treated as untrusted is not worth it.

**Content-Security-Policy:** Roundcube needs inline scripts and styles, so a nonce-based policy is not possible, and `eval`: its AJAX responses carry code that `app.js` runs (`response.exec`), so every action would break without `'unsafe-eval'`. `roundcube_csp` still forbids plugins, framing by other sites, foreign form targets and connections elsewhere; `img-src` allows `https:` so that "show remote images" keeps working. It is enforced: a session on the pilot covering mail, search, compose, the address book and settings produced no reports. Our tests use no browser and would not notice if the policy broke the interface, so browsers also report violations to `/csp-report`, the only path outside basic auth (POST only, 16 KB, rate-limited), and the reports land in the journal. `roundcube_csp_enforce: false` only reports them. Also set: `Permissions-Policy` (no camera, microphone, location), `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy` (`same-origin`). No site sends CORS headers, and a test keeps it that way: none of our content is meant to be read by other websites.

**Its own password driver,** a few lines that pass the request to the password service. Roundcube's own database, by contrast, is left to Debian's dbconfig-common, which also upgrades its schema. Its maintenance (expired sessions, caches, deleted records) runs from the package's own timers.

A wrong password in the webmail can delay other users' webmail logins, because they all reach Dovecot from loopback. This is accepted, since only holders of the basic auth credentials get that far.

## migration

Installs `sovereign-migrate`, which copies mailboxes from an old IMAP server with Dovecot's dsync and the imapc driver ([MIGRATION.md](MIGRATION.md)), and the `sovereign-migration-sync` service; the timer exists only while `migration_sync_on_calendar` is set. Mail goes through Dovecot, so mail_crypt encrypts it; copying Maildir files would leave it in plaintext.

Two phases per mailbox, because no single dsync mode does both jobs over imapc. Until the switch, every run is a complete `doveadm backup`: a `sync` with state doesn't bring deletions, moves or flags from an imapc source. But `backup` deletes, and in some cases silently skips, mail that exists only on the new server. So the script notes every folder's next UID after a mirror run and ends the mirror as soon as one went up. From then on it runs `sync` with the state saved at the last mirror run, which keeps mail from both sides even where both got the same UID. DNS plays no part: during an MX change both servers receive mail. The old passwords sit in a root-only directory outside the backups, in files of their own, which the generated Dovecot settings read with `<file`.

## restic

Required by default, so that no server runs without backups by accident. `restic_enabled: false` is the explicit statement that backups happen elsewhere: the role stops and removes the local backup jobs, scripts, trigger account, metrics, staging copies, credentials and the restic package. It never deletes a repository. A disabled local backup has no success metric; the backup alerts then apply only on servers that enable restic.

SQLite databases are copied with `.backup` first, because the live files may change while restic reads them. Each copy is checked with `PRAGMA quick_check` before it replaces the previous one; a damaged one is dropped, so the last good copy stays in the backups, the run fails and the postmaster gets a mail. The certificate's key is included because DANE depends on it. The search index is left out: Dovecot rebuilds it, and it holds terms in plaintext. The Roundcube database is included only while Roundcube is active, and Radicale's collections only while Radicale is active.

The repository is only created when restic reports there is none (exit code 10), never on a network or password error. Only exit code 0 counts as success. Exit code 3 means some files could not be read and the snapshot is incomplete; on a live Maildir the usual cause is a message renamed by a flag change, so the backup runs once more, and fails if that doesn't complete either. Metrics record the last attempt and its exit code separately from the last success, and a weekly `restic check` has its own.

By default root on the server can delete the backups, since pruning needs that right. `restic_prune_enabled: false` with an append-only target prevents it, but needs a second machine, so it is not the default.

**Started by the backup host** (`restic_trigger_keys`): the backup host logs in as `backup-trigger`, offers its repository through a reverse tunnel and starts the backup or the check; there are no timers for them then. The keys' `authorized_keys` options do the limiting (`restrict`, one `permitlisten` address, a forced command that runs one script through sudo), not a `Match` block: Debian's `sshd_config` has its own settings after the `Include`, and a `Match` in an included file would capture them. `authorized_keys` cannot turn off `-L` without `-R`, so `permitopen` limits it to the discard port, where nothing listens. The script checks for the tunnel first, as restic retries an unreachable repository for many minutes, and only then creates the repository if needed.

A disaster recovery restores first and then runs the playbook. In the other order, the playbook generates new keys.

## unattended_upgrades

Security updates, on Debian 13 also for packages from backports, as openssh-server and postsrsd are, and from `stable-updates` (for ClamAV, see [clamav](#clamav)). Automatic reboots are opt-in, because a server with an encrypted disk then waits for a remote unlock. A failed upgrade is mailed to `root`, which reaches the postmaster; successful ones only go to the journal.

**Conffiles:** when a package update changes a configuration file that differs on the server, dpkg asks, and unattended upgrades hold the package back instead, security updates included. The roles leave Debian's conffiles alone where the software offers another way: Redis includes `redis.conf` from a file of our own, Radicale and the MTA-STS resolver start with our configuration file (`--config` in a drop-in), the node exporter reads a second environment file, Roundcube's plugin settings are in its main configuration (Debian's plugin files are empty and stay so). nftables keeps `/etc/nftables.conf`, where admins look for the ruleset, and Debian's version would flush every table on a manual reload. The unbound role adds its `nohook resolv.conf` block to `/etc/dhcpcd.conf`, because `dhcpcd` has neither a drop-in directory nor another way to disable that hook. As a safety net for such cases, `--force-confold` keeps the installed file and installs the update anyway, also for manual `apt` runs. `dpkg --verify` lists the conffiles that differ.

**Security support status.** `sovereign-support-status` runs weekly and once at setup. It asks `check-support-status` (debian-security-support) which installed packages Debian's security team no longer fully supports, lists them in the journal and exports the counts per type (ended, early end, limited). It removes nothing. `check-support-status` always exits 0, so the script reads its output. `debsecan` is not used: it lists every open CVE, far too many to act on. What the check can't see: Go programs (restic, prometheus-node-exporter) are only rebuilt in point releases, because Debian's list names the `golang-*` libraries rather than the programs built from them, and openssh-server and postsrsd from `trixie-backports` are outside the security team's support altogether.

**Pending reboots.** Kernel and microcode updates are installed but take effect only after a reboot. `sovereign-reboot-pending` asks `needrestart` hourly; the first time an update waits, it mails `root`, which reaches the postmaster, with the running and the installed kernel, once per pending update. It also exports since when the update has been waiting (`sovereign_reboot_pending_since_timestamp_seconds`), and the example alert fires at once. If the mail can't be sent, the job fails and tries again an hour later.

**isc-dhcp-client** lost its security support in 2023. Debian 13 installs `dhcpcd-base` instead, but servers upgraded from Debian 12 still carry it, and so do the incus test images. The role removes it only when nothing uses it: no `dhclient` running, no DHCP in `/etc/network/interfaces` without `dhcpcd-base` to take over, and nothing else removed with it. Removing the client that holds the lease would cut a remote server off at the next renewal. "Manually installed" and "systemd-networkd present" say nothing here: debootstrap marks the whole base system as manual, and networkd is part of the systemd package.

## systemd_timers

Replaces cron. Jobs come from the inventory (`systemd_timers_jobs`) and from other roles (restic's), and timers no longer listed are removed, which cron files would not do. A job with an empty `on_calendar` gets its service but no timer, for jobs started on request.

## node_exporter

Without the package's recommends, which add hardware collector timers that fail on many hosts. Dovecot's own OpenMetrics endpoint covers mail metrics instead of mtail, because there are no syslog files to tail, and the Debian Postfix exporter differs widely between the releases. The textfile directory carries the time of the last successful backup.

Runs in a systemd sandbox (`prometheus-node-exporter.service.d/sovereign-hardening.conf`): no capabilities, no new privileges, no writable executable memory, a read-only system and a system call filter. Unlike the other sandboxes it hides no paths and replaces no mount points, because the exporter measures the file systems: with `/var` or `/home` replaced, it would report the free space of the replacement and the disk alerts would be wrong. A test compares the reported size of `/` with `df`.

**A second network layer:** systemd itself drops every packet between the exporter and any address other than loopback and `monitoring_sources` (`IPAddressDeny=any`, `IPAddressAllow=`). Port 9100 stays closed to others even if the nftables rules are flushed or wrong. Both layers read the same `monitoring_sources`; with an empty list the exporter answers only on loopback. Dovecot's metrics port 9900 has only the firewall: it belongs to the Dovecot unit, which serves IMAP to everyone. The filter needs cgroup BPF, which a VM or a real server has; in an unprivileged container systemd logs that it is unsupported and starts the exporter without it.

## sandbox_refresh

systemd skips an `InaccessiblePaths=` entry that doesn't exist when a service starts, and the service sees the path until its next restart. On a first run, later roles create such paths (`/etc/restic`, `/etc/dovecot`...) after earlier services such as clamd and Rspamd have started. Near the end of the run this role checks, in each service with a `sovereign-hardening.conf` drop-in, that every hidden path that exists has systemd's empty mount over it, and restarts the service otherwise. On later runs it changes nothing.

## integrity

A daily check (`sovereign-integrity-check`, 04:30, after the backup) that files haven't been changed behind the admin's back, in three parts chosen so that upgrades cause no noise. Reinstalling three packages, as an upgrade would, made AIDE alone report 319 changes in `/usr` with identical contents; `dpkg --verify` reported none.

- **Package files:** `dpkg --verify`, conffiles left out (some are changed on purpose). dpkg brings the right checksums with every upgrade.
- **Files in `/usr` that no package owns:** a planted program or library, which `dpkg --verify` can't see. Generated files are expected: Python bytecode in `__pycache__`, the MIME cache, links managed by `update-alternatives`, and a short list in `integrity_usr_expected`, which also holds the files Sovereign's roles install there. On a fresh Debian 13 the check finds nothing.
- **AIDE for the rest:** `/etc`, `/usr/local`, `/boot`, SSH keys and crontabs; data that changes all the time (mail, databases, Rspamd's statistics) and certificates (the DANE check watches the key) are left out. Its database is updated at the end of every playbook run, after the handlers: the playbook's own changes become the new state, and the run lists what changed since the last one, so read that list. AIDE's database is in the restic backup, so its history can't be rewritten on the server alone.

New findings are mailed to `root` (the postmaster), once per set of findings, with a metric and an example alert. Debian's daily AIDE job is turned off, because it mails every day, also when nothing changed, which teaches people to ignore it. AIDE's own peak was about 120 MB for a full scan on the test VM, so it runs apart from the backup.

What this doesn't do: stop a careful attacker with root, who can change the checksums, the database and the check itself. It catches the obvious (automated attacks, a careless intruder) and a mistaken manual change. Python bytecode in `__pycache__` is not checked, because package scripts generate it.
