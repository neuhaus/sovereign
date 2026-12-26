# Administration

Domains, mailboxes, aliases and app passwords on the server follow `inventory/group_vars/mailservers.yml` exactly. Change the file, then run:

    ansible-playbook -i inventory site.yml --ask-vault-pass

Entries no longer listed are removed, and manual changes in the mail database are reverted. Only the main passwords users set themselves are kept. A second run reports no changes.

A full run checks everything, and after updates and larger changes it should. For the frequent small changes, `--tags` runs only the roles they concern:

| Change | Run with |
|---|---|
| mailboxes, their passwords and app passwords, aliases | `--tags maildb,dovecot` (Dovecot disconnects revoked sessions) |
| webmail logins (`roundcube_basic_auth_users`) | `--tags roundcube` |
| shared calendars and address books | `--tags radicale` |

Every role has its name as a tag. preflight, the reading of the SSH ports (which the firewall needs) and the integrity check run with any tags. A new domain touches the certificate, Postfix, Dovecot, Rspamd and more: run everything.

## Mailboxes

    mail_mailboxes:
      - address: alice@example.org
        password: "{ARGON2ID}$argon2id$..."
        quota_mb: 0        # optional, 0 = unlimited
        enabled: true      # optional; disabled mailboxes cannot log in or receive mail

<a id="password-hashes"></a>Make hashes on your own computer with `tools/hash-password`, which needs only the Python packages from `requirements.txt`:

    tools/hash-password mailbox            # asks for the password, prints its Argon2id hash
    tools/hash-password webmail            # the same for a webmail login (SHA-512 crypt)
    tools/hash-password app                # a new app password, its id and hash
    tools/hash-password file inventory/group_vars/mailservers.yml

`file` replaces every plaintext `password:` with its hash in place, Argon2id under `mail_mailboxes` (with `app_passwords`) and SHA-512 crypt under `roundcube_basic_auth_users`, and leaves hashes, `{{ ... }}` references and `CHANGE_ME` as they are. Prefixed names such as `vault_mail_mailboxes` count too. It writes nothing if a password is shorter than 12 characters.

To keep the plaintext passwords, give it a second file: the first keeps them, the second gets the sections with passwords, hashed. Keep the first outside `group_vars/`, where Ansible would load it, and encrypt it with Ansible Vault:

    tools/hash-password file passwords.yml inventory/group_vars/mailservers/accounts.yml

Run it again after every change to `passwords.yml`. A password whose hash in the copy still matches keeps it, because a new hash replaces the password on the server, also one the user changed in the webmail; the output says which ones got a new hash. Entries are matched by section and address or name, so re-indenting or reordering `passwords.yml` keeps the hashes. Other settings in `passwords.yml` are not copied; keep them in the inventory as usual. If `passwords.yml` is encrypted, the copy is plain YAML with only the hashes encrypted (`password: !vault |`): Ansible masks every value of an encrypted file wherever it appears in its output, so an encrypted file with names and addresses would blank out those words throughout the log.

Removing or disabling a mailbox ends its login and its mail delivery, and the playbook disconnects its open sessions, including webmail sessions (Roundcube logs in to IMAP for each request). **A removed mailbox's mail stays on disk** in `/var/vmail/<domain>/<user>`, and in the backups until retention removes it; delete the directory if the mail should go.

## Restoring deleted mail

Mail deleted for good, by emptying Trash or by a client that expunges directly, stays in a hidden mailbox `EXPUNGED` for `dovecot_lazy_expunge_days` (1 by default; 0 turns this off). Users do not see it; you can list and restore it:

    doveadm fetch -u alice@example.org "uid date.saved hdr.subject" mailbox EXPUNGED ALL
    doveadm move -u alice@example.org INBOX mailbox EXPUNGED uid 17          # or: subject "...", ALL
    doveadm expunge -u alice@example.org mailbox EXPUNGED ALL                # delete it for good now

Older mail is in the backups ([BACKUP.md](BACKUP.md)). How the retention is counted: [ROLES.md](ROLES.md#dovecot).

## Passwords

Users change their main password in the webmail, under Settings. Ansible does not touch that password afterwards. A new password needs at least 12 characters (`roundcube_password_minimum_length`). The password service on the server checks this too, not only the webmail form. Hashes you put into the inventory are not checked.

**To reset a password,** put a new hash for the mailbox into the inventory and run the playbook. It replaces the password once, also one the user chose, and disconnects the user's open sessions. Then:

- Give the user the temporary password and ask them to change it. Nothing enforces this.
- If the account may be compromised, also remove its app passwords: they stay valid otherwise. Check its aliases and Sieve filters for forwarding too.

**Removing or replacing an app password** also disconnects all of the mailbox's open sessions: Dovecot can't tell which password a session used. Renaming an app password counts as replacing it. If a playbook run stops before it gets to the disconnect, the addresses stay in `/var/lib/sovereign/revoked-addresses.json` and the next run disconnects them.

Reverting to an earlier hash counts as a new hash, so it resets the password again. That includes a `git revert` of a commit containing a reset.

## App passwords

For phones and other devices. They work for IMAP, SMTP and CalDAV/CardDAV, and not in the webmail, because they must not be enough to change the main password. An app password starts with an 8-character id (letters and digits), which selects it at login:

    tools/hash-password app            # or: tools/hash-password app PhOnE001

and in the inventory:

    app_passwords:
      - name: phone
        id: PhOnE001
        password: "{ARGON2ID}$argon2id$..."

To revoke one, remove its entry.

## Aliases

    mail_aliases:
      - source: postmaster@example.org
        destinations: [alice@example.org]
      - source: abuse@example.org
        destinations: [alice@example.org]
      - source: team@example.org
        destinations: [alice@example.org, bob@example.org]

Every mail domain needs `postmaster@` (RFC 5321) and `abuse@` (RFC 2142, where providers and blocklist operators send complaints), as a mailbox, an alias or a catch-all; the run stops otherwise. Mail to `root` goes to the `postmaster@` address of the first domain, and with it the server's own notices (see below): make sure someone reads it.

Users may send from an alias that points to them. Forwarding to other domains works; the sender is rewritten (SRS) so that SPF still passes.

## Multiple domains

One server can host any number of mail domains. `alice@example.org` and `alice@example.net` are separate mailboxes with separate passwords, mail and calendars. An alias may point across domains, and a user may send from an alias on another domain that points to them.

**To add a domain:**

1. Add its records for the new domain, except DKIM (see the DNS table in [INSTALL.md](../INSTALL.md)): MX, SPF, DMARC, and CNAMEs for `mta-sts`, `autoconfig` and `autodiscover`. MX and CNAMEs point to the existing mail host. The new domain needs no A record for the mail host, no PTR and no TLSA record of its own.
2. Wait until the names resolve, because they are added to the certificate over HTTP.
3. In the inventory, add the domain to `mail_domains` and these three names to `certbot_domains`. The playbook stops and names any it finds missing. Keep the mail host first.

        mail_domains:
          - example.org
          - example.net
        certbot_domains:
          - mail.example.org
          - mta-sts.example.org
          - autoconfig.example.org
          - autodiscover.example.org
          - dav.example.org
          - mta-sts.example.net
          - autoconfig.example.net
          - autodiscover.example.net

   A domain in Unicode (IDN) may be written as it is, in `mail_domains`, `certbot_domains` and in addresses: `grüße.example.org`, lower case only. The playbook works with the ASCII form (`xn--gre-6ka8l.example.org`, IDNA2008); DNS records and the names of the DKIM files use it. Use a tool that implements IDNA2008 to look it up, not IDNA2003 (Python's built-in `idna` codec, for example), which gives another name for `ß`, `ς` and some joiner characters: `python3 -c 'import idna; print(idna.encode("grüße.example.org").decode())'` with Debian's `python3-idna`. Users can log in and receive mail with either form.

4. Run the playbook; it reissues the certificate with the same key, so TLSA records stay valid.
5. Publish the new domain's DKIM record (`/var/lib/rspamd/dkim/example.net.sovereign.txt`) and its `_mta-sts` record, with the id from `/var/lib/sovereign/mta-sts-id`. **That id applies to all domains and changes when the policy changes,** for example when `mta_sts_mode` or `mta_sts_max_age` changes. Update it for every domain then.

**What each domain has of its own:** mailboxes, aliases, a DKIM key, and the `mta-sts`, `autoconfig` and `autodiscover` sites.

**What all domains share,** which the people using them can see:

- The **mail host:** clients of every domain connect to `mail.example.org`, the MX of every domain points to it, and it appears in the headers of all mail. There is no per-domain branding, and the webmail, the `dav` host and the autoconfiguration display name all use the first domain.
- The **certificate.** It lists all names, and certificates are public (Certificate Transparency), so anyone can see which domains share a server. If domains must not be linkable to each other, use separate servers.
- **SRS.** Forwarded mail from every domain is rewritten to an address on the first domain. So the first domain must keep valid SPF and accept mail. Set `postfix_srs_domain` to change it.
- The sending **IP address:** the reputation of one domain affects all of them.

**To remove a domain,** remove it with its mailboxes and aliases from `mail_domains`, `mail_mailboxes`, `mail_aliases` and `certbot_domains`, then run the playbook. Logins and delivery end at once. Some things stay on purpose, so that a mistake does not lose data; delete them yourself once you are sure:

- Mail, in `/var/vmail/<domain>/`. If the mailboxes are added again, they get their mail back, with the password now in the inventory.
- The DKIM key, in `/var/lib/rspamd/dkim/`. It would be reused if the domain came back.
- Calendars, in `/var/lib/radicale/collections/collection-root/<address>/`.
- Backups, until the retention policy removes them.

## Webmail access

Basic auth sits in front of everything in Roundcube, because Roundcube's code is the part of this server trusted least. You can share one set of credentials among people you trust or give each person their own:

    roundcube_basic_auth_users:
      - name: family
        password: "$6$..."   # tools/hash-password webmail

Only SHA-512 crypt hashes are accepted: nginx checks the hash on every request, and slow hashes would stall it. So use a long random password. Repeated failures ban the address for an hour.

## Shared calendars and address books

    radicale_shared_collections:
      - name: family
        type: calendar       # or addressbook
        display_name: Family
        users: [alice@example.org, bob@example.org]

Members set them up at `https://dav.example.org/shared/family/`. Access follows the list exactly. Removing an entry revokes all access but keeps the data on disk, in `/var/lib/radicale/collections/collection-root/shared/`.

## Rotating the certificate key

The certificate's key stays the same across renewals so that the TLSA record stays valid; rotating it is a deliberate step. Not covered by the tests:

1. Lower the TTL of the TLSA record ahead of time, and wait for the old TTL to pass.
2. On the server: `certbot renew --force-renewal --new-key --key-type ecdsa --elliptic-curve secp384r1 --cert-name mail.example.org` (the curve of `certbot_elliptic_curve`; certbot keeps it for later renewals)
3. Compute the new hash (see [INSTALL.md](../INSTALL.md)) and publish it immediately. The deploy hook runs the TLSA check right away; until the new record is published it mails the postmaster, which is expected here.

Until the new record has spread, servers using DANE defer mail to you and retry later; they do not bounce it.

## Mail from the server

The server mails `root`, which reaches the postmaster of the first domain, when something needs a person:

- **A reboot is pending:** a kernel or microcode update is installed but takes effect only after a reboot. Checked hourly, mailed once per update.
- **An upgrade failed:** unattended upgrades mail only on errors.
- **Files changed:** the daily integrity check found package files that differ from their packages, files in `/usr` no package owns, or changes AIDE reports in `/etc`, `/usr/local`, SSH keys or crontabs. Mailed once per set of findings; see Integrity check below.
- **A database is damaged:** the backup's check of a database copy failed; the last good copy stays in the backups. Mailed on every backup until it is fixed, see [BACKUP.md](BACKUP.md#checking-on-backups).
- **A TLSA record doesn't match:** the published DANE record of an MX no longer matches the certificate, so servers using DANE defer all mail to this one. Checked daily and after each new certificate, mailed once until it is fixed.
- **A sending address is blocklisted:** the daily DNSBL check mails once when an address becomes listed, and once when it is confirmed clear again. Unknown DNS results do not mail; see Blocklists below.

Each also has a metric and an example alert (see Operations), for those with Prometheus.

## Blocklists

`sovereign-blocklist-check` looks up each sending IPv4 and IPv6 address in the configured DNSBLs every day. By default it uses the local addresses of the default routes and Spamhaus ZEN, SpamCop, PSBL, Mailspike and UCEPROTECT level 1. Behind NAT, set `postfix_blocklist_addresses` in the inventory to the public addresses mail really leaves from. `postfix_blocklist_lists` takes entries with a lowercase `name` (shown in mail, metrics and logs) and the DNSBL `zone` to query.

Run it by hand with `systemctl start sovereign-blocklist-check`; `journalctl -u sovereign-blocklist-check` shows one line per address and DNSBL: `clear`, `listed` with the answer, or `error` with the reason. A listing can make receivers reject or filter your mail: find out what triggered it, fix the cause, then request delisting from that blocklist operator. A reserved error answer such as 127.255.255.254 is not a listing.

Mail goes to `root` (the postmaster) only when the confirmed result changes. A failed lookup keeps the last confirmed state and sends no mail, so a temporary DNS failure is not reported as a recovery. If sending that mail fails, the script exits non-zero and keeps the old state so the next run retries. Prometheus alerts are `SovereignBlocklistListed` for a listing, `SovereignBlocklistCheckError` for a failed or unusable DNS answer, and `SovereignBlocklistCheckNotRun` when no check has written metrics for over two days. The metric is `sovereign_blocklist_state{address,list,state="clear|listed|error"}`.

## Integrity check

The daily check mails the postmaster when files changed that neither an upgrade nor the playbook explains (how it works: [ROLES.md](ROLES.md#integrity)).

- **You changed something on purpose** (an edit in `/etc`, a script in `/usr/local`): run the playbook, which takes the current state as the new reference, or `aide --update && mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db`. Better, put the change into the playbook.
- **A package file differs:** `dpkg --verify <package>` names it; `apt install --reinstall <package>` restores it, once you know why it changed.
- **You didn't change it:** treat the server as compromised. Don't trust tools on it; restore onto a fresh server from a backup taken before the change (see [BACKUP.md](BACKUP.md)), then change all passwords and keys.

Run it by hand: `systemctl start sovereign-integrity-check`, output in `journalctl -u sovereign-integrity-check`.

## Operations

- **Logs:** `journalctl` for everything (`-u postfix`, `-u dovecot`, `-u rspamd`, `-u fail2ban`), kept 30 days and at most 1 GB. Only the web server logs to files, in `/var/log/nginx/sovereign/`, also kept 30 days and compressed after the first day.
- **Webmail CSP reports:** `journalctl -t nginx_csp` shows what the Content-Security-Policy blocked. A Roundcube plugin or skin that needs more shows up there; `roundcube_csp_enforce: false` sends the policy as report-only while you extend `roundcube_csp`.
- **Moving SSH to another port:** add the new port next to the old one (a file in `/etc/ssh/sshd_config.d/` with both `Port` lines), restart `ssh`, and run the playbook, which opens the ports sshd uses. Connect on the new port (`ansible_port` in the inventory), then remove the old `Port` line and run the playbook again.
- **Rspamd web interface:** only on the server itself. `ssh -L 11334:127.0.0.1:11334 deploy@mail.example.org`, then open <http://127.0.0.1:11334>. The firewall lets only the user the playbook runs as (and root, `vmail`, `_rspamd`) reach the controller, so tunnel as that user; for other admins, add them to `dovecot_rspamd_controller_users`.
- **Metrics:** node exporter on 9100, Dovecot on 9900, only from `monitoring_sources`; without them both listen on loopback only. The node exporter enforces that list twice, in the firewall and in its own systemd sandbox, so a new monitoring host needs the playbook run, not just a firewall rule added by hand. Besides the usual node metrics: the state of every service and timer (`node_systemd_unit_state`), the Postfix queue (`sovereign_postfix_queue_*`, every 5 minutes), the certificate's expiry (`sovereign_certificate_expiry_timestamp_seconds`, written when the services have reloaded it), backups (see [BACKUP.md](BACKUP.md#checking-on-backups)) and the security support status.
- **Alerts:** [monitoring/alerts.yml](../monitoring/alerts.yml) has example rules for your Prometheus: exporter down, failed units, mail queue, disk space and inodes, memory, certificate expiry, backups, the security support status, pending reboots, DANE TLSA records and the integrity check. They are tested with `promtool` (`monitoring/alerts.test.yml`), and a Molecule test checks that every metric they use exists. Adjust the thresholds in your copy.
- **Blocklist monitoring:** the state of each sending address in each DNSBL is in `sovereign_blocklist_state`; `sovereign_blocklist_check_last_run_timestamp_seconds` shows when the daily check last wrote metrics. See Blocklists above for running it by hand and what the results mean.
- **Security support:** `sovereign_security_support_affected_packages{type="ended|earlyend|limited"}` counts installed packages Debian no longer fully supports; alert if any is above 0, and if `sovereign_security_support_last_run_timestamp_seconds` is older than about 8 days. `journalctl -u sovereign-support-status` names the packages. Exempt a package only with a reason, in `unattended_upgrades_support_exceptions`. Not covered by this check: restic and the node exporter (Go, updated only with point releases) and openssh-server and postsrsd from backports.
- **isc-dhcp-client still installed:** the role leaves it when it is in use and says why. To switch, with console access in case the network does not come back: `apt install dhcpcd-base`, then `apt remove isc-dhcp-client` and reboot. The next playbook run adds `nohook resolv.conf` to `/etc/dhcpcd.conf` so dhcpcd leaves `/etc/resolv.conf` to Unbound, and finds nothing else left to do.
- **Failed logins:** `fail2ban-client banned` lists bans. Mail, calendar and SSH logins are banned after **one** failure, the webmail after three; bans start at 10 minutes and double for repeat offenders, up to a day. After changing a password, update all devices quickly, or their network gets banned. Unban with `fail2ban-client set <jail> unbanip <address>`. Postfix also allows at most 30 logins per address and minute on 465 and 587 (`postfix_auth_rate_limit`).
- **Conffiles:** `dpkg --verify` lists the configuration files that differ from their packages. The roles keep their settings in files of their own; only `/etc/nftables.conf` (the ruleset, on purpose), `/etc/dhcpcd.conf` (Sovereign's `nohook resolv.conf` block, once dhcpcd is installed) and the deleted PHP-FPM `www.conf` should show up. Updates keep a changed conffile instead of asking (`--force-confold`).
- **Updates of libraries** take effect when the services using them restart; `needrestart` does that automatically after every upgrade. Kernel and microcode updates still need a reboot; the postmaster gets a mail as soon as one is installed (checked hourly), and the alert `SovereignRebootPending` fires (`needrestart -k` shows the running and the installed kernel). Reboot, and unlock the disk remotely if it is encrypted.
- **Automatic reboots** after kernel updates are off, because an encrypted server needs a remote unlock. Enable them with `unattended_upgrades_automatic_reboot: true`.
- **What mail_crypt protects:** message files only. Dovecot's index cache and the search index hold header fields and search terms in plaintext. For those, rely on disk encryption.
- **Memory:** about 3 GB with local ClamAV, about 2 GB when it runs remotely or is disabled; see [ROLES.md, clamav](ROLES.md#clamav).
- **Virus scanner:** `clamav_mode` is `local` by default, `remote` to use a ClamAV daemon on another host, or `disabled`. In local mode mail with attachments is deferred while clamd is down or still loading, about a minute after a restart or boot; `clamdscan --config-file=/etc/clamav/sovereign/clamd.conf --version` shows the loaded signature version. In remote mode an unreachable or overloaded remote clamd defers mail the same way; check that host's clamd and signature updates, since Sovereign installs neither locally. In disabled mode messages are not virus-scanned (the attachment policy still rejects executables and scripts), and no local signature metric exists ([ROLES.md](ROLES.md#clamav)).
