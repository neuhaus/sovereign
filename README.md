Sovereign
=========

Sovereign is a set of [Ansible](https://www.ansible.com/) playbooks that turn a small Debian server into a secure, low-maintenance mail server of your own. Webmail, calendars and contacts are optional extras: run the mail server on its own or enable them.

> [!NOTE]
> This trixie branch is currently in beta status. It's been rebuilt for Debian 13 "Trixie" and Debian Testing. 
> Testing happens in containers and on real hardware. Progress: [docs/STATUS.md](docs/STATUS.md).

What you get
------------

- **Mail:** IMAP with Dovecot 2.4 and encrypted mail storage; SMTP with Postfix; TLS 1.3 for clients, DANE and MTA-STS between servers; plus addressing, SRS and Sieve filters.
- **Spam and malware:** Rspamd with DKIM, ARC, SPF, DMARC and Bayes learning. ClamAV runs locally, on another host, or not at all; the attachment policy still rejects executables and scripts.
- **Webmail, calendars and contacts (optional):** Roundcube behind HTTP basic auth, where users can change their password and filters; Radicale with shared calendars and address books. Disabling Roundcube removes PHP too.
- **Backups (optional):** encrypted offsite Restic backups, with a tested restore.
- **Operations:** a sandboxed systemd service for everything exposed, nftables, fail2ban, SSH keys only, kernel hardening, validating Unbound, automatic security updates, AIDE integrity checks, daily DNS blocklist checks of the sending addresses and Prometheus metrics.
- **Multiple domains and administration as code:** domains, mailboxes and aliases live in one YAML file. Re-run Ansible as often as you like.

It needs a server with about 3 GB of RAM (2 GB without local ClamAV).

Installation
------------

See [INSTALL.md](INSTALL.md) for the server and computer requirements, first run, DNS records and network ports.

Using it
--------

Mail clients mostly configure themselves through autoconfiguration. The login is always the full mail address. Clients and browsers need TLS 1.3, with post-quantum key exchange where supported; Classic Outlook on Windows 10 lacks TLS 1.3, so use Thunderbird or the webmail there.

- **Webmail:** `https://mail.example.org`, first the basic auth credentials, then the mailbox login. Users change their password under Settings.
- **Calendars and contacts:** `https://dav.example.org`, with the mail address and password. Shared collections are under `/shared/<name>/`. Roundcube's Contacts are separate from Radicale's address books.
- **Phones and other devices:** use an app password. It can be revoked independently and does not work in the webmail.
- **Apple devices:** open `https://autoconfig.example.org/mail.mobileconfig` in Safari, then install the profile. It asks for the mail address and password; use an app password.

More documentation
------------------

- [INSTALL.md](INSTALL.md): installation and DNS
- [docs/ADMINISTRATION.md](docs/ADMINISTRATION.md): users, passwords, aliases, shared calendars, operations
- [docs/BACKUP.md](docs/BACKUP.md): backups and disaster recovery
- [docs/DISK-ENCRYPTION.md](docs/DISK-ENCRYPTION.md): disk encryption and remote unlock
- [docs/MIGRATION.md](docs/MIGRATION.md): moving from a legacy Sovereign server
- [docs/ROLES.md](docs/ROLES.md): how each role works and why
- [docs/BSI-TR-03108.md](docs/BSI-TR-03108.md): secure email transport requirements and Sovereign's coverage
- [CONTRIBUTING.md](CONTRIBUTING.md): development and tests

Questions and feedback on Matrix: [#sovereign:ping.de](https://matrix.to/#/%23sovereign:ping.de).
