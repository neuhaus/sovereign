Sovereign
=========

Sovereign is a set of [Ansible](https://www.ansible.com/) playbooks that turn a small Debian server into a secure, low-maintenance mail server of your own, with webmail, calendars and contacts: SSH in every few weeks, and otherwise forget about it.

> **Status:** rebuilt for Debian 13 "Trixie" and Debian Testing on the `trixie` branch. All of it is tested in containers on both releases; so far it has run on one test server. Try it on one you can afford to lose. Progress: [docs/STATUS.md](docs/STATUS.md).

What you get
------------

- **IMAP** with Dovecot 2.4: full-text search, mail encrypted at rest (mail_crypt), Sieve filters.
- **SMTP** with Postfix: TLS 1.3 for mail clients, TLS 1.2/1.3 between servers, DANE (outbound, and a daily check of your own TLSA record) and MTA-STS, plus addressing, SRS for forwarded mail.
- **Spam filtering** with Rspamd: DKIM, ARC, SPF, DMARC, Bayes learning when mail moves into or out of Junk, rejection of dangerous attachments, outbound rate limits.
- **Webmail** with Roundcube, behind HTTP basic auth, where users also change their password and filters.
- **Calendars and contacts** with Radicale, including shared ones.
- **Encrypted offsite backups** with Restic, and a tested restore.
- **Hardening and upkeep:** SSH with keys only, nftables firewall, fail2ban, a systemd sandbox for every service that faces the network or handles outside data, kernel hardening, a DNSSEC-validating resolver, automatic security updates, a daily integrity check (package files, unowned files, AIDE), a mail to the postmaster when files changed, a reboot is pending, an upgrade fails or the TLSA record no longer matches, Prometheus metrics.
- **Virus scanning** of attachments with ClamAV, plus a policy that rejects executables and scripts.
- **Several mail domains** on one server, each with its own mailboxes and DKIM key.
- **Administration as code:** domains, mailboxes and aliases on the server follow one YAML file exactly.

It needs a server with about 4 GB of RAM ([why](docs/ROLES.md#clamav)). It deliberately has no admin web interface or database server.

Installation
------------

**You need** a server running Debian 13 or Testing, preferably with an encrypted disk ([docs/DISK-ENCRYPTION.md](docs/DISK-ENCRYPTION.md)), a domain, a provider that lets you set the reverse DNS and does not block port 25, a place for backups, and a computer with Ansible.

**1. Prepare the server.** Create a user for Ansible with your SSH key:

    apt install sudo python3
    adduser --disabled-password deploy
    echo 'deploy ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/deploy
    install -d -o deploy -g deploy -m 700 /home/deploy/.ssh
    # put your public key into /home/deploy/.ssh/authorized_keys, owned by deploy

No key yet? Create one on your computer, then copy the `.pub` file's line into `authorized_keys`:

    ssh-keygen -t ecdsa -b 384     # or -b 521

Elliptic curves of 256 bits are no longer considered strong enough, and the server avoids them for its own keys. That rules out `ssh-keygen -t ed25519` (Curve25519) and plain `ssh-keygen -t ecdsa`, which picks P-256. The server still accepts such keys, so an existing one keeps working, but a new key should be P-384 or P-521. FIDO security keys (`ed25519-sk`, `ecdsa-sk`) only offer 256-bit curves. RSA works too, from 3072 bits on (`ssh-keygen -t rsa -b 4096`).

Make sure this key works: the playbook turns off SSH password logins for the whole server, and it stops if the user it connects as has no valid key. After the first run, **log in once more from a second terminal before closing your session,** to be sure you still can.

**2. Configure.** On your computer:

    git clone -b trixie https://github.com/neuhaus/sovereign.git
    cd sovereign
    python3 -m venv .venv
    . .venv/bin/activate
    pip install -r requirements.txt

The computer you run Ansible from needs Python 3.13 or newer (Debian 13 provides it). On Ubuntu 24.04, whose system Python 3.12 is too old, create the virtual environment with a newer Python instead, for example `python3.14 -m venv .venv`.

Set your server's address in `inventory/hosts` and your settings in `inventory/group_vars/mailservers.yml`. The comments there explain each one. Write the passwords in plain text, then let `tools/hash-password file <file>` replace them with hashes ([how](docs/ADMINISTRATION.md#password-hashes)). Keep the restic password in [Ansible Vault](https://docs.ansible.com/ansible/latest/vault_guide/index.html) and **a copy of it somewhere other than this server** ([docs/BACKUP.md](docs/BACKUP.md)).

**3. Publish the first DNS records** (the rows "before the first run" below), and wait until they resolve. Let's Encrypt checks the names over HTTP by default, so they must point to this server. When they can't yet, because an old server still answers for the domain, set `certbot_challenge: dns` and publish the [DNS-01 records](#certificate-before-the-dns-switch) instead; [docs/MIGRATION.md](docs/MIGRATION.md#cutover) has the order for a move.

**4. Run it:**

    ansible-playbook -i inventory site.yml --ask-vault-pass

**5. Publish the remaining DNS records**, using the values the first run generated.

DNS records
-----------

For the mail domain `example.org` and mail host `mail.example.org`:

| Name | Type | Value | When |
|---|---|---|---|
| `mail.example.org` | A / AAAA | the server's addresses | before the first run |
| `mta-sts`, `autoconfig`, `autodiscover`, `dav` `.example.org` | CNAME | `mail.example.org` | before the first run |
| `example.org` | MX | `0 mail.example.org` | before the first run |
| the server's addresses | PTR | `mail.example.org`, in your provider's panel | before sending mail |
| `example.org` | TXT | `v=spf1 mx -all` | before sending mail |
| `mail.example.org` | TXT | `v=spf1 a -all`, for the name the server greets with | before sending mail |
| `_dmarc.example.org` | TXT | `v=DMARC1; p=reject; rua=mailto:postmaster@example.org` | before sending mail |
| `sovereign._domainkey.example.org` | TXT | contents of `/var/lib/rspamd/dkim/example.org.sovereign.txt`, see below | after the first run |
| `_mta-sts.example.org` | TXT | `v=STSv1; id=<id>`, id from `/var/lib/sovereign/mta-sts-id` | after the first run |
| `_smtp._tls.example.org` | TXT | `v=TLSRPTv1; rua=mailto:postmaster@example.org` | any time |
| `_25._tcp.mail.example.org` | TLSA | `3 1 1 <hash>`, see below; needs a DNSSEC-signed zone | after the first run |
| `_security.example.org` | TXT | optional security contacts and policy, with a required expiry; see [DNS Security TXT](#dns-security-txt-optional) | any time |

One server can host several mail domains. Each additional one needs its own MX, SPF, DMARC, DKIM, `_mta-sts`, `mta-sts`, `autoconfig` and `autodiscover` records, and those names in `certbot_domains`. See [Multiple domains](docs/ADMINISTRATION.md#multiple-domains), also for what the domains share.

The DKIM key (3072 bits) makes an answer of about 600 bytes, more than fits into a plain DNS answer over UDP. Your DNS servers must answer it over TCP or with EDNS0, which common DNS software does. tinydns alone does neither: run axfrdns next to it on TCP port 53. Check with `dig +tcp TXT sovereign._domainkey.example.org @<your name server>`; without it, receivers see the signature as invalid.

The TLSA hash covers the certificate's public key, which stays the same across renewals:

    openssl x509 -in /etc/letsencrypt/live/mail.example.org/cert.pem -noout -pubkey \
      | openssl pkey -pubin -outform DER | sha256sum

The server checks the published record daily and after each new certificate, and mails the postmaster if it no longer matches. Rotating that key: [docs/ADMINISTRATION.md](docs/ADMINISTRATION.md#rotating-the-certificate-key).

### DNS Security TXT (optional)

The draft [dnssecuritytxt standard](https://github.com/disclose/dnssecuritytxt) publishes security contacts in DNS at `_security.<domain>`, independently of the HTTPS `/.well-known/security.txt` (which is served only while nginx is enabled). Sovereign does not host authoritative DNS, so these records are not generated automatically. To support the draft, publish separate TXT records at `_security.<domain>` for every mail domain, for example:

    _security.example.org. 3600 IN TXT "security_contact=mailto:postmaster@example.org"
    _security.example.org. 3600 IN TXT "security_contact=https://example.org/report-security-issue"
    _security.example.org. 3600 IN TXT "security_policy=https://example.org/security"
    _security.example.org. 3600 IN TXT "security_expires=2027-12-01T00:00:00Z"

Each line is a separate TXT record at the same owner name; do not join the fields into one string. At least one `security_contact` is required, and multiple contacts and policies are allowed. Contacts should use a `mailto:` or `https:` URI, policies must use `https:`, and every URI must be absolute with no `#` fragment. Publish exactly one `security_expires` value, as an RFC 3339 timestamp in UTC ending in `Z`, later than the publication time and preferably less than one year ahead (the example date is illustrative). The draft has no apex fallback: use `_security.<domain>` for each domain. Because the zone is managed outside Sovereign, remember to refresh the expiry before it lapses.

### Certificate before the DNS switch

With `certbot_challenge: dns`, Let's Encrypt asks DNS instead of fetching a file, and the server answers itself while certbot runs, so the names may still point elsewhere. Pick a subdomain for it, here `acme.example.org`, and publish once:

| Name | Type | Value |
|---|---|---|
| `ns.acme.example.org` | A / AAAA | the new server's addresses |
| `acme.example.org` | NS | `ns.acme.example.org` |
| `_acme-challenge.<name>` | CNAME | `<name>.acme.example.org`, for every name in `certbot_domains` |

The records stay for the renewals. No credentials for your DNS provider are involved.

Network ports
-------------

| Port | Service |
|---|---|
| TCP 22 | SSH (keys only), or whichever ports sshd already uses |
| TCP 25 | SMTP between servers |
| TCP 80 | ACME challenges, redirect to HTTPS |
| TCP 143 | IMAP with STARTTLS |
| TCP 443 | Webmail, CalDAV/CardDAV, MTA-STS policy, client autoconfiguration |
| TCP 465 | Mail submission with implicit TLS (preferred, RFC 8314) |
| TCP 587 | Mail submission with STARTTLS |
| TCP 993 | IMAP over TLS |
| TCP 4190 | ManageSieve (filters), only with `managesieve_external: true`; otherwise loopback only, for Roundcube |
| TCP 9100, 9900 | Metrics, only from `monitoring_sources`; without them loopback only |
| UDP 68, 546 | DHCP and DHCPv6 client, if the network uses DHCP |
| TCP/UDP 53 | Let's Encrypt's DNS-01 check, only with `certbot_challenge: dns` and only while certbot runs |

Everything else is dropped, and nothing else listens on an external address: all other services use loopback or a Unix socket. A test checks both against this table.

Using it
--------

Mail clients mostly configure themselves through autoconfiguration. The login is always the full mail address. Clients, browsers included, need TLS 1.3, with post-quantum key exchange where they support it. Classic Outlook on Windows 10 doesn't have TLS 1.3; use Thunderbird or the webmail there.

- **Webmail:** `https://mail.example.org`, first the basic auth credentials, then the mailbox login. Users change their password under Settings.
- **Calendars and contacts:** `https://dav.example.org`, with the mail address and password. Shared collections are at `https://dav.example.org/shared/<name>/`. The webmail's Contacts are a separate address book, not synchronized with these.
- **Phones and other devices:** use an app password; it can be revoked on its own, and it does not work in the webmail.
- **iPhone, iPad and Mac:** open `https://autoconfig.example.org/mail.mobileconfig` in Safari, then install the profile under Settings (on a Mac: System Settings, Profiles). It asks for the mail address and password; use an app password. Apple devices don't look up the autoconfiguration themselves.

More documentation
------------------

- [docs/DISK-ENCRYPTION.md](docs/DISK-ENCRYPTION.md): disk encryption and remote unlock
- [docs/ADMINISTRATION.md](docs/ADMINISTRATION.md): users, passwords, aliases, shared calendars, operations
- [docs/BACKUP.md](docs/BACKUP.md): backups and disaster recovery
- [docs/MIGRATION.md](docs/MIGRATION.md): moving from a legacy Sovereign server
- [docs/ROLES.md](docs/ROLES.md): how each role works and why
- [docs/BSI-TR-03108.md](docs/BSI-TR-03108.md): requirements of BSI TR-03108 (secure email transport) and how far Sovereign meets them
- [CONTRIBUTING.md](CONTRIBUTING.md): development and tests

Questions and feedback on Matrix: [#sovereign:ping.de](https://matrix.to/#/%23sovereign:ping.de).
