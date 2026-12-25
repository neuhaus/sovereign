# Backups and disaster recovery

Restic backs up the server once a day, checks the repository once a week and applies the retention policy once a week (7 daily, 4 weekly, 6 monthly snapshots, see `roles/restic/defaults/main.yml`). **With a daily backup, a total loss can cost up to about a day of mail and changes**; mail that other servers could not deliver in the meantime is retried by them for several days. Backups are required by default: the playbook fails without a repository and password. If backups are handled elsewhere, `restic_enabled: false` is the explicit opt-out; it removes the local backup configuration, credentials, timers and metrics, and leaves any repository untouched.

**Backed up:** `/var/vmail`, a copy of the mail database, the mail_crypt keys, DKIM keys, `/etc/letsencrypt` and the postsrsd secret. The Roundcube database is included while Roundcube is active, and Radicale data while Radicale is active.

**Not backed up:** the search index, which Dovecot rebuilds, and Rspamd's Bayes data, which is relearned.

## Keep these outside the server

> **Without the restic password the backups cannot be read. Without the mail_crypt private key the mail in them cannot be read.**

The key (`/etc/dovecot/mail-crypt/ecprivkey.pem`) is in the backups, so the restic password is what you cannot lose. Still keep a copy of both with your other important secrets, in a password manager for example, and not only on this server. Also keep `inventory/` safe, since a recovery needs it.

## Setup

    restic_repository: s3:https://s3.example.net/bucket/mail
    restic_password: "{{ vault_restic_password }}"
    restic_environment:
      AWS_ACCESS_KEY_ID: "{{ vault_backup_key_id }}"
      AWS_SECRET_ACCESS_KEY: "{{ vault_backup_key }}"

Generate the password with `openssl rand -base64 32`. The repository is created on the first run if there is none. Any [backend restic supports](https://restic.readthedocs.io/en/stable/030_preparing_a_new_repo.html) works, as long as it is on another machine.

## Protecting backups from a compromised server

With the default setup, **an attacker with root on the mail server can delete the backups,** because `/etc/restic/` holds full access to the repository and the weekly prune needs it. Ransomware-style attacks go after exactly this. To prevent it, give the server a repository it can only add to:

    restic_repository: rest:https://user:password@backup.example.net/mail/
    restic_prune_enabled: false

Use one of these on the other side:

- **[rest-server](https://github.com/restic/rest-server) with `--append-only`** on a machine you control. Debian's package is `restic-rest-server`. Use its `--private-repos` and TLS options when it is reachable over a network.
- **Object storage with object lock or versioning,** so that deleted data stays recoverable for a set time. Check your provider's terms and how long it keeps deleted versions.

Then prune from **a separate trusted machine**, with credentials the mail server does not have, for example a cron job on your backup host:

    restic -r /srv/restic/mail forget --prune --tag sovereign --keep-daily 7 --keep-weekly 4 --keep-monthly 6

The limits of this protection:

- The attacker can still **read** the backups, because the server has the password. It protects against deletion, not disclosure.
- The attacker can still add bad snapshots, so deciding what to prune needs care after an incident: retention keeps recent snapshots, which could be the damaged ones. Stop pruning first, and look at `restic snapshots` to find the last good one.
- The repository grows until something prunes it.

## Started by the backup host

The backup host does not need to be reachable from the internet, or from the mail server at all. It logs in to the mail server over SSH, offers its repository there through a reverse tunnel (`ssh -R`), and starts the backup itself. The mail server then has no timers for the backup and the check; the backup host decides when they run.

    backup host                              mail server
    rest-server on 127.0.0.1:8000
    ssh -R 127.0.0.1:8000:127.0.0.1:8000 ──▶ sshd: listens on 127.0.0.1:8000
        backup-trigger@mail... run           sovereign-backup-trigger run
                                               └ sovereign-backup.service
    ◀───────────────── tunnel ──────────────── restic → rest:http://127.0.0.1:8000/mail/

### On the mail server

    restic_trigger_keys:
      - ecdsa-sha2-nistp384 AAAA... backup@backuphost
    restic_repository: rest:http://127.0.0.1:8000/mail/
    restic_prune_enabled: false

| Setting | Default | Meaning |
|---|---|---|
| `restic_trigger_keys` | `[]` (off) | public keys of the backup host. An entry is a key, or `{key: ..., from: ...}` to also limit where it logs in from (sshd's `from=` pattern list, e.g. `"192.0.2.10,2001:db8::10"`) |
| `restic_trigger_listen` | `["127.0.0.1:8000"]` | where the keys may listen with `-R`, as `[host:]port` (sshd's `permitlisten`). List several for more tunnels |
| `restic_trigger_check_address` | the first of `restic_trigger_listen` | `host:port` the trigger checks before it starts restic; `""` skips the check |
| `restic_trigger_user` | `backup-trigger` | the account the keys log in as |
| `restic_repository` | | must point at the tunnel, e.g. `rest:http://127.0.0.1:8000/mail/` |
| `restic_prune_enabled` | `true` | `false` for an append-only repository, pruned from the backup host. With `true`, the backup host can also run `prune` |
| `restic_backup_on_calendar`, `restic_check_on_calendar`, `restic_prune_on_calendar` | `""` with keys set | no timer. Set a schedule to keep one, e.g. the check, when the tunnel is up permanently |

The keys can do nothing but this: they log in as `backup-trigger`, which has no password and no shell for the client; the forced command runs `sovereign-backup-trigger` through sudo, with `run` (the default), `check` or, with pruning on, `prune`. Anything else, and any other command, is refused. They can listen with `-R` only on `restic_trigger_listen`, and cannot use `-L`, `-D`, agent or X11 forwarding, or a terminal. The keys' file belongs to root. Removing all keys removes the account and turns the timers back on.

Plain HTTP is enough over the tunnel, which SSH encrypts. Anyone on the mail server can reach the tunnel's port while it is open, so on a server with other users give rest-server a password (`--htpasswd-file`) and put it into the repository URL, `rest:http://user:password@127.0.0.1:8000/mail/`.

### On the backup host

An append-only rest-server on loopback (Debian: `restic-rest-server`; disable the package's own service, which listens on all addresses without `--append-only`):

    rest-server --path /srv/restic --listen 127.0.0.1:8000 --append-only --no-auth

Then, from cron or a systemd timer there:

    ssh -o ExitOnForwardFailure=yes -R 127.0.0.1:8000:127.0.0.1:8000 backup-trigger@mail.example.org run     # daily
    ssh -o ExitOnForwardFailure=yes -R 127.0.0.1:8000:127.0.0.1:8000 backup-trigger@mail.example.org check   # weekly

and prune there afterwards (see above), with its own access to `/srv/restic`. `ExitOnForwardFailure` makes ssh stop if the tunnel cannot be set up, instead of starting a backup that has nowhere to go. The first `run` creates the repository.

The command waits until the job is done and exits with 0 on success. On failure it exits non-zero and prints the job's log, so cron mails it or the journal of the timer there has it.

| Message | Cause |
|---|---|
| `remote port forwarding failed for listen port 8000` | the address is not in `restic_trigger_listen`, or the port is in use on the mail server (an earlier session still open) |
| `no tunnel to the repository on 127.0.0.1:8000` | ssh was started without `-R`, or with another address; without this check restic would retry for many minutes |
| `sudo: a password is required` | a command other than `run`, `check` (and `prune` with pruning on) |
| `cannot read the repository (restic exit code ...)` | the tunnel is there, but restic can't use the repository behind it: wrong path or password, or rest-server is not running |
| `missing RESTIC_PASSWORD` (or `RESTIC_REPOSITORY`) | it is not stored on the server (below), and the command came without it |
| `refused: ...` | a setting the server stores itself or doesn't accept, or a repository other than the tunnel (below) |
| `another backup command is running` | an earlier command from the backup host still runs |

### Repository and password only on the backup host

Leave `restic_repository`, `restic_password` or both empty (keys must be set), and the server keeps no copy: the backup host sends them on standard input with every command, as `NAME=value` lines from a file only root can read there,

    # /etc/restic-mail.conf on the backup host
    RESTIC_REPOSITORY=rest:http://mail:secret@127.0.0.1:8000/mail/
    RESTIC_PASSWORD=...

    ssh -o ExitOnForwardFailure=yes -R 127.0.0.1:8000:127.0.0.1:8000 backup-trigger@mail.example.org run < /etc/restic-mail.conf

This suits rest-server with `--private-repos`, where the URL holds the repository's own login. The trigger accepts only the settings left empty in the inventory, and only a `rest:` repository at one of the tunnel addresses (`restic_trigger_listen`); anything else is refused, since other restic variables, such as `RESTIC_PASSWORD_COMMAND`, would let the backup host run commands on the server. It keeps them in `/run/restic/env`, which is in memory, readable by root only and hidden from every other service, for as long as the command runs, and removes them afterwards. The playbook refuses `*_on_calendar` schedules in this mode, since nothing on the server could run them.

What this protects: neither is on the server's disk, in its snapshots, or in the inventory on the machine you run Ansible from. Someone who copies the disk, or gets root between backups and leaves before the next one, can't find or read the backups. Root on the server during a backup can still read them, from that file or from restic's memory. Other traces remain: restic's cache in `/var/cache/restic`, the job logs, and the backup host's logins in sshd's log.

restic commands on the server, such as those under "Checking on backups" and "Restoring a mailbox", then need the tunnel open and the settings given by hand: after loading `/etc/restic/env`, `export RESTIC_REPOSITORY=...`, and restic asks for the password.

Other setups work the same way: another port or IPv6 loopback (`restic_trigger_listen: ["[::1]:8000"]`, `rest:http://[::1]:8000/mail/`), an SFTP repository on the backup host through the tunnel (the mail server then also needs an SSH key and known host entry for it, which these settings don't manage), or a tunnel kept open permanently, with the timers kept by setting the `*_on_calendar` values.

The metrics below work as usual: `sovereign_backup_last_success_timestamp_seconds` growing old is how you notice that the backup host stopped connecting.

## Checking on backups

    systemctl list-timers 'sovereign-backup*'
    journalctl -u sovereign-backup.service
    systemctl start sovereign-backup.service      # one backup now

Other restic commands need the settings:

    set -a; . /etc/restic/env; set +a
    restic snapshots
    restic check

A backup only counts as successful when restic could read every file. If some files can't be read, the script runs the backup once more (on a live server, a message whose flags changed during the backup is the usual cause); if that fails too, the job fails.

**Damaged databases:** each database is copied with SQLite's online backup and the copy checked (`PRAGMA quick_check`) before it replaces the previous one. A damaged copy is dropped: the last good copy stays and is backed up with everything else, the run counts as failed (exit code 1), and the postmaster gets a mail naming the database and SQLite's message, on every run until it is fixed. Restore that database from a snapshot (see Disaster recovery for the paths), or for the mail database run the playbook against a fresh file: it rebuilds domains, mailboxes and aliases from the inventory, but passwords users changed themselves are lost.

Metrics for node exporter, because nothing else tells you when backups stop:

| Metric | Meaning |
|---|---|
| `sovereign_backup_last_success_timestamp_seconds` | last complete backup; alert if it is older than about 26 hours |
| `sovereign_backup_last_attempt_timestamp_seconds`, `sovereign_backup_last_exit_code` | last attempt and its restic exit code (3: files could not be read, snapshot incomplete; 1 also when the script failed before restic ran, such as a failed database copy) |
| `sovereign_backup_check_last_success_timestamp_seconds`, `sovereign_backup_check_last_exit_code` | weekly `restic check`; alert if older than about 8 days or non-zero |

The weekly check reads the repository's structure, not all data. To read part of the data back as well, run `restic check --read-data-subset 5%` now and then; it downloads that share of the repository.

## Restoring a mailbox

    set -a; . /etc/restic/env; set +a
    doveadm kick alice@example.org
    restic restore latest --target / --include /var/vmail/example.org/alice

This overwrites the mailbox with its state in the snapshot. To look at it first, restore to another `--target` instead. Dovecot decrypts the restored mail with the same key.

## Disaster recovery

The full recovery onto a new server. The automated tests run these steps on both Debian releases (`molecule/resources/tests/disaster_recovery*.yml`).

Order matters: **restore first, then run the playbook.** Otherwise it generates new keys, and the existing mail, DKIM records and TLSA records would no longer fit them.

1. Install Debian and prepare the server as in [INSTALL.md](../INSTALL.md). Point the DNS records at the new address, so that it has the old server's names.

2. On the new server, install restic and restore the latest snapshot:

        apt install restic sqlite3
        export RESTIC_REPOSITORY='...' RESTIC_PASSWORD='...'   # and backend credentials
        restic restore latest --target / --exclude-xattr 'security.*'

   Security labels belong to the old server, and without this option restic can report errors for them although all data was restored.

3. Put the mail database in place. It holds the passwords users chose:

        install -d /var/lib/sovereign/maildb
        cp /var/backups/sovereign/mail.sqlite /var/lib/sovereign/maildb/mail.sqlite

4. From your computer, run the playbook as usual, with the same inventory.

5. Back on the server, hand the restored data to the local users (restic restored the old numeric owners), and put the Roundcube database in place:

        chown -R vmail:vmail /var/vmail
        chown -R radicale:radicale /var/lib/radicale/collections
        install -o www-data -g www-data -m 0660 /var/backups/sovereign/roundcube.sqlite \
          /var/lib/dbconfig-common/sqlite3/roundcube/roundcube

6. Check: `systemctl --failed`, log in by IMAP and read some mail, and log in to the webmail. The search index rebuilds as people search.

The DKIM and TLSA records stay valid, because the keys are the old ones. If the address changed, update the A/AAAA and PTR records.
