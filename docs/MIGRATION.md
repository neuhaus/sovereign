# Moving from a legacy Sovereign server

There is no upgrade path: the new server is a fresh installation, and accounts move over by hand. The mail copy below is covered by a test, the rest of this guide is not. It works the same from other IMAP servers. Try it with one mailbox first, and keep the old server until you have compared the results.

## Accounts

Define domains, mailboxes and aliases in `inventory/group_vars/mailservers.yml`. Old password hashes are not carried over. Every user gets a new Argon2id password, and new app passwords where needed.

## Mail

Mail is copied through Dovecot, over IMAP from the old server, so that mail_crypt encrypts it as it arrives. **Do not copy Maildir files directly,** since they would stay unencrypted. Any IMAP server works as the old server. `sovereign-migrate` on the new server does it, as root, per mailbox:

    sovereign-migrate add alice@example.org --host old.example.org
    sovereign-migrate first alice@example.org
    sovereign-migrate sync --all

**`add`** stores where the mail comes from and asks for the password on the old server, then tries to log in. The mailbox must exist on the new server already (in the inventory). Options:

| Option | Default | Meaning |
|---|---|---|
| `--user USER` | the address | the login name on the old server |
| `--master-user USER` | | log in as USER with the master user's password, if the old server has one; then you need no user passwords |
| `--port PORT`, `--ssl imaps\|starttls\|no` | `993`, `imaps` | how to connect |
| `--insecure` | | accept an invalid certificate (self-signed, expired); only on a network path you trust |
| `--password-file FILE` | | read the password from FILE instead of asking; it is also read from standard input when that is not a terminal |

Run `add` again to change the settings or the password; the sync state stays.

**`first`** makes the new mailbox an exact copy of the old one: folders, subscriptions, flags, and the old message numbering. It is refused once done. If the new mailbox has mail already, it is refused too, as the copy would delete that mail; `--overwrite` allows it. Sieve filters set up on the new server stay.

**`sync`** brings the copies up to date, in two phases per mailbox:

| Phase | Until | What `sync` does |
|---|---|---|
| mirror | the switch | The new mailbox follows the old one exactly: new mail, deletions, moves, flags. Anything users change on the new server is undone by the next run. |
| switched | `remove` | Only new mail comes from the old server. What happens on the new server stays: mail that arrives there, and messages users move, delete or flag. Deletions on the old server no longer reach the new one. |

**The switch** happens per mailbox, in one of two ways:

- `sovereign-migrate switch ADDRESS...` (or `--all`), usually when the MX record goes to the new server.
- By itself, at the next `sync`, once mail has arrived on the new server or has been saved there (a folder's message count went up since the last mirror run). That happens once the MX record points to the new server, but also before: when someone already using the new server writes to the mailbox, or when users try the new server and send mail (their sent copy lands in Sent). A mirror run would delete that mail, so the mailbox switches instead and `sync` says so.

Sovereign doesn't look at DNS for this. During the switch both servers receive mail for a while (other servers keep the old MX until its TTL runs out), and the switched phase takes in the old server's mail for as long as needed.

Mail delivered to the new server **during** a mirror run can be lost; the next run notices it and switches. Keep mail away from mailboxes still in the mirror phase: switch them before the MX record goes over, and switch the mailboxes of a domain together. `sync --all` covers every mailbox set up, and skips those without a first copy.

Nothing ever goes back to the old server: it stays as it is.

**Regularly, while users try the new server:** set a schedule in the inventory and run the playbook:

    migration_sync_on_calendar: "*:0/15"    # every 15 minutes

The timer runs `sovereign-migrate sync --all`; errors are in `journalctl -u sovereign-migration-sync`. While a mailbox is in the mirror phase, its user can look at the new server, but should keep filing and deleting on the old one. Set the schedule back to `""` once the move is done. A run that is still going when the next is due makes the next one do nothing; for very large mailboxes, choose a longer interval.

**Checking:**

    sovereign-migrate status                     # per mailbox: old server, phase, last result
    sovereign-migrate compare alice@example.org  # messages per folder, old and new; differences marked

In the mirror phase, the counts match right after a sync. Once switched, they drift apart as users work on the new server. Some servers name folders differently (`INBOX.Sent`); those show up as two rows.

**At the end:**

    sovereign-migrate remove --all

forgets the settings, the old passwords and the sync state. The copied mail stays. The settings and passwords are in `/var/lib/sovereign/migration/`, readable by root only, and are neither backed up nor watched by the integrity check.

A test runs all of this (`molecule/resources/tests/test_migration.py`): wrong password, first copy with content, flags and folders, the refusals, a mirror run through the timer's service (new mail, flag, move, a flag changed on the new side), the switch on mail arriving on both sides, then deletions on either side, switching by hand, compare, the timer, and removing.

### What the commands do

Dovecot's imapc driver is the other side, with the settings from `add`. `first` and mirror runs use `doveadm backup -R`, followed by `doveadm sync -1 -R` without state, which saves a state; switched runs use `doveadm sync -1 -R -s STATE`. Some things are easy to get wrong when doing this by hand (seen with Dovecot 2.4):

- `backup` can't replace an INBOX that exists already, and Dovecot creates one at the first login or delivery. `first` therefore starts the new mail directory afresh (the mail_crypt keys are global, nothing is lost).
- `backup` leaves an empty state, and `sync` with a state taken over imapc doesn't bring deletions, moves or flags. That is why the mirror phase runs a complete `backup` each time.
- `backup` when mail exists only on the new server: if it has the same UID as new mail on the old server, `backup` keeps the new server's and silently skips the old server's; otherwise it empties the folder and fails.
- `sync` without a state, after the old and new mailbox both got new mail: messages with the same UID count as one, and the old server's is silently skipped, while `sync` reports success. With the state saved at the last mirror run, `sync` gives the new server's message a new UID and keeps both.

## Filters

Export Sieve scripts from the old server and install them through the webmail or a ManageSieve client. Check them for syntax differences; the new server reports errors on upload.

## Calendars and contacts

Export them from the old ownCloud or Nextcloud as `.ics` and `.vcf`, and import them into Radicale with a CalDAV/CardDAV client.

## Cutover

The new server is set up while the domain's records still point to the old one:

1. Set `certbot_challenge: dns` and publish its records ([INSTALL.md](../INSTALL.md#certificate-before-the-dns-switch)); the old server's records stay untouched. Choose a `rspamd_dkim_selector` the old server doesn't use.
2. Run the playbook. Then publish, next to the old server's records: the new DKIM record, the new TLSA record (`_25._tcp.<mx>` may hold both servers' hashes), and the new server's addresses in SPF. Set the new server's PTR record.
3. Copy the mail (above) and let users try the new server.
4. Lower the DNS TTLs a day or more ahead.
5. Run `sovereign-migrate sync --all`, then `sovereign-migrate switch --all`.
6. Switch the MX, A/AAAA and CNAME records to the new server.
7. Once the old TTLs have passed, remove the old server's TLSA hash, DKIM record and SPF entry. `certbot_challenge` can stay `dns`, or go back to `http` (the next run reissues the certificate with the same key).
8. Run `sovereign-migrate sync --all` again after the old TTLs have passed, then raise the TTLs again. With a schedule set, the timer does this. Once users have confirmed their mail is complete and the old server receives no more mail, turn the timer off (`migration_sync_on_calendar: ""`) and run `remove --all`.
