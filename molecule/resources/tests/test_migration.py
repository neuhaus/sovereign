"""Copying mailboxes from an old server with sovereign-migrate (docs/MIGRATION.md).

The mail server plays both sides: the "old server" is the mailbox oldbox, read
over IMAPS through the server's public name, and the new mailboxes are newbox
and otherbox. They exist only during this test. The tests run in order and
build on each other.
"""

import pathlib
import uuid

import pytest

from conftest import run_playbook

testinfra_hosts = ["mail"]

TESTS = pathlib.Path(__file__).parent
DIR = "/var/lib/sovereign/migration"
OLD_PASSWORD = "sovtest-oldbox-pass"
TAG = uuid.uuid4().hex[:8]
FIRST, ARCHIVED, EARLY, LATER, ARRIVED, NEWER, NEWEST = (
    f"{name}-{TAG}" for name in ("first", "archived", "early", "later", "arrived", "newer", "newest")
)


@pytest.fixture(scope="module")
def boxes(host, sovtest_vars):
    domain = sovtest_vars["sovtest_domain"]
    old, new, other = (name + "@" + domain for name in ("oldbox", "newbox", "otherbox"))
    passwords = (OLD_PASSWORD, "sovtest-newbox-pass", "sovtest-otherbox-pass")
    hashes = [host.check_output("doveadm pw -s ARGON2ID -p %s", p) for p in passwords]
    extra = [{"address": a, "password": h, "app_passwords": []} for a, h in zip((old, new, other), hashes)]
    base = {"maildb_aliases": "{{ mail_aliases }}"}
    run_playbook(
        host,
        TESTS / "maildb_run.yml",
        {**base, "sovtest_migration": extra, "maildb_mailboxes": "{{ mail_mailboxes + sovtest_migration }}"},
    )
    try:
        yield old, new, "mail." + domain, other
    finally:
        host.run("sovereign-migrate remove --all")
        run_playbook(host, TESTS / "migration_run.yml", {})
        for box in (old, new, other):
            host.run("doveadm kick %s", box)
        run_playbook(host, TESTS / "maildb_run.yml", {**base, "maildb_mailboxes": "{{ mail_mailboxes }}"})
        for box in (old, new, other):
            host.run("rm -rf /var/vmail/%s/%s", domain, box.split("@")[0])


def migrate(host, *args, password=None):
    command = "sovereign-migrate" + " %s" * len(args)
    if password is not None:
        return host.run("printf '%%s\\n' %s | " + command, password, *args)
    return host.run(command, *args)


def save(host, user, mailbox, subject, body):
    message = f"From: a@example.org\nTo: {user}\nSubject: {subject}\nMessage-ID: <{uuid.uuid4().hex}@test>\n\n{body}\n"
    host.check_output("printf %%s %s | doveadm save -u %s -m %s", message, user, mailbox)


def fetch(host, user, mailbox, subject, field):
    return host.check_output("doveadm fetch -u %s %s mailbox %s header subject %s", user, field, mailbox, subject)


def test_add_checks_the_login(host, boxes):
    old, new, server, _ = boxes
    result = migrate(host, "add", new, "--host", server, "--user", old, password="wrong-password")
    assert result.rc != 0 and "login" in result.stderr, result.stdout + result.stderr

    result = migrate(host, "add", new, "--host", server, "--user", old, password=OLD_PASSWORD)
    assert result.rc == 0, result.stdout + result.stderr
    assert "logged in" in result.stdout

    result = migrate(host, "add", "nobody@" + new.split("@")[1], "--host", server, password=OLD_PASSWORD)
    assert result.rc != 0 and "no mailbox here" in result.stderr


def test_settings_readable_by_root_only(host, boxes):
    _, new, _, _ = boxes
    assert host.file(DIR).mode == 0o700
    for name in (f"{new}.conf", f"{new}.password"):
        settings = host.file(f"{DIR}/{name}")
        assert (settings.user, settings.mode) == ("root", 0o600), name
    # The settings refer to the password file; the password itself is not in them.
    assert OLD_PASSWORD not in host.file(f"{DIR}/{new}.conf").content_string


def test_sync_needs_a_first_copy(host, boxes):
    _, new, _, _ = boxes
    result = migrate(host, "sync", new)
    assert result.rc != 0 and "no first copy" in result.stderr
    # The timer's run skips such mailboxes instead of failing.
    result = migrate(host, "sync", "--all")
    assert result.rc == 0 and "skipped" in result.stdout, result.stdout + result.stderr


def test_first_copy(host, boxes):
    old, new, _, _ = boxes
    # The old mailbox: mail in INBOX with flags, and a subscribed folder.
    save(host, old, "INBOX", FIRST, "body of the first message")
    host.check_output("doveadm flags add -u %s '\\Seen \\Flagged' mailbox INBOX header subject %s", old, FIRST)
    host.check_output("doveadm mailbox create -s -u %s Projects", old)
    save(host, old, "Projects", ARCHIVED, "body in a folder")

    # Mail already here would be deleted by the first copy: refused unless asked for.
    save(host, new, "INBOX", EARLY, "only on the new side")
    result = migrate(host, "first", new)
    assert result.rc != 0 and "--overwrite" in result.stderr
    assert "only on the new side" in fetch(host, new, "INBOX", EARLY, "text")

    result = migrate(host, "first", new, "--overwrite")
    assert result.rc == 0, result.stdout + result.stderr
    assert fetch(host, new, "INBOX", EARLY, "text") == ""
    assert "body of the first message" in fetch(host, new, "INBOX", FIRST, "text")
    flags = fetch(host, new, "INBOX", FIRST, "flags")
    assert "\\Seen" in flags and "\\Flagged" in flags
    assert "body in a folder" in fetch(host, new, "Projects", ARCHIVED, "text")
    assert "Projects" in host.check_output("doveadm mailbox list -s -u %s", new).split()


def test_first_copy_only_once(host, boxes):
    _, new, _, _ = boxes
    result = migrate(host, "first", new, "--overwrite")
    assert result.rc != 0 and "use sync" in result.stderr


def status_line(host, address):
    status = migrate(host, "status")
    assert status.rc == 0, status.stderr
    [line] = [line for line in status.stdout.splitlines() if line.startswith(address + " ")]
    return line


def test_sync_mirrors_the_old_server(host, boxes):
    old, new, server, _ = boxes
    assert " mirror " in status_line(host, new)
    # On the old server: new mail, a flag, a message moved to a new folder.
    save(host, old, "INBOX", LATER, "late on the old server")
    host.check_output("doveadm flags add -u %s '\\Answered' mailbox INBOX header subject %s", old, FIRST)
    host.check_output("doveadm mailbox create -s -u %s Done", old)
    host.check_output("doveadm move -u %s Done mailbox Projects header subject %s", old, ARCHIVED)
    # A user trying the new server changes a flag: no new mail, so the mirror
    # goes on and the old server's state wins.
    host.check_output("doveadm flags remove -u %s '\\Flagged' mailbox INBOX header subject %s", new, FIRST)
    result = host.run("systemctl start sovereign-migration-sync.service")
    assert result.rc == 0, host.check_output("journalctl -n 30 -u sovereign-migration-sync.service --no-pager")

    flags = fetch(host, new, "INBOX", FIRST, "flags")
    assert "\\Answered" in flags and "\\Flagged" in flags
    assert fetch(host, new, "Projects", ARCHIVED, "text") == ""
    assert "body in a folder" in fetch(host, new, "Done", ARCHIVED, "text")
    line = status_line(host, new)
    assert server in line and " mirror " in line and "mirrored" in line


def test_mail_here_ends_the_mirror(host, boxes):
    old, new, _, _ = boxes
    # Mail arrives on both sides; both get the same UID. The mirror would
    # delete the new server's, so the sync switches and keeps both.
    save(host, new, "INBOX", ARRIVED, "already on the new server")
    save(host, old, "INBOX", NEWER, "newer on the old server")
    result = migrate(host, "sync", new)
    assert result.rc == 0, result.stdout + result.stderr
    assert "switched" in result.stdout and "INBOX" in result.stdout
    assert "already on the new server" in fetch(host, new, "INBOX", ARRIVED, "text")
    assert "newer on the old server" in fetch(host, new, "INBOX", NEWER, "text")
    assert " switched " in status_line(host, new)

    # From now on what users do here stays; only new mail comes from the old
    # server. Deletions there no longer reach the new server.
    host.check_output("doveadm expunge -u %s mailbox INBOX header subject %s", new, LATER)
    host.check_output("doveadm expunge -u %s mailbox INBOX header subject %s", old, FIRST)
    save(host, old, "INBOX", NEWEST, "newest on the old server")
    assert migrate(host, "sync", "--all").rc == 0
    assert fetch(host, new, "INBOX", LATER, "text") == ""
    assert "body of the first message" in fetch(host, new, "INBOX", FIRST, "text")
    assert "newest on the old server" in fetch(host, new, "INBOX", NEWEST, "text")
    # One way: the old mailbox is not changed.
    assert fetch(host, old, "INBOX", ARRIVED, "text") == ""
    assert "late on the old server" in fetch(host, old, "INBOX", LATER, "text")


def test_switch_by_hand(host, boxes):
    old, _, server, other = boxes
    assert migrate(host, "switch", other).rc != 0
    assert migrate(host, "add", other, "--host", server, "--user", old, password=OLD_PASSWORD).rc == 0
    result = migrate(host, "first", other)
    assert result.rc == 0, result.stdout + result.stderr
    result = migrate(host, "switch", other)
    assert result.rc == 0 and "switched" in result.stdout, result.stdout + result.stderr
    assert " switched " in status_line(host, other)
    # Switched mailboxes merge: a message deleted here doesn't come back.
    host.check_output("doveadm expunge -u %s mailbox INBOX header subject %s", other, NEWER)
    assert migrate(host, "sync", other).rc == 0
    assert fetch(host, other, "INBOX", NEWER, "text") == ""
    assert "newest on the old server" in fetch(host, other, "INBOX", NEWEST, "text")
    assert "switched already" in migrate(host, "switch", other).stdout


def test_compare(host, boxes):
    _, new, _, _ = boxes
    compare = migrate(host, "compare", new)
    assert compare.rc == 0, compare.stderr
    rows = {line.split()[0]: line.split()[1:] for line in compare.stdout.splitlines()[1:]}
    # INBOX differs: the old server lost FIRST and still has LATER; here it is
    # the other way round, plus the message that arrived here.
    assert rows["INBOX"] == ["3", "4", "<-"]
    assert rows["Done"] == ["1", "1"]
    assert rows["Projects"] == ["0", "0"]


def test_timer_only_with_a_schedule(host, boxes):
    timer = "sovereign-migration-sync.timer"
    run_playbook(host, TESTS / "migration_run.yml", {"migration_sync_on_calendar": "*:0/15"})
    assert host.service(timer).is_enabled and host.service(timer).is_running
    run_playbook(host, TESTS / "migration_run.yml", {})
    assert not host.file("/etc/systemd/system/" + timer).exists
    assert host.file("/etc/systemd/system/sovereign-migration-sync.service").exists


def test_remove_keeps_the_mail(host, boxes):
    _, new, _, _ = boxes
    assert migrate(host, "remove", new).rc == 0
    assert host.run("ls %s/%s.*", DIR, new).rc != 0
    assert "newest on the old server" in fetch(host, new, "INBOX", NEWEST, "text")
