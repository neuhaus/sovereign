"""Backups (restic role) into a repository on the mail instance, Phase 2.7."""

import json
import time
import uuid

import pytest

from conftest import skip_without_restic, without_radicale, without_roundcube

testinfra_hosts = ["mail"]

ENV = "set -a; . /etc/restic/env; set +a; "
MAILDB = "/var/lib/sovereign/maildb/mail.sqlite"


@pytest.fixture(autouse=True, scope="module")
def needs_restic(sovtest_vars):
    skip_without_restic(sovtest_vars)


def restic(host, command):
    return host.check_output("bash -c %s", ENV + "restic " + command)


def fetch(host, user, subject, field="text"):
    return host.run("doveadm fetch -u %s %s mailbox INBOX header subject %s", user, field, subject).stdout


@pytest.fixture(scope="module")
def carol(sovtest_vars):
    return "carol@" + sovtest_vars["sovtest_domain"]


@pytest.fixture(scope="module")
def backup(host):
    """Run the backup job as the timer would; returns the files in the snapshot."""
    result = host.run("systemctl start sovereign-backup.service")
    assert result.rc == 0, host.check_output("journalctl -n 40 -u sovereign-backup.service --no-pager")
    return restic(host, "ls latest").splitlines()


def test_settings_only_for_root(host):
    for path in ("/etc/restic/password", "/etc/restic/env"):
        settings = host.file(path)
        assert (settings.user, settings.group, settings.mode) == ("root", "root", 0o600)
    staging = host.file("/var/backups/sovereign")
    assert (staging.user, staging.mode) == ("root", 0o700)


@pytest.mark.parametrize(
    "timer", ["sovereign-backup.timer", "sovereign-backup-prune.timer", "sovereign-backup-check.timer"]
)
def test_timers_enabled(host, timer):
    assert host.service(timer).is_enabled
    assert host.service(timer).is_running


@pytest.mark.parametrize(
    "path",
    [
        "/var/backups/sovereign/mail.sqlite",
        "/var/backups/sovereign/roundcube.sqlite",
        "/etc/dovecot/mail-crypt/ecprivkey.pem",
        "/var/lib/radicale/collections/collection-root/shared/family/.Radicale.props",
        "/etc/postsrsd.secret",
    ],
)
def test_snapshot_contains(backup, sovtest_vars, path):
    if path == "/var/backups/sovereign/roundcube.sqlite" and without_roundcube(sovtest_vars):
        pytest.skip("Roundcube is disabled, so there is no database to back up")
    if path.startswith("/var/lib/radicale/") and without_radicale(sovtest_vars):
        pytest.skip("Radicale is disabled, so there is no calendar data to back up")
    assert path in backup


def test_snapshot_contains_keys_and_mail(backup, sovtest_vars):
    domain = sovtest_vars["sovtest_domain"]
    assert [p for p in backup if p.startswith("/var/lib/rspamd/dkim/%s." % domain) and p.endswith(".key")]
    assert [p for p in backup if p.startswith("/etc/letsencrypt/archive/") and "privkey" in p]
    assert [p for p in backup if p.startswith("/var/vmail/%s/alice/Maildir/" % domain)]


def test_snapshot_without_search_index(backup):
    assert not [p for p in backup if "fts-flatcurve" in p]


def test_repository_is_encrypted(host, backup):
    # Neither config nor data reveal content without the password.
    assert host.run("grep -rl ecprivkey /var/backups/restic-test").rc != 0
    assert host.run("bash -c 'RESTIC_REPOSITORY=/var/backups/restic-test RESTIC_PASSWORD=wrong restic cat config'").rc != 0


def metrics(host):
    lines = host.check_output("curl -fsS http://127.0.0.1:9100/metrics").splitlines()
    return dict(line.split(" ", 1) for line in lines if line.startswith("sovereign_backup"))


def test_success_metric_exported(host, backup):
    exported = metrics(host)
    assert "sovereign_backup_last_success_timestamp_seconds" in exported
    assert exported["sovereign_backup_last_exit_code"] == "0"
    assert exported["sovereign_backup_last_attempt_timestamp_seconds"] == (
        exported["sovereign_backup_last_success_timestamp_seconds"]
    )


def test_incomplete_backup_is_a_failure(host, backup):
    # restic exit code 3 means files could not be read. Pretend that happens on
    # every attempt, with a wrapper ahead of restic in the service's PATH.
    wrapper = "/usr/local/bin/restic"
    assert not host.file(wrapper).exists
    before = metrics(host)["sovereign_backup_last_success_timestamp_seconds"]
    host.check_output(
        "printf '%%s\\n' '#!/bin/sh' "
        "'[ \"$1\" = backup ] && echo attempt >> /run/restic-attempts && exit 3' "
        "'exec /usr/bin/restic \"$@\"' > %s && chmod 0755 %s",
        wrapper,
        wrapper,
    )
    try:
        host.run("rm -f /run/restic-attempts")
        assert host.run("systemctl start sovereign-backup.service").rc != 0
        assert host.check_output("cat /run/restic-attempts").splitlines() == ["attempt", "attempt"]
        exported = metrics(host)
        assert exported["sovereign_backup_last_exit_code"] == "3"
        assert exported["sovereign_backup_last_success_timestamp_seconds"] == before
        assert exported["sovereign_backup_last_attempt_timestamp_seconds"] != before
    finally:
        host.run("rm -f %s /run/restic-attempts", wrapper)
        host.run("systemctl reset-failed sovereign-backup.service")
    assert host.run("systemctl start sovereign-backup.service").rc == 0
    assert metrics(host)["sovereign_backup_last_exit_code"] == "0"


def test_failure_before_restic_is_recorded(host, backup):
    # A database copy that fails stops the script before restic runs; the
    # attempt must still be recorded, not the previous run's exit code 0.
    wrapper = "/usr/local/bin/sqlite3"
    assert not host.file(wrapper).exists
    before = metrics(host)
    # The timestamps have a resolution of a second; the previous run may
    # have ended within this one.
    time.sleep(1.1)
    host.check_output("printf '%%s\\n' '#!/bin/sh' 'exit 1' > %s && chmod 0755 %s", wrapper, wrapper)
    try:
        assert host.run("systemctl start sovereign-backup.service").rc != 0
        exported = metrics(host)
        assert exported["sovereign_backup_last_exit_code"] == "1"
        assert exported["sovereign_backup_last_attempt_timestamp_seconds"] != before["sovereign_backup_last_attempt_timestamp_seconds"]
        assert exported["sovereign_backup_last_success_timestamp_seconds"] == before["sovereign_backup_last_success_timestamp_seconds"]
    finally:
        host.run("rm -f %s", wrapper)
        host.run("systemctl reset-failed sovereign-backup.service")
    assert host.run("systemctl start sovereign-backup.service").rc == 0
    assert metrics(host)["sovereign_backup_last_exit_code"] == "0"


def test_damaged_database_keeps_the_last_good_copy(host, backup, sovtest_vars):
    # quick_check fails for the mail database's fresh copy (a wrapper ahead of
    # sqlite3): the last good copy stays and is backed up with the rest, the
    # run fails, and the postmaster (alice in Molecule) gets a mail.
    wrapper = "/usr/local/bin/sqlite3"
    assert not host.file(wrapper).exists
    staged = "/var/backups/sovereign/mail.sqlite"
    before = metrics(host)
    staged_before = host.check_output("sha256sum %s", staged)
    snapshots_before = len(json.loads(restic(host, "snapshots --json")))
    host.check_output(
        "printf '%%s\n' '#!/bin/sh' "
        "'case \"$*\" in *mail.sqlite.new*quick_check*) echo \"Page 7: btreeInitPage() returns error code 11\"; exit 0;; esac' "
        "'exec /usr/bin/sqlite3 \"$@\"' > %s && chmod 0755 %s",
        wrapper,
        wrapper,
    )
    alice = "alice@" + sovtest_vars["sovtest_domain"]
    subject = "database mail.sqlite"
    mails = lambda: host.run("doveadm search -u %s mailbox INBOX header subject %s", alice, subject).stdout.splitlines()
    mails_before = len(mails())
    try:
        assert host.run("systemctl start sovereign-backup.service").rc != 0
        exported = metrics(host)
        assert exported["sovereign_backup_last_exit_code"] == "1"
        assert exported["sovereign_backup_last_success_timestamp_seconds"] == before["sovereign_backup_last_success_timestamp_seconds"]
        assert host.check_output("sha256sum %s", staged) == staged_before, "the last good copy was replaced"
        assert len(json.loads(restic(host, "snapshots --json"))) == snapshots_before + 1, "nothing backed up"
        for _ in range(30):
            if len(mails()) > mails_before:
                break
            time.sleep(2)
        assert len(mails()) == mails_before + 1, mails()
    finally:
        host.run("rm -f %s", wrapper)
        host.run("systemctl reset-failed sovereign-backup.service")
    assert host.run("systemctl start sovereign-backup.service").rc == 0
    assert metrics(host)["sovereign_backup_last_exit_code"] == "0"


def test_repository_check(host, backup):
    result = host.run("systemctl start sovereign-backup-check.service")
    assert result.rc == 0, host.check_output("journalctl -n 40 -u sovereign-backup-check.service --no-pager")
    exported = metrics(host)
    assert exported["sovereign_backup_check_last_exit_code"] == "0"
    assert "sovereign_backup_check_last_success_timestamp_seconds" in exported


def test_restored_mail_database_is_intact(host, backup):
    host.run("rm -rf /tmp/restic-restore")
    restic(host, "restore latest --target /tmp/restic-restore --include /var/backups/sovereign/mail.sqlite")
    restored = "/tmp/restic-restore/var/backups/sovereign/mail.sqlite"
    try:
        assert host.check_output("sqlite3 %s 'PRAGMA integrity_check'", restored) == "ok"
        count = "SELECT count(*) FROM mailboxes"
        assert host.check_output("sqlite3 %s %s", restored, count) == host.check_output("sqlite3 %s %s", MAILDB, count)
    finally:
        host.run("rm -rf /tmp/restic-restore")


def test_restore_mailbox_and_read_it_through_dovecot(host, carol):
    subject = "backup" + uuid.uuid4().hex[:10]
    body = "restore-marker-" + uuid.uuid4().hex
    message = "From: a@example.org\nTo: %s\nSubject: %s\n\n%s\n" % (carol, subject, body)
    host.check_output("printf %s | doveadm save -u %s -m INBOX", message, carol)
    assert body in fetch(host, carol, subject)
    localpart, domain = carol.split("@")
    mailbox = "/var/vmail/%s/%s" % (domain, localpart)
    # mail_crypt: the message file on disk is not readable.
    assert host.run("grep -rl %s %s/Maildir/cur %s/Maildir/new", body, mailbox, mailbox).rc != 0

    assert host.run("systemctl start sovereign-backup.service").rc == 0

    # Lose the mailbox.
    host.run("doveadm kick %s", carol)
    host.check_output("rm -rf %s", mailbox)
    assert body not in fetch(host, carol, subject)
    host.run("doveadm kick %s", carol)
    host.check_output("rm -rf %s", mailbox)

    # Restored in place, Dovecot decrypts it with the same key.
    restic(host, "restore latest --target / --include %s" % mailbox)
    assert host.file(mailbox).user == "vmail"
    assert body in fetch(host, carol, subject)


def test_prune_keeps_recent_snapshots(host):
    result = host.run("systemctl start sovereign-backup-prune.service")
    assert result.rc == 0, host.check_output("journalctl -n 40 -u sovereign-backup-prune.service --no-pager")
    assert "sovereign" in restic(host, "snapshots --latest 1")
    assert host.check_output("bash -c %s", ENV + "restic check >/dev/null && echo ok") == "ok"
