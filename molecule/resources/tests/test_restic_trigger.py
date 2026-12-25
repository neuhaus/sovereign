"""Backups started by the backup host over SSH (restic_trigger_keys).

dns plays the backup host: its append-only rest-server is offered to the mail
instance through a reverse tunnel, on the mail instance's loopback only.
"""

import pathlib

import pytest

from conftest import run_playbook, skip_without_restic

testinfra_hosts = ["mail"]

TESTS = pathlib.Path(__file__).parent
KEY = "/root/.ssh/sovtest_ed25519"
OPTIONS = (
    "-o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
    "-o IdentitiesOnly=yes -o ExitOnForwardFailure=yes -i " + KEY
)
LISTEN = "127.0.0.1:8000"
REPOSITORY = "/var/lib/sovtest-rest/trigger"


@pytest.fixture(autouse=True, scope="module")
def needs_restic(sovtest_vars):
    skip_without_restic(sovtest_vars)


@pytest.fixture(scope="module")
def dns(peer):
    return peer("dns")


@pytest.fixture(scope="module")
def ssh(dns, sovtest_vars):
    """Run ssh from dns as the backup host would; extra options, then the command."""
    mail_ip = sovtest_vars["sovtest_ips"]["mail"]
    tunnel = "-R %s:%s:8000" % (LISTEN, sovtest_vars["sovtest_ips"]["dns"])

    def run(command="", options=tunnel):
        return dns.run("ssh %s %s backup-trigger@%s %s" % (OPTIONS, options, mail_ip, command))

    run.mail_ip = mail_ip
    return run


def trigger_settings(dns):
    return {
        "restic_repository": "rest:http://%s/trigger/" % LISTEN,
        "restic_prune_enabled": False,
        "restic_trigger_keys": [dns.check_output("cat %s.pub", KEY)],
    }


@pytest.fixture(scope="module")
def trigger(host, dns):
    """Switch the mail instance to backups started by dns."""
    run_playbook(host, TESTS / "restic_run.yml", trigger_settings(dns))
    try:
        yield
    finally:
        run_playbook(host, TESTS / "restic_run.yml", {})


def snapshots(dns):
    return dns.run("ls %s/snapshots", REPOSITORY).stdout.split()


def test_no_backup_timers(host, trigger):
    for timer in ("sovereign-backup", "sovereign-backup-check", "sovereign-backup-prune"):
        assert not host.file("/etc/systemd/system/%s.timer" % timer).exists, timer
    for service in ("sovereign-backup", "sovereign-backup-check"):
        assert host.file("/etc/systemd/system/%s.service" % service).exists, service


def test_account_has_no_password_but_is_not_locked(host, trigger):
    # "!" would lock it, and sshd may refuse locked accounts.
    assert host.check_output("getent shadow backup-trigger | cut -d: -f2") == "*"


def test_keys_cannot_be_changed_by_the_user(host, trigger):
    for path in ("/var/lib/backup-trigger", "/var/lib/backup-trigger/.ssh", "/var/lib/backup-trigger/.ssh/authorized_keys"):
        assert host.file(path).user == "root", path
        assert not host.file(path).mode & 0o022, path


def test_backup_through_the_tunnel(dns, ssh, trigger):
    before = snapshots(dns)
    result = ssh("run")
    assert result.rc == 0, result.stdout + result.stderr
    assert len(snapshots(dns)) == len(before) + 1


def test_default_command_is_the_backup(dns, ssh, trigger):
    before = snapshots(dns)
    result = ssh()
    assert result.rc == 0, result.stdout + result.stderr
    assert len(snapshots(dns)) == len(before) + 1


def test_check_through_the_tunnel(ssh, trigger):
    result = ssh("check")
    assert result.rc == 0, result.stdout + result.stderr


def test_without_the_tunnel_the_backup_fails_at_once(dns, ssh, trigger):
    # restic alone would retry for many minutes.
    result = dns.run("timeout 60 ssh %s backup-trigger@%s run" % (OPTIONS, ssh.mail_ip))
    assert result.rc not in (0, 124), result.stderr
    assert "no tunnel" in result.stderr, result.stderr


@pytest.mark.parametrize("command", ["id", "prune", "'run; id'", "'sh -c id'"])
def test_other_commands_refused(ssh, trigger, command):
    result = ssh(command)
    assert result.rc != 0
    assert "uid=" not in result.stdout


def test_other_listen_address_refused(ssh, trigger, sovtest_vars):
    result = ssh("check", options="-R 0.0.0.0:8001:%s:8000" % sovtest_vars["sovtest_ips"]["dns"])
    assert result.rc != 0
    assert "forwarding failed" in result.stderr, result.stderr


def test_local_forwarding_refused(ssh, trigger):
    # -W asks the server to connect elsewhere, like -L.
    result = ssh(options="-W 127.0.0.1:25")
    assert result.rc != 0
    assert "SMTP" not in result.stdout


def test_settings_sent_by_the_backup_host(host, dns, ssh, trigger):
    settings = trigger_settings(dns)
    password = host.check_output("cat /etc/restic/password")
    repository = settings["restic_repository"]
    files = {
        "password": "RESTIC_PASSWORD=%s" % password,
        "both": "RESTIC_REPOSITORY=%s\nRESTIC_PASSWORD=%s" % (repository, password),
        "wrong": "RESTIC_REPOSITORY=%s\nRESTIC_PASSWORD=wrong" % repository,
        "elsewhere": "RESTIC_REPOSITORY=rest:http://192.0.2.1/x@%s/trigger/\nRESTIC_PASSWORD=%s" % (LISTEN, password),
        "local": "RESTIC_REPOSITORY=/etc/sovtest-repo\nRESTIC_PASSWORD=%s" % password,
        "command": "RESTIC_REPOSITORY=%s\nRESTIC_PASSWORD_COMMAND=touch /tmp/sovtest-owned" % repository,
    }
    for name, content in files.items():
        dns.check_output("umask 077; printf '%%s\\n' %s > /root/sovtest-%s", content, name)
    try:
        output = run_playbook(
            host, TESTS / "restic_run.yml", {**settings, "restic_password": "", "restic_check_on_calendar": "weekly"},
            expect_failure=True,
        )
        assert "cannot run restic on a timer" in output, output

        # Only the password from the backup host.
        run_playbook(host, TESTS / "restic_run.yml", {**settings, "restic_password": ""})
        assert not host.file("/etc/restic/password").exists
        result = ssh("run < /dev/null")
        assert result.rc != 0 and "missing RESTIC_PASSWORD" in result.stderr, result.stderr
        result = ssh("run < /root/sovtest-both")
        assert result.rc != 0 and "refused: RESTIC_REPOSITORY" in result.stderr, result.stderr
        before = snapshots(dns)
        result = ssh("run < /root/sovtest-password")
        assert result.rc == 0, result.stdout + result.stderr
        assert len(snapshots(dns)) == len(before) + 1

        # Repository and password from the backup host.
        run_playbook(host, TESTS / "restic_run.yml", {**settings, "restic_repository": "", "restic_password": ""})
        assert "RESTIC_REPOSITORY" not in host.file("/etc/restic/env").content_string
        result = ssh("check < /root/sovtest-password")
        assert result.rc != 0 and "missing RESTIC_REPOSITORY" in result.stderr, result.stderr
        result = ssh("check < /root/sovtest-wrong")
        assert result.rc != 0 and "cannot read the repository" in result.stderr, result.stderr
        for name in ("elsewhere", "local"):
            result = ssh("check < /root/sovtest-%s" % name)
            assert result.rc != 0 and "must be rest:" in result.stderr, (name, result.stderr)
        result = ssh("check < /root/sovtest-command")
        assert result.rc != 0 and "refused: RESTIC_PASSWORD_COMMAND" in result.stderr, result.stderr
        assert not host.file("/tmp/sovtest-owned").exists
        assert not host.file("/etc/sovtest-repo").exists
        before = snapshots(dns)
        result = ssh("run < /root/sovtest-both")
        assert result.rc == 0, result.stdout + result.stderr
        assert len(snapshots(dns)) == len(before) + 1
        # Only in memory, and only while the command ran.
        assert not host.file("/run/restic/env").exists
    finally:
        dns.run("rm -f " + " ".join("/root/sovtest-%s" % name for name in files))
        run_playbook(host, TESTS / "restic_run.yml", settings)
    assert host.file("/etc/restic/password").exists


def test_trigger_removed_with_the_keys(host, trigger):
    # Runs last in this module, before the fixture's own cleanup.
    run_playbook(host, TESTS / "restic_run.yml", {})
    assert not host.user("backup-trigger").exists
    assert not host.file("/etc/sudoers.d/sovereign-backup-trigger").exists
    assert host.service("sovereign-backup.timer").is_enabled
    assert host.service("sovereign-backup-check.timer").is_enabled
