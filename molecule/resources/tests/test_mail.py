"""Phase 0 smoke tests for the system under test."""

import json
import pathlib
import re
import time

import pytest

from conftest import (
    clamav_mode,
    mail_client,
    run_playbook,
    sandbox_props,
    without_nginx,
    without_radicale,
    without_restic,
    without_roundcube,
)

testinfra_hosts = ["mail"]


@pytest.fixture(scope="module")
def sovtest(host):
    """Molecule inventory variables (sovtest_*) for the mail instance."""
    return host.ansible.get_variables()


def test_no_failed_units(host):
    state = host.run("systemctl is-system-running --wait").stdout.strip()
    failed = host.run("systemctl --failed --no-legend --plain").stdout
    assert state == "running", f"system state is {state!r}, failed units:\n{failed}"


def test_debian_track(host, sovtest):
    version = host.file("/etc/debian_version").content_string.strip()
    if sovtest["sovtest_target"] == "trixie":
        assert version.startswith("13"), version
    else:
        assert version.endswith("/sid"), version


def test_mock_dns_resolves_mail_host(host, sovtest):
    ips = sovtest["sovtest_ips"]
    answer = host.check_output(
        "kdig +short @%s mail.%s A", ips["dns"], sovtest["sovtest_domain"]
    )
    assert answer.strip() == ips["mail"]


def test_mock_dns_serves_mx(host, sovtest):
    ips = sovtest["sovtest_ips"]
    domain = sovtest["sovtest_domain"]
    answer = host.check_output("kdig +short @%s %s MX", ips["dns"], domain)
    assert answer.strip() == f"0 mail.{domain}."


def test_pebble_directory_reachable_over_trusted_tls(host, sovtest):
    # curl verifies against the system store, so this also checks that
    # prepare.yml installed the Pebble API CA.
    pebble = sovtest["sovtest_ips"]["pebble"]
    directory = json.loads(host.check_output("curl -fsS https://%s:14000/dir", pebble))
    assert "newAccount" in directory
    assert "newOrder" in directory


def test_pebble_issuance_root_trusted(host):
    root = host.file("/usr/local/share/ca-certificates/sovereign-test-pebble-root.crt")
    assert root.exists
    assert "BEGIN CERTIFICATE" in root.content_string


# Sandboxing of the services that handle untrusted input (rspamd, PHP-FPM).
# That they still work is covered by the mail flow, spam and webmail tests.
@pytest.mark.parametrize("unit", ["rspamd.service", "php*-fpm.service", "postfix.service", "nginx.service", "dovecot.service", "radicale.service", "postsrsd.service", "fail2ban.service", "clamav-daemon.service", "clamav-freshclam.service"])
def test_service_sandboxed(host, sovtest_vars, unit):
    if unit.startswith("php") and without_roundcube(sovtest_vars):
        pytest.skip("Roundcube is disabled in this scenario")
    if unit == "nginx.service" and without_nginx(sovtest_vars):
        pytest.skip("nginx is disabled in this scenario")
    if unit == "radicale.service" and without_radicale(sovtest_vars):
        pytest.skip("Radicale is disabled in this scenario")
    if unit.startswith("clamav") and clamav_mode(sovtest_vars) != "local":
        pytest.skip("ClamAV is not running locally in this scenario")
    name = host.check_output("systemctl list-units --type=service --all --no-legend --plain %s | cut -d' ' -f1", unit).split()[0]
    expected = {
        "ProtectSystem": "strict",
        "NoNewPrivileges": "yes",
        "PrivateTmp": "yes",
        "ProtectHome": "yes",
        "RestrictSUIDSGID": "yes",
        "ActiveState": "active",
    }
    props = sandbox_props(host, name, expected)
    assert props == {k: v for k, v in expected.items() if k in props}, props


def test_php_fpm_capabilities(host, sovtest_vars):
    # Only what the master needs to switch to the pool users and hand the
    # socket to nginx; no CAP_DAC_OVERRIDE (/run/php is handed to root).
    if without_roundcube(sovtest_vars):
        pytest.skip("Roundcube is disabled in this scenario")
    name = host.check_output("systemctl list-units --type=service --all --no-legend --plain 'php*-fpm.service' | cut -d' ' -f1").split()[0]
    caps = host.check_output("systemctl show -p CapabilityBoundingSet --value %s", name).split()
    assert sorted(caps) == ["cap_chown", "cap_kill", "cap_setgid", "cap_setuid"], caps


def service_name(host, pattern):
    return host.check_output("systemctl list-units --type=service --all --no-legend --plain '%s' | cut -d' ' -f1" % pattern).split()[0]


# What neither Roundcube nor Rspamd may see. Listed here, not taken from the
# role variables, so that a gap in the sandbox can't hide in both places.
SECRETS = [
    "/var/vmail", "/var/lib/sovereign", "/var/lib/radicale", "/var/backups/sovereign", "/var/lib/redis",
    "/etc/restic", "/run/restic", "/etc/letsencrypt", "/etc/ssl/private", "/etc/dovecot", "/etc/postsrsd.secret", "/etc/nginx",
]
OTHER_SERVICE = {
    "rspamd.service": ["/var/lib/php/sessions", "/var/lib/roundcube-sovereign", "/etc/roundcube"],
    "php*-fpm.service": ["/var/lib/rspamd", "/etc/rspamd"],
    "postfix.service": ["/var/lib/rspamd", "/var/lib/php/sessions", "/etc/roundcube", "/var/lib/sovereign/mobileconfig"],
    "nginx.service": ["/var/lib/rspamd", "/var/lib/php/sessions", "/var/lib/roundcube-sovereign", "/var/lib/dbconfig-common", "/etc/roundcube"],
    "dovecot.service": ["/var/lib/rspamd", "/var/lib/php/sessions", "/var/lib/roundcube-sovereign", "/etc/roundcube", "/etc/rspamd"],
    "radicale.service": ["/var/lib/rspamd", "/var/lib/php/sessions", "/var/lib/roundcube-sovereign", "/etc/roundcube"],
    # Not the mail queue: Debian let it write the whole spool.
    "postsrsd.service": ["/var/spool/postfix/active", "/var/spool/postfix/deferred", "/var/spool/postfix/private", "/etc/roundcube"],
    "fail2ban.service": ["/var/lib/rspamd", "/var/lib/php/sessions", "/var/spool/postfix", "/etc/roundcube"],
    "clamav-daemon.service": ["/var/lib/rspamd", "/var/lib/php/sessions", "/var/spool/postfix", "/etc/roundcube", "/etc/rspamd"],
    "clamav-freshclam.service": ["/var/lib/rspamd", "/var/lib/php/sessions", "/var/spool/postfix", "/etc/roundcube", "/etc/rspamd"],
}
# What a service legitimately reads: Postfix the mail database and its TLS keys.
NEEDED = {"postfix.service": ["/var/lib/sovereign", "/etc/letsencrypt"], "nginx.service": ["/etc/nginx", "/etc/letsencrypt"],
    "dovecot.service": ["/var/vmail", "/var/lib/sovereign", "/etc/letsencrypt", "/etc/dovecot"],
    "radicale.service": ["/var/lib/radicale"],
    "postsrsd.service": ["/etc/postsrsd.secret"],
    "fail2ban.service": [],
    "clamav-daemon.service": [],
    "clamav-freshclam.service": [],
}


@pytest.mark.parametrize("unit", ["rspamd.service", "php*-fpm.service", "postfix.service", "nginx.service", "dovecot.service", "radicale.service", "postsrsd.service", "fail2ban.service", "clamav-daemon.service", "clamav-freshclam.service"])
def test_service_cannot_see_secrets(host, sovtest_vars, unit):
    # Inside the service's mount namespace each path is either gone (the
    # empty /var) or an empty node with mode 0, so even its root master sees
    # nothing there.
    if unit.startswith("php") and without_roundcube(sovtest_vars):
        pytest.skip("Roundcube is disabled in this scenario")
    if unit == "nginx.service" and without_nginx(sovtest_vars):
        pytest.skip("nginx is disabled in this scenario")
    if unit == "radicale.service" and without_radicale(sovtest_vars):
        pytest.skip("Radicale is disabled in this scenario")
    if unit.startswith("clamav") and clamav_mode(sovtest_vars) != "local":
        pytest.skip("ClamAV is not running locally in this scenario")
    pid = host.check_output("systemctl show -p MainPID --value %s", service_name(host, unit))
    checked = []
    for path in [p for p in SECRETS if p not in NEEDED.get(unit, [])] + OTHER_SERVICE[unit]:
        if not host.file(path).exists:
            continue
        inside = host.run(
            "nsenter -t %s -m -- sh -c '[ -e \"$1\" ] || exit 0; stat -c %%a \"$1\"; if [ -d \"$1\" ]; then ls -A \"$1\"; else cat \"$1\"; fi' _ %s",
            pid, path,
        )
        assert inside.rc == 0 and inside.stdout.splitlines() in ([], ["0"]), (path, inside.stdout[:200], inside.stderr)
        checked.append(path)
    # The ones that matter most must exist here, or the test proves nothing.
    must = {"/var/vmail"}
    if not without_radicale(sovtest_vars):
        must.add("/var/lib/radicale")
    if not without_restic(sovtest_vars):
        must.update(("/etc/restic", "/run/restic"))
    must -= set(NEEDED.get(unit, []))
    assert must <= set(checked), checked


@pytest.mark.parametrize("unit", ["clamav-daemon", "clamav-freshclam"])
def test_clamav_runs_unprivileged(host, sovtest_vars, unit):
    # As clamav from the start, with no capabilities; clamd without a network.
    if clamav_mode(sovtest_vars) != "local":
        pytest.skip("ClamAV is not running locally in this scenario")
    props = sandbox_props(host, unit, ["User", "CapabilityBoundingSet", "PrivateNetwork", "RestrictAddressFamilies", "MemoryDenyWriteExecute"])
    assert props["User"] == "clamav" and props["CapabilityBoundingSet"] == "", props
    pid = host.check_output("systemctl show -p MainPID --value %s", unit)
    assert host.check_output("ps -o user= -p %s", pid) == "clamav"
    if unit == "clamav-daemon":
        assert props.get("PrivateNetwork", "yes") == "yes" and props["RestrictAddressFamilies"] == "AF_UNIX", props


def test_freshclam_waits_for_name_resolution(host, sovtest_vars):
    # Otherwise its first update after boot fails before Unbound answers.
    if clamav_mode(sovtest_vars) != "local":
        pytest.skip("ClamAV is not running locally in this scenario")
    after = host.check_output("systemctl show -p After --value clamav-freshclam").split()
    assert "nss-lookup.target" in after


def test_postfix_capabilities(host):
    # Debian's set without CAP_CHOWN (no procmail, no /var/mail delivery).
    caps = host.check_output("systemctl show -p CapabilityBoundingSet --value postfix.service").split()
    assert sorted(caps) == sorted(
        ["cap_net_bind_service", "cap_sys_chroot", "cap_setgid", "cap_setuid", "cap_dac_override", "cap_dac_read_search"]
    ), caps


def test_mail_to_root_reaches_the_postmaster(host, sovtest_vars):
    # root -> postmaster@<first domain> -> alice in Molecule.
    subject = "sovtest-root-%d" % int(time.time())
    host.check_output("printf 'Subject: %s\\n\\nroot mail\\n' | /usr/sbin/sendmail root", subject)
    alice = "alice@" + sovtest_vars["sovtest_domain"]
    for _ in range(30):
        if host.run("doveadm search -u %s mailbox INBOX header subject %s", alice, subject).stdout.strip():
            break
        time.sleep(2)
    else:
        raise AssertionError(host.check_output("journalctl -u postfix --since -2min --no-pager -o cat | tail -15"))


def test_system_users_are_no_mail_recipients(host, sovtest_vars):
    # The host name is local (for root's mail), but only /etc/aliases names
    # are recipients there: no mail into /var/mail for www-data and the like.
    script = (
        "import smtplib, sys; s = smtplib.SMTP('127.0.0.1', 25); s.ehlo('localhost');"
        " s.mail('test@example.net'); print(s.rcpt(sys.argv[1])[0]); s.quit()"
    )
    hostname = host.check_output("postconf -h myhostname")
    assert host.check_output("python3 -c %s www-data@%s", script, hostname).startswith("5")
    assert host.check_output("python3 -c %s root@%s", script, hostname) == "250"


def test_dovecot_uses_the_mail_hostname(host):
    # LMTP's Received header would otherwise show the system hostname.
    assert host.check_output("doveconf -h hostname") == host.check_output("postconf -h myhostname")


def test_auth_workers_are_limited(host, peer, sovtest_vars):
    # 30 wrong passwords at once from dns (which fail2ban ignores): never more
    # than dovecot_auth_worker_limit (4) password checks, 64 MiB each.
    assert "process_limit = 4" in host.check_output("doveconf -n service/auth-worker")
    dns = peer("dns")
    mail_client(dns)
    ip, user = sovtest_vars["sovtest_ips"]["mail"], "alice@" + sovtest_vars["sovtest_domain"]
    host.check_output(
        "systemd-run --unit=sovtest-authcount sh -c 'for i in $(seq 120); do ps -C auth --no-headers | wc -l; sleep 0.25; done > /var/tmp/sovtest-authcount'"
    )
    dns.run("cd /tmp && for i in $(seq 30); do python3 mailclient.py imap-login %s 993 %s wrong-%s >/dev/null & done; wait", ip, user, "x")
    host.run("while systemctl is-active --quiet sovtest-authcount; do sleep 1; done")
    counts = [int(n) for n in host.file("/var/tmp/sovtest-authcount").content_string.split()]
    # "auth" is the auth master plus its workers.
    assert counts and max(counts) - 1 <= 4, counts


def test_nginx_capabilities(host, sovtest_vars):
    if without_nginx(sovtest_vars):
        pytest.skip("nginx is disabled in this scenario")
    caps = host.check_output("systemctl show -p CapabilityBoundingSet --value nginx.service").split()
    assert sorted(caps) == sorted(
        ["cap_net_bind_service", "cap_setuid", "cap_setgid", "cap_chown", "cap_dac_override", "cap_kill"]
    ), caps


def test_nginx_sees_the_webmail_after_a_fresh_install(host, sovtest_vars):
    # The sandbox mounts /var/lib/roundcube only if it existed when nginx
    # started; the Roundcube role restarts nginx after installing it.
    if without_roundcube(sovtest_vars):
        pytest.skip("Roundcube is disabled in this scenario")
    pid = host.check_output("systemctl show -p MainPID --value nginx.service")
    assert host.run("nsenter -t %s -m -- test -f /var/lib/roundcube/public_html/index.php", pid).rc == 0


def test_dovecot_capabilities(host):
    caps = host.check_output("systemctl show -p CapabilityBoundingSet --value dovecot.service").split()
    assert sorted(caps) == sorted(
        ["cap_net_bind_service", "cap_setuid", "cap_setgid", "cap_sys_chroot", "cap_chown", "cap_dac_override", "cap_kill"]
    ), caps


def test_dovecot_login_processes_stay_chrooted(host):
    # They handle everything sent before a login: dovenull, in an empty chroot.
    host.run("(sleep 8 | openssl s_client -quiet -connect 127.0.0.1:993 >/dev/null 2>&1 &)")
    for _ in range(10):
        pids = host.run("pgrep -x imap-login").stdout.split()
        if pids:
            break
        time.sleep(0.5)
    assert pids, "no imap-login process"
    for pid in pids:
        assert host.check_output("ps -o user= -p %s", pid) == "dovenull"
        assert host.check_output("readlink /proc/%s/root", pid).endswith("/run/dovecot/login")


def metrics_listen(config):
    block = config.split("service stats {", 1)[1].split("\n}", 1)[0]
    return [line.split("=", 1)[1].strip() for line in block.splitlines() if line.strip().startswith("listen =")]


def test_dovecot_metrics_on_all_addresses_with_monitoring(host):
    # Molecule has a monitoring host (dns); the firewall limits it to that one.
    assert host.check_output("doveconf -h service/stats/inet_listener/http/listen") == "* ::"


@pytest.mark.parametrize(
    "variables, expected",
    [({"monitoring_sources": []}, "127.0.0.1"), ({"dovecot_metrics_listen": "10.20.30.40"}, "10.20.30.40")],
)
def test_dovecot_metrics_listen_address(host, variables, expected):
    # Without monitoring nobody outside needs the port: loopback only.
    run_playbook(host, pathlib.Path(__file__).parent / "render_dovecot_conf.yml", variables)
    try:
        assert metrics_listen(host.check_output("cat /var/tmp/sovtest-dovecot.conf")) == [expected]
    finally:
        host.run("rm -f /var/tmp/sovtest-dovecot.conf")


def connects(host, user, port, address="127.0.0.1"):
    """Whether user can open a TCP connection to address:port (bash's /dev/tcp)."""
    return host.run("runuser -u %s -- timeout 5 bash -c 'exec 3<>/dev/tcp/%s/%s'", user, address, str(port)).rc == 0


@pytest.mark.parametrize(
    "port, allowed, refused",
    [
        # Radicale: only nginx. fail2ban trusts X-Forwarded-For from it.
        (5232, ["root", "www-data"], ["nobody", "roundcube", "vmail"]),
        # Rspamd's controller trusts local connections without a password.
        (11334, ["root", "vmail", "_rspamd"], ["nobody", "roundcube", "www-data", "radicale"]),
    ],
)
def test_only_their_users_reach_loopback_ports(host, sovtest_vars, port, allowed, refused):
    if port == 5232 and without_radicale(sovtest_vars):
        pytest.skip("Radicale is disabled in this scenario")
    if without_roundcube(sovtest_vars):
        refused = [user for user in refused if user != "roundcube"]
    if without_radicale(sovtest_vars):
        refused = [user for user in refused if user != "radicale"]
    assert {u: connects(host, u, port) for u in allowed} == {u: True for u in allowed}
    assert {u: connects(host, u, port) for u in refused} == {u: False for u in refused}


def test_auth_workers_run_without_root(host, sovtest_vars):
    # They check passwords and read the mail database; root is only for PAM.
    host.run("doveadm auth test alice@%s wrong-password", sovtest_vars["sovtest_domain"])
    pids = host.check_output("pgrep -f '^dovecot/auth -w'").split()
    assert pids, "no auth worker after a login"
    for pid in pids:
        status = host.check_output("cat /proc/%s/status", pid)
        assert re.search(r"^Uid:\s+(\d+)", status, re.M).group(1) == host.check_output("id -u dovecot")
        assert re.search(r"^CapEff:\s+(\S+)", status, re.M).group(1) == "0000000000000000"


def connects_unix(host, user, path):
    """Whether user can connect to the Unix socket at path."""
    probe = "import socket, sys; socket.socket(socket.AF_UNIX).connect(sys.argv[1])"
    return host.run("runuser -u %s -- timeout 5 python3 -c %s %s", user, probe, path).rc == 0


@pytest.mark.parametrize(
    "path, allowed, refused",
    [
        # Dovecot's default LMTP listener would deliver past Rspamd and ClamAV.
        ("/run/dovecot/lmtp", ["root"], ["nobody", "www-data", "vmail", "postfix"]),
        ("/run/dovecot/indexer", ["root", "vmail"], ["nobody", "www-data"]),
        # Postfix delivers through its own one, inside its chroot.
        ("/var/spool/postfix/private/dovecot-lmtp", ["root", "postfix"], ["nobody", "www-data", "vmail"]),
    ],
)
def test_only_their_users_reach_dovecot_sockets(host, path, allowed, refused):
    assert [u for u in allowed if not connects_unix(host, u, path)] == []
    assert [u for u in refused if connects_unix(host, u, path)] == []


@pytest.mark.parametrize("unit, local_port", [("radicale", 5232), ("fail2ban", 53)])
def test_service_cannot_connect_out(host, sovtest_vars, unit, local_port):
    # Only loopback: a process in the service's cgroup can't reach another
    # host. Radicale serves nginx; fail2ban asks Unbound for DNS.
    if unit == "radicale" and without_radicale(sovtest_vars):
        pytest.skip("Radicale is disabled in this scenario")
    if host.run("systemd-detect-virt --container --quiet").rc == 0:
        pytest.skip("cgroup IP filtering needs a VM")
    cgroup = "/sys/fs/cgroup/system.slice/%s.service/cgroup.procs" % unit
    dns = sovtest_vars["sovtest_ips"]["dns"]
    probe = "sh -c 'echo $$ > %s && exec timeout 5 bash -c \"exec 3<>/dev/tcp/%s/%s\"'"
    assert host.run(probe, cgroup, "127.0.0.1", str(local_port)).rc == 0
    assert host.run(probe, cgroup, dns, "53").rc != 0
    assert host.run("timeout 5 bash -c 'exec 3<>/dev/tcp/%s/53'", dns).rc == 0, "dns not reachable at all"


def test_postsrsd_sandbox(host):
    unit = sandbox_props(host, "postsrsd", ["CapabilityBoundingSet", "PrivateNetwork", "RestrictAddressFamilies"])
    assert sorted(unit["CapabilityBoundingSet"].split()) == ["cap_setgid", "cap_setuid", "cap_sys_chroot"], unit
    assert unit.get("PrivateNetwork", "yes") == "yes" and unit["RestrictAddressFamilies"] == "AF_UNIX", unit


def test_postsrsd_handles_addresses_unprivileged_in_its_chroot(host):
    # The main process (root) only accepts connections; the child that reads
    # the addresses runs as postsrsd in /var/lib/postsrsd. Hold a connection
    # open and look at it.
    script = """
import socket, subprocess, time
s = socket.socket(socket.AF_UNIX)
s.connect("/var/spool/postfix/postsrsd/srs")
q = b"forward sender@origin.example"
s.sendall(str(len(q)).encode() + b":" + q + b",")
assert s.recv(200).split(b":", 1)[1].startswith(b"OK SRS0="), "no SRS answer"
time.sleep(0.5)
main = subprocess.check_output(["systemctl", "show", "-p", "MainPID", "--value", "postsrsd"], text=True).strip()
children = subprocess.check_output(["pgrep", "-P", main], text=True).split()
for pid in children:
    uid = [l.split()[1] for l in open("/proc/%s/status" % pid) if l.startswith("Uid:")][0]
    print(pid, uid, subprocess.check_output(["readlink", "/proc/%s/root" % pid], text=True).strip())
"""
    out = host.check_output("python3 -c %s", script).splitlines()
    postsrsd_uid = host.check_output("id -u postsrsd")
    assert out and all(line.split()[1:] == [postsrsd_uid, "/var/lib/postsrsd"] for line in out), out


def test_fail2ban_keeps_only_the_firewall_capability(host):
    unit = sandbox_props(host, "fail2ban", ["CapabilityBoundingSet", "NoNewPrivileges", "ProtectSystem", "IPAddressDeny"])
    assert unit["CapabilityBoundingSet"] == "cap_net_admin" and unit.get("NoNewPrivileges", "yes") == "yes", unit
    assert unit["ProtectSystem"] == "strict" and unit["IPAddressDeny"], unit
