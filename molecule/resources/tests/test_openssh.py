"""SSH with keys only (openssh role). Clients run on dns, which fail2ban ignores."""

import pathlib

import pytest

from conftest import probe, run_playbook

testinfra_hosts = ["mail"]

TESTS = pathlib.Path(__file__).parent
OPTIONS = "-o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"


@pytest.fixture(scope="module")
def mail_ip(sovtest_vars):
    return sovtest_vars["sovtest_ips"]["mail"]


@pytest.fixture(scope="module")
def dns(peer):
    return peer("dns")


def test_effective_configuration(host):
    # OpenSSH 10.6 prints the original spelling, older versions lower case.
    settings = host.check_output("sshd -T").lower().splitlines()
    assert "passwordauthentication no" in settings
    assert "kbdinteractiveauthentication no" in settings
    [macs] = [line.split()[1].split(",") for line in settings if line.startswith("macs ")]
    # Only ETM, no SHA-1, no 64-bit tags; whatever else OpenSSH adds later.
    assert macs and all(mac.endswith("-etm@openssh.com") for mac in macs), macs
    assert not [mac for mac in macs if "sha1" in mac or "umac-64" in mac], macs
    assert "hmac-sha2-256-etm@openssh.com" in macs, macs
    assert "requiredrsasize 3072" in settings
    [kex] = [line.split()[1].split(",") for line in settings if line.startswith("kexalgorithms ")]
    assert not [k for k in kex if "nistp256" in k or k.startswith("curve25519")], kex
    assert "ecdh-sha2-nistp384" in kex and "mlkem768x25519-sha256" in kex, kex


def test_openssh_version(host):
    # Debian 13 ships 10.0; the role installs 10.6 from trixie-backports.
    version = host.package("openssh-server").version
    assert host.run("dpkg --compare-versions %s ge 1:10.6p2", version).rc == 0, version


@pytest.mark.parametrize("key, bits", [("ecdsa", 384), ("rsa", 4096)])
def test_host_key_size(host, key, bits):
    assert host.check_output("ssh-keygen -l -f /etc/ssh/ssh_host_%s_key.pub", key).startswith("%d " % bits)


def test_server_offers_no_256_bit_host_keys(dns, mail_ip):
    lines = dns.check_output("ssh-keyscan -T 10 %s 2>/dev/null", mail_ip).splitlines()
    offered = [line.split()[1] for line in lines if line and not line.startswith("#")]
    assert "ecdsa-sha2-nistp384" in offered and "ssh-ed25519" not in offered, offered
    assert not [key for key in offered if "nistp256" in key], offered


def test_256_bit_key_exchange_refused(dns, mail_ip):
    result = dns.run("ssh %s -o KexAlgorithms=curve25519-sha256,ecdh-sha2-nistp256 -i /root/.ssh/sovtest_ed25519 root@%s true" % (OPTIONS, mail_ip))
    assert result.rc != 0 and "no matching key exchange method found" in result.stderr, result.stderr


@pytest.mark.parametrize("mac", ["hmac-sha1", "umac-64-etm@openssh.com", "umac-64@openssh.com", "hmac-sha2-256"])
def test_weak_mac_refused(dns, mail_ip, mac):
    # AES-CTR needs a separate MAC; a client that offers only this one gets none.
    result = dns.run("ssh %s -c aes128-ctr -m %s -i /root/.ssh/sovtest_ed25519 root@%s true" % (OPTIONS, mac, mail_ip))
    assert result.rc != 0 and "no matching MAC found" in result.stderr, result.stderr


@pytest.mark.parametrize("bits, accepted", [(2048, False), (3072, True)])
def test_rsa_key_minimum(host, dns, mail_ip, bits, accepted):
    key = "/root/.ssh/sovtest_rsa%d" % bits
    dns.run("test -f %s || ssh-keygen -q -t rsa -b %d -N '' -f %s" % (key, bits, key))
    host.run("userdel -r sshrsa")
    host.check_output("useradd -m -s /bin/sh sshrsa")
    try:
        host.check_output(
            "install -d -o sshrsa -m 0700 ~sshrsa/.ssh && echo %s > ~sshrsa/.ssh/authorized_keys", dns.check_output("cat %s.pub", key)
        )
        result = dns.run("ssh %s -o IdentitiesOnly=yes -i %s sshrsa@%s echo logged-in" % (OPTIONS, key, mail_ip))
        assert (result.rc == 0 and "logged-in" in result.stdout) == accepted, result.stderr
    finally:
        host.run("userdel -r sshrsa")


@pytest.mark.parametrize("bits", [256, 384])
def test_ecdsa_user_keys_accepted(host, dns, mail_ip, bits):
    # The server avoids 256-bit curves for itself, but still accepts users' keys
    # on them (test_key_login_still_works uses an Ed25519 key).
    key = "/root/.ssh/sovtest_ecdsa%d" % bits
    dns.run("test -f %s || ssh-keygen -q -t ecdsa -b %d -N '' -f %s" % (key, bits, key))
    # pkill: the previous parameter's session may still be closing.
    host.run("pkill -KILL -u sshecdsa; sleep 1; userdel -r sshecdsa")
    host.check_output("useradd -m -s /bin/sh sshecdsa")
    try:
        host.check_output(
            "install -d -o sshecdsa -m 0700 ~sshecdsa/.ssh && echo %s > ~sshecdsa/.ssh/authorized_keys", dns.check_output("cat %s.pub", key)
        )
        result = dns.run("ssh %s -o IdentitiesOnly=yes -i %s sshecdsa@%s echo logged-in" % (OPTIONS, key, mail_ip))
        assert result.rc == 0 and "logged-in" in result.stdout, result.stderr
    finally:
        host.run("userdel -r sshecdsa")


def test_server_offers_only_public_keys(dns, mail_ip):
    # The server's answer names what it accepts: no "password" in there.
    result = dns.run("ssh %s -o PubkeyAuthentication=no root@%s true" % (OPTIONS, mail_ip))
    assert result.rc != 0
    assert "Permission denied (publickey)" in result.stderr, result.stderr


def test_key_login_still_works(dns, mail_ip):
    result = dns.run("ssh %s -i /root/.ssh/sovtest_ed25519 root@%s echo logged-in" % (OPTIONS, mail_ip))
    assert result.rc == 0 and "logged-in" in result.stdout, result.stderr


def test_no_key_stops_the_run_before_anything_changes(host):
    # daemon has no authorized_keys: this must fail rather than lock someone out.
    variables = {"sovtest_role": "openssh", "openssh_login_user": "daemon"}
    output = run_playbook(host, TESTS / "assert_role.yml", variables, expect_failure=True)
    assert "locked out" in output, output


def test_refuses_with_only_short_rsa_keys(host):
    host.run("userdel -r sshtest")
    host.check_output("useradd -m sshtest")
    try:
        host.check_output("install -d -o sshtest -m 0700 ~sshtest/.ssh && ssh-keygen -q -t rsa -b 2048 -N '' -f /tmp/sshtest-rsa")
        host.check_output("cp /tmp/sshtest-rsa.pub ~sshtest/.ssh/authorized_keys")
        variables = {"sovtest_role": "openssh", "openssh_login_user": "sshtest"}
        output = run_playbook(host, TESTS / "assert_role.yml", variables, expect_failure=True)
        assert "shorter than" in output, output
    finally:
        host.run("userdel -r sshtest; rm -f /tmp/sshtest-rsa /tmp/sshtest-rsa.pub")


def test_refuses_without_a_valid_key(host):
    # A non-empty authorized_keys with no usable key (here only a comment).
    host.run("userdel -r sshtest")
    host.check_output("useradd -m sshtest")
    host.check_output(
        "install -d -o sshtest -m 0700 ~sshtest/.ssh && echo '# key goes here' > ~sshtest/.ssh/authorized_keys"
    )
    try:
        variables = {"sovtest_role": "openssh", "openssh_login_user": "sshtest"}
        output = run_playbook(host, TESTS / "assert_role.yml", variables, expect_failure=True)
        assert "valid keys" in output, output
    finally:
        host.run("userdel -r sshtest")


def test_firewall_and_fail2ban_follow_the_ssh_port(host, dns, mail_ip):
    # The tests reach mail through incus, not SSH, so sshd's port can move.
    dropin = "/etc/ssh/sshd_config.d/50-sovtest-port.conf"
    playbook = TESTS / "ssh_port_run.yml"
    host.check_output("printf 'Port 22\\nPort 2222\\n' > %s && systemctl restart ssh", dropin)
    try:
        run_playbook(host, playbook, {})
        assert probe(dns, mail_ip, 2222) == "open"
        assert "2222" in host.check_output("fail2ban-client get sshd action nftables port")
    finally:
        host.run("rm -f %s && systemctl restart ssh", dropin)
        run_playbook(host, playbook, {})
    assert probe(dns, mail_ip, 2222) == "timeout"
    assert probe(dns, mail_ip, 22) == "open"
