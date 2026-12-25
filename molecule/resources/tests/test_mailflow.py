"""Mail transport (postfix and dovecot roles), Phase 2.3.

Clients run on the dns instance, i.e. from another address: Dovecot treats
connections from its own address as secure and would allow plaintext logins.
"""

import base64
import json
import pathlib
import time
import uuid

import pytest

from conftest import clamav_mode, mail_client, skip_without_radicale, skip_without_roundcube

testinfra_hosts = ["mail"]

ALICE = "sovtest-alice-pass"
ALICE_APP = "AlicPhn1-sovtest-app-phone"
BOB = "sovtest-bob-pass"


@pytest.fixture(scope="module")
def ctx(sovtest_vars, ansible_var):
    d = sovtest_vars["sovtest_domain"]
    return {
        "mail_ip": sovtest_vars["sovtest_ips"]["mail"],
        "alice": "alice@" + d,
        "bob": "bob@" + d,
        "domain": d,
        "external": sovtest_vars["sovtest_external_domain"],
        "cert": "/etc/letsencrypt/live/%s/cert.pem" % ansible_var("certbot_domains")[0],
    }


@pytest.fixture(scope="module")
def client(peer):
    """Run mailclient.py commands on the dns instance; returns parsed JSON."""
    dns = peer("dns")
    code = base64.b64encode((pathlib.Path(__file__).parent / "mailclient.py").read_bytes()).decode()
    dns.check_output("echo %s | base64 -d > /tmp/mailclient.py", code)

    def run(*args):
        return json.loads(dns.check_output("python3 /tmp/mailclient.py " + " ".join(["%s"] * len(args)), *args))

    run.host = dns
    return run


def unique(prefix):
    return prefix + uuid.uuid4().hex[:10]


def wait_for(fn, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        result = fn()
        if result:
            return result
        time.sleep(1)
    return fn()


def delivered(client, ctx, user, password, subject):
    return wait_for(lambda: client("imap-count", ctx["mail_ip"], user, password, subject)["count"] == 1)


@pytest.fixture
def sink(client):
    """SMTP sink on the dns instance, the MX of the external test domain."""
    dns = client.host
    dns.run("pkill -f 'mailclient.py sink' || true; rm -f /tmp/sink.jsonl")
    dns.check_output("nohup python3 /tmp/mailclient.py sink 25 /tmp/sink.jsonl >/dev/null 2>&1 &")
    time.sleep(1)

    def last_message(timeout=60):
        assert wait_for(lambda: dns.file("/tmp/sink.jsonl").exists, timeout=timeout), "nothing arrived"
        return json.loads(dns.file("/tmp/sink.jsonl").content_string.splitlines()[-1])

    yield last_message
    dns.run("pkill -f 'mailclient.py sink' || true")


# Services and configuration


@pytest.mark.parametrize("service", ["postfix", "dovecot", "postsrsd"])
def test_services_running(host, service):
    assert host.service(service).is_running
    assert host.service(service).is_enabled


def test_configuration_checks_pass(host):
    host.check_output("postfix check")
    host.check_output("doveconf -n")


def test_postsrsd_from_backports_on_trixie(host, sovtest_vars):
    version = host.check_output("dpkg-query -W -f '${Version}' postsrsd")
    assert version.startswith("2."), version
    if host.file("/etc/debian_version").content_string.startswith("13"):
        assert "bpo13" in version


@pytest.mark.parametrize("port", [993, 4190])
def test_dovecot_uses_the_acme_certificate(host, ctx, port):
    # Verified against the system store, which trusts the Pebble root on mail.
    starttls = "-starttls sieve" if port == 4190 else ""
    served = host.check_output(
        "openssl s_client -connect 127.0.0.1:%s %s -servername mail.%s -verify_return_error </dev/null 2>/dev/null"
        " | openssl x509 -noout -fingerprint -sha256" % (port, starttls, ctx["domain"])
    )
    assert served == host.check_output("openssl x509 -in %s -noout -fingerprint -sha256", ctx["cert"])


@pytest.mark.parametrize("port", [25, 587])
def test_postfix_uses_the_acme_certificate(host, ctx, port):
    served = host.check_output(
        "openssl s_client -connect 127.0.0.1:%s -starttls smtp -servername mail.%s -verify_return_error </dev/null 2>/dev/null"
        " | openssl x509 -noout -fingerprint -sha256" % (port, ctx["domain"])
    )
    assert served == host.check_output("openssl x509 -in %s -noout -fingerprint -sha256", ctx["cert"])


TLS_PORTS = {443: "", 993: "", 4190: "-starttls sieve", 25: "-starttls smtp", 587: "-starttls smtp", 465: ""}


def negotiated(host, ctx, port, args):
    return host.check_output(
        "openssl s_client -connect 127.0.0.1:%s %s %s -servername mail.%s </dev/null 2>/dev/null"
        " | grep -E 'Negotiated TLS1.3 group|Peer Temp Key' || true" % (port, TLS_PORTS[port], args, ctx["domain"])
    )


# Post-quantum hybrid key exchange (TLS 1.3, OpenSSL 3.5) on every TLS port.
@pytest.mark.parametrize("group", ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"])
@pytest.mark.parametrize("port", sorted(TLS_PORTS))
def test_tls_offers_post_quantum_hybrids(host, ctx, port, group):
    assert "Negotiated TLS1.3 group: %s" % group in negotiated(host, ctx, port, "-groups " + group)


# 384-bit groups win even when the client prefers (and sends its key share
# for) a 256-bit one.
@pytest.mark.parametrize(
    "offered, expected",
    [("X25519MLKEM768:SecP384r1MLKEM1024", "SecP384r1MLKEM1024"), ("prime256v1:secp384r1", "secp384r1")],
)
@pytest.mark.parametrize("port", sorted(TLS_PORTS))
def test_tls_prefers_384_bit_groups(host, ctx, port, offered, expected):
    assert expected in negotiated(host, ctx, port, "-groups " + offered)


# Plain P-256 only between mail servers (25), for servers with nothing better;
# plain X25519 (outside the hybrid) is not offered anywhere.
@pytest.mark.parametrize("port", sorted(TLS_PORTS))
def test_tls_p256_only_on_port_25(host, ctx, port):
    result = negotiated(host, ctx, port, "-groups X25519:prime256v1")
    assert ("prime256v1" in result) == (port == 25), result


# TLS 1.3 suites: AES-GCM only (no ChaCha20, which BSI doesn't list; Postfix
# would offer it without sovereign-openssl.cnf), the server's order wins, and
# AES-128 stays for clients with nothing else, except on nginx (443) and
# Dovecot (993, 4190).
@pytest.mark.parametrize(
    "offered, expected",
    [
        ("TLS_CHACHA20_POLY1305_SHA256", None),
        ("TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384", "TLS_AES_256_GCM_SHA384"),
        ("TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256"),
    ],
)
@pytest.mark.parametrize("port", sorted(TLS_PORTS))
def test_tls13_cipher_suites(host, ctx, port, offered, expected):
    result = host.check_output(
        "openssl s_client -connect 127.0.0.1:%s %s -ciphersuites %s -servername mail.%s </dev/null 2>/dev/null"
        " | grep -E '^New, TLSv1.3' || true" % (port, TLS_PORTS[port], offered, ctx["domain"])
    )
    if port in (443, 993, 4190) and expected == "TLS_AES_128_GCM_SHA256":
        expected = None
    if expected:
        assert result == "New, TLSv1.3, Cipher is " + expected, result
    else:
        assert result == "", result


# TLS 1.2 only between mail servers (25); the client ports have TLS 1.3 only.
@pytest.mark.parametrize("port", sorted(TLS_PORTS))
def test_tls12_only_on_port_25(host, ctx, port):
    result = negotiated(host, ctx, port, "-tls1_2")
    if port == 25:
        assert "secp384r1" in result
    else:
        assert result == "", result


# TLS 1.2 on port 25: the Brainpool curves (BSI TR-03116-4), before P-384
# even when the client lists P-384 first. The client always lists P-384 as
# well: in TLS 1.2 its curve list also covers the server's ECDSA certificate.
@pytest.mark.parametrize(
    "offered, expected",
    [
        ("secp384r1:brainpoolP256r1", "brainpoolP256r1"),
        ("secp384r1:brainpoolP384r1", "brainpoolP384r1"),
        ("secp384r1:brainpoolP512r1", "brainpoolP512r1"),
        ("secp384r1:brainpoolP256r1:brainpoolP384r1:brainpoolP512r1", "brainpoolP512r1"),
        ("prime256v1:secp384r1", "secp384r1"),
    ],
)
def test_tls12_brainpool_on_port_25(host, ctx, offered, expected):
    result = negotiated(host, ctx, 25, "-tls1_2 -groups " + offered)
    assert expected in result, result


# TLS 1.3 offers no Brainpool curve: TR-03116-4 asks only for the 256-bit
# one, and the client ports have nothing below 384 bits.
@pytest.mark.parametrize("port", sorted(TLS_PORTS))
def test_tls13_no_brainpool(host, ctx, port):
    result = negotiated(host, ctx, port, "-tls1_3 -groups brainpoolP256r1tls13:brainpoolP384r1tls13:brainpoolP512r1tls13")
    assert "brainpool" not in result, result


# Submission (587)


def test_submission_requires_starttls(client, ctx):
    result = client("submission-plain", ctx["mail_ip"])
    assert result["starttls"]
    assert not result["auth_before_tls"]
    assert result["mail_code"] == 530


@pytest.mark.parametrize("password", [ALICE, ALICE_APP], ids=["main-password", "app-password"])
def test_submission_delivers(client, ctx, password):
    subject = unique("subm")
    assert client("submit", ctx["mail_ip"], ctx["alice"], password, ctx["alice"], ctx["bob"], subject)["ok"]
    assert delivered(client, ctx, ctx["bob"], BOB, subject)


def test_submission_rejects_wrong_password(client, ctx):
    result = client("submit", ctx["mail_ip"], ctx["alice"], "wrong-password", ctx["alice"], ctx["bob"], unique("x"))
    assert not result["ok"] and result["stage"] == "auth"


def test_submission_rejects_foreign_sender(client, ctx):
    result = client("submit", ctx["mail_ip"], ctx["alice"], ALICE, ctx["bob"], ctx["alice"], unique("spoof"))
    assert not result["ok"] and "553" in result["error"], result


def test_submission_allows_alias_of_the_login(client, ctx):
    result = client("submit", ctx["mail_ip"], ctx["alice"], ALICE, "team@" + ctx["domain"], ctx["bob"], unique("team"))
    assert result["ok"], result


# Incoming SMTP (25)


def test_inbound_plus_address_delivered_to_user(client, ctx):
    subject = unique("plus")
    result = client("smtp", ctx["mail_ip"], "someone@origin.example", "alice+tag@" + ctx["domain"], subject)
    assert result["ok"] and result["starttls"] and not result["auth"], result
    assert delivered(client, ctx, ctx["alice"], ALICE, subject)


def test_no_open_relay(client, ctx):
    result = client("smtp", ctx["mail_ip"], "someone@origin.example", "victim@elsewhere.example", unique("relay"))
    assert not result["ok"] and "Relay access denied" in result["error"], result


def test_forwarded_mail_has_srs_sender(client, ctx, sink):
    result = client("smtp", ctx["mail_ip"], "sender@origin.example", "fwd@" + ctx["domain"], unique("fwd"))
    assert result["ok"], result
    envelope = sink()
    assert envelope["rcpt"] == ["someone@" + ctx["external"]]
    sender = envelope["from"]
    assert sender.startswith("SRS0=") and "origin.example" in sender, sender
    assert sender.endswith("@" + ctx["domain"]), sender


# Internationalised mail (EAI): a sender with a UTF-8 address and raw UTF-8
# headers (SMTPUTF8, RFC 6531/6532) reaches an ASCII mailbox, is readable
# over IMAP (UTF8=ACCEPT, RFC 6855), and keeps SMTPUTF8 when forwarded or
# sent on. Mailboxes with UTF-8 addresses are not supported (PLAN.md).
EAI_SENDER = "jörg@origin.example"


def test_inbound_smtputf8_delivered(client, ctx):
    subject = unique("eai")
    result = client("smtputf8", ctx["mail_ip"], EAI_SENDER, ctx["alice"], subject)
    assert result["ok"] and result["smtputf8"], result
    assert delivered(client, ctx, ctx["alice"], ALICE, subject)
    read = client("imap-utf8", ctx["mail_ip"], ctx["alice"], ALICE, subject)
    assert read["capability"], read
    assert "Subject: Grüße " + subject in read["utf8"], read
    assert "<%s>" % EAI_SENDER in read["utf8"], read


def test_forwarded_smtputf8_mail_keeps_smtputf8(client, ctx, sink):
    result = client("smtputf8", ctx["mail_ip"], EAI_SENDER, "fwd@" + ctx["domain"], unique("eaifwd"))
    assert result["ok"], result
    envelope = sink()
    assert "SMTPUTF8" in envelope["mail_params"], envelope
    sender = envelope["from"]
    assert sender.startswith("SRS0=") and "jörg" in sender and sender.endswith("@" + ctx["domain"]), sender


def test_outbound_smtputf8_mail_is_dkim_signed(host, client, ctx, sink):
    subject = unique("eaiout")
    sent = client("smtputf8", ctx["mail_ip"], ctx["alice"], "jörg@" + ctx["external"], subject, "587", ctx["alice"], ALICE)
    assert sent["ok"], sent
    message = sink()
    assert "SMTPUTF8" in message["mail_params"] and message["rcpt"] == ["jörg@" + ctx["external"]], message
    assert "Grüße " + subject in base64.b64decode(message["data"]).decode()
    txt = host.check_output("cat /var/lib/rspamd/dkim/%s.sovereign.txt" % ctx["domain"])
    record = "".join(part for part in txt.split('"')[1::2])
    assert client("dkim-verify", message["data"], record)["ok"]


# RFC 5322 (3.6.3): Bcc: must not reach the recipients. Mail clients remove
# it, and Postfix's cleanup removes Bcc: and Resent-Bcc: in any case.
def test_bcc_header_removed_on_submission(client, ctx, sink):
    subject = unique("bcc")
    # As bob: alice's messages already come close to the test rate limit.
    sent = client("submit", ctx["mail_ip"], ctx["bob"], BOB, ctx["bob"], "someone@" + ctx["external"], subject, "bcc")
    assert sent["ok"], sent
    raw = base64.b64decode(sink()["data"]).decode(errors="replace")
    head = raw.split("\r\n\r\n", 1)[0].lower()
    assert subject in raw and "\r\nbcc:" not in head and "\r\nresent-bcc:" not in head and "hidden" not in head, head


# rspamd_symbol_scores replaces Rspamd's weights (Molecule sets 0.5 for
# FROM_NEEDS_ENCODING, Rspamd's own is 1.0).
def test_rspamd_symbol_scores(host):
    message = "From: Jörg <joerg@origin.example>\r\nSubject: Hello\r\n\r\nHello\r\n"
    result = host.check_output("printf '%%s' %s | rspamc -h 127.0.0.1:11334 symbols", message)
    assert "Symbol: FROM_NEEDS_ENCODING (0.50)" in result, result


# IMAP (143, 993) and ManageSieve (4190)


@pytest.mark.parametrize("port", ["993", "143"])
@pytest.mark.parametrize("password", [ALICE, ALICE_APP], ids=["main-password", "app-password"])
def test_imap_login(client, ctx, port, password):
    assert client("imap-login", ctx["mail_ip"], port, ctx["alice"], password)["ok"]


def test_imap_rejects_wrong_password(client, ctx):
    assert not client("imap-login", ctx["mail_ip"], "993", ctx["alice"], "wrong-password")["ok"]


def test_imap_143_refuses_login_before_starttls(client, ctx):
    result = client("imap-plain", ctx["mail_ip"], ctx["alice"], ALICE)
    assert "LOGINDISABLED" in result["capabilities"]
    assert not result["login_without_tls"]


# Submissions (465, implicit TLS)


@pytest.mark.parametrize("password", [ALICE, ALICE_APP], ids=["main-password", "app-password"])
def test_submissions_delivers(client, ctx, password):
    subject = unique("subms")
    assert client("submit", ctx["mail_ip"], ctx["alice"], password, ctx["alice"], ctx["bob"], subject, "plain", "465")["ok"]
    assert delivered(client, ctx, ctx["bob"], BOB, subject)


def test_submissions_rejects_wrong_password(client, ctx):
    result = client("submit", ctx["mail_ip"], ctx["alice"], "wrong-password", ctx["alice"], ctx["bob"], unique("x"), "plain", "465")
    assert not result["ok"] and result["stage"] == "auth"


def test_submissions_rejects_foreign_sender(client, ctx):
    result = client("submit", ctx["mail_ip"], ctx["alice"], ALICE, ctx["bob"], ctx["alice"], unique("spoof"), "plain", "465")
    assert not result["ok"] and "553" in result["error"], result


@pytest.mark.parametrize("port", ["587", "465"])
def test_submission_limits_logins_per_minute(host, peer, ctx, port):
    # Correct passwords, so it is Postfix's limit that stops them, not fail2ban.
    limit = int(host.check_output("postconf -Ph submission/inet/smtpd_client_auth_rate_limit"))
    pebble = peer("pebble")
    mail_client(pebble)
    # Logins only: sending would count against Rspamd's per-user rate limit.
    # Looped on pebble itself: one remote command per login took over a
    # minute on slow CI runners, longer than Postfix counts.
    out = pebble.check_output(
        "for i in $(seq %s); do python3 /tmp/mailclient.py smtp-auth %s %s %s %s; done",
        str(limit + 1), ctx["mail_ip"], ctx["alice"], ALICE, port,
    )
    results = [json.loads(line) for line in out.splitlines()]
    refused = [r for r in results if not r["ok"]]
    assert refused and all("4.7" in r["error"] or "450" in r["error"] for r in refused), refused[:3]
    assert all(r["ok"] for r in results[: limit // 2]), results[: limit // 2]


def test_submissions_requires_login(client, ctx):
    result = client("submit", ctx["mail_ip"], "", "", ctx["alice"], ctx["bob"], unique("nologin"), "plain", "465")
    assert not result["ok"] and result["stage"] == "send", result


def test_submissions_uses_the_acme_certificate(host, ctx):
    served = host.check_output(
        "openssl s_client -connect 127.0.0.1:465 -servername mail.%s -verify_return_error </dev/null 2>/dev/null"
        " | openssl x509 -noout -fingerprint -sha256" % ctx["domain"]
    )
    assert served == host.check_output("openssl x509 -in %s -noout -fingerprint -sha256", ctx["cert"])


def test_managesieve_offers_starttls_on_loopback(host):
    # Loopback only (Roundcube); the firewall and listener tests check that
    # nothing answers on 4190 from outside.
    assert mail_client(host)("sieve", "127.0.0.1")["starttls"]


def test_managesieve_listens_only_on_loopback(host):
    sockets = [line.split()[3] for line in host.check_output("ss --listening --numeric --tcp").splitlines()[1:] if line.split()[3].endswith(":4190")]
    assert sockets == ["127.0.0.1:4190"], sockets


# TLS versions on all mail ports


@pytest.mark.parametrize(
    "port,mode", [(25, "smtp"), (465, "implicit"), (587, "smtp"), (143, "imap"), (993, "implicit")]
)
@pytest.mark.parametrize("version", ["TLSv1", "TLSv1_1", "TLSv1_2", "TLSv1_3"])
def test_tls_versions(client, ctx, port, mode, version):
    # TLS 1.2 only between servers (25); mail clients need TLS 1.3.
    accepted = version == "TLSv1_3" or (version == "TLSv1_2" and port == 25)
    result = client("tls", ctx["mail_ip"], str(port), version, mode)
    assert result["ok"] == accepted, result


# Storage


def test_mail_at_rest_is_encrypted(host, client, ctx):
    subject = unique("crypt")
    client("smtp", ctx["mail_ip"], "someone@origin.example", ctx["alice"], subject)
    assert delivered(client, ctx, ctx["alice"], ALICE, subject)
    maildir = "/var/vmail/%s/alice/Maildir" % ctx["domain"]
    # Only the message files: Dovecot's index cache and the FTS index keep
    # header fields and terms in plaintext by design (disk encryption covers them).
    assert host.run("grep -rl %s %s/cur %s/new", subject, maildir, maildir).stdout == ""
    newest = host.check_output("ls -t %s/cur/* %s/new/* 2>/dev/null | head -1", maildir, maildir)
    assert host.check_output("head -c 7 %s", newest) == "CRYPTED"


def test_full_text_search_finds_new_mail(host, client, ctx):
    word = unique("ftsword")
    client("smtp", ctx["mail_ip"], "someone@origin.example", ctx["alice"], word)
    assert delivered(client, ctx, ctx["alice"], ALICE, word)
    found = host.check_output("doveadm search -u %s mailbox INBOX body %s", ctx["alice"], word)
    assert found.strip(), "doveadm search returned nothing"


def test_deleted_mail_can_be_restored(host, ctx):
    # Lazy expunge: mail deleted for good waits in the hidden EXPUNGED
    # mailbox, outside the quota, with its deletion as the saved date.
    user, subject = ctx["alice"], unique("lazy")

    def doveadm(command, *args):
        return host.check_output("doveadm " + command + " -u %s " + " ".join(["%s"] * len(args)), user, *args)

    def messages():
        line = next(l for l in doveadm("quota get").splitlines() if "MESSAGE" in l)
        return int(line.split()[-3])

    before = messages()
    doveadm("mailbox create", "lazytest")
    host.check_output("printf 'Subject: %%s\\n\\nx\\n' %s | doveadm save -u %s -m lazytest", subject, user)
    assert messages() == before + 1
    time.sleep(2)
    started = int(host.check_output("date +%s"))
    doveadm("expunge", "mailbox", "lazytest", "subject", subject)
    doveadm("mailbox delete", "lazytest")

    saved = doveadm("fetch", "date.saved", "mailbox", "EXPUNGED", "subject", subject)
    assert saved, "the deleted mail is not in EXPUNGED"
    assert int(host.check_output("date -d %s +%%s", saved.split(": ", 1)[1])) >= started, "retention starts at deletion"
    assert "EXPUNGED" not in doveadm("mailbox list").split()
    assert messages() == before, "EXPUNGED counts against the quota"

    doveadm("move", "INBOX", "mailbox", "EXPUNGED", "subject", subject)
    assert doveadm("search", "mailbox", "INBOX", "subject", subject)
    # Clean up for good: from INBOX it goes to EXPUNGED again, and from there out.
    doveadm("expunge", "mailbox", "INBOX", "subject", subject)
    doveadm("expunge", "mailbox", "EXPUNGED", "subject", subject)
    assert not doveadm("search", "mailbox", "EXPUNGED", "subject", subject)


def test_vmail_permissions(host):
    assert host.file("/var/vmail").user == "vmail"
    assert host.file("/var/vmail").mode == 0o700
    key = host.file("/etc/dovecot/mail-crypt/ecprivkey.pem")
    assert (key.user, key.group, key.mode) == ("root", "vmail", 0o640)


def test_mail_crypt_key_is_p384(host):
    text = host.check_output("openssl pkey -in /etc/dovecot/mail-crypt/ecprivkey.pem -noout -text")
    assert "ASN1 OID: secp384r1" in text


# Monitoring and intrusion prevention


def test_dovecot_metrics(host):
    metrics = host.check_output("curl -fsS http://127.0.0.1:9900/metrics")
    assert "dovecot_auth_success_total" in metrics


@pytest.mark.parametrize("jail", ["postfix", "dovecot"])
def test_fail2ban_mail_jails(host, jail):
    assert "Journal matches:" in host.check_output("fail2ban-client status %s", jail)


# Spam filter (rspamd role), Phase 2.4


@pytest.mark.parametrize("service", ["rspamd", "redis-server"])
def test_rspamd_services_running(host, service):
    assert host.service(service).is_running
    assert host.service(service).is_enabled


def test_rspamd_configtest(host):
    host.check_output("rspamadm configtest")


def test_rspamd_controller_password_is_not_debians_default(host):
    dump = host.check_output("rspamadm configdump worker")
    assert 'password = "q1"' not in dump
    assert 'password = "$2$' in dump


def test_rspamd_controller_local_only(host):
    listening = host.check_output("ss --listening --numeric --tcp")
    for port in (":11334", ":11332"):
        sockets = [line.split()[3] for line in listening.splitlines()[1:] if line.split()[3].endswith(port)]
        assert sockets, port
        assert all(s.startswith(("127.", "[::1]")) for s in sockets), sockets


def test_redis_only_on_its_socket(host):
    # No TCP at all: Redis has no password, so on loopback every local process
    # could read and change the statistics.
    redis = [line for line in host.check_output("ss --listening --numeric --tcp --processes").splitlines() if "redis" in line]
    assert not redis, redis
    path = "/run/redis/redis-server.sock"
    sock = host.file(path)
    assert sock.is_socket and (sock.user, sock.group, sock.mode) == ("redis", "redis", 0o770)
    assert host.check_output("runuser -u _rspamd -- redis-cli -s %s ping", path) == "PONG"
    assert host.check_output("runuser -u _rspamd -- redis-cli -s %s config get maxmemory", path).split()[-1] == str(256 * 1024 * 1024)
    # Anyone else is refused.
    assert host.run("runuser -u nobody -- redis-cli -s %s ping", path).rc != 0


def test_dkim_key_permissions(host, ctx):
    key = host.file("/var/lib/rspamd/dkim/%s.sovereign.key" % ctx["domain"])
    assert (key.user, key.group, key.mode) == ("root", "_rspamd", 0o640)
    assert "v=DKIM1" in host.file("/var/lib/rspamd/dkim/%s.sovereign.txt" % ctx["domain"]).content_string


def test_dkim_key_size(host, ctx):
    key = "/var/lib/rspamd/dkim/%s.sovereign.key" % ctx["domain"]
    assert "(3072 bit" in host.check_output("openssl pkey -in %s -noout -text | head -1", key)


def test_inbound_mail_is_scanned(client, ctx):
    subject = unique("scan")
    client("smtp", ctx["mail_ip"], "someone@origin.example", ctx["alice"], subject)
    assert delivered(client, ctx, ctx["alice"], ALICE, subject)
    names = {name for name, _ in client("imap-headers", ctx["mail_ip"], ctx["alice"], ALICE, subject)["headers"]}
    assert {"Authentication-Results", "X-Spamd-Result"} <= names, names


@pytest.mark.parametrize("kind", ["exe", "zip-exe"])
def test_dangerous_attachments_rejected(client, ctx, kind):
    result = client("smtp", ctx["mail_ip"], "someone@origin.example", ctx["alice"], unique("att"), kind)
    assert not result["ok"] and "554" in result["error"], result


# Virus scanner (clamav role)

CLAMD_CONF = "/etc/clamav/sovereign/clamd.conf"


@pytest.mark.parametrize("service", ["clamav-daemon", "clamav-freshclam"])
def test_clamav_services_running(host, sovtest_vars, service):
    if clamav_mode(sovtest_vars) != "local":
        pytest.skip("ClamAV is not running locally in this scenario")
    assert host.service(service).is_running
    assert host.service(service).is_enabled


def test_clamd_socket_only_for_rspamd(host, sovtest_vars):
    if clamav_mode(sovtest_vars) != "local":
        pytest.skip("ClamAV is not running locally in this scenario")
    sock = host.file("/run/clamav/clamd.ctl")
    assert sock.is_socket and (sock.user, sock.group, sock.mode) == ("clamav", "_rspamd", 0o660)
    ping = "timeout 30 clamdscan --config-file=%s --ping 1" % CLAMD_CONF
    assert host.run("runuser -u _rspamd -- %s" % ping).rc == 0
    for user in ("nobody", "vmail", "www-data"):
        assert host.run("runuser -u %s -- %s" % (user, ping)).rc != 0, user


def test_clamd_signatures_from_the_mirror(host, sovtest_vars):
    # clamd reports the daily database it has loaded: "ClamAV 1.4.6/27839/<date>".
    if clamav_mode(sovtest_vars) != "local":
        pytest.skip("ClamAV is not running locally in this scenario")
    version = host.check_output("clamdscan --config-file=%s --version", CLAMD_CONF)
    assert version.count("/") == 2 and int(version.split("/")[1]) > 0, version
    assert "PrivateMirror http://" in host.file("/etc/clamav/sovereign/freshclam.conf").content_string


def test_virus_rejected(client, ctx, sovtest_vars):
    if clamav_mode(sovtest_vars) == "disabled":
        pytest.skip("ClamAV is disabled in this scenario")
    result = client("smtp", ctx["mail_ip"], "someone@origin.example", ctx["alice"], unique("virus"), "eicar")
    assert not result["ok"] and "554" in result["error"] and "eicar" in result["error"].lower(), result


def test_virus_not_scanned_when_disabled(client, ctx, sovtest_vars):
    if clamav_mode(sovtest_vars) != "disabled":
        pytest.skip("ClamAV is enabled in this scenario")
    subject = unique("virusoff")
    result = client("smtp", ctx["mail_ip"], "someone@origin.example", ctx["alice"], subject, "eicar")
    assert result["ok"], result
    assert delivered(client, ctx, ctx["alice"], ALICE, subject)


def test_clean_attachment_delivered(client, ctx):
    subject = unique("clean")
    result = client("smtp", ctx["mail_ip"], "someone@origin.example", ctx["alice"], subject, "data")
    assert result["ok"], result
    assert delivered(client, ctx, ctx["alice"], ALICE, subject)


def test_failed_scan_defers(host, peer, client, ctx, sovtest_vars):
    # A frozen clamd accepts the connection but never answers: after
    # rspamd_clamav_timeout the scan fails, and the message is deferred
    # instead of delivered unscanned.
    mode = clamav_mode(sovtest_vars)
    if mode == "disabled":
        pytest.skip("ClamAV is disabled in this scenario")
    target = peer("dns") if mode == "remote" else host
    unit = "sovtest-clamav-remote" if mode == "remote" else "clamav-daemon"
    target.check_output("systemctl kill --signal=SIGSTOP %s", unit)
    try:
        result = client("smtp", ctx["mail_ip"], "someone@origin.example", ctx["alice"], unique("avfail"), "data")
    finally:
        target.check_output("systemctl kill --signal=SIGCONT %s", unit)
    assert not result["ok"] and "451" in result["error"], result


def test_rspamd_antivirus_target(host, sovtest_vars):
    mode = clamav_mode(sovtest_vars)
    antivirus = host.file("/etc/rspamd/local.d/antivirus.conf")
    force_actions = host.file("/etc/rspamd/local.d/force_actions.conf")
    if mode == "disabled":
        assert not antivirus.exists
        assert not force_actions.exists
        return
    assert antivirus.exists and force_actions.exists
    expected = "/run/clamav/clamd.ctl" if mode == "local" else "%s:3310" % sovtest_vars["sovtest_ips"]["dns"]
    assert 'servers = "%s";' % expected in antivirus.content_string


def test_no_local_clamav_when_not_local(host, sovtest_vars):
    if clamav_mode(sovtest_vars) == "local":
        pytest.skip("ClamAV is running locally in this scenario")
    packages = host.check_output("dpkg-query -W -f '${db:Status-Abbrev} ${Package}\\n'").splitlines()
    installed = [line.split()[1] for line in packages if line.startswith("ii ") and ("clam" in line.split()[1] or "freshclam" in line.split()[1])]
    assert installed == []
    for path in (
        "/etc/clamav",
        "/var/lib/clamav",
        "/run/clamav",
        "/usr/local/sbin/sovereign-clamav-metrics",
        "/var/lib/prometheus/node-exporter/sovereign_clamav.prom",
        "/etc/systemd/system/sovereign-clamav-metrics.timer",
        "/etc/systemd/system/sovereign-clamav-metrics.service",
    ):
        assert not host.file(path).exists, path
    assert host.run("systemctl list-unit-files --no-legend 'clamav*'").stdout.strip() == ""


def test_outbound_mail_is_dkim_signed(host, client, ctx, sink):
    subject = unique("dkim")
    sent = client("submit", ctx["mail_ip"], ctx["alice"], ALICE, ctx["alice"], "someone@" + ctx["external"], subject)
    assert sent["ok"], sent
    message = sink()
    raw = base64.b64decode(message["data"]).decode(errors="replace")
    assert "\nDKIM-Signature:" in "\n" + raw
    assert "\nARC-Seal:" in "\n" + raw
    # No internal scan details on outgoing mail.
    assert "\nX-Spamd-Result:" not in "\n" + raw
    txt = host.check_output("cat /var/lib/rspamd/dkim/%s.sovereign.txt" % ctx["domain"])
    record = "".join(part for part in txt.split('"')[1::2])
    assert client("dkim-verify", message["data"], record)["ok"]


def test_outbound_rate_limit_defers(client, ctx):
    # Molecule sets a burst of 10 messages per user; bob sends nothing else.
    results = [
        client("submit", ctx["mail_ip"], ctx["bob"], BOB, ctx["bob"], ctx["alice"], unique("rl"))
        for _ in range(13)
    ]
    deferred = [r for r in results if not r["ok"]]
    assert deferred, results
    assert all("451" in r["error"] and "Ratelimit" in r["error"] for r in deferred), deferred


def test_moving_to_junk_trains_spam(host, client, ctx):
    subject = unique("junk")
    client("smtp", ctx["mail_ip"], "promo@origin.example", ctx["alice"], subject, "long")
    assert delivered(client, ctx, ctx["alice"], ALICE, subject)
    assert client("imap-move", ctx["mail_ip"], ctx["alice"], ALICE, subject, "Junk")["result"] == "OK"
    # Rspamd logs every learned message with its Message-ID.
    assert wait_for(
        lambda: host.run(
            "journalctl -u rspamd --no-pager -o cat | grep -q 'learned message as spam: %s@sovtest.example'", subject
        ).rc == 0
    )


@pytest.mark.parametrize(
    "unit, package, ours",
    [
        ("redis-server", "redis-server", "/etc/redis/sovereign.conf"),
        ("radicale", "radicale", "/etc/radicale/sovereign.conf"),
        ("postfix-mta-sts-resolver", "postfix-mta-sts-resolver", "/etc/mta-sts-daemon.sovereign.yml"),
        # Debian's clamd.conf and freshclam.conf are no conffiles but merged
        # by ucf; they must stay unused.
        ("clamav-daemon", "clamav-daemon", "/etc/clamav/sovereign/clamd.conf"),
        ("clamav-freshclam", "clamav-freshclam", "/etc/clamav/sovereign/freshclam.conf"),
    ],
)
def test_service_uses_its_own_file_and_debians_stays_untouched(host, sovtest_vars, unit, package, ours):
    # Debian's conffiles stay as shipped: an edited one makes dpkg ask on an
    # update that changes it. The service runs with Sovereign's file.
    if unit == "radicale":
        skip_without_radicale(sovtest_vars)
    if unit.startswith("clamav") and clamav_mode(sovtest_vars) != "local":
        pytest.skip("ClamAV is not running locally in this scenario")
    if unit == "redis-server":
        # Redis rewrites its process title; it reports its file itself.
        started_with = host.check_output("redis-cli -s /run/redis/redis-server.sock info server | grep ^config_file:")
    else:
        started_with = host.check_output("tr '\\0' ' ' < /proc/%s/cmdline", host.check_output("systemctl show -p MainPID --value %s", unit))
    assert ours in started_with
    assert host.run("dpkg --verify %s", package).stdout == ""


def test_roundcube_plugin_conffiles_untouched(host, sovtest_vars):
    # The plugin settings are in Roundcube's main configuration.
    skip_without_roundcube(sovtest_vars)
    assert host.run("dpkg --verify roundcube-plugins").stdout == ""
    assert "'sovereign'" in host.check_output("grep password_driver /etc/roundcube/config.inc.php")


def test_node_exporter_takes_its_arguments_from_our_file(host):
    pid = host.check_output("systemctl show -p MainPID --value prometheus-node-exporter")
    assert "--collector.textfile.directory=" in host.check_output("tr '\\0' ' ' < /proc/%s/cmdline", pid)
    assert host.run("dpkg --verify prometheus-node-exporter").stdout == ""
