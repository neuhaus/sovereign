"""A mail domain with an internationalised name (IDN): grüße.example.com.

The inventory writes it in Unicode; the server works with the IDNA2008 A-label
xn--gre-6ka8l.example.com and accepts the U-label too, which senders may use
with SMTPUTF8 (RFC 6531). IDNA2003 would map ß to ss, a different domain
(xn--grsse-lva.example.com), which must not reach this server's mailboxes.
"""

import base64
import json
import time
import uuid

import pytest

from conftest import mail_client, skip_without_radicale, skip_without_roundcube

testinfra_hosts = ["mail"]

PASSWORD = "sovtest-alice2-pass"
DB = "/var/lib/sovereign/maildb/mail.sqlite"


@pytest.fixture(scope="module")
def ctx(sovtest_vars):
    unicode_name = sovtest_vars["sovtest_idn_domain"]
    ascii_name = sovtest_vars["sovtest_idn_domain_ascii"]
    return {
        "ip": sovtest_vars["sovtest_ips"]["mail"],
        "unicode": unicode_name,
        "ascii": ascii_name,
        "user_unicode": "user@" + unicode_name,
        "user_ascii": "user@" + ascii_name,
        "alice": "alice@" + sovtest_vars["sovtest_domain"],
        "external": sovtest_vars["sovtest_external_domain"],
        "dav": "dav." + sovtest_vars["sovtest_domain"],
        "web": "mail." + sovtest_vars["sovtest_domain"],
    }


@pytest.fixture(scope="module")
def client(peer):
    return mail_client(peer("dns"))


def unique(prefix):
    return prefix + uuid.uuid4().hex[:10]


def count(client, ctx, user, password, subject, timeout=30):
    end = time.time() + timeout
    while True:
        found = client("imap-count", ctx["ip"], user, password, subject)["count"]
        if found or time.time() > end:
            return found
        time.sleep(1)


def test_converted_to_idna2008(sovtest_vars):
    # Checks the test data itself: the A-label is IDNA2008's, not IDNA2003's.
    assert sovtest_vars["sovtest_idn_domain_ascii"] == "xn--gre-6ka8l.example.com"


def test_database_has_every_spelling(host, ctx):
    assert host.check_output("sqlite3 %s %s", DB, "SELECT name FROM domains WHERE name LIKE 'xn--%'") == ctx["ascii"]
    names = host.check_output("sqlite3 %s %s", DB, "SELECT name FROM domain_names WHERE domain = '%s' ORDER BY name" % ctx["ascii"])
    # The U-label, its case-folded form (as Postfix looks it up) and the A-label.
    assert names.splitlines() == sorted([ctx["unicode"], ctx["unicode"].replace("ß", "ss"), ctx["ascii"]])
    mailbox = host.check_output("sqlite3 %s %s", DB, "SELECT localpart || '@' || domain FROM mailboxes WHERE localpart = 'user'")
    assert mailbox == ctx["user_ascii"]


# Delivery with the A-label (any sender) and the U-label (SMTPUTF8 only).
@pytest.mark.parametrize("spelling, smtputf8", [("ascii", False), ("unicode", True)])
def test_delivered_in_both_spellings(client, ctx, spelling, smtputf8):
    domain = ctx[spelling]
    subject = unique("idn" + spelling)
    if smtputf8:
        result = client("smtputf8", ctx["ip"], "jörg@origin.example", "user@" + domain, subject)
    else:
        result = client("smtp", ctx["ip"], "someone@origin.example", "user@" + domain, subject)
    assert result["ok"], result
    assert count(client, ctx, ctx["user_ascii"], PASSWORD, subject) == 1


def test_alias_in_unicode_reaches_its_destination(client, ctx):
    subject = unique("idnalias")
    result = client("smtputf8", ctx["ip"], "jörg@origin.example", "info@" + ctx["unicode"], subject)
    assert result["ok"], result
    assert count(client, ctx, ctx["alice"], "sovtest-alice-pass", subject) == 1


def test_idna2003_form_refused(client, ctx):
    # IDNA2003's spelling of the name (ß as ss) is another domain.
    result = client("smtputf8", ctx["ip"], "jörg@origin.example", "user@xn--grsse-lva.example.com", unique("idnno"))
    assert not result["ok"] and "554" in result["error"], result


@pytest.mark.parametrize("login", ["user_ascii", "user_unicode"])
def test_imap_login_in_both_spellings(client, ctx, login):
    assert client("imap-login", ctx["ip"], "993", ctx[login], PASSWORD)["ok"]


def test_one_mailbox_for_both_spellings(client, ctx):
    subject = unique("idnsame")
    assert client("smtp", ctx["ip"], "someone@origin.example", ctx["user_ascii"], subject)["ok"]
    assert count(client, ctx, ctx["user_unicode"], PASSWORD, subject) == 1


# Radicale takes the user name Dovecot settled on: logging in with the
# U-label reaches the collections of the A-label user.
def test_dav_login_in_unicode_is_the_same_user(client, ctx, sovtest_vars):
    skip_without_radicale(sovtest_vars)
    path = "/" + ctx["user_ascii"] + "/"
    for login in ("user_ascii", "user_unicode"):
        result = client("dav", ctx["ip"], ctx["dav"], "PROPFIND", path, ctx[login], PASSWORD)
        assert result["status"] == 207, (login, result)


def test_webmail_login_in_unicode(client, ctx, sovtest_vars):
    skip_without_roundcube(sovtest_vars)
    assert client("web-login", ctx["ip"], ctx["web"], ctx["user_unicode"], PASSWORD)["ok"]


@pytest.mark.parametrize("prefix", ["mta-sts", "autoconfig", "autodiscover"])
def test_certificate_covers_the_a_label(host, ctx, prefix):
    name = prefix + "." + ctx["ascii"]
    code = host.check_output("curl -s -o /dev/null -w '%%{http_code}' --resolve %s:443:127.0.0.1 https://%s/", name, name)
    assert code == "404"


# RFC 8616: d= in the spelling of From:, as U-label for a From: in Unicode.
@pytest.mark.parametrize("spelling", ["ascii", "unicode"])
def test_outbound_mail_is_dkim_signed(host, client, ctx, peer, spelling):
    dns = peer("dns")
    log = "/tmp/sink-idn.jsonl"
    dns.run("pkill -f 'mailclient.py sink' || true; rm -f %s", log)
    dns.check_output("nohup python3 /tmp/mailclient.py sink 25 %s >/dev/null 2>&1 &", log)
    time.sleep(1)
    try:
        to = "someone@" + ctx["external"]
        if spelling == "ascii":
            sent = client("submit", ctx["ip"], ctx["user_ascii"], PASSWORD, ctx["user_ascii"], to, unique("idndkim"))
        else:
            sent = client("smtputf8", ctx["ip"], ctx["user_unicode"], to, unique("idndkim"), "587", ctx["user_ascii"], PASSWORD)
        assert sent["ok"], sent
        end = time.time() + 60
        while not dns.file(log).exists and time.time() < end:
            time.sleep(1)
        message = json.loads(dns.file(log).content_string.splitlines()[-1])
    finally:
        dns.run("pkill -f 'mailclient.py sink' || true")
    raw = base64.b64decode(message["data"]).decode(errors="replace")
    assert "d=" + ctx[spelling] + ";" in raw.replace("\r\n\t", " ").replace(" ", ""), raw[:800]
    txt = host.check_output("cat /var/lib/rspamd/dkim/%s.sovereign.txt", ctx["ascii"])
    record = "".join(part for part in txt.split('"')[1::2])
    # Signed with the A-label's key. (dkimpy looks a U-label d= up as is,
    # without RFC 8616's conversion; the record is handed to it directly.)
    verified = client("dkim-verify", message["data"], record)
    assert verified["ok"], verified
