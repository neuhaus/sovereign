"""DNS blocklist monitoring (Postfix role): classification, state, mail, metrics."""

import json
import re
import shlex
import time

testinfra_hosts = ["mail"]

CHECK = "/usr/local/sbin/sovereign-blocklist-check"
STATE = "/tmp/sovtest-blocklist.json"
METRICS = "/tmp/sovtest-blocklist.prom"


def reset(host):
    host.run("rm -f %s %s %s.new %s.new", STATE, METRICS, STATE, METRICS)


def run_check(host, addresses, lists, sendmail=None, rc=0):
    env = {
        "SOVEREIGN_BLOCKLIST_ADDRESSES": addresses,
        "SOVEREIGN_BLOCKLIST_LISTS": lists,
        "SOVEREIGN_BLOCKLIST_STATE": STATE,
        "SOVEREIGN_BLOCKLIST_METRICS": METRICS,
    }
    if sendmail:
        env["SOVEREIGN_BLOCKLIST_SENDMAIL"] = sendmail
    command = " ".join("%s=%s" % (name, shlex.quote(value)) for name, value in env.items()) + " " + CHECK
    result = host.run(command)
    assert result.rc == rc, result.stdout + result.stderr
    return result


def mails(host, sovtest_vars):
    alice = "alice@" + sovtest_vars["sovtest_domain"]
    return host.run("doveadm search -u %s mailbox INBOX header subject Blocklist", alice).stdout.splitlines()


def wait_for_mails(host, sovtest_vars, expected, seconds=45):
    for _ in range(seconds):
        found = mails(host, sovtest_vars)
        if len(found) >= expected:
            break
        time.sleep(1)
    assert len(mails(host, sovtest_vars)) == expected


def lines_for(output, address):
    return [line for line in output.splitlines() if line.startswith(address + " test-rbl: ")]


def test_classification_notifications_and_state(host, sovtest_vars):
    reset(host)
    before = len(mails(host, sovtest_vars))
    try:
        # A first clear result is a baseline, not a reason to mail.
        clear = run_check(host, "192.0.2.67 2001:db8::67", "test-rbl=clear.sovereign.test")
        for address in ("192.0.2.67", "2001:db8::67"):
            assert lines_for(clear.stdout, address) == [address + " test-rbl: clear"]
        time.sleep(3)
        assert len(mails(host, sovtest_vars)) == before
        text = host.file(METRICS).content_string
        for address in ("192.0.2.67", "2001:db8::67"):
            assert 'sovereign_blocklist_state{address="%s",list="test-rbl",state="clear"} 1' % address in text
            assert 'sovereign_blocklist_state{address="%s",list="test-rbl",state="listed"} 0' % address in text
        assert re.search(r"^sovereign_blocklist_check_last_run_timestamp_seconds \d+$", text, re.M)
        state = json.loads(host.file(STATE).content_string)
        assert state["192.0.2.67|test-rbl"]["state"] == "clear"
        assert state["2001:db8::67|test-rbl"]["state"] == "clear"

        # IPv4 and IPv6 (reversed nibbles) become listed; one mail for both.
        listed = run_check(host, "192.0.2.66 2001:db8::66", "test-rbl=rbl.sovereign.test")
        assert lines_for(listed.stdout, "192.0.2.66") == ["192.0.2.66 test-rbl: listed (127.0.0.2)"]
        assert lines_for(listed.stdout, "2001:db8::66") == ["2001:db8::66 test-rbl: listed (127.0.0.4)"]
        wait_for_mails(host, sovtest_vars, before + 1)
        alice = "alice@" + sovtest_vars["sovtest_domain"]
        body = host.check_output("doveadm fetch -u %s body mailbox INBOX", alice)
        for phrase in ("Newly listed:", "192.0.2.66 is listed in test-rbl (rbl.sovereign.test): answer 127.0.0.2",
                       "2001:db8::66 is listed in test-rbl (rbl.sovereign.test): answer 127.0.0.4"):
            assert phrase in body
        state = json.loads(host.file(STATE).content_string)
        assert state["192.0.2.66|test-rbl"]["state"] == "listed"
        assert state["2001:db8::66|test-rbl"]["state"] == "listed"
        text = host.file(METRICS).content_string
        assert 'sovereign_blocklist_state{address="2001:db8::66",list="test-rbl",state="listed"} 1' in text

        # Same results again: no second mail.
        run_check(host, "192.0.2.66 2001:db8::66", "test-rbl=rbl.sovereign.test")
        time.sleep(4)
        assert len(mails(host, sovtest_vars)) == before + 1

        # Reserved error codes are errors, not listings and not recoveries.
        error = run_check(host, "192.0.2.66 2001:db8::66", "test-rbl=error.sovereign.test")
        for address in ("192.0.2.66", "2001:db8::66"):
            assert lines_for(error.stdout, address) == [
                address + " test-rbl: error (unexpected answer 127.255.255.254)"]
        text = host.file(METRICS).content_string
        for address in ("192.0.2.66", "2001:db8::66"):
            assert 'sovereign_blocklist_state{address="%s",list="test-rbl",state="error"} 1' % address in text
            assert 'sovereign_blocklist_state{address="%s",list="test-rbl",state="listed"} 0' % address in text
        state = json.loads(host.file(STATE).content_string)
        assert state["192.0.2.66|test-rbl"]["state"] == "listed"
        assert state["2001:db8::66|test-rbl"]["state"] == "listed"
        time.sleep(3)
        assert len(mails(host, sovtest_vars)) == before + 1

        # Listed again after the error: still listed, so no duplicate mail.
        run_check(host, "192.0.2.66 2001:db8::66", "test-rbl=rbl.sovereign.test")
        time.sleep(3)
        assert len(mails(host, sovtest_vars)) == before + 1

        # Confirmed clear after listed: one recovery mail.
        cleared = run_check(host, "192.0.2.66 2001:db8::66", "test-rbl=clear.sovereign.test")
        assert all(line.endswith(": clear") for line in cleared.stdout.splitlines())
        wait_for_mails(host, sovtest_vars, before + 2)
        body = host.check_output("doveadm fetch -u %s body mailbox INBOX", alice)
        for phrase in ("No longer listed:", "192.0.2.66 is clear in test-rbl (clear.sovereign.test)",
                       "2001:db8::66 is clear in test-rbl (clear.sovereign.test)"):
            assert phrase in body
        state = json.loads(host.file(STATE).content_string)
        assert state["192.0.2.66|test-rbl"]["state"] == "clear"
        assert state["2001:db8::66|test-rbl"]["state"] == "clear"
        run_check(host, "192.0.2.66 2001:db8::66", "test-rbl=clear.sovereign.test")
        time.sleep(3)
        assert len(mails(host, sovtest_vars)) == before + 2

        # An address outside 127.0.0.0/8 is not a valid listing answer.
        odd = run_check(host, "192.0.2.69", "test-rbl=badanswer.sovereign.test")
        assert lines_for(odd.stdout, "192.0.2.69") == [
            "192.0.2.69 test-rbl: error (unexpected answer 198.51.100.1)"]
        assert 'sovereign_blocklist_state{address="192.0.2.69",list="test-rbl",state="error"} 1' in host.file(METRICS).content_string
        assert json.loads(host.file(STATE).content_string) == {}
        time.sleep(2)
        assert len(mails(host, sovtest_vars)) == before + 2
    finally:
        reset(host)


def test_failed_notification_is_retried_not_skipped(host, sovtest_vars):
    reset(host)
    before = len(mails(host, sovtest_vars))
    try:
        # Initial listing, but sendmail fails: no confirmed state is recorded.
        failed = run_check(host, "192.0.2.66", "test-rbl=rbl.sovereign.test", sendmail="/bin/false", rc=1)
        assert lines_for(failed.stdout, "192.0.2.66") == ["192.0.2.66 test-rbl: listed (127.0.0.2)"]
        assert "keeping the previous confirmed state" in failed.stderr
        assert json.loads(host.file(STATE).content_string) == {}
        assert 'sovereign_blocklist_state{address="192.0.2.66",list="test-rbl",state="listed"} 1' in host.file(METRICS).content_string
        time.sleep(3)
        assert len(mails(host, sovtest_vars)) == before

        # The next normal run sends it and records the listing.
        run_check(host, "192.0.2.66", "test-rbl=rbl.sovereign.test")
        wait_for_mails(host, sovtest_vars, before + 1)
        assert json.loads(host.file(STATE).content_string)["192.0.2.66|test-rbl"]["state"] == "listed"

        # Recovery mail fails: confirmed state stays listed and is retried.
        failed = run_check(host, "192.0.2.66", "test-rbl=clear.sovereign.test", sendmail="/bin/false", rc=1)
        assert lines_for(failed.stdout, "192.0.2.66") == ["192.0.2.66 test-rbl: clear"]
        assert json.loads(host.file(STATE).content_string)["192.0.2.66|test-rbl"]["state"] == "listed"
        assert 'sovereign_blocklist_state{address="192.0.2.66",list="test-rbl",state="clear"} 1' in host.file(METRICS).content_string
        time.sleep(3)
        assert len(mails(host, sovtest_vars)) == before + 1

        run_check(host, "192.0.2.66", "test-rbl=clear.sovereign.test")
        wait_for_mails(host, sovtest_vars, before + 2)
        assert json.loads(host.file(STATE).content_string)["192.0.2.66|test-rbl"]["state"] == "clear"
    finally:
        reset(host)


def test_daily_timer_and_exported_metrics(host):
    assert host.file(CHECK).is_file and host.file(CHECK).mode == 0o755
    assert host.service("sovereign-blocklist-check.timer").is_enabled
    host.check_output("systemctl start sovereign-blocklist-check.service")
    text = host.check_output("curl --silent --fail http://127.0.0.1:9100/metrics")
    for address in ("192.0.2.66", "2001:db8::66"):
        assert 'sovereign_blocklist_state{address="%s",list="test-rbl",state="listed"} 1' % address in text
    # The exporter formats samples as floats, so a large Unix timestamp may
    # arrive in exponent form (for example 1.798280633e+09).
    stamp = re.search(r"^sovereign_blocklist_check_last_run_timestamp_seconds (\S+)$", text, re.M)
    assert stamp and float(stamp.group(1)) > 0, text[-1000:]
