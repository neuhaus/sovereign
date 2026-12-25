"""Mail database (maildb role) on the mail instance."""

import pathlib

from conftest import run_playbook, without_roundcube

testinfra_hosts = ["mail"]

TESTS = pathlib.Path(__file__).parent

DB = "/var/lib/sovereign/maildb/mail.sqlite"


def query(host, sql):
    return host.check_output("sqlite3 -batch -noheader %s %s", DB, sql).splitlines()


def test_database_permissions(host):
    db = host.file(DB)
    assert db.user == "maildb-passwd"
    assert db.group == "maildb"
    assert db.mode == 0o640
    # SQLite creates its journal next to the database, so the writer owns this
    # directory. Nobody but root may write where root's scripts are.
    directory = host.file("/var/lib/sovereign/maildb")
    assert (directory.user, directory.group, directory.mode) == ("maildb-passwd", "maildb", 0o750)
    scripts = host.file("/var/lib/sovereign")
    assert (scripts.user, scripts.group, scripts.mode) == ("root", "maildb", 0o750)
    # The synchronisation script contains password hashes.
    script = host.file("/var/lib/sovereign/sync.sql")
    assert (script.user, script.group, script.mode) == ("root", "root", 0o600)


def test_database_mirrors_inventory(host, sovtest_vars):
    domain = sovtest_vars["sovtest_domain"]
    second = sovtest_vars["sovtest_second_domain"]
    # The IDN domain is in Unicode in the inventory and stored as A-label.
    idn = sovtest_vars["sovtest_idn_domain_ascii"]
    assert query(host, "SELECT name FROM domains ORDER BY 1") == sorted([domain, second, idn])
    assert query(host, "SELECT localpart || '@' || domain FROM mailboxes ORDER BY 1") == sorted(
        [
            "alice@" + second,
            "alice@" + domain,
            "bob@" + domain,
            "carol@" + domain,
            "user@" + idn,
        ]
    )
    assert query(host, "SELECT id || ':' || name FROM app_passwords ORDER BY 1") == ["AlicPhn1:phone", "CarolPh1:phone"]
    assert query(host, "SELECT source || '>' || destination FROM aliases ORDER BY 1") == sorted(
        [
            "abuse@%s>alice@%s" % (second, second),
            "abuse@%s>alice@%s" % (domain, domain),
            "fwd2@%s>someone2@%s" % (second, sovtest_vars["sovtest_external_domain"]),
            "fwd@%s>someone@%s" % (domain, sovtest_vars["sovtest_external_domain"]),
            "info@%s>alice@%s" % (second, domain),
            "postmaster@%s>alice@%s" % (second, second),
            "postmaster@%s>alice@%s" % (domain, domain),
            "team@%s>alice@%s" % (domain, domain),
            "team@%s>bob@%s" % (domain, domain),
            "abuse@%s>user@%s" % (idn, idn),
            "info@%s>alice@%s" % (idn, domain),
            "postmaster@%s>user@%s" % (idn, idn),
        ]
    )


# A table the inventory doesn't change, such as domain_names after the schema
# upgrade that added it, is filled too: the comparison that decides whether to
# synchronise covers every table.
def test_run_refills_domain_names(host, sovtest_vars):
    expected = query(host, "SELECT name || '|' || domain FROM domain_names ORDER BY 1")
    assert sovtest_vars["sovtest_domain"] + "|" + sovtest_vars["sovtest_domain"] in expected
    try:
        host.check_output("sqlite3 %s %s", DB, "DELETE FROM domain_names")
        run_playbook(host, TESTS / "maildb_run.yml", {})
        assert query(host, "SELECT name || '|' || domain FROM domain_names ORDER BY 1") == expected
    finally:
        host.run("sqlite3 %s %s", DB, ".read /var/lib/sovereign/sync.sql")


def test_schema_version(host):
    assert query(host, "PRAGMA user_version") == ["3"]


def test_only_the_password_service_writes_the_database(host, sovtest_vars):
    assert host.run("runuser -u www-data -- test -r %s", DB).rc != 0
    assert host.run("runuser -u www-data -- test -w %s", DB).rc != 0
    if not without_roundcube(sovtest_vars):
        # Roundcube changes passwords through the service, without database access.
        assert host.run("runuser -u roundcube -- test -r %s", DB).rc != 0
        assert "maildb" not in host.check_output("id -nG roundcube").split()
    assert host.run("runuser -u maildb-passwd -- test -w %s", DB).rc == 0
    assert host.run("runuser -u maildb-passwd -- test -w /var/lib/sovereign").rc != 0
    assert host.run("runuser -u dovecot -- test -w %s", DB).rc != 0
    assert host.run("runuser -u dovecot -- test -r %s", DB).rc == 0
