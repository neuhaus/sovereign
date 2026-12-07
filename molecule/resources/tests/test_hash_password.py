"""tools/hash-password, run on dns (any computer); mail checks its hashes."""

import base64
import pathlib

import pytest

testinfra_hosts = ["dns"]

SCRIPT = pathlib.Path(__file__).parents[3] / "tools" / "hash-password"
INVENTORY = """\
---
vault_mail_mailboxes:
  - address: a@example.org
    password: "correct horse battery"   # initial
    app_passwords:
      - name: phone
        id: PhOnE001
        password: PhOnE001-0123456789abcdef
  - address: b@example.org
    password: CHANGE_ME
vault_roundcube_basic_auth_users:
  - name: family
    password: 'a long webmail password 123'
  - name: other
    password: "{{ vault_other }}"
"""


@pytest.fixture(scope="module")
def tool(host):
    code = base64.b64encode(SCRIPT.read_bytes()).decode()
    host.check_output("echo %s | base64 -d > /tmp/hash-password", code)

    def run(arguments, stdin=""):
        return host.run("printf '%%s\\n' %s | python3 /tmp/hash-password %s" % (stdin, arguments) if stdin else "python3 /tmp/hash-password " + arguments)

    return run


@pytest.fixture(scope="module")
def mail(peer):
    return peer("mail")


def dovecot_accepts(mail, hashed, password):
    return mail.run("doveadm pw -t %s -p %s", hashed, password).rc == 0


def openssl_agrees(host, hashed, password):
    salt = hashed.split("$")[2]
    return host.check_output("openssl passwd -6 -salt %s %s", salt, password) == hashed


def test_mailbox_hash_works_in_dovecot(tool, mail):
    result = tool("mailbox", "'correct horse battery ä'")
    assert result.rc == 0, result.stderr
    assert result.stdout.startswith("{ARGON2ID}$argon2id$v=19$m=65536,t=3,p=1$")
    assert dovecot_accepts(mail, result.stdout.strip(), "correct horse battery ä")
    assert not dovecot_accepts(mail, result.stdout.strip(), "correct horse battery")


def test_short_mailbox_password_refused(tool):
    result = tool("mailbox", "short")
    assert result.rc != 0 and "12 characters" in result.stderr


def test_webmail_hash_matches_openssl(host, tool):
    result = tool("webmail", "'a long webmail password ü'")
    assert result.rc == 0, result.stderr
    assert openssl_agrees(host, result.stdout.strip(), "a long webmail password ü")


def test_sha512_crypt_specification_vector(host, tool):
    # From the specification (https://www.akkadia.org/drepper/SHA-crypt.txt).
    code = (
        "from importlib.machinery import SourceFileLoader; "
        "print(SourceFileLoader('hp', '/tmp/hash-password').load_module().sha512_crypt('Hello world!', 'saltstring'))"
    )
    assert host.check_output("python3 -c %s", code) == (
        "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"
    )


def test_app_password_works_in_dovecot(tool, mail):
    result = tool("app PhOnE001")
    assert result.rc == 0, result.stderr
    password = result.stderr.split("password for the device: ")[1].strip()
    assert password.startswith("PhOnE001-") and len(password) == 41
    hashed = result.stdout.split('password: "')[1].rstrip('"\n')
    assert dovecot_accepts(mail, hashed, password)


def test_file_hashes_plaintext_in_place(host, tool, mail):
    host.check_output("umask 077; printf '%%s' %s > /tmp/sovtest-inventory.yml", INVENTORY)
    try:
        result = tool("file /tmp/sovtest-inventory.yml")
        assert result.rc == 0, result.stderr
        assert "3 password(s)" in result.stdout
        lines = host.file("/tmp/sovtest-inventory.yml").content_string.splitlines()
        assert host.file("/tmp/sovtest-inventory.yml").mode == 0o600

        def value(number):
            return lines[number - 1].split('password: "')[1].split('"')[0]

        assert lines[3].endswith("   # initial")
        assert dovecot_accepts(mail, value(4), "correct horse battery")
        assert dovecot_accepts(mail, value(8), "PhOnE001-0123456789abcdef")
        assert openssl_agrees(host, value(13), "a long webmail password 123")
        assert "password: CHANGE_ME" in lines[9]
        assert 'password: "{{ vault_other }}"' in lines[14]
        # Hashed already: a second run changes nothing.
        before = host.file("/tmp/sovtest-inventory.yml").content_string
        assert "0 password(s)" in tool("file /tmp/sovtest-inventory.yml").stdout
        assert host.file("/tmp/sovtest-inventory.yml").content_string == before
    finally:
        host.run("rm -f /tmp/sovtest-inventory.yml")


def test_file_unchanged_when_a_password_is_refused(host, tool):
    host.check_output("printf '%%s' %s > /tmp/sovtest-inventory.yml", INVENTORY.replace("correct horse battery", "short"))
    try:
        result = tool("file /tmp/sovtest-inventory.yml")
        assert result.rc != 0 and "line 4: shorter than 12" in result.stderr, result.stderr
        assert "short" not in result.stderr.replace("shorter", "")
        assert "correct" not in host.file("/tmp/sovtest-inventory.yml").content_string
        assert '"short"' in host.file("/tmp/sovtest-inventory.yml").content_string
    finally:
        host.run("rm -f /tmp/sovtest-inventory.yml")


def test_file_refuses_a_vault(host, tool):
    host.check_output("printf '$ANSIBLE_VAULT;1.1;AES256\\n3031\\n' > /tmp/sovtest-vault.yml")
    try:
        result = tool("file /tmp/sovtest-vault.yml")
        assert result.rc != 0 and "encrypted" in result.stderr
    finally:
        host.run("rm -f /tmp/sovtest-vault.yml")
