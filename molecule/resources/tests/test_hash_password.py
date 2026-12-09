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


def test_copy_keeps_hashes_that_still_match(host, tool, mail):
    # A new hash would reset the password on the server, also one its user
    # changed in the webmail: only changed passwords get one.
    host.check_output("printf '%%s' %s > /tmp/sovtest-plain.yml", INVENTORY)
    try:
        result = tool("file /tmp/sovtest-plain.yml /tmp/sovtest-copy.yml")
        assert result.rc == 0 and "3 new, 0 unchanged" in result.stdout, result.stdout + result.stderr
        assert "correct horse battery" in host.file("/tmp/sovtest-plain.yml").content_string
        assert host.file("/tmp/sovtest-copy.yml").mode == 0o600
        first = host.file("/tmp/sovtest-copy.yml").content_string
        assert "edit that file" in first.splitlines()[1]
        assert "correct horse" not in first
        result = tool("file /tmp/sovtest-plain.yml /tmp/sovtest-copy.yml")
        assert "0 new, 3 unchanged" in result.stdout, result.stdout
        assert host.file("/tmp/sovtest-copy.yml").content_string == first
        host.check_output("sed -i 's/correct horse battery/a different mailbox pw/' /tmp/sovtest-plain.yml")
        result = tool("file /tmp/sovtest-plain.yml /tmp/sovtest-copy.yml")
        assert "line 4: Argon2id, new hash (replaces the password on the server)" in result.stdout, result.stdout
        assert "1 new, 2 unchanged" in result.stdout, result.stdout
        lines = host.file("/tmp/sovtest-copy.yml").content_string.splitlines()
        assert dovecot_accepts(mail, lines[4].split('password: "')[1].split('"')[0], "a different mailbox pw")
        assert lines[5:] == first.splitlines()[5:]
    finally:
        host.run("rm -f /tmp/sovtest-plain.yml /tmp/sovtest-copy.yml")


def test_copy_keeps_hashes_after_reindenting(host, tool):
    # An editor or YAML tool that re-indents the file must not reset every
    # password on the server.
    host.check_output("printf '%%s' %s > /tmp/sovtest-plain.yml", INVENTORY)
    try:
        assert tool("file /tmp/sovtest-plain.yml /tmp/sovtest-copy.yml").rc == 0
        host.check_output(
            "python3 -c 'import sys, yaml; p = sys.argv[1]; d = yaml.safe_load(open(p));"
            " yaml.safe_dump(d, open(p, \"w\"), sort_keys=False)' /tmp/sovtest-plain.yml"
        )
        result = tool("file /tmp/sovtest-plain.yml /tmp/sovtest-copy.yml")
        assert "0 new, 3 unchanged" in result.stdout, result.stdout + result.stderr
    finally:
        host.run("rm -f /tmp/sovtest-plain.yml /tmp/sovtest-copy.yml")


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


VAULT = "ANSIBLE_VAULT_PASSWORD_FILE=/tmp/sovtest-vault-pw "
CHECK = """\
- hosts: localhost
  gather_facts: false
  tasks:
    - ansible.builtin.debug:
        msg: "{{ vault_mail_mailboxes[0].password[:10] }} {{ vault_roundcube_basic_auth_users[0].name }} doesn't *****"
"""


def test_encrypted_source_gives_encrypted_values(host, tool):
    # Ansible masks every value of an encrypted file wherever it appears in
    # its output: the copy encrypts only the hashes, and leaves out settings
    # that are not passwords, which could be secrets.
    source = INVENTORY + "vault_restic_password: not-for-the-copy\n"
    host.check_output(
        "printf '%%s' %s > /tmp/sovtest-plain.yml && printf '%%s' %s > /tmp/sovtest-check.yml && echo sovtest > /tmp/sovtest-vault-pw",
        source, CHECK,
    )
    try:
        host.check_output(VAULT + "ansible-vault encrypt /tmp/sovtest-plain.yml")
        result = host.run(VAULT + "python3 /tmp/hash-password file /tmp/sovtest-plain.yml /tmp/sovtest-copy.yml")
        assert result.rc == 0 and "(values encrypted)" in result.stdout, result.stdout + result.stderr
        assert "not copied, keep it in another file: vault_restic_password" in result.stdout
        copy = host.file("/tmp/sovtest-copy.yml").content_string
        assert copy.startswith("---") and "password: !vault |" in copy
        assert "not-for-the-copy" not in copy and "restic" not in copy
        assert "address: a@example.org" in copy and "{ARGON2ID}" not in copy
        # Stable: unchanged passwords keep their encrypted lines.
        host.check_output(VAULT + "python3 /tmp/hash-password file /tmp/sovtest-plain.yml /tmp/sovtest-copy.yml")
        assert host.file("/tmp/sovtest-copy.yml").content_string == copy
        output = host.check_output(
            VAULT + "ANSIBLE_FORCE_COLOR=0 ansible-playbook -i localhost, -c local -e @/tmp/sovtest-copy.yml /tmp/sovtest-check.yml"
        )
        assert "{ARGON2ID} family doesn't *****" in output, output
        host.check_output("echo wrong > /tmp/sovtest-vault-pw")
        result = host.run(VAULT + "python3 /tmp/hash-password file /tmp/sovtest-plain.yml /tmp/sovtest-copy.yml")
        assert result.rc != 0 and "wrong vault password" in result.stderr, result.stderr
    finally:
        host.run("rm -f /tmp/sovtest-plain.yml /tmp/sovtest-copy.yml /tmp/sovtest-check.yml /tmp/sovtest-vault-pw")
