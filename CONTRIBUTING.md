# Contributing to Sovereign

## Intellectual property

Make sure you agree with the license (GPLv3). See [LICENSE.md](./LICENSE.md) for details.

Code on the `trixie` branch targets Debian 13 "Trixie" and Debian Testing. Other distributions are not supported.

The current state of the rebuild, decisions that go beyond the modernization plan and known pitfalls are tracked in [docs/STATUS.md](docs/STATUS.md).

## Development environment

Tests run with [Molecule](https://ansible.readthedocs.io/projects/molecule/) in [incus](https://linuxcontainers.org/incus/) system containers. Each scenario starts four containers on its own bridge: `mail` (the system under test), `dns` (authoritative mock DNS for `sovereign.test`, also the remote ClamAV host in the remote-scanner scenario), `pebble` (a local ACME server) and `recovery` (empty until the disaster recovery test restores the backup onto it). Scenarios: `trixie` (Debian 13 with all features and local ClamAV), `testing` (Debian Testing), `minimal` (Debian 13 with `roundcube_enabled`, `radicale_enabled` and `restic_enabled` all `false` and `clamav_mode: disabled`) and `remote-clamav` (Debian 13 with `clamav_mode: remote` using a clamd on `dns`).

The computer that runs Ansible and the tests needs Python 3.13 or newer: the pinned ansible-core 2.22.1 requires it. CI runs the exact pins below on Python 3.14, and the Molecule lab runs them on Python 3.15. Debian 13 ships a suitable Python 3.13.5. Ubuntu 24.04's Python 3.12 is too old; install Python 3.13 or newer first (for example with `uv` or pyenv) and create the virtual environment with that interpreter. Nothing from the virtual environment is installed on the managed servers.

```sh
python3 -m venv .venv
. .venv/bin/activate

# The exact versions CI uses (Python 3.14):
pip install -c constraints.txt -r test-requirements.txt
ansible-galaxy collection install -r .github/collections-ci.yml

yamllint --strict .
ansible-lint
molecule list   # loads all scenarios, catches errors in molecule.yml

molecule test --scenario-name trixie
molecule test --scenario-name testing
molecule test --scenario-name minimal
molecule test --scenario-name remote-clamav
```

Your user needs access to incus (membership in `incus-admin`). During development, `molecule converge` and `molecule verify` keep the containers running between iterations; `molecule destroy` removes them.

CI runs the same steps on GitHub Actions (`.github/workflows/ci.yml`). Pushes and pull requests run lint and the `minimal` scenario. Release-candidate tags matching `v*-rc*`, and manual workflow dispatches, run all four scenarios; the weekly schedule runs `testing`. A manual dispatch defaults to x64 (`ubuntu-26.04`); choose `architecture: arm64` to run the full matrix on GitHub's hosted `ubuntu-26.04-arm` runner instead. When a Molecule run fails there, the job prints the failed units with their journals and the current fail2ban bans of every instance.

Test accounts and their passwords are defined in `.config/molecule/config.yml`. Molecule expands environment variables in that file, so every dollar sign (for example in password hashes) must be written as `$$`.

## Coding conventions

- Use fully qualified collection names (`ansible.builtin.apt`, not `apt`).
- New code must pass `ansible-lint` (production profile) and `yamllint --strict`.
- Use the `sovereign_debian_track` fact (`trixie` or `testing`, set by the `preflight` role) for release-specific logic instead of hard-coding codenames.
- Every handler that restarts a service validates the configuration first, for example `postfix check`, `doveconf -n -c /etc/dovecot/dovecot.conf`, `nginx -t`, `nft -c -f /etc/nftables.conf`, `unbound-checkconf` or `rspamadm configtest`. Prefer the `validate` parameter of `template`/`copy` where the tool supports checking a single file.
- Handlers run in the order they are defined; give the check and the restart the same `listen` topic and define the check first.
- Role variables carry the role name as prefix (ansible-lint `var-naming`). Inventory variables shared by several roles (`mail_domains`, `mail_mailboxes`, `mail_aliases`, `monitoring_sources`) are mapped to prefixed role defaults, e.g. `maildb_domains: "{{ mail_domains | default([]) }}"`.
- Pass the configuration file explicitly to Dovecot 2.4 tools (`sievec -c`, `doveconf -c`): without it they use the configuration of the running Dovecot, which may be outdated during a run.
- A role is done when its tests in `molecule/resources/tests/` are green in CI.

## Module design principles

Sovereign is an Ansible playbook that uses the modules in this repository to configure a server. Modules should conform to the following design principles.

### Naming

Modules should be named after the software they add (as opposed to the functionality they provide), for example `dovecot`, `rspamd` or `unbound`, so that it is possible to provide alternatives for functionality. Roles that configure a mechanism rather than one package are named after it (`maildb`, `systemd_timers`).

### Making decisions

A module exists to make decisions about how a service should be installed and configured. Make these decisions and minimize or eliminate configuration options exposed to the user. When in doubt, make a decision, and if the community feedback is vocal enough, only then expose an option.

### Idempotency

A module must be idempotent. If it's run once or many times, the result should be the same. This means that in some cases the user will be left with post-installation finalization work to do. Post-install finalization should be reduced or eliminated if possible, but not at the cost of idempotency.

### Databases

Sovereign runs no database server. Services that need a database use SQLite, as long as the data and write load stay within SQLite's design limits (the mail database has a single writer, Ansible). Give each service its own database file (the mail database is written by Ansible and, for password changes only, by Roundcube). Readers that should not write (Postfix, Dovecot) open SQLite databases read-only. Use the rollback journal (`journal_mode = DELETE`) unless every reader may write: in WAL mode even readers must write the `-shm` file, and a reader without that right fails with "attempt to write a readonly database". With rare writes WAL brings no benefit anyway. Roundcube's database layer switches every SQLite database it opens to WAL, so it must never open the mail database; its password driver uses plain PDO.

### Registrations

A module should configure the server in a way that minimizes the data posted to other services. This includes names, email addresses, and other personally-identifable information. 

### Upgrades

A module's design should anticipate upgrades to the services it provides. Configuration files that work for the current version of the service may become out of date on future versions of the service and lead to difficult-to-find bugs. This also introduces work for maintaining the module.  Whenever possible, design the module to use the service to handle initial configuration and upgrades. Leave Debian's conffiles as shipped (`dpkg --verify <package>` stays empty): an edited conffile makes dpkg ask when an update changes it. Put the settings in a file of the role's own and point the service at it with a drop-in, an include or a configuration directory.

### Hardening

Every service a module adds must get the same level of hardening as the existing ones. This is a requirement, not a review suggestion: a new service without it would be the weakest point of the server. The reference implementations are the drop-ins in `roles/*/templates/hardening.conf.j2`, explained per role in [docs/ROLES.md](docs/ROLES.md).

- **Systemd sandbox** (`/etc/systemd/system/<unit>.service.d/sovereign-hardening.conf`): `ProtectSystem=strict` with write access only where the service writes, `ProtectHome`, `PrivateTmp`, `PrivateDevices` where possible, `NoNewPrivileges`, `RestrictSUIDSGID`, the kernel and namespace protections, `SystemCallFilter=@system-service` (plus what the service provably needs), `SystemCallArchitectures=native`, `MemoryDenyWriteExecute` unless the service has a JIT, and `ProtectProc=invisible` unless it must see other processes.
- **Fewest capabilities:** `CapabilityBoundingSet=` lists exactly what the service needs, each one justified in a comment. Prefer runtime directories, group membership or socket permissions over `CAP_DAC_OVERRIDE`.
- **Read restrictions:** `/var`, `/srv`, `/opt`, `/mnt` and `/media` as an allowlist (`TemporaryFileSystem=` plus `BindPaths=`/`BindReadOnlyPaths=` for the service's own directories), and other services' secrets in `/etc` hidden with `InaccessiblePaths=` (TLS keys only for services that terminate TLS). A `-` path that doesn't exist when the service starts stays visible until its next restart; the [sandbox_refresh](docs/ROLES.md#sandbox_refresh) role restarts such services at the end of the run. Name the drop-in `sovereign-hardening.conf`, which it looks for.
- **Network:** listen on a Unix socket or loopback unless the service is meant to be reached from outside; `RestrictAddressFamilies=` limited to what it uses; `IPAddressDeny=any` with `IPAddressAllow=` for a service that needs no outgoing connections, or only to known peers. A loopback port without authentication gets an nftables owner rule (`/etc/nftables.d/sovereign-output/`) so that only its intended users reach it.
- **A port open to the outside** goes into the nftables role, the INSTALL.md port table and the listener test. A login it offers gets a fail2ban jail, with the client's real address.
- **Settings in files of the role's own,** not in Debian's conffiles: a drop-in, an include or a `--config` argument (see the Upgrades principle).
- **Tests:** add the unit to the sandbox and secrets tests in `test_mail.py`, check its capability set exactly, and for an IP filter, that an outgoing connection from its cgroup fails. The service's functional tests show that the sandbox leaves it working.
- **Measure it:** `systemd-analyze security <unit>` should end up around 3 or lower. If it can't, the role's chapter in ROLES.md says why (e.g. sshd must give the admin a root shell).

Where a restriction breaks the service, find the narrowest exception that works and document it in the drop-in; don't drop the restriction.

### Performance

A module should be designed and implemented to run as quickly as possible in order to minimize the time to run an entire playbook or even the role itself. A small performance penalty here and a small penalty there eventually adds to a very slow deployment system. Performance is important.

### Tests

A module must have tests in `molecule/resources/tests/` (pytest-testinfra) that check the behaviour, not just the configuration: a mail is delivered, a login is refused, a port is closed. Some rules:

- Test from another instance where the server treats local clients differently (Dovecot allows plaintext logins from its own address). `mailclient.py` runs SMTP/IMAP/TLS clients on the `dns` instance.
- Tests that deliberately cause failures (wrong passwords, refused TLS versions) run from `dns`, which fail2ban ignores in Molecule; `pebble` stays bannable for the fail2ban test.
- `host.ansible.get_variables()` returns inventory values untemplated; use the `ansible_var` fixture for values containing Jinja.
- Make checks fail loudly: a comparison of two empty results passes silently.

### Design document

A module gets a chapter in [docs/ROLES.md](docs/ROLES.md) explaining its approach and the tradeoffs of its design, so that this stays close to the code for future maintainers rather than in pull request comments. Keep it short and to the point, and assume the reader knows Sovereign but not the module. Add what a reader could not work out from the code: why it is built this way, and what was tried and rejected.

## Design checklist

Consider the following checklist when reviewing a module's design.

- Does the role create data on the server that is impossible or difficult to reproduce, e.g., private keys? If so, add it to `restic_paths` in the restic role (SQLite databases to `restic_databases`).
- Does the role need a certificate for a new host name? If so, add it to `certbot_domains`; the certbot role reissues the certificate with the same key.
- Does the role add an nginx site? If so, it includes `/etc/nginx/snippets/sovereign-tls.conf` for HTTPS, its host names are in `certbot_domains`, it notifies `Nginx configuration changed` (handled by the nginx role, do not redefine it), and somebody knowledgeable in nginx configuration and security has reviewed it.
- Can the role's service write to a directory containing something root executes? SQLite writers need write access to the database's directory, so keep that directory separate.
- Does the role add a service? It gets the hardening described under [Hardening](#hardening), with tests, before it is merged.
- Does the role open a port? If so, update the nftables role, the INSTALL.md port table and the firewall and listener tests.
- Does the role install a file into `/usr` outside `/usr/local`? Add it to `integrity_usr_expected` in the integrity role, or the daily check reports it.
- Does the role change a Debian conffile? Use a file of its own instead (see [Upgrades](#upgrades)).
- Does the service need to tell the admin something? Mail `root` (it reaches the postmaster) and export a metric with an example alert, like the reboot and TLSA checks.
- Does README.md or INSTALL.md need updating with new or changed setup instructions?

## Submitting pull requests

Verify that your changes pass `yamllint --strict .`, `ansible-lint` and all Molecule scenarios before submitting a pull request.

Use good commit practices to document your changes. Don't assume the developer reviewing your commits has access to GitHub. The developer could be a future maintainer in a different environment. Similarly, as you address feedback on the pull request, do not assume the reviewer has access to GitHub.

Code must work on Debian 13 and on Debian Testing; the full CI matrix tests both. Mention in the pull request if you also tested on a real server.
