# Converts the domain names in the inventory to IDNA2008 A-labels (xn--...),
# with Debian's python3-idna: Python's own "idna" codec is IDNA2003, which
# turns ß into ss, another domain. Reads the settings as JSON and prints them
# with every domain name, also inside addresses, in A-label form, plus for
# each mail domain the spellings Postfix and Dovecot may look up: the A-label,
# the U-label, and the U-label case-folded as Postfix does it (ß becomes ss).
import json
import sys

import idna

settings = json.load(sys.stdin)
errors = []
spellings = {}
unicode_names = {}


def name(value):
    if not isinstance(value, str):
        return value
    try:
        ascii_name = idna.encode(value).decode()
        unicode_name = idna.decode(ascii_name)
    except (idna.IDNAError, UnicodeError) as exc:
        errors.append("%s: %s" % (value, exc))
        return value
    spellings[ascii_name] = sorted({ascii_name, unicode_name, unicode_name.casefold()})
    unicode_names[ascii_name] = unicode_name
    return ascii_name


def address(value):
    if not isinstance(value, str) or "@" not in value:
        return value
    local, _, domain = value.rpartition("@")
    return local + "@" + name(domain) if domain else value


def converted(item, scalar=(), lists=()):
    if not isinstance(item, dict):
        return item
    item = dict(item)
    for key in scalar:
        if key in item:
            item[key] = address(item[key])
    for key in lists:
        if isinstance(item.get(key), list):
            item[key] = [address(value) for value in item[key]]
    return item


domains = [name(domain) for domain in settings["mail_domains"]]
result = {
    "mail_domains": domains,
    "certbot_domains": [name(host) for host in settings["certbot_domains"]],
    "mail_mailboxes": [converted(m, scalar=["address"]) for m in settings["mail_mailboxes"]],
    "mail_aliases": [converted(a, scalar=["source"], lists=["destinations"]) for a in settings["mail_aliases"]],
    "radicale_shared_collections": [converted(c, lists=["users"]) for c in settings["radicale_shared_collections"]],
}
result["domain_spellings"] = {domain: spellings[domain] for domain in domains if domain in spellings}
# The U-label of each IDN mail domain (DKIM signs with the spelling in From:).
result["domain_unicode"] = {d: unicode_names[d] for d in domains if unicode_names.get(d, d) != d}
result["errors"] = errors
json.dump(result, sys.stdout, ensure_ascii=False)
