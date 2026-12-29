# Arista EOS. It prints values that differ from the default only.


def block(head):
    return [body for h, body in blocks(head) if h.rstrip() == head]


def value(head, pattern):
    """Group 1 of the first line under `head` that `pattern` fits, or None."""
    return first(pattern, [line for body in block(head) for line in body])


def communities():
    return lines(r"snmp-server community ")


def telnet():
    on = any(["no shutdown" in body for body in block("management telnet")])
    return "management telnet is on: set shutdown under management telnet" if on else None


def http_api():
    on = any(["no shutdown" in body and any([match(r"protocol http(?!s)\b", x) for x in body]) for body in block("management api http-commands")])
    return "eAPI over HTTP: remove protocol http under management api http-commands" if on else None


def no_password():
    found = [match(r"username (\S+) (?:.* )?nopassword\b", l) for l in lines("username ")]
    return joined(["username %s nopassword: set a secret" % m[1] for m in found if m])


def snmp_community():
    found = communities()
    bad = [l for l in found if search(r"(?i)\bRW\b", l) or match(r"(?i)snmp-server community (public|private)\b", l)]
    if bad:
        return quote(bad[0]) + ": change the community and use ro (snmp-server community)"
    if any(["<masked>" in l for l in found]):
        return na("%s; whether one is public, private or read-write cannot be told, %s" % (count(found, "community", "communities"), MASKED))
    return None


def snmp_v2c():
    found = [l for l in communities() if not search(r" use-(ipv[46])?acl ", l)]
    if not found:
        return None
    users = lines(r"snmp-server user .* v3\b")
    return "%s (version 1 or 2c); %s: remove snmp-server community and use snmp-server user v3" % (
        count(found, "community", "communities"), count(users, "SNMPv3 user", "SNMPv3 users"))


def snmp_acl():
    found = communities()
    if any(["<masked>" in l for l in found]):
        return na("%s; whether each has an access list cannot be told, %s" % (count(found, "community", "communities"), MASKED))
    bad = [l for l in found if not search(r"(?i)\b(ro|rw)\s+\S", l)]
    return some_of(bad, found, "without an access list", "add one to snmp-server community") if bad else None


def ssh_acl():
    limited = any([x.startswith("ip access-group ") for body in block("management ssh") for x in body])
    return None if limited else "no ip access-group under management ssh: add one"


def idle_timeout():
    out = []
    for what in ("console", "ssh"):
        minutes = value("management " + what, r"idle-timeout (\d+)$")
        if minutes == None or int(minutes) == 0 or int(minutes) > 10:
            out.append("management %s: idle-timeout %s: set idle-timeout 10" % (what, minutes or "not set"))
    return joined(out)


def password_length():
    length = value("management security", r"password minimum length (\d+)$")
    if length == None and any(["password <masked>" in body for body in block("management security")]):      # backups stored by an older Toner
        return na("the minimum length, " + MASKED)
    return "password minimum length %s: set password minimum length 15 under management security" % (length or "not set") if length == None or int(length) < 15 else None
