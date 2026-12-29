# Junos: every active statement as the words from the root, groups merged in. has("system", "services", "ssh") asks for a statement or block,
# names("snmp", "community") gives the words that come next, under(...) all the rest of each path.
BUILT_IN = ["super-user", "superuser", "operator", "read-only"]
WEAK = {                                    # what Junos 26.2 no longer takes in a VPN
    "encryption-algorithm": ["des-cbc", "3des-cbc"],
    "authentication-algorithm": ["md5", "sha1", "hmac-md5-96", "hmac-sha1-96", "hmac-sha-256-96"],
    "dh-group": ["group1", "group2", "group5"],
    "perfect-forward-secrecy": ["group1", "group2", "group5"],
    "proposal-set": ["basic", "compatible", "standard"],
}
OUTSIDE = r"(?i)untrust|outside|internet|external|^wan$"        # a zone's name is all a configuration says about where it faces


def is_srx():
    """Only an SRX has security zones."""
    return has("security", "zones")


def delete_services(found):
    return joined(["%s: delete system services %s" % (f, f) for f in found])


def telnet_http():
    return delete_services([f for f, path in (("telnet", ["telnet"]), ("web-management http", ["web-management", "http"])) if has("system", "services", *path)])


def services():
    return delete_services([s for s in ("ftp", "finger", "rlogin", "rsh", "xnm-clear-text") if has("system", "services", s)])


def rest_http():
    if not has("system", "services", "rest", "http"):
        return None
    listens = [a for words in under("system", "services", "rest", "http", "addresses") for a in words]
    if listens and all([a.startswith("127.") for a in listens]):        # only the device itself can reach it
        return None
    return "rest http: delete system services rest http"


def idle_timeout():
    # the built-in classes have no timeout and cannot be edited, so a user on one is the finding
    out = []
    for c in names("system", "login", "class"):
        minutes = (names("system", "login", "class", c, "idle-timeout") or [None])[0]
        if minutes == None or number(minutes, 0) > 10:
            out.append("class %s: idle-timeout %s: set system login class %s idle-timeout 10" % (c, minutes or "not set", c))
    for u in names("system", "login", "user"):
        c = (names("system", "login", "user", u, "class") or [None])[0]
        if c in BUILT_IN:
            out.append("user %s: built-in class %s has no idle-timeout: use a login class with idle-timeout 10" % (u, c))
    return joined(out)


def password_length():
    length = (names("system", "login", "password", "minimum-length") or ["6"])[0]
    return "minimum-length %s: set system login password minimum-length 15" % length if number(length, 15) < 15 else None


def snmp_community():
    bad = []
    communities = names("snmp", "community")
    for n in communities:
        problems = ["name is public or private"] if n.lower() in ("public", "private") else []
        if has("snmp", "community", n, "authorization", "read-write"):
            problems.append("authorization read-write")
        if problems:
            bad.append("community %s: %s: rename it and set authorization read-only under snmp community" % (community_name(n), " and ".join(problems)))
    if not bad and any(["<masked>" in n for n in communities]):
        return na("whether it is public or private cannot be told, " + MASKED)
    return joined(bad)


def snmp_clients():
    communities = names("snmp", "community")
    bad = [n for n in communities if not (has("snmp", "community", n, "clients") or has("snmp", "community", n, "client-list-name"))]
    return "%d of %d communities without clients: set snmp community %s clients" % (len(bad), len(communities), community_name(bad[0])) if bad else None


def snmp_v2c():
    communities = names("snmp", "community")
    users = unique(names("snmp", "v3", "usm", "local-engine", "user") + names("snmp", "v3", "usm", "remote-engine", "user"))
    return "%s (version 1 or 2c); %s: move to snmp v3" % (count(communities, "community", "communities"), count(users, "SNMPv3 user", "SNMPv3 users")) if communities else None


def ntp_auth():
    servers = under("system", "ntp", "server")
    if all([any([s[0] == n and "nts" in s[1:] for s in servers]) for n in names("system", "ntp", "server")]):
        return None                             # no server, or each one signs its answers with Network Time Security
    missing = [k for k in ("authentication-key", "trusted-key") if not has("system", "ntp", k)]
    return " and ".join(missing) + " not set: set system ntp authentication-key and trusted-key" if missing else None


def lo0_filter():
    if is_srx():                                # it limits management by each zone's host-inbound-traffic
        return na(NOT_HERE)
    # input-list is the same protection as input, so it counts
    kept = any([has("interfaces", "lo0", "unit", "0", "family", "inet", "filter", k) for k in ("input", "input-list")])
    return None if kept else "lo0 unit 0: no family inet filter input: set interfaces lo0 unit 0 family inet filter input"


def policies():
    """{(zone or None, name...): {match condition: its words, "permit": []}}, in one pass: an SRX can have thousands."""
    found = {}
    for p in under("security", "policies"):
        if len(p) > 5 and p[0] == "from-zone" and p[2] == "to-zone" and p[4] == "policy":
            key, rest = (p[1], p[3], p[5]), p[6:]
        elif len(p) > 2 and p[:2] == ["global", "policy"]:
            key, rest = (None, None, p[2]), p[3:]
        else:
            continue
        policy = found.setdefault(key, {})
        if rest[:1] == ["match"] and len(rest) > 1:
            policy.setdefault(rest[1], []).extend(rest[2:])
        elif rest[:2] == ["then", "permit"]:
            policy["permit"] = []
    return found


def policy_any():
    if not is_srx():
        return na(NOT_HERE)
    bad = []
    for (zone, _to, name), policy in policies().items():
        zones = [zone] if zone else sorted(unique(policy.get("from-zone") or ["any"]))        # a global policy without zones is for every zone
        outside = [z for z in zones if z == "any" or search(OUTSIDE, z)]
        wide = all(["any" in policy.get(k, []) for k in ("source-address", "destination-address", "application")]) \
            and all(["any" in (policy.get(k) or ["any"]) for k in ("dynamic-application", "source-identity", "url-category")])
        if outside and wide and "permit" in policy:
            bad.append("policy %s from-zone %s: any to any, permit" % (name, ", ".join(outside)))
    return joined(bad)


def zone_services():
    if not is_srx():
        return na(NOT_HERE)
    bad = []
    for z in names("security", "zones", "security-zone"):
        zone = ["security", "zones", "security-zone", z]
        if not search(OUTSIDE, z):
            continue
        places = [zone] + [zone + ["interfaces", i] for i in names(*(zone + ["interfaces"]))]
        for every in ("all", "any-service"):    # any-service is all, and every other port too
            if any([has(*(p + ["host-inbound-traffic", "system-services", every])) for p in places]):
                bad.append("security-zone %s: host-inbound-traffic system-services %s: list only the services needed" % (z, every))
    return joined(bad)


def vpn_weak():
    bad, seen = [], False
    for kind, title in (("ike", "IKE"), ("ipsec", "IPsec")):
        for part in ("proposal", "policy"):
            for n in names("security", kind, part):
                seen = True
                weak = [" ".join(p) for p in under("security", kind, part, n) if p[-1] in WEAK.get(p[0], [])]
                if weak:
                    bad.append("%s %s %s: %s" % (title, part, n, ", ".join(weak)))
    return joined(bad) if seen else na(NOT_HERE)
