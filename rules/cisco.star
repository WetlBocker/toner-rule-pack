# Cisco: IOS, IOS XE, NX-OS and ASA. lines(pattern) gives the lines that begin like that, in any case.
IOS = "cisco_ios"
XE = "cisco_xe"
NXOS = "cisco_nxos"
ASA = "cisco_asa"
ASA_HIDES = "the ASA prints it as *****"


def is_switch():
    return present(r"\s*switchport\b")


def access_ports():
    return [(head, body) for head, body in blocks("interface ") if "switchport mode access" in body]


def communities():
    """The lines that define SNMP communities. NX-OS gives a community's access list a line of its own, which is not another community; an ASA
    also names one on the line of each host (`snmp-server host inside 10.0.0.5 community X version 2c`)."""
    found = [l for l in lines(r"snmp-server community ") if not search(r" use-(ipv[46])?acl ", l)]
    return found + (lines(r"snmp-server host .* community ") if platform == ASA else [])


def masked_hosts():
    """An ASA's SNMP host lines in a masked backup: the mask hides everything after the interface."""
    return lines(r"snmp-server host \S+ <masked>")


def any_masked(found):
    return any(["<masked>" in l for l in found])


def telnet():
    if platform == ASA:
        hits = lines(r"telnet \d")
        return "%d telnet line%s allow it: %s" % (len(hits), "s" if len(hits) != 1 else "", quote(hits[0])) if hits else None
    if platform == NXOS:
        return "feature telnet is on" if present(r"feature telnet$") else None
    bad = []
    for head, body in blocks("line vty"):
        inputs = [b for b in body if b.startswith("transport input")]
        if not inputs:
            bad.append(head + " has no transport input (the default allows telnet)")
        elif any([search(r"\b(telnet|all)\b", b) for b in inputs]):
            bad.append("%s: %s" % (head, quote(inputs[0])))
    return joined(bad)


def web_ui():
    limited = present(r"ip http access-class ") or present(r"ip http secure-active-session-modules none$")      # limited, or with every page off
    if present(r"ip http secure-server$") and not limited:
        return "ip http secure-server is on with no ip http access-class: add one, or set no ip http secure-server"
    return None


def snmp_community():
    found = communities()
    write = [l for l in found if search(r"(?i)\bRW\b" + (r"|\bgroup (network|vdc)-admin\b" if platform == NXOS else ""), l)]
    if write:
        return "read-write community: " + quote(write[0])
    weak = [l for l in found if search(r"(?i) community (public|private)(\s|$)", l)]
    if weak:
        return "well-known community: " + quote(weak[0])
    if any(["*****" in l for l in found]):
        return na("%s; whether one is public or private cannot be told, %s" % (count(found, "community", "communities"), ASA_HIDES))
    if platform == ASA:
        found = found + masked_hosts()
    if any_masked(found):
        return na("%s; whether one is public, private or read-write cannot be told, %s" % (count(found, "community", "communities"), MASKED))
    return None


def enable_password():
    return "enable password is set and enable secret is not" if present(r"enable password ") and not present(r"enable secret ") else None


def vty_login():
    aaa = present(r"aaa new-model$")            # with it on, IOS prints no login line for the default method
    bad = [head for head, body in blocks("line vty") if "no login" in body or not (aaa or pick(r"login\b", body))]
    if bad:
        return "no login on " + ", ".join(bad) + ("" if aaa else "; aaa new-model is off")
    return None if aaa else "aaa new-model is off"


def type7():
    weak = lines(r".*\b(password|key) 7 \S")
    if weak:
        return "type 7 (reversible) secrets: " + quote(weak[0])
    if not present(r"service password-encryption$"):
        return "service password-encryption is off"
    return na("service password-encryption is on; whether type 7 secrets remain cannot be told, " + MASKED) if masked else None


def type5():
    weak = lines(r".*\bsecret 5 \S")
    if weak:
        return "type 5 (MD5) secrets: " + quote(weak[0])
    return na("whether type 5 secrets remain cannot be told, " + MASKED) if masked and present(r".*\bsecret <masked>") else None


def ssh2():
    if platform != ASA:
        return None if present(r"ip ssh version 2$") else "ip ssh version 2 is not set"
    version = lines(r"ASA Version \d+\.\d+")
    if version:
        m = match(r"(?i)ASA Version (\d+)\.(\d+)", version[0])
        if (int(m[1]), int(m[2])) >= (9, 16):   # version 1 and the command are gone from 9.16
            return None
    return None if present(r"ssh version 2$") else "ssh version 2 is not set"


def exec_timeout():
    if platform == ASA:
        console = lines(r"console timeout (\d+)")
        if console and not console[0].endswith(" 0"):
            return None
        return (quote(console[0]) if console else "console timeout 0 (the default)") + " never times out"
    bad = []
    for head, body in blocks("line "):
        if not head.startswith(("line con", "line vty", "line aux")):
            continue
        written = [b for b in body if b.startswith("exec-timeout")]
        m = match(r"exec-timeout (\d+)(?: (\d+))?$", written[0]) if written else None       # no line at all: the default, 10 minutes
        seconds = int(m[1]) * 60 + int(m[2] or 0) if m else 600
        if not seconds:
            bad.append("%s: %s never times out" % (head, quote(written[0])))
        elif seconds > 600:
            bad.append("%s: %s is over 10 minutes" % (head, quote(written[0])))
    return joined(bad)


def logging_host():
    pattern = {NXOS: r"logging server ", ASA: r"logging host "}.get(platform, r"logging (host |\d)")
    if not present(pattern):
        return "no logging host"
    return "logging host is set but logging enable is not, so nothing is sent" if platform == ASA and not present(r"logging enable$") else None


def services():
    bad = []
    if not present(r"no ip source-route$"):
        bad.append("ip source-route is on (the default)")
    for pattern, what in ((r"service (tcp|udp)-small-servers$", "service tcp-small-servers"), (r"ip finger$", "ip finger"),
                          (r"ip bootp server$", "ip bootp server"), (r"service pad$", "service pad"), (r"service config$", "service config")):
        if present(pattern):
            bad.append(what + " is on")
    if any(["ip directed-broadcast" in body for _head, body in blocks("interface ")]):
        bad.append("ip directed-broadcast is on")
    return joined(bad)


def snmp_acl():
    found = communities()
    if any_masked(found):
        return na("%s; whether each has an access list cannot be told, %s" % (count(found, "community", "communities"), MASKED))
    if platform == NXOS:
        listed = [l.split()[2] for l in lines(r"snmp-server community \S+ use-(ipv[46])?acl ")]
        loose = [l for l in found if l.split()[2] not in listed]
    else:
        loose = [l for l in found if not match(r"(?i)snmp-server community \S+ (view \S+ )?(RO|RW)\s+\S", l)]
    return "%d of %d without an access list: %s" % (len(loose), len(found), quote(loose[0])) if loose else None


def access_class():
    if platform == ASA:
        hits = lines(r"(ssh|http) 0\.0\.0\.0 0\.0\.0\.0 ")
        return "management from anywhere: " + quote(hits[0]) if hits else None
    bad = [head for head, body in blocks("line vty") if not pick(r"access-class \S+ in\b", body)]
    return "no access-class on " + ", ".join(bad) if bad else None


def lockout():
    if platform != ASA and present(r"login block-for \d"):
        return None
    return None if present(r"aaa local authentication attempts max-fail \d") else "aaa local authentication attempts max-fail is not set"


def snmp_v2c():
    found = communities()
    users = lines(r"snmp-server user .* v3\b")
    if platform == ASA and not found and masked_hosts():
        return na("whether version 1 or 2c is in use cannot be told, " + MASKED)
    return "%s (version 1 or 2c); %s" % (count(found, "community", "communities"), count(users, "SNMPv3 user", "SNMPv3 users")) if found else None


def log_timestamps():
    if platform == ASA:
        return None if present(r"logging timestamp") else "logging timestamp is not set"
    return None if present(r"service timestamps log datetime") else "service timestamps log datetime is not set"


def smart_install():
    if not (is_switch() or present(r"spanning-tree mode |switch \d+ provision ")):      # a switch with every port at its default has no switchport line
        return na(NOT_SWITCH)
    return None if present(r"no vstack$") else "no vstack is not set (Smart Install is on by default on IOS switches)"


def icmp_redirects():
    routed = [(head, body) for head, body in blocks("interface ") if pick(r"ip address \d", body) and not head.startswith("interface Loopback")]
    parts = []
    for want in ["no ip redirects"] + (["no ip proxy-arp"] if platform != NXOS else []):
        bad = [head for head, body in routed if want not in body]
        if bad:
            parts.append(some_of(bad, routed, "routed interfaces without " + want, bad[0]))
    return joined(parts)


def bgp_neighbors_without_password(body):
    if platform == NXOS:
        return max(len(pick(r"neighbor \S+$", body)) - len(pick(r"password ", body)), 0)
    peers = unique([b.split()[1] for b in pick(r"neighbor \S+ remote-as ", body)])
    with_password = [b.split()[1] for b in pick(r"neighbor \S+ password ", body)]
    groups = {b.split()[1]: b.split()[3] for b in pick(r"neighbor \S+ peer-group \S+$", body)}
    return len([p for p in peers if p not in with_password and groups.get(p) not in with_password])


def routing_auth():
    parts = []
    interfaces = blocks("interface ")
    every_line = [b for _head, body in interfaces for b in body]
    for head, body in blocks("router bgp"):
        missing = bgp_neighbors_without_password(body)
        if missing:
            parts.append("%s: %d neighbor%s without a password" % (head, missing, "s" if missing != 1 else ""))
    for protocol, pattern in (("ospf", r"(ip )?ospf (authentication|message-digest-key)"), ("eigrp", r"(ip )?authentication (mode|key-chain) eigrp"),
                              ("rip", r"(ip )?rip authentication")):
        for head, body in blocks("router " + protocol):
            if not (pick(pattern, every_line) or pick(r"(area \S+ )?authentication", body) or pick(r"authentication (mode|key-chain)", body)):
                parts.append(head + ": no authentication")
    for head, body in interfaces:
        for protocol in ("standby", "vrrp", "glbp"):
            groups = [b.split()[1] for b in pick(protocol + r" \d+ (ip|address|ipv4)\b", body)]
            if platform == NXOS:
                groups += [b.split()[1] for b in pick(protocol + r" \d+$", body)]
            bad = [g for g in unique(groups) if not pick("%s %s authentication" % (protocol, g), body) and not pick(r"authentication ", body)]
            if bad:
                parts.append("%s: %s %s without authentication" % (head, protocol, bad[0]))
    return joined(parts)


def ntp_auth():
    if not present(r"ntp server "):
        return None
    missing = [w for w in ("ntp authenticate", "ntp trusted-key") if not present(w + r"\b")]
    return " and ".join(missing) + " not set" if missing else None


def dhcp_snooping():
    if not is_switch():
        return na(NOT_SWITCH)
    if platform == NXOS:
        if not (present(r"feature dhcp$") and present(r"ip dhcp snooping$")):
            return "feature dhcp with ip dhcp snooping is not set"
    elif not present(r"ip dhcp snooping$"):
        return "ip dhcp snooping is not set"
    return None if present(r"ip dhcp snooping vlan ") else "ip dhcp snooping is on but ip dhcp snooping vlan is not set, so no VLAN is covered"


def arp_inspection():
    if not is_switch():
        return na(NOT_SWITCH)
    return None if present(r"ip arp inspection vlan ") else "ip arp inspection vlan is not set"


def bpdu_guard():
    if not is_switch():
        return na(NOT_SWITCH)
    if present(r"spanning-tree (portfast|port type edge) bpduguard default$"):
        return None
    ports = access_ports()
    bad = [head for head, body in ports if "spanning-tree bpduguard enable" not in body]
    return some_of(bad, ports, "access ports without bpduguard", bad[0]) if bad else None


def port_security():
    if not is_switch():
        return na(NOT_SWITCH)
    ports = access_ports()
    bad = [head for head, body in ports if "switchport port-security" not in body]
    return some_of(bad, ports, "access ports without port security", bad[0]) if bad else None


def vtp():
    if not is_switch():
        return na(NOT_SWITCH)
    if platform == NXOS and not present(r"feature vtp$"):
        return None
    return None if present(r"vtp mode (transparent|off)$") else "vtp mode transparent or off is not set (server is the default)"


def vlan1():
    if not is_switch():
        return na(NOT_SWITCH)
    parts = []
    trunks = [(head, body) for head, body in blocks("interface ") if "switchport mode trunk" in body]
    bad = [head for head, body in trunks if not pick(r"switchport trunk native vlan (?!1$)\d+$", body)]
    if bad:
        parts.append(some_of(bad, trunks, "trunks with native VLAN 1", bad[0]))
    for head, body in blocks("interface Vlan1"):
        if head == "interface Vlan1" and pick(r"ip address \S", body) and "shutdown" not in body:
            parts.append("interface Vlan1 has an address")
    return joined(parts)


def acl_any():
    inside = [b.split()[1] for _head, body in blocks("interface ") if "security-level 100" in body for b in pick(r"nameif \S", body)]
    used = []                                   # the lists applied anywhere but to an inside interface, where permitting everything out is usual
    for group in lines(r"access-group \S+ "):
        w = group.split()
        if not (len(w) >= 5 and w[3] == "interface" and w[4] in inside):
            used.append(w[1])
    hits = [l for l in lines(r"access-list \S+ (extended )?permit ip any[46]? any[46]?(\s|$)") if l.split()[1] in used and not search(r"\binactive\b", l)]
    return "%s everything: %s" % (count(hits, "line permits", "lines permit"), quote(hits[0])) if hits else None


def threat_detection():
    parts = []
    if present(r"no threat-detection basic-threat$"):
        parts.append("threat-detection basic-threat is off")
    if present(r"\s*set connection random-sequence-number disable$"):
        parts.append("TCP sequence randomization is off")
    return joined(parts)


def log_debug():
    hits = lines(r"logging server \S+ 7\b" if platform == NXOS else r"logging trap (debugging|7)$")
    return quote(hits[0]) + " (level 7)" if hits else None
