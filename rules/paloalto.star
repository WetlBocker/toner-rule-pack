# Palo Alto, over a PAN-OS XML export. find(path) gives elements, to be passed on to find, text and name; text(path) is None without one.
OUTSIDE = r"(?i)untrust|outside|internet|external|^wan$"        # a zone's name is all a configuration says about where it faces
MANAGEMENT = ".//deviceconfig/setting/management/"
SYSTEM = ".//deviceconfig/system/"


def filled(path):
    """The elements at that path that hold text."""
    return [e for e in find(path) if text("", e)]


def profiles():
    return find(".//network/profiles/interface-management-profile/entry")


def yes(element, tag):
    return text(tag, element) == "yes"


def telnet_http():
    parts = [tag + " no" for tag in ("disable-telnet", "disable-http") if text(SYSTEM + "service/" + tag) == "no"]
    for p in profiles():
        on = [t for t in ("telnet", "http") if yes(p, t)]
        if on:
            parts.append("interface management profile %s: %s yes" % (name(p), " and ".join(on)))
    return joined(parts)


def permitted_ip():
    parts = []
    if not find(SYSTEM + "permitted-ip/entry"):
        parts.append("no permitted-ip on the management interface")
    for p in profiles():
        if (yes(p, "https") or yes(p, "ssh")) and not find("permitted-ip/entry", p):
            parts.append("interface management profile %s allows https or ssh from anywhere" % name(p))
    return joined(parts)


def rule_any():
    bad = []
    for r in find(".//rulebase/security/rules/entry"):
        if text("action", r) != "allow" or yes(r, "disabled"):
            continue
        members = {t: [text("", m) for m in find(t + "/member", r)] for t in ("from", "to", "source", "destination", "application", "service")}
        outside = [z for z in members["from"] if z and search(OUTSIDE, z)]
        if (members["from"] == ["any"] or outside) and members["service"] in (["any"], ["application-default"]) \
           and all([members[t] == ["any"] for t in ("to", "source", "destination", "application")]):
            bad.append("rule %s: " % name(r) + ("everything from zone %s, allow" % ", ".join(outside) if outside else "any to any, allow"))
    return joined(bad)


def lockout():
    if (text(MANAGEMENT + "admin-lockout/failed-attempts") or "0") == "0":
        return "admin-lockout failed-attempts is 0 or not set"
    return "admin-lockout lockout-time is 0" if (text(MANAGEMENT + "admin-lockout/lockout-time") or "0") == "0" else None


def tls():
    profile = text(SYSTEM + "ssl-tls-service-profile")
    if not profile:
        return "no SSL/TLS service profile on the management interface (TLS 1.0 allowed)"
    lowest = text(".//ssl-tls-service-profile/entry[@name='%s']/protocol-settings/min-version" % profile) or "tls1-0"
    return "profile %s: min-version %s" % (profile, lowest) if lowest in ("tls1-0", "tls1-1") else None


def ssh_ciphers():
    if text(SYSTEM + "service/disable-ssh") == "yes" and not any([yes(p, "ssh") for p in profiles()]):
        return None
    profile = text(SYSTEM + "ssh/mgmt/server-profile")
    if not profile:
        return "no SSH service profile for management: every cipher is allowed"
    if not find(SYSTEM + "ssh/profiles/mgmt-profiles/server-profiles/entry[@name='%s']/ciphers/*" % profile):
        return "SSH service profile %s: no ciphers chosen, every cipher is allowed" % profile
    return None


def forwarded(log):
    return find(".//log-settings/%s//send-syslog/member" % log) or filled(".//deviceconfig/system//panorama-server")


def log_forwarding():
    return None if forwarded("system") else "system logs: no syslog server profile and no Panorama server"


def config_log():
    return None if forwarded("config") else "config logs: no syslog server profile: set one (Device > Log Settings > Configuration)"


def ntp():
    return None if filled(SYSTEM + "ntp-servers//ntp-server-address") else "no ntp-servers"


def idle_long():
    minutes = text(MANAGEMENT + "idle-timeout") or "60"
    return "idle-timeout %s: set Idle Timeout to 10 or fewer (Device > Setup > Management > Authentication Settings)" % minutes if number(minutes, 0) > 10 else None


def password_length():
    length = text(".//mgt-config/password-complexity/minimum-length") or "0"
    if text(".//mgt-config/password-complexity/enabled") == "yes" and number(length, 15) < 15:
        return "minimum-length %s: set Minimum Length to 15 (Device > Setup > Management > Minimum Password Complexity)" % length
    return None


def password_chars():
    off = [k for k in ("minimum-uppercase-letters", "minimum-lowercase-letters", "minimum-numeric-letters", "minimum-special-characters")
           if (text(".//mgt-config/password-complexity/" + k) or "0") == "0"]
    return ", ".join(off) + " 0: set Minimum Uppercase, Lowercase, Numeric and Special to 1 (Device > Setup > Management > Minimum Password Complexity)" if off else None


def ntp_auth():
    bad = []
    for tag in ("primary-ntp-server", "secondary-ntp-server"):
        server = SYSTEM + "ntp-servers/" + tag
        if text(server + "/ntp-server-address") and not (present(server + "/authentication-type/symmetric-key") or present(server + "/authentication-type/autokey")):
            bad.append(tag)
    return ", ".join(bad) + " authentication-type none: set Symmetric Key or Autokey (Device > Setup > Services)" if bad else None


def snmp_trap():
    # both the log-settings path and the server-profile path are read, as no real export was at hand to tell which
    return joined(["trap profile %s: version v2c: set Version to V3 (Device > Server Profiles > SNMP Trap)" % name(e)
                   for tag in ("snmptrap", "snmp-trap") for e in find(".//%s/entry" % tag) if find("version/v2c", e)])


def ldap_ssl():
    return joined(["LDAP profile %s: ssl no: tick Require SSL/TLS (Device > Server Profiles > LDAP)" % name(e)
                   for e in find(".//server-profile/ldap/entry") if text("ssl", e) == "no"])


def syslog_udp():
    return joined(["syslog profile %s: transport UDP: set Transport to SSL (Device > Server Profiles > Syslog)" % name(p)
                   for p in find(".//syslog/entry") if any([(text("transport", s) or "UDP").upper() == "UDP" for s in find("server/entry", p)])])


def snmp_public():
    community = text(SYSTEM + "snmp-setting/access-setting/version/v2c/snmp-community-string") or ""
    if community == "<masked>":
        return na("whether it is public or private cannot be told, " + MASKED)
    return "community %s: change it (Device > Setup > Operations > SNMP Setup)" % community if community.lower() in ("public", "private") else None
