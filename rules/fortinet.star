# FortiGate, over a full configuration backup. FortiOS prints only values that differ from the default, so what isn't there is the default.
# entries(section) gives [{"name", "own", "set": {setting: value}}]; `name` starts with the VDOM's when there are several, `own` never does.
ANYWHERE = ["0.0.0.0 0.0.0.0", "0.0.0.0/0", "::/0", ""]         # what a full configuration prints for a trusted host that is not set
MANAGEMENT = ["https", "ssh", "http", "telnet", "snmp", "fgfm"]


def setting_or(section, key, default):
    value = setting(section, key)
    return default if value == None else value


def common(words, others):
    """Whether a space-separated value holds one of the others."""
    return any([w in others for w in words.split()])


def wan_interfaces():
    """The interfaces that face the internet, and the zones with one in them: by role or name (wan1), as an SD-WAN member that is not a VPN
    tunnel, or, when no role says LAN or DMZ, by a public address or a default route to a public gateway."""
    interfaces = entries("system interface")
    inner = [i["own"] for i in interfaces if i["set"].get("role") in ("lan", "dmz")]
    tunnels = [t["own"] for t in entries("vpn ipsec phase1-interface")] + [i["own"] for i in interfaces if i["set"].get("type") == "tunnel"]
    members = [m["set"] for m in entries("members") if m["set"].get("interface")]              # config system sdwan > config members
    wan = [i["own"] for i in interfaces if i["set"].get("role") == "wan" or i["name"].startswith("wan")]
    wan += [m["interface"] for m in members if m["interface"] not in tunnels and m["interface"] not in inner]
    wan += [i["own"] for i in interfaces if is_public_ip(i["set"].get("ip", "").split(" ")[0]) and i["own"] not in inner]
    for route in entries("router static"):
        s = route["set"]
        if s.get("device") and s.get("status") != "disable" and s.get("dst", "") in ANYWHERE and is_public_ip(s.get("gateway", "")) \
           and s["device"] not in tunnels and s["device"] not in inner:
            wan.append(s["device"])
    zones = [m.get("zone") or "virtual-wan-link" for m in members if m["interface"] in wan]
    zones += [z["own"] for z in entries("system zone") if common(z["set"].get("interface", ""), wan)]
    return wan + zones


def wan_admin():
    wan = wan_interfaces()
    return joined(["%s: set allowaccess %s" % (i["name"], i["set"]["allowaccess"]) for i in entries("system interface")
                   if i["name"] in wan and common(i["set"].get("allowaccess", ""), MANAGEMENT)])


def telnet_http():
    bad = ["%s: set allowaccess %s" % (i["name"], i["set"]["allowaccess"]) for i in entries("system interface")
           if common(i["set"].get("allowaccess", ""), ["telnet", "http"])]
    if setting("system global", "admin-telnet") == "enable":
        bad.append("set admin-telnet enable")
    return joined(bad)


def policy_any():
    wan = wan_interfaces() + ["any"]
    bad = []
    for p in entries("firewall policy"):
        s = p["set"]
        if s.get("action") == "accept" and s.get("status", "enable") != "disable" and common(s.get("srcintf", ""), wan) \
           and "all" in s.get("srcaddr", "").split() and "all" in s.get("dstaddr", "").split() and "ALL" in s.get("service", "").split():
            bad.append("policy %s%s: accept all from %s" % (p["name"], " " + s["name"] if s.get("name") else "", s["srcintf"]))
    return joined(bad)


def trusthost():
    admins = entries("system admin")
    bad = [a["name"] for a in admins if not any([k.startswith(("trusthost", "ip6-trusthost")) and v not in ANYWHERE for k, v in a["set"].items()])]
    return "%d of %d admins without trusted hosts: %s" % (len(bad), len(admins), ", ".join(bad)) if bad else None


def default_admin():
    return 'account "admin" exists' if "admin" in [a["name"] for a in entries("system admin")] else None


def idle_timeout():
    minutes = setting_or("system global", "admintimeout", "5")
    return "set admintimeout " + minutes if number(minutes, 0) > 10 else None


def weak_tls():
    parts = []
    if setting("system global", "strong-crypto") == "disable":
        parts.append("set strong-crypto disable")
    if setting_or("system global", "ssl-static-key-ciphers", "enable") != "disable":
        parts.append("ssl-static-key-ciphers is not disabled (enable is the default)")
    return joined(parts)


def enabled_communities():
    return [c for c in entries("system snmp community") if c["set"].get("status", "enable") != "disable"]


def snmp_v2c():
    on = enabled_communities()
    users = entries("system snmp user")
    return "%s enabled; %s" % (count(on, "SNMP v1/v2c community", "SNMP v1/v2c communities"), count(users, "SNMPv3 user", "SNMPv3 users")) if on else None


def logging_to(*names):
    """The settings of those of these log destinations that are on."""
    return [s for name in names for s in own("log %s setting" % name)[:1] if s.get("status") == "enable"]


def syslog():
    servers = logging_to("syslogd", "syslogd2", "syslogd3", "syslogd4")
    if not servers:                             # logs that go to FortiAnalyzer or FortiGate Cloud leave the device too, encrypted by default
        elsewhere = logging_to("fortianalyzer", "fortianalyzer2", "fortianalyzer3", "fortianalyzer-cloud", "fortiguard")
        return None if elsewhere else "config log syslogd setting: status is not enable"
    for s in servers:
        mode = s.get("mode", "udp")
        if mode == "udp":
            return "set mode udp (unencrypted)"
        if s.get("enc-algorithm", "disable") == "disable":
            return "set enc-algorithm disable" if "enc-algorithm" in s else "set mode %s, enc-algorithm is disable (the default)" % mode
    return None


def ntp_sync():
    sync = setting("system ntp", "ntpsync")
    return None if sync == "enable" else "set ntpsync disable" if sync else "ntpsync is not enabled (disable is the default)"


def auto_install():
    bad = [k for k in ("auto-install-config", "auto-install-image") if setting("system auto-install", k) != "disable"]
    return " and ".join(bad) + " not set to disable" if bad else None


def lockout():
    tries, seconds = setting_or("system global", "admin-lockout-threshold", "3"), setting_or("system global", "admin-lockout-duration", "60")
    if number(tries, 0) > 3 or number(seconds, 900) < 900:
        return "admin-lockout-threshold %s, admin-lockout-duration %s: set them to 3 and 900 under config system global" % (tries, seconds)
    return None


def password_length():
    length = setting_or("system password-policy", "minimum-length", "8")
    return "minimum-length %s: set minimum-length 15 under config system password-policy" % length if number(length, 15) < 15 else None


def password_complexity():
    off = [k for k in ("min-upper-case-letter", "min-lower-case-letter", "min-number", "min-non-alphanumeric")
           if number(setting("system password-policy", k), 0) < 1]
    return ", ".join(off) + " 0: set min-upper-case-letter, min-lower-case-letter, min-number and min-non-alphanumeric to 1 under config system password-policy" if off else None


def snmp_public():
    names = [c["set"].get("name", "") for c in enabled_communities()]
    bad = ["community %s: rename it under config system snmp community" % n for n in names if n.lower() in ("public", "private")]
    if not bad and "<masked>" in names:
        return na("the community name, " + MASKED)
    return joined(bad)


def snmp_v3():
    return joined(["user %s: security-level %s: set security-level auth-priv under config system snmp user" % (u["name"], u["set"].get("security-level", "no-auth-no-priv"))
                   for u in entries("system snmp user") if u["set"].get("security-level", "no-auth-no-priv") == "no-auth-no-priv"])


def own_ntp_servers():
    """The servers when the device uses its own (FortiGuard NTP is the default type)."""
    return [s["set"] for s in entries("ntpserver")] if setting("system ntp", "type") == "custom" else []


def ntp_auth():
    servers = own_ntp_servers()
    bad = [s for s in servers if s.get("authentication") != "enable"]
    return "%d of %d NTP servers without authentication: set authentication enable under config ntpserver" % (len(bad), len(servers)) if bad else None


def ntp_servers():
    return "one NTP server: add a second under config system ntp, config ntpserver" if len(own_ntp_servers()) == 1 else None


def event_log():
    filters = own("log eventfilter")            # the device's, and each VDOM's
    off = [k for k in ("event", "system", "user") if any([s.get(k) == "disable" for s in filters])]
    return ", ".join(off) + " disable: set event, system and user enable under config log eventfilter" if off else None


def tls_version():
    versions = setting_or("system global", "admin-https-ssl-versions", "")
    return "admin-https-ssl-versions %s: set admin-https-ssl-versions tlsv1-2 tlsv1-3 under config system global" % versions if common(versions, ["tlsv1-0", "tlsv1-1"]) else None


def ldap():
    return joined([s["name"] + ": set secure ldaps under config user ldap" for s in entries("user ldap") if s["set"].get("secure", "disable") not in ("ldaps", "starttls")])


def ssl_vpn():
    # nothing set is any address, and it listens nowhere without an interface; `status` is on by default
    on = [i for s in own("vpn ssl settings")    # the device's, and each VDOM's
          if s.get("status", "enable") != "disable" and "all" in (s.get("source-address") or "all").split() and s.get("source-address-negate") != "enable"
          for i in s.get("source-interface", "").split()]
    return "SSL VPN is on for %s from any address: limit source-address under config vpn ssl settings, or turn it off" % ", ".join(unique(on)) if on else None


def two_factor():
    admins = [a for a in entries("system admin") if a["set"].get("remote-auth") != "enable"]        # a remote server may ask for the second factor itself
    bad = [a["name"] for a in admins if a["set"].get("two-factor", "disable") in ("disable", "")]
    return "%d of %d admins without two-factor: %s: set two-factor under config system admin" % (len(bad), len(admins), ", ".join(bad)) if bad else None
