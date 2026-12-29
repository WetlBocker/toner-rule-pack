# HPE Aruba: AOS-CX and ArubaOS-Switch (AOS-S, ProCurve). The two differ, so a rule that could not be confirmed on one names the other
# under `platforms`.
CX = "aruba_aoscx"
OS = "aruba_osswitch"


def snmp_community():
    found = lines(r"snmp-server community ")
    bad = pick(r'snmp-server community "?(public|private)"?(\s|$)', found)
    if bad:
        return quote(bad[0]) + ": change it (snmp-server community)"
    write = pick(r"snmp-server community .*\sunrestricted(\s|$)", found) if platform == OS else []
    if write:
        return "read-write community: %s: set it to restricted" % quote(write[0])
    if any(["<masked>" in l for l in found]):
        what = "public, private or read-write" if platform == OS else "public or private"
        return na("%s; whether one is %s cannot be told, %s" % (count(found, "community", "communities"), what, MASKED))
    return None


def snmp_v2c():
    found = lines(r"snmp-server community ")
    if not found or (platform == OS and present(r"snmpv3 only\s*$")):
        return None
    return count(found, "community", "communities") + ": remove snmp-server community and use SNMPv3 (snmpv3 only on ArubaOS-Switch)"


def lockout():
    if platform == OS:
        return None if present(r"aaa authentication lockout-delay\s+\d") else "aaa authentication lockout-delay is not set: set aaa authentication lockout-delay"
    if present(r"aaa authentication login \S+ group "):         # remote AAA: the local limit cannot be set
        return na("Remote AAA is in use, so a local lockout cannot be set.")
    if present(r"aaa authentication limit-login-attempts \d+ lockout-time \d+"):
        return None
    return "aaa authentication limit-login-attempts is not set: set aaa authentication limit-login-attempts"


def password_length():
    setting = "aaa authentication minimum-password-length" if platform == CX else "password minimum-length"
    length = first(setting + r" (\d+)\s*$", lines(setting))
    if length == None and present(r"password <masked>$"):       # backups stored by an older Toner
        return na("the minimum length, " + MASKED)
    return "%s %s: set %s 15" % (setting, "not set" if length == None else int(length), setting) if length == None or int(length) < 15 else None


def timeout():
    minutes = first(r"session-timeout (\d+)\s*$", lines("session-timeout ")) or "30"        # the default is 30
    return "session-timeout %s: set session-timeout 10" % minutes if int(minutes) == 0 or int(minutes) > 10 else None


def ntp_auth():
    if not present(r"ntp server\b"):
        return None
    missing = [what for what, pattern in (("ntp authentication", r"ntp authentication(\s+enable)?\s*$"), ("ntp authentication-key", r"ntp authentication-key "))
               if not present(pattern)]
    return " and ".join(missing) + " not set: set ntp authentication and ntp authentication-key" if missing else None
