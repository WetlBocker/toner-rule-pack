# VMware ESXi, over the settings of the host that Toner reads from its vCenter while it scans, not a backup. What could not be read is left
# out, and the rule answers N/A for that, never a pass.
READ = "Toner could not read this setting from vCenter with this account."
AUTO = "Config.HostAgent.plugins.hostsvc.esxAdminsGroupAutoAdd"


def option(key):
    """[the value of an advanced setting], [] when the settings could not be read, None when this version of ESXi doesn't have it."""
    if not present("options"):
        return []
    return value("options", key) or None


def missing(v):
    return na(READ) if v == [] else na(NOT_HERE)


def service(key):
    """(what is wrong with a service that should be off, or None; whether it could be read)."""
    if not present("services"):
        return None, False
    s = about("services").get(key)
    if not s:
        return None, True
    how = (["is running"] if s["running"] else []) + (["starts with the host"] if s["policy"] == "on" else [])
    return " and ".join(how) or None, True


def off(key, name):
    how, seen = service(key)
    return na(READ) if not seen else "%s %s" % (name, how) if how else None


def ssh():
    return off("TSM-SSH", "SSH")


def shell():
    return off("TSM", "the ESXi Shell")


def slp():
    return off("slpd", "the SLP service")


def lockdown():
    mode = about("lockdown")
    return na(READ) if not mode else "lockdown mode is off" if mode == "lockdownDisabled" else None


def limits(settings):
    """The settings of a list of (key, whether a value is wrong) that are, as a finding."""
    got = [(key, option(key), wrong) for key, wrong in settings]
    bad = ["%s is %s" % (key.split(".")[1], v[0]) for key, v, wrong in got if v and wrong(v[0])]
    unread = [v for key, v, wrong in got if not v]
    return joined(bad) or (missing(unread[0]) if unread else None)


def shell_timeout():
    return limits([("UserVars.ESXiShellTimeOut", lambda v: v == 0 or v > 600), ("UserVars.ESXiShellInteractiveTimeOut", lambda v: v == 0 or v > 900)])


def lockout():
    return limits([("Security.AccountLockFailures", lambda v: v == 0 or v > 5), ("Security.AccountUnlockTime", lambda v: v != 0 and v < 900)])


def password_length():
    old, new = option("Security.PasswordQualityControl"), option("Security.PasswordQualityControlPwquality")
    if old == []:
        return na(READ)
    m = search(r"\bminlen=(\d+)", str(new[0])) if new and (not old or old[0] in ("UNUSED", "")) else None
    if m:
        shortest = int(m[1])
    else:
        m = search(r"\bmin=([\w,]+)", str(old[0])) if old else None
        lengths = [int(x) for x in m[1].split(",") if x.isdigit()] if m else []
        if not lengths:
            return na("Toner could not tell the shortest password from this host's password rules.")
        shortest = min(lengths)
    return "passwords of %d characters are accepted" % shortest if shortest < 15 else None


def syslog():
    v = option("Syslog.global.logHost")
    return missing(v) if not v else None if v[0] else "Syslog.global.logHost is not set"


def time():
    if not present("services") or not present("time_servers"):
        return na(READ)
    if service("ptpd")[0]:
        return None
    ntp = about("services").get("ntpd") or {}
    bad = ([] if ntp.get("running") else ["the NTP service is not running"]) + ([] if about("time_servers") else ["no NTP server is set"])
    return joined(bad)


def mob():
    v = option("Config.HostAgent.plugins.solo.enableMob")
    return missing(v) if not v else "the Managed Object Browser is on" if v[0] == True else None


def domain_admins():
    joined_domain, v, group = about("joined"), option(AUTO), option("Config.HostAgent.plugins.hostsvc.esxAdminsGroup")
    if joined_domain == None:
        return na(READ)
    if not joined_domain:
        return na(NOT_HERE)
    if not v:
        return na(READ)
    return "esxAdminsGroupAutoAdd is on: a domain group becomes administrator of the host by its name alone" if v[0] == True and group != [""] else None


def snmp():
    s = about("snmp")
    if not s:
        return na(READ)
    known = [c for c in s["communities"] if c in ("public", "private")] if s["on"] else []
    return "SNMP is on with the community %s" % ", ".join(known) if known else None


def firewall():
    v = about("incoming_blocked")
    return na(READ) if v == None else None if v else "incoming traffic is allowed unless a rule blocks it"


def any_address():
    v = about("open_to_all")
    return na(READ) if v == None else "any address may connect to: %s" % ", ".join(v) if v else None


def accepts(keys, what):
    """The standard switches and port groups whose security policy accepts one of `keys`."""
    every = about("switches")
    if every == None:
        return na(READ)
    known = [s for s in every if all([k in s for k in keys])]
    bad = [s for s in known if any([s[k] for k in keys])]
    if bad:
        return some_of(bad, every, "standard switches and port groups accept %s" % what, bad[0]["name"])
    return na(NOT_HERE) if not every else na(READ) if len(known) < len(every) else None


def promiscuous():
    return accepts(["promiscuous"], "promiscuous mode")


def forged():
    return accepts(["mac", "forged"], "forged transmits or MAC address changes")
