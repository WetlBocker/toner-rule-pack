# VMware vCenter, over the settings that Toner reads from it while it scans, not a backup. What could not be read is left out, and the rule
# answers N/A for that, never a pass.
READ = "Toner could not read this setting from vCenter with this account."


def own(key):
    return value("appliance", key)


def shells():
    ssh, shell = own("ssh"), own("shell")
    on = (["SSH"] if ssh == [True] else []) + (["the Bash shell"] if shell == [True] else [])
    return "%s %s on" % (" and ".join(on), "is" if len(on) == 1 else "are") if on else na(READ) if not ssh or not shell else None


def none_of(key, finding):
    v = own(key)
    return na(READ) if not v else None if v[0] else finding


def syslog():
    return none_of("syslog", "no syslog server is set")


def backup():
    return none_of("backups", "no backup schedule is on")


def firewall():
    return none_of("firewall", "the appliance's firewall has no rules: any address may connect")


def time():
    how, servers = own("time"), own("ntp")
    if how == ["DISABLED"]:
        return "time synchronization is off"
    if how == ["NTP"] and servers == [0]:
        return "no NTP server is set"
    return na(READ) if not how or how == ["NTP"] and not servers else None


def tls():
    v = own("tls")
    return na("This version of vCenter has no TLS profiles, or Toner could not read them.") if not v else "the TLS profile is %s" % v[0] if v[0].startswith("COMPATIBLE") else None


def accepts(keys, what):
    """The distributed port groups whose security policy accepts one of `keys`."""
    every = about("groups")
    if every == None:
        return na(READ)
    known = [g for g in every if all([k in g for k in keys])]
    bad = [g for g in known if any([g[k] for k in keys])]
    if bad:
        return some_of(bad, every, "distributed port groups accept %s" % what, bad[0]["name"])
    return na(NOT_HERE) if not every else na(READ) if len(known) < len(every) else None


def promiscuous():
    return accepts(["promiscuous"], "promiscuous mode")


def forged():
    return accepts(["mac", "forged"], "forged transmits or MAC address changes")
