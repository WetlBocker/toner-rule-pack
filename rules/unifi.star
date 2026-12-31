# UniFi, over the settings Toner reads from the console while it scans, not a backup: about("sites") is a list with an entry per site. A part
# or a setting that could not be read is left out of it, and the rule answers N/A for that, never a pass.
UNSEEN = "unseen"               # what a rule's function says of a site: it could not be read,
SKIP = "skip"                   # or the rule doesn't apply to it; else None, a finding, or warn(a lesser finding)
READ = "Toner could not read this setting with this login or key."
ADMIN = {"22": "SSH", "23": "Telnet", "135": "RPC", "445": "SMB", "3389": "Remote Desktop", "5900": "VNC", "5985": "WinRM", "5986": "WinRM"}


def over(look):
    """What `look` says of each site, as one answer. With more than one site a finding starts with the site's name."""
    sites = about("sites") or []
    bad, lesser, said = [], [], []
    for s in sites:
        got = look(s)
        said.append(got if type(got) == "string" else "")
        at = "%s: " % s["name"] if len(sites) > 1 else ""
        if type(got) == "tuple":
            lesser.append(at + got[1])
        elif got not in (None, UNSEEN, SKIP):
            bad.append(at + got)
    if bad:
        return joined(bad + lesser)
    if lesser:
        return warn(joined(lesser))
    if UNSEEN in said or not sites:
        return na(READ)
    return na(NOT_HERE) if all([x == SKIP for x in said]) else None


def named(networks):
    return ", ".join([w["name"] for w in networks])


def switch(s, key):
    """[a setting of the site], or [] when it could not be read."""
    settings = s.get("settings") or {}
    return [settings[key]] if key in settings else []


def wifi(s, broken):
    """(the site's Wi-Fi networks that `broken` says True of, whether it could not be told of one)."""
    said = [(w, broken(w)) for w in s["wlans"]]
    return [w for w, b in said if b == True], any([b == None for w, b in said])


def open_wifi():
    def look(s):
        if "wlans" not in s:
            return UNSEEN
        # (Protected Management Frames are required for Enhanced Open, which encrypts without a password)
        found, unsure = wifi(s, lambda w: w["security"] == "open" and w.get("pmf") != "required" if "security" in w else None)
        staff, guests = [w for w in found if not w["guest"]], [w for w in found if w["guest"]]
        text = "no password and no encryption on %s"
        if staff:
            return text % named(staff + guests)
        return warn(text % named(guests) + " (for guests)") if guests else UNSEEN if unsure else None
    return over(look)


def old_wifi():
    def look(s):
        if "wlans" not in s:
            return UNSEEN
        wep, unsure = wifi(s, lambda w: w["security"] == "wep" if "security" in w else None)
        old, _ = wifi(s, lambda w: w.get("security") not in ("wep", "open") and (w.get("wpa") in ("wpa1", "auto") or w.get("cipher") == "tkip"))
        found = (["WEP on " + named(wep)] if wep else []) + (["WPA1 or TKIP on " + named(old)] if old else [])
        return joined(found) if wep else warn(joined(found)) if old else UNSEEN if unsure else None
    return over(look)


def short_password():
    def look(s):
        if "wlans" not in s:
            return UNSEEN
        with_one = [w for w in s["wlans"] if w.get("security") == "wpapsk"]
        found = [w for w in with_one if w.get("short")]
        if found:
            return "the password of %s is shorter than 12 characters" % named(found)
        return UNSEEN if [w for w in with_one if "short" not in w] else None
    return over(look)


def pmf():
    def look(s):
        if "wlans" not in s:
            return UNSEEN
        found, unsure = wifi(s, lambda w: False if w.get("security") in ("open", "wep") else w["pmf"] == "disabled" if "pmf" in w else None)
        return "PMF is disabled on " + named(found) if found else UNSEEN if unsure else None
    return over(look)


def upnp():
    def look(s):
        if s.get("gateway") == False:
            return SKIP
        v = switch(s, "upnp")
        return UNSEEN if not v else "UPnP is on" if v[0] == True else None
    return over(look)


def ips():
    def look(s):
        if s.get("gateway") == False:
            return SKIP
        v = switch(s, "ips")
        return UNSEEN if not v or "gateway" not in s else "Intrusion Prevention is off" if v[0] == "disabled" else None
    return over(look)


def ssh():
    def look(s):
        v = switch(s, "ssh")
        return UNSEEN if not v else "Device SSH Authentication is on" if v[0] == True else None
    return over(look)


def snmp_community():
    def look(s):
        v, name = switch(s, "snmp"), switch(s, "community")
        if v == [True]:
            return UNSEEN if not name else "SNMP is on with the community %s" % name[0] if name[0] in ("public", "private") else None
        return None if v else UNSEEN
    return over(look)


def snmp_version():
    def look(s):
        v = switch(s, "snmp")
        return UNSEEN if not v else "SNMP version 1 and 2c is on" if v[0] == True else None
    return over(look)


def syslog():
    def look(s):
        v = switch(s, "syslog")
        return UNSEEN if not v else None if v[0] == True else "no SIEM or syslog server is set"
    return over(look)


def remote_ports(text):
    """The names of the services for administrators among ports written as 22, 22,3389 or 20-30."""
    found = []
    for part in text.replace(" ", "").split(","):
        ends = part.replace(":", "-").split("-")
        if not all([e.isdigit() for e in ends]):
            continue
        found += [what for port, what in ADMIN.items() if int(ends[0]) <= int(port) and int(port) <= int(ends[-1])]
    return unique(found)


def forwards():
    def look(s):
        if "forwards" not in s:
            return UNSEEN
        found = [(f, remote_ports(f["to"])) for f in s["forwards"] if not f["limited"]]
        return joined(["%s forwards %s from any address" % (f["name"], ", ".join(what)) for f, what in found if what])
    return over(look)


def l2tp():
    def look(s):
        if "vpns" not in s:
            return UNSEEN
        found = [v["name"] for v in s["vpns"] if v["type"] == "l2tp-server"]
        return "an L2TP VPN server is on: %s" % ", ".join(found) if found else None
    return over(look)
