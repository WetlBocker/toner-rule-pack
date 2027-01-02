# MikroTik, over `/export`, which prints non-default values only: a service stays on until a line says otherwise. The export leaves users out,
# so no rule reads them. commands(path) gives [{"verb", "args", "set": {setting: value}}], settings(path) what the `set` lines add up to.


def service_settings():
    """{service: its settings}; each service is named first, or by `[ find name=x ]`."""
    out = {}
    for c in commands("/ip service"):
        if c["verb"] != "set":
            continue
        named = c["set"].get("name") or ("" if c["args"].startswith("[") else c["args"].split()[0])
        for n in named.split(","):
            out.setdefault(n, {}).update(c["set"])
    return out


def is_on(services, name):
    """A service is on unless `disabled=yes`; www-ssl is off until `disabled=no`."""
    disabled = services.get(name, {}).get("disabled")
    return disabled == "no" if name == "www-ssl" else disabled != "yes"


def telnet_http():
    services = service_settings()
    on = ",".join([n for n in ("telnet", "ftp", "www") if is_on(services, n)])
    return "%s not disabled: /ip service disable %s" % (on, on) if on else None


def api():
    return "api not disabled: /ip service disable api" if is_on(service_settings(), "api") else None


def service_address():
    services = service_settings()
    bad = [n for n in ("ssh", "winbox", "api-ssl", "www-ssl") if is_on(services, n)
           and not (services.get(n, {}).get("address") or services.get(n, {}).get("available-from"))]
    return ", ".join(bad) + " without a source address: set address (available-from on RouterOS 7.24 and later) under /ip service" if bad else None


def mac_server():
    # a named list such as LAN passes; missing means the default, all
    bad = any([settings(p).get("allowed-interface-list", "all") == "all" for p in ("/tool mac-server", "/tool mac-server mac-winbox")])
    return "allowed-interface-list all: /tool mac-server set allowed-interface-list=none and /tool mac-server mac-winbox set allowed-interface-list=none" if bad else None


def proxy():
    on = [(n, p) for n, p in (("proxy", "/ip proxy"), ("socks", "/ip socks"), ("upnp", "/ip upnp")) if setting(p, "enabled") == "yes"]
    return "%s on: set enabled=no under %s" % (", ".join([n for n, _ in on]), ", ".join([p for _, p in on])) if on else None


def drops_rest(rule):
    """A drop rule that closes the input chain: it takes everything, or everything from an interface, but a named source or known connections.
    One narrowed to a protocol, a port, a bad source or invalid packets does not."""
    if rule.get("chain") != "input" or rule.get("action") != "drop" or rule.get("disabled") == "yes":
        return False
    for k, v in rule.items():
        if k in ("chain", "action", "disabled", "comment", "log", "log-prefix", "in-interface", "in-interface-list"):
            continue
        if k in ("src-address", "src-address-list", "connection-state") and v.startswith("!"):
            continue
        if (k, v) != ("connection-state", "new"):
            return False
    return True


def added(path):
    return [c["set"] for c in commands(path) if c["verb"] == "add"]


def input_closed(ip):
    return any([drops_rest(r) for r in added(ip + " firewall filter")])


def firewall():
    return None if input_closed("/ip") else "no drop rule in chain=input: add one under /ip firewall filter"


def ipv6_firewall():
    # an export without IPv6 addresses has IPv6 unused: link-local only
    used = any([a.get("disabled") != "yes" for a in added("/ipv6 address") + added("/ipv6 dhcp-client")])
    if not used or setting("/ipv6 settings", "disable-ipv6") == "yes" or input_closed("/ipv6"):
        return None
    return "no drop rule in chain=input: add one under /ipv6 firewall filter, or set disable-ipv6=yes under /ipv6 settings"


def drops_dns(rule):
    """A drop rule for port 53 alone closes DNS too."""
    return rule.get("protocol") == "udp" and "53" in rule.get("dst-port", "").split(",") \
        and drops_rest({k: v for k, v in rule.items() if k not in ("protocol", "dst-port")})


def dns():
    if setting("/ip dns", "allow-remote-requests") != "yes" or input_closed("/ip") or any([drops_dns(r) for r in added("/ip firewall filter")]):
        return None
    return "allow-remote-requests is on with no drop rule in chain=input: add one, or set allow-remote-requests=no under /ip dns"


def communities():
    """The SNMP communities when SNMP is on: the built-in `public` (changed by `set [ find default=yes ]`, or removed), then each `add`."""
    if setting("/snmp", "enabled") != "yes":
        return []
    built_in = [{"name": "public"}]
    others = []
    for c in commands("/snmp community"):
        if c["verb"] == "add":
            others.append(c["set"])
        elif c["set"].get("default") == "yes" and built_in:
            if c["verb"] == "set":
                built_in[0].update(c["set"])
            else:
                built_in = []
    return built_in + others


def snmp_public():
    bad = []
    found = communities()
    for c in found:
        problems = ["name is public or private"] if c.get("name", "").lower() in ("public", "private") else []
        if c.get("write-access") == "yes":
            problems.append("write-access=yes")
        if problems:
            bad.append("community %s: %s" % (community_name(c.get("name")), " and ".join(problems)))
    if not bad and any([c.get("name") == "<masked>" for c in found]):
        return na("whether it is public or private cannot be told, " + MASKED)
    return "; ".join(bad) + ": rename the community and set write-access=no under /snmp community" if bad else None


def snmp_addresses():
    found = communities()
    bad = [c for c in found if any([a in ("0.0.0.0/0", "::/0") for a in c.get("addresses", "0.0.0.0/0").split(",")])]
    return "%d of %d communities on 0.0.0.0/0: set addresses= under /snmp community" % (len(bad), len(found)) if bad else None


def snmp_v2c():
    bad = [c for c in communities() if c.get("security", "none") not in ("authorized", "private")]
    return count(bad, "community", "communities") + " without security=authorized or private: set security= and authentication-protocol= under /snmp community" if bad else None


def syslog():
    for c in commands("/system logging action"):    # an added remote action, or RouterOS's built-in `remote` action given an address
        if c["verb"] == "add" and c["set"].get("target") == "remote":
            return None
        if c["verb"] == "set" and c["set"].get("remote", "0.0.0.0") not in ("0.0.0.0", "::", "0.0.0.0:514"):
            return None
    return "no remote logging action: add target=remote under /system logging action and use it in /system logging"
