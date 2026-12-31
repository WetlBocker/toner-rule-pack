# What a rule's function can ask

Scripts are [Starlark](https://github.com/bazelbuild/starlark/blob/master/spec.md). Toner reads `common.star`, then the vendor's file. They
can call the functions there and the ones below, and nothing else: no files, network, clock or `load`. `core/ruleformats.py` and
`core/rulerun.py` in Toner are where these come from.

`level` in `rules/pack.yaml` is the version of this list. When a rule needs a function that isn't here, Toner has to learn it first
(`rulerun.LEVEL` goes up there), and only then can `level` go up here. A Toner that is older then keeps the rules it has.

## Everywhere

| | |
|---|---|
| `platform` | The device's platform, such as `cisco_nxos` |
| `masked` | `True` when the configuration has hidden secrets in it |
| `match(pattern, text)`, `search(pattern, text)` | A regular expression (Python's), at the start or anywhere: `[all of it, group 1, ...]` or `None`. `(?i)` for any case |
| `pick(pattern, items)` | The items that begin like the pattern, in any case |
| `quote(line)` | The line as a finding may show it, with secrets hidden |
| `community_name(name)` | `public`, `private`, or `<masked>` for any other |
| `is_public_ip(address)` | Whether it is an address on the internet |
| `MASKED`, `UNREAD`, `NOT_HERE`, `NOT_SWITCH` | Toner's own words for `na()`. The last two leave the row out |

From `common.star`: `na`, `warn`, `unique`, `first`, `number`, `count`, `some_of`, `joined`, `as_list`.

`present(...)` is there for every format, for `require`, `forbid` and `when` of a simple check. `setting(...)` is what its `setting` asks.

## `cisco`, `arista`, `aruba`: lines

| | |
|---|---|
| `lines(pattern)` | The lines that begin like the pattern, in any case |
| `blocks(start)` | `[[header line, [the indented lines under it]], ...]` for the lines that start with exactly `start` |
| `present(pattern)` | Whether there is such a line |

## `fortios`: sections

FortiOS prints only what differs from the default. What isn't there is the default.

| | |
|---|---|
| `setting(section, key)` | A `set` line directly in `config <section>`, or `None` |
| `entries(section)` | Each `edit`: `[{"name": ..., "own": the name without its VDOM, "set": {key: value}}]` |
| `own(section)` | The section's own settings, once per VDOM: `[{key: value}]` |
| `present(section)` | Whether the section has any `edit` |

## `panos`: XML

| | |
|---|---|
| `find(path)`, `find(path, inside)` | The elements at an [ElementTree path](https://docs.python.org/3/library/xml.etree.elementtree.html#supported-xpath-syntax), from the top or inside one that was found |
| `text(path)`, `text(path, inside)` | The text of the first one, or `None`. `text("", element)` is an element's own |
| `name(element)` | Its `name` |
| `setting(path)`, `present(path)` | The text; whether it is there |

## `junos`: statements

Every statement as its words from the top. Inactive ones are left out, and what a group gives through `apply-groups` is included.

| | |
|---|---|
| `has("system", "services", "telnet")` | Whether there is a statement that begins so |
| `under("snmp", "community")` | The rest of each such statement, as words |
| `names("snmp", "community")` | The first word of each, once |
| `present("system services telnet")` | `has`, as one text |

## `routeros`: an export

RouterOS exports only what differs from the default, without users.

| | |
|---|---|
| `commands(path)` | `[{"verb": "add", "args": the rest of the line, "set": {key: value}}]` under a path such as `/ip service` |
| `settings(path)`, `setting(path, key)` | Every `set` there put together; one of them, or `None` |
| `present(path)` | Whether there is anything under it |

## `windows`: what the agent reported

| | |
|---|---|
| `value(part, key)` | `[the value]`, where `None` is read but not set, or `[]` when it could not be read. Parts: `reg`, `policy`, `audit` and others (Toner's `core/winsettings.py`) |
| `about(key)` | Something said about the computer, such as `dc` or `product` |
| `present(key)` | Whether it was reported |

A Windows setting that isn't in the snapshot can't be asked for: the agent has to report it first, which is a change in Toner.

## `settings`: what Toner reads while it scans

UniFi, vCenter and ESXi have no backup to read. Toner asks the console or vCenter for these settings (`core/livesettings.py` there, which has
the whole list). The functions are those of `windows`. What is left out could not be read, so answer `na()` for it. Needs level 2.

| `about(...)` | |
|---|---|
| UniFi: `sites` | An entry per site: `name`, `gateway` (whether it has one), `settings` (`ssh`, `upnp`, `ips`, `syslog`, `snmp`, `snmpv3`, `community`), `wlans` (`name`, `guest`, `security`, `wpa`, `cipher`, `wpa3`, `mixed`, `pmf`, `short`), `vpns` (`name`, `type`), `forwards` (`name`, `port`, `to`, `limited`). Only what is switched on |
| vCenter: `appliance` | `ssh`, `shell`, `time`, `tls`, and how many there are of `syslog`, `ntp`, `backups` and `firewall` |
| vCenter: `groups` | The distributed port groups: `name`, and whether they accept `promiscuous`, `mac` and `forged` |
| ESXi: `options` | Advanced settings by their full name |
| ESXi: `services` | `TSM-SSH`, `TSM`, `ntpd`, `ptpd`, `slpd`, `snmpd`: `running`, `policy` (`on` starts with the host) |
| ESXi: the others | `lockdown`, `joined` (to a domain), `time_servers`, `incoming_blocked`, `open_to_all`, `snmp` (`on`, `communities`), `switches` (standard switches and port groups, as `groups`) |

No secret is in it: `short` only says that a Wi-Fi password has fewer than 12 characters, and a community is `public`, `private` or `other`.

## Where Starlark isn't Python

There is no `is`, `while`, `try`, `import`, set or generator expression. Comparisons can't be chained (`0 < x < 10`). Texts next to each other
aren't joined. In an f-string only plain names can stand between the braces, so use `%`. What a function above returns as a pair arrives as a list.
