# Windows, over the settings an agent reports, not a backup. value(part, key) gives [the value], with None in it for a value that was read and
# is not set (Windows' default then holds), or [] when it could not be read: the rule answers N/A for that, never a pass.
KEEP = 26100                    # Windows 11 24H2 and Server 2025: SMB signing is required when nothing is set (signs_by_default says which way)
TLS_KNOWN = 26200               # TLS 1.0 and 1.1 are on when nothing is set up to here (Microsoft's Schannel table); a newer build is not known
CG_DEFAULT = "Windows turns this on by itself on this version when the hardware allows it; Toner does not read whether it is running."
SMB1_ON = "SMBv1 is on: remove the FS-SMB1 feature, or set LanmanServer\\Parameters\\SMB1 to 0 and mrxsmb10\\Start to 4"


def reg(key):
    return value("reg", key)


def build():
    m = match(r"\s*(\d+)", str(about("build") or ""))
    return int(m[1]) if m else None


def product():
    return str(about("product") or "").lower()


def answer(bad, unread, message):
    """The finding when something is wrong, N/A when nothing is wrong but something could not be read, else None."""
    return message if bad else na(UNREAD) if unread else None


def shown(v):
    return "not set" if v == None else str(v)


def smb1():
    start, server = reg("Smb1ClientStart"), reg("Smb1Server")
    if not start:
        return na(UNREAD)
    if start[0] != None and start[0] != 4:
        return SMB1_ON
    gone = start[0] == None                     # mrxsmb10 is gone: the feature was removed, so an unset server value is not on; one set to on still is
    return answer(server and (not gone if server[0] == None else server[0] != 0), not server, SMB1_ON)


def signs_by_default(who):
    """Whether SMB signing is required when nothing is set: from build 26100 what a computer sends, and on Windows 11 but not on Server what it
    receives; Home requires neither. None when the build, or for `server` the edition, is not known."""
    number, edition = build(), product()
    if number == None:
        return None
    if number < KEEP or edition.endswith(" home") or " home " in edition:
        return False
    return True if who == "client" else "server" not in edition if edition else None


def smb_signing():
    bad, unread = [], False
    for who, key in (("server", "SmbServerSigning"), ("client", "SmbClientSigning")):
        v = reg(key)
        required = None if not v else v[0] != 0 if v[0] != None else signs_by_default(who)
        if required == None:
            unread = True
        elif not required:
            bad.append(who)
    who = ", ".join(bad)
    return answer(bad, unread, "RequireSecuritySignature is off on %s: set Microsoft network %s: Digitally sign communications (always) to Enabled" % (who, who))


def llmnr():
    v = reg("LlmnrMulticast")
    return answer(v and v[0] != 0, not v, "EnableMulticast is not 0: set Turn off multicast name resolution to Enabled (DNS Client policy)")


def ntlm():
    v = reg("LmCompatibilityLevel")
    if not v:
        return na(UNREAD)
    level = 3 if v[0] == None else v[0]
    message = "LmCompatibilityLevel %d: set Network security: LAN Manager authentication level to Send NTLMv2 response only. Refuse LM & NTLM (5)" % level
    return None if level >= 5 else warn(message) if level >= 3 else message         # 3, the default, already sends NTLMv2 only


def lsa_protection():
    v = reg("RunAsPPL")
    return answer(v and v[0] not in (1, 2), not v, "RunAsPPL is %s: set it to 1 under Lsa" % (shown(v[0]) if v else ""))


def wdigest():
    v = reg("WDigestLogonCredential")
    return answer(v == [1], not v, "UseLogonCredential is 1: set it to 0 (SecurityProviders\\WDigest)")


def credential_guard():
    dc, joined_domain, edition = about("dc"), about("joined"), product()
    if dc == True or joined_domain == False or search(r"windows \d+ (pro|home)\b", edition):        # those editions do not have it
        return na(NOT_HERE)
    policy, lsa = reg("CredGuardPolicy"), reg("CredGuardLsa")
    if dc == None or joined_domain == None:
        return na(UNREAD)
    if policy in ([1], [2]) or lsa in ([1], [2]):
        return None
    if not policy or not lsa:
        return na(UNREAD)
    if policy == [None] and lsa == [None]:
        by_default = KEEP if "server" in edition else 22621 if search(r"enterprise|education", edition) else None
        if by_default and (build() or 0) >= by_default:
            return na(CG_DEFAULT)
    return "LsaCfgFlags is %s: turn on Credential Guard Configuration (Device Guard policy)" % shown(policy[0] if policy[0] != None else lsa[0])


def firewall():
    profiles = about("firewall")
    if type(profiles) != "list" or not profiles:
        return na(UNREAD)
    off = [p["name"] for p in profiles if not p.get("on")]
    return ", ".join(off) + " off: turn on Windows Defender Firewall for those profiles" if off else None


def rdp_nla():
    policy, listener, deny = reg("RdpNlaPolicy"), reg("RdpNlaTcp"), reg("RdpDenyConnections")
    if not policy or (policy == [None] and not listener):
        return na(UNREAD)
    asked = policy[0] if policy[0] != None else listener[0]
    if asked == None or asked != 0 or deny == [1]:      # nothing set: NLA is the default
        return None
    return answer(deny, not deny, "UserAuthentication is off on RDP-Tcp: set Require user authentication for remote connections by using Network Level Authentication to Enabled")


def uac():
    v = reg("EnableLUA")
    return answer(v == [0], not v, "EnableLUA is 0: set User Account Control: Run all administrators in Admin Approval Mode to Enabled")


def guest():
    v = value("policy", "EnableGuestAccount")
    return answer(v == [1], not v, "Guest is enabled: set Accounts: Guest account status to Disabled")


def reversible():
    v = value("policy", "ClearTextPassword")
    return answer(v == [1], not v, "ClearTextPassword is 1: set Store passwords using reversible encryption to Disabled")


def policy_check(checks, message):
    """checks: (setting, whether a value of it is wrong)."""
    bad, unread = [], False
    for key, is_wrong in checks:
        v = value("policy", key)
        if not v:
            unread = True
        elif is_wrong(v[0]):
            bad.append("%s %s" % (key, v[0]))
    return answer(bad, unread, ", ".join(bad) + ": " + message)


def password():
    return policy_check((("MinimumPasswordLength", lambda v: v < 14), ("PasswordComplexity", lambda v: v == 0), ("PasswordHistorySize", lambda v: v < 24)),
                        "set Account Policies > Password Policy to length 14, complexity on and history 24")


def lockout():
    return policy_check((("LockoutBadCount", lambda v: v == 0 or v > 10), ("LockoutDuration", lambda v: v >= 0 and v < 15), ("ResetLockoutCount", lambda v: v < 15)),
                        "set Account Lockout Policy to 10 attempts or fewer, with duration and reset at 15 minutes or more")


BOTH = ["success", "failure"]
# (subcategory, the part of its GUID that differs, what it must audit)
AUDIT_LOGON = [("Credential Validation", "923F", BOTH), ("Logon", "9215", BOTH), ("Logoff", "9216", ["success"]), ("Special Logon", "921B", ["success"]),
               ("Account Lockout", "9217", ["failure"])]
AUDIT_CHANGES = [("User Account Management", "9235", BOTH), ("Security Group Management", "9237", ["success"]), ("Audit Policy Change", "922F", BOTH),
                 ("Sensitive Privilege Use", "9228", BOTH), ("Process Creation", "922B", ["success"]), ("Security State Change", "9210", ["success"]),
                 ("Security System Extension", "9211", ["success"]), ("System Integrity", "9212", BOTH)]
AUDITED = {"no auditing": [], "success": ["success"], "failure": ["failure"], "success and failure": BOTH}        # auditpol's English text only


def audit(categories, message):
    bad, unread = [], False
    for name, part, needed in categories:
        v = value("audit", "{0CCE%s-69AE-11D9-BED3-505054503030}" % part)
        got = AUDITED.get(str(v[0]).strip().lower()) if v else None
        if got == None:                         # not read, or text on a non-English Windows
            unread = True
        elif not all([n in got for n in needed]):
            bad.append(name)
    return answer(bad, unread, ", ".join(bad) + ": " + message)


def audit_logon():
    return audit(AUDIT_LOGON, "set Advanced Audit Policy for Logon/Logoff and Account Logon to the needed Success or Failure")


def audit_changes():
    return audit(AUDIT_CHANGES, "set Advanced Audit Policy for Account Management, Policy Change, Privilege Use, Detailed Tracking and System to the needed Success or Failure")


def defender():
    d = about("defender")
    if type(d) != "dict" or "realtime" not in d:
        return na(UNREAD)
    if d["realtime"]:
        return None
    mode = str(d.get("mode", "")).strip().lower()
    if "passive" in mode:                       # another antivirus has Defender passive
        return None
    return answer(mode == "normal", mode != "normal", "Real-time protection off: turn on Microsoft Defender real-time protection")      # empty or unknown: not a pass


def tls():
    bad, unread, number = [], False, build()
    for version, key in (("TLS 1.0", "Tls10Server"), ("TLS 1.1", "Tls11Server")):
        v = reg(key)
        if not v or (v[0] == None and (number == None or number > TLS_KNOWN)):
            unread = True
        elif v[0] != 0:                         # a DWORD of 2^31 or more can read negative; not set is on
            bad.append(version)
    return answer(bad, unread, "%s on: set Enabled to 0 under %s" % (", ".join(bad), " and ".join(["SCHANNEL\\Protocols\\%s\\Server" % v for v in bad])))


def not_a_dc():
    """None on a domain controller, else the N/A answer: another computer is not asked, and one that did not say cannot be told."""
    dc = about("dc")
    return None if dc == True else na(NOT_HERE) if dc == False else na(UNREAD)


def ldap_signing():
    if not_a_dc():
        return not_a_dc()
    v, enforce, number = reg("LdapServerIntegrity"), reg("LdapServerEnforce"), build()
    if v == [2]:
        return None
    if not v or number == None:
        return na(UNREAD)
    if number >= KEEP:                          # Server 2025: its enforcement setting comes first, and with neither set signing is required
        if enforce == [1] or (enforce == [None] and v == [None]):
            return None
        if not enforce:
            return na(UNREAD)
    return "LDAPServerIntegrity is %s: set Domain controller: LDAP server signing requirements to Require signing" % shown(v[0])


def spooler():
    if not_a_dc():
        return not_a_dc()
    v = reg("SpoolerStart")                     # not set: the service is not installed
    return answer(v and v[0] not in (4, None), not v, "The Print Spooler service is on: set it to Disabled on domain controllers")
