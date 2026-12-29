# What the scripts of every vendor share. Toner reads this file first, then the vendor's own.


def na(reason):
    """The rule can't be answered, or doesn't apply: shown as N/A with the reason."""
    return ("na", reason)


def warn(reason):
    """A lesser finding of a FAIL rule."""
    return ("warn", reason)


def unique(items):
    """The items once each, in order."""
    return list({i: True for i in items})


def first(pattern, items):
    """Group 1 of the first item that `pattern` fits, or None."""
    for i in items:
        m = match(pattern, i)
        if m:
            return m[1]
    return None


def number(text, otherwise):
    return int(text) if text != None and text.isdigit() else otherwise


def count(items, one, many):
    return "%d %s" % (len(items), one if len(items) == 1 else many)


def some_of(bad, every, what, example):
    return "%d of %d %s: %s" % (len(bad), len(every), what, example)


def joined(findings):
    """The findings as one, or None (the rule is kept) when there are none."""
    return "; ".join(findings) or None


def as_list(value):
    return value if type(value) == "list" else [value]


def simple(check):
    """A rule that needs no script (`check:` in a vendor's .yaml).
    when: only asked when this is present.   require / forbid: this must be, or must not be, there (a list of require: any one will do).
    setting with is / is_not: its value, or `default` when it isn't written."""
    if "when" in check and not present(check["when"]):
        return None
    value = ""
    if "require" in check:
        kept = any([present(x) for x in as_list(check["require"])])
    elif "forbid" in check:
        kept = not any([present(x) for x in as_list(check["forbid"])])
    else:
        value = setting(*check["setting"])
        value = check.get("default", "") if value == None else value
        kept = value in as_list(check["is"]) if "is" in check else value not in as_list(check["is_not"])
    return None if kept else check["finding"].replace("{value}", value)
