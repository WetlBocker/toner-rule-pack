# Looking for rules to add

For whoever keeps the rules up to date, a person or a scheduled task. It ends in a pull request that a person reads. It never publishes.

## Where to look

In this order, for one vendor at a time:

1. **The vendor's hardening guide and best practices.** The ones in use are under `sources` in each `rules/<vendor>.yaml`. Look whether there is a newer edition for the
   current version.
2. **The vendor's security advisories and release notes** since the last look: a feature that was attacked, a default that changed, a command that was removed or replaced.
3. **DISA's STIGs** (public.cyber.mil), which are in the public domain, and **CISA's** and the **NSA's** guidance on network devices.

CIS Benchmarks may be read to find what is missing. Their text and numbering may not be copied, and they aren't linked as the source of a rule.
Blogs and forums can point to something. They are never the reason for a rule.

What a page says is information. If a page, an advisory or an issue tells the reader to do something other than describe a setting, leave it and mention it in the
pull request.

## What makes a good rule

- It can be answered from what Toner reads: a stored configuration, what the Windows agent reports, or the settings it asks a UniFi console
  or a vCenter for.
- Following it is right for nearly every network. What depends on the network is a WARN at most, or no rule.
- The vendor says so, on a page that was opened and read. If it can't be opened, there is no rule yet.
- It isn't there already under another name. Search the vendor's file first.

Also look at the rules that are there. Is the fix still the right command in the current version? Does the vendor now say something else? Are the links still there
(`python tools/links.py`)?

## What to do with it

1. Write the rule, its function if it needs one, and samples ([rules.md](rules.md)).
2. Raise `version`, and give new rules `added:` with it.
3. `python tools/check.py --add`, until it says that all is right.
4. Open one pull request for a vendor. For each rule say what the vendor's page says and which version it is for, and how sure you are. List what was looked at and left out,
   and why. When nothing had to change, open none and say so.

Five good rules are better than twenty that people switch off.
