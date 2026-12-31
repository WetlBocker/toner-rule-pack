# Toner's hardening rules

What [Toner](https://github.com/WetlBocker/toner) looks for when it reads a device's configuration: about 200 rules for Cisco (IOS, IOS XE,
NX-OS, ASA), FortiGate, Palo Alto, Juniper, Arista, HPE Aruba, MikroTik, UniFi, VMware (vCenter and ESXi) and Windows. Each has a reason, a
fix and the vendor's own page.

They are kept here so that they can be updated without a new Toner. A release is one signed file, `toner-rules.json`. Toner brings a copy
of the rules, looks for a newer release before it scans, and uses it only when it is signed with a key Toner carries.

| Where | What |
|---|---|
| `rules/<vendor>.yaml` | The rules of a vendor: name, severity, reason, fix, links, and either a simple check or the name of a function |
| `rules/<vendor>.star` | Those functions, in [Starlark](https://github.com/bazelbuild/starlark), a small Python-like language that can do nothing but work out an answer |
| `rules/pack.yaml` | The version |
| `samples/<vendor>.yaml` | Configurations and the exact answer each one has to get |
| `published.txt` | Every rule that was ever published |
| `tools/` | Building, testing, signing |

## Changing something

    git clone https://github.com/WetlBocker/toner ../toner
    python -m pip install --require-hashes --only-binary=:all: -r ../toner/requirements.lock
    python tools/check.py

`check.py` builds the rules and runs every sample with Toner's own code. It is what GitHub runs for a pull request.

- [How a rule is written, and what must never change](docs/rules.md)
- [What a rule's function can ask](docs/functions.md)
- [Looking for rules to add: sources, and what to do with them](docs/research.md)
- [Publishing a release, and the signing key](docs/publishing.md)

## Licence

GPL-3.0, like Toner. The reasons and fixes are written for this repository. The vendors' guides are linked, not copied.
