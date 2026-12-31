# How a rule is written

A rule is an entry in `rules/<vendor>.yaml`:

```yaml
- id: http
  name: 'HTTP server on'
  severity: FAIL
  platforms: [cisco_ios, cisco_xe]      # left out: every platform of the vendor
  why: 'The web server sends sign-ins and pages in clear text.'
  fix: 'no ip http server'
  links: [iosxe-hardening]              # pages named under sources, at the top of the file
  plain:                                # a FAIL rule only
    problem: 'Device web pages without encryption'
    meaning: 'Someone on the network can read the password.'
  added: '2027.01.15'                   # the version a new rule comes in
  check:                                # or  script: name_of_a_function
    forbid: 'ip http server$'
    finding: 'ip http server is on'
```

| Line | What it has to be |
|---|---|
| `id` | Short, lower case, unique across all vendors. It starts with the vendor's letters (`fg`, `pa`, `jn`, `ar`, `hp`, `mt`, `uf`, `vc`, `esx`, `win`; Cisco has none). Never shown |
| `name` | What is wrong, as a person would say it, in a few words. Shown in results, reports and Settings |
| `severity` | `FAIL` when it lets someone in or gives a password away by itself. `WARN` when it makes that easier, or hides that it happened |
| `platforms` | Cisco: `cisco_ios`, `cisco_xe`, `cisco_nxos`, `cisco_asa`. Aruba: `aruba_aoscx`, `aruba_osswitch`. The others have one platform |
| `why` | What can happen, in one or two plain sentences |
| `fix` | The command or setting, with the version it needs when that matters, and a warning when it can cut someone off |
| `links` | At least one page of the vendor that says so. Open it and read it before adding it |
| `plain` | How a report for more than 40 devices says it to someone who doesn't know the setting |

## A simple check

    require: 'pattern'      the finding is given when this is not there. A list: when none of them is
    forbid: 'pattern'       the finding is given when this is there
    setting: [...]          the value of a setting, with is: or is_not: (a value or a list), and default: for when it isn't written
    when: 'pattern'         only asked when this is there
    finding: 'text'         {value} in it is the setting's value

What a pattern or a setting is depends on the vendor's format: see [functions.md](functions.md).

## A function

Anything else is a function without arguments in `rules/<vendor>.star`. It returns

- `None` when the rule is kept,
- a text, the finding, when it isn't,
- `warn("text")` for a lesser finding of a FAIL rule,
- `na(NOT_HERE)` when the rule doesn't apply to the device (it then has no row), or `na("why")` when it can't be told.

A finding says what was found, and where, so that it can be checked: `line vty 0 4: transport input telnet`. Quote configuration lines with
`quote()`, which hides secrets, and name a community with `community_name()`. A stored backup hides secrets as `<masked>`: when the answer
depends on one, say `na("whether ... cannot be told, " + MASKED)`. Never guess, and never answer that a rule is kept because
something couldn't be read.

A pattern runs without a time limit, so don't nest repeats (`(a+)+`).

## Samples

`samples/<vendor>.yaml` has at least one configuration that breaks each rule and one that keeps it. Add one for every other answer the
function can give. Keep them short, but with the lines that matter: a sample that passes because it is empty shows nothing. Addresses,
names and secrets in samples are made up.

## What must never change

People switch rules off by `id`, and accept findings by the rule's `name` and the exact text of the finding.

- **An id and its name stay** once published. `published.txt` holds them all, and `check.py` compares.
- **Changing the text of a finding ends the acceptances** people gave it, and it then counts as a new finding. Do it only when the text is wrong. The samples show
  every text, so a change is visible in the pull request.
- **A rule that is no longer right** can be corrected under its id. To take one out, delete it and its samples and add ` | retired` to its
  line in `published.txt`. Its id is never used again.
- **A new rule** gets `added:` with the version it comes in. It is switched on for everyone when it arrives, so think about how many
  devices it will newly mark.
