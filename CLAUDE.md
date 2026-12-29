# Working on these rules

Read [docs/rules.md](docs/rules.md) before changing a rule, and [docs/functions.md](docs/functions.md) before writing a function.
For the scheduled look for new rules, follow [docs/research.md](docs/research.md).

- Run `python tools/check.py` after every change (a copy of Toner has to be beside this folder, or named). Everything has to be right before a commit.
- Never change the id or the name of a published rule. Change the text of a finding only when it is wrong.
- Every rule links to a page of its vendor that was opened and read. Nothing is copied from CIS Benchmarks.
- A sample is never changed just to make the check pass. Work out which of the two is right.
- Work on a branch and open a pull request. Never merge it, approve a release, or create, read or ask for the signing key.
- Plain words and full sentences in `name`, `why`, `fix` and findings: people read them in Toner.
