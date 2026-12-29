# Publishing

1. A pull request changes the rules and raises `version` in `rules/pack.yaml`: the day, such as `'2027.01.15'`, or `'2027.01.15.1'` for a second one that day.
2. The checks pass, and it is merged.
3. The **Release** workflow starts by itself and waits for approval. Approving it signs the rules and publishes them as a release. When something else is merged
   meanwhile, that run is cancelled and a new one waits, with both changes in it. It can also be started by hand, under Actions.
4. Toner finds them before its next scan, once a day unless Settings > Scanning there says otherwise.

Nothing is published while `version` is one that was published before, and Toner refuses rules that are older than those it had. To take back a release,
publish the older rules under a higher version.

## The signing key, once

Toner uses only rules signed with a key it carries. Whoever holds the private half can publish rules, so it belongs to a person and never into this repository, a
chat or an issue.

1. On your own computer: `python tools/sign.py new <a file outside the repository>`. It prints the public half.
2. GitHub, Settings > Environments > New environment, `release`. Add yourself under **Required reviewers**, and allow deployments from `main` only.
3. In that environment, add the secret `TONER_RULES_KEY` with the text of the file. Keep the file offline.
4. Add the public half to `keys.txt` here and to `KEYS` in Toner's `core/rulepack.py`. From the Toner release that carries it on, rules are downloaded.

While the secret isn't there, the Release workflow says so and publishes nothing.

To change the key, ship a Toner that carries the new public half beside the old one first, and change the secret once people have it.

## The copy in Toner

Toner brings the rules in `core/data/rules.json`. Before a Toner release, bring it up to date from a checkout of the published version:

    python tools/build.py ../toner/core/data/rules.json
