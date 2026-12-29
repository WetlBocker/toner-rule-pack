"""Tests the rules with Toner's own code. Run it after every change; GitHub runs it for every pull request.

    python tools/check.py [folder]      the folder of a copy of github.com/WetlBocker/toner (else the one in TONER, else ../toner)
    python tools/check.py --add         also writes new rules into published.txt

It needs Toner's requirements and PyYAML. It checks that:
- the pack can be built, and Toner accepts it;
- every sample in samples/ gets exactly the answer written there, and no rule fails while it is worked out;
- every rule has a sample that breaks it and one that keeps it;
- every rule that was published is still there under the same name, or marked as retired (published.txt);
- a rule that isn't in published.txt says when it was added."""
import json
import os
import sys
import tempfile
from pathlib import Path

import build

ROOT = build.ROOT
PUBLISHED = ROOT / "published.txt"
SAMPLE = {"rule", "platform", "answer", "finding", "config"}


def toner(args):
    folder = Path(args[0] if args else os.environ.get("TONER") or ROOT.parent / "toner").resolve()
    if not (folder / "core" / "rulepack.py").is_file():
        raise SystemExit(f"{folder} is not a copy of Toner with core/rulepack.py. Name its folder, or clone github.com/WetlBocker/toner beside this one.")
    own = tempfile.mkdtemp()                                   # Toner's settings, away from an installed one's
    os.environ.update(NETCHECK_DB=os.path.join(own, "check.db"), APPDATA=own, QT_QPA_PLATFORM="offscreen")
    sys.path.insert(0, str(folder))
    from core import rulepack, rulerun
    return rulepack, rulerun


def names(data):
    return {r["id"]: r["name"] for v in data["vendors"] for r in v["rules"]}


def published():
    lines = [l for l in PUBLISHED.read_text("utf-8").splitlines() if l and not l.startswith("#")] if PUBLISHED.is_file() else []
    return {i: (name, bool(rest)) for i, name, *rest in (l.split(" | ") for l in lines)}


def check_names(data, add):
    now, had, wrong = names(data), published(), []
    for i, (name, retired) in had.items():
        if retired and i in now:
            wrong.append(f"{i}: this id was retired, and is never used again")
        elif retired:
            continue
        elif i not in now:
            wrong.append(f"{i}: it was published and is gone. Put it back, or retire it (docs/rules.md)")
        elif now[i] != name:
            wrong.append(f"{i}: its name was published as {name!r} and is now {now[i]!r}")
    new = [r for v in data["vendors"] for r in v["rules"] if r["id"] not in had]
    if len(had):
        wrong += [f"{r['id']}: a new rule needs `added:` with the version it comes in" for r in new if r.get("added") != data["version"]]
    if new and add and not wrong:
        with open(PUBLISHED, "a", encoding="utf-8", newline="\n") as f:
            f.writelines(f"{r['id']} | {r['name']}\n" for r in new)
        print(f"published.txt: {len(new)} added")
    elif new:
        wrong += [f"{r['id']}: not in published.txt yet (tools/check.py --add writes it)" for r in new]
    return wrong


def check_samples(data, pack, rulerun):
    wrong, count = [], 0
    for file, v in zip(build.read(build.RULES / "pack.yaml")["vendors"], pack.vendors):
        rules, seen = {r.id: r for r in v.rules}, set()
        for n, s in enumerate(build.read(ROOT / "samples" / f"{file}.yaml"), 1):
            at = f"samples/{file}.yaml, number {n} ({s.get('rule')})"
            if set(s) - SAMPLE or s.get("rule") not in rules:
                wrong.append(f"{at}: no such rule, or a line that isn't one of {', '.join(sorted(SAMPLE))}")
                continue
            want = (s["answer"], s.get("finding", rulerun.KEPT))
            try:
                got = rulerun.run(pack.common, v._replace(rules=(rules[s["rule"]],)), s["config"], s.get("platform", ""), strict=True)[0][1:]
            except Exception as e:
                got = (type(e).__name__, str(e))
            count += 1
            seen.add((s["rule"], want[0] == "OK" and "keeps" or want[0] in ("WARN", "FAIL") and "breaks"))
            if tuple(got) != want:
                wrong.append(f"{at}:\n    wanted {want}\n    got    {tuple(got)}")
        wrong += [f"samples/{file}.yaml: no sample that {what} the rule {i}" for i in rules for what in ("breaks", "keeps") if (i, what) not in seen]
    print(f"{count} samples")
    return wrong


def main(args):
    add = "--add" in args
    rulepack, rulerun = toner([a for a in args if a != "--add"])
    try:
        data = build.pack()
        pack = rulepack.parse(json.loads(build.text(data)))
        wrong = check_samples(data, pack, rulerun) + check_names(data, add)
    except (build.Wrong, ValueError) as e:
        raise SystemExit(str(e)) from None
    if wrong:
        raise SystemExit("\n".join(wrong) + f"\n{len(wrong)} wrong")
    print(f"Version {pack.version}: {len(names(data))} rules, all right")


if __name__ == "__main__":
    main(sys.argv[1:])
