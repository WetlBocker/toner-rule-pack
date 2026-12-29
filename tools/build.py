"""Makes the one file Toner reads out of everything in rules/.

    python tools/build.py [file]        writes dist/toner-rules.unsigned.json, or the file named

The result is the same for the same rules, so two builds can be compared. It is what Toner bundles (core/data/rules.json there); a release
is this text with a signature around it (tools/sign.py)."""
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules"
OUT = ROOT / "dist" / "toner-rules.unsigned.json"
TOP = {"vendor", "name", "config", "format", "sources", "rules"}
RULE = {"id", "name", "severity", "platforms", "why", "fix", "links", "plain", "added", "script", "check"}


class Wrong(Exception):
    """A mistake in rules/, said so that it can be found."""


class _Loader(yaml.SafeLoader):
    """YAML where a value is what it looks like: a key that is there twice is a mistake, and `on`, `no` and dates stay text."""


def _mapping(loader, node, deep=False):
    keys = [loader.construct_object(k, deep=True) for k, _v in node.value]
    twice = {k for k in keys if keys.count(k) > 1}
    if twice:
        raise Wrong(f"{node.start_mark.name}, line {node.start_mark.line + 1}: {', '.join(map(str, twice))} is there twice")
    return dict(zip(keys, (loader.construct_object(v, deep=True) for _k, v in node.value)))


_Loader.add_constructor("tag:yaml.org,2002:map", _mapping)
_Loader.yaml_implicit_resolvers = {c: [(t, rx) for t, rx in had if t == "tag:yaml.org,2002:int"] for c, had in yaml.SafeLoader.yaml_implicit_resolvers.items()}


def read(path):
    try:
        return yaml.load(path.read_text("utf-8"), _Loader)
    except yaml.YAMLError as e:
        raise Wrong(f"{path.name}: {e}") from None


def _vendor(name):
    d = read(RULES / f"{name}.yaml")
    where = f"{name}.yaml"
    if set(d) - TOP or TOP - set(d):
        raise Wrong(f"{where}: it needs exactly {', '.join(sorted(TOP))}; it has {', '.join(sorted(d))}")
    sources, used, rules = d["sources"], set(), []
    for r in d["rules"]:
        at = f"{where}, {r.get('id') or r}"
        if set(r) - RULE:
            raise Wrong(f"{at}: no such line as {', '.join(set(r) - RULE)}")
        lost = [l for l in r.get("links") or () if l not in sources]
        if lost or not r.get("links"):
            raise Wrong(f"{at}: links names pages under sources, one at least" + (f"; not there: {', '.join(lost)}" if lost else ""))
        used |= set(r["links"])
        if r.get("severity") == "FAIL" and not (r.get("plain") or {}).get("problem"):
            raise Wrong(f"{at}: a FAIL rule needs plain, for a customer's report")
        plain = r.get("plain")
        rules.append({**{k: r[k] for k in ("id", "name", "severity", "platforms", "why", "fix", "added", "script", "check") if k in r},
                      "links": [[sources[l]["title"], sources[l]["url"]] for l in r["links"]], **({"plain": [plain["problem"], plain["meaning"]]} if plain else {})})
    if set(sources) - used:
        raise Wrong(f"{where}: no rule names the source {', '.join(sorted(set(sources) - used))}")
    script = (RULES / f"{name}.star").read_text("utf-8")
    missing = [r["id"] for r in rules if "script" in r and not re.search(rf"(?m)^def {re.escape(r['script'])}\(\):", script)]
    if missing:
        raise Wrong(f"{name}.star: no function for {', '.join(missing)}")
    return {"id": d["vendor"], "name": d["name"], "config": d["config"], "format": d["format"], "script": script, "rules": rules}


def pack():
    """The pack as a dictionary. Raises Wrong."""
    p = read(RULES / "pack.yaml")
    files = {f.stem for f in RULES.glob("*.yaml")} - {"pack"}
    if files != set(p["vendors"]):
        raise Wrong(f"pack.yaml: vendors names {', '.join(p['vendors'])}, and there are files for {', '.join(sorted(files))}")
    return {"schema": 1, "level": p["level"], "version": p["version"], "common": (RULES / "common.star").read_text("utf-8"), "vendors": [_vendor(v) for v in p["vendors"]]}


def text(data):
    return json.dumps(data, ensure_ascii=False, indent=1) + "\n"


def main(args):
    out = Path(args[0]) if args else OUT
    try:
        data = pack()
    except Wrong as e:
        raise SystemExit(str(e)) from None
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text(data), "utf-8", newline="\n")
    print(f"{out}: version {data['version']}, {sum(len(v['rules']) for v in data['vendors'])} rules of {len(data['vendors'])} vendors, {out.stat().st_size:,} bytes")


if __name__ == "__main__":
    main(sys.argv[1:])
