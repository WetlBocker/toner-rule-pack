"""The key that signs the rules, and signing a release.

    python tools/sign.py new <file>        makes a key: the private half into <file>, the public half on screen
    python tools/sign.py public <file>     the public half again
    python tools/sign.py release [file]    builds, signs with the key in TONER_RULES_KEY, and writes dist/toner-rules.json

docs/publishing.md says where each half goes. A release holds the pack as text and a signature of exactly that text (core/signedfile.py in
Toner reads it)."""
import base64
import hashlib
import json
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

import build

OUT = build.ROOT / "dist" / "toner-rules.json"


def public_of(private):
    return base64.b64encode(private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()


def load(text):
    return Ed25519PrivateKey.from_private_bytes(base64.b64decode(text.strip(), validate=True))


def new(path):
    key = Ed25519PrivateKey.generate()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)          # never over a key that is there
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(base64.b64encode(key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())).decode() + "\n")
    return public_of(key)


def signed(text, key):
    name = hashlib.sha256(base64.b64decode(public_of(key))).hexdigest()[:16]
    return json.dumps({"payload": text, "signatures": {name: base64.b64encode(key.sign(text.encode())).decode()}}, ensure_ascii=False, indent=1) + "\n"


def release(out):
    try:
        key = load(os.environ.get("TONER_RULES_KEY", ""))
    except ValueError:
        raise SystemExit("TONER_RULES_KEY is not a key made by this script.") from None
    known = [l.strip() for l in (build.ROOT / "keys.txt").read_text("utf-8").splitlines() if l.strip() and not l.startswith("#")]
    if public_of(key) not in known:
        raise SystemExit("TONER_RULES_KEY is not one of the keys in keys.txt: every Toner would refuse this release.")
    data = build.pack()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(signed(build.text(data), key), "utf-8", newline="\n")
    print(f"{out}: version {data['version']}, signed with {public_of(key)}")


def main(args):
    if len(args) == 2 and args[0] == "new":
        if build.ROOT in Path(args[1]).resolve().parents:
            raise SystemExit("Not in this folder: a private key must never get into the repository.")
        try:
            pub = new(args[1])
        except FileExistsError:
            raise SystemExit(f"{args[1]} is there already: it was left as it is.") from None
        print(f"The private key is in {args[1]}: keep it out of the repository.\nThe public key, for keys.txt here and KEYS in Toner's core/rulepack.py:\n{pub}")
    elif len(args) == 2 and args[0] == "public":
        print(public_of(load(Path(args[1]).read_text("ascii"))))
    elif args[:1] == ["release"] and len(args) <= 2:
        release(Path(args[1]) if len(args) == 2 else OUT)
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
