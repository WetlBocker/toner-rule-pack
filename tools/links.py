"""Opens every page the rules link to and names the ones that are gone.

    python tools/links.py

Only 404 and 410 count: several vendors refuse programs (403, a time-out), which says nothing about the page. Those are listed to be opened
in a browser."""
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import build


def look(url):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (link check)"}), timeout=30) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except OSError as e:
        return type(e).__name__


def main():
    pages = {}
    for v in build.pack()["vendors"]:
        for r in v["rules"]:
            for _title, url in r["links"]:
                pages.setdefault(url, []).append(r["id"])
    with ThreadPoolExecutor(8) as ex:
        said = dict(zip(pages, ex.map(look, pages)))
    gone = [u for u, s in said.items() if s in (404, 410)]
    unsure = [u for u, s in said.items() if s != 200 and u not in gone]
    for head, urls in (("Gone", gone), ("Could not be told", unsure)):
        for u in urls:
            print(f"{head} ({said[u]}): {u}\n    used by {', '.join(pages[u])}")
    print(f"{len(pages)} pages, {len(gone)} gone, {len(unsure)} not told")
    raise SystemExit(1 if gone else 0)


if __name__ == "__main__":
    main()
