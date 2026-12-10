#!/usr/bin/env python3
"""Check ferrixd's tracked IRCv3 draft specs against upstream.

Reads ci/ircv3-drafts.toml and, for every entry, asks the GitHub API for the
latest commit touching its file in ircv3/ircv3-specifications, then reads the
file at that commit. Reports entries whose file

  * changed since the pinned commit (or was never pinned),
  * no longer exists, or
  * no longer mentions the draft name but does mention the un-prefixed one
    (a likely ratification).

Usage:
  scripts/ircv3-drafts.py [--report FILE]   # exit 1 when anything needs review
  scripts/ircv3-drafts.py --update          # re-pin every entry to upstream

A GITHUB_TOKEN in the environment raises the API rate limit. Standard library
only (Python 3.11+ for tomllib).
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import sys
import tomllib
import urllib.error
import urllib.parse
import urllib.request

REPO = "ircv3/ircv3-specifications"
ROOT = pathlib.Path(__file__).resolve().parent.parent
TABLE = ROOT / "ci" / "ircv3-drafts.toml"


def fetch(url: str, accept: str = "application/vnd.github+json") -> bytes | None:
    headers = {"Accept": accept, "User-Agent": "ferrixd-spec-watch"}
    token = os.environ.get("GITHUB_TOKEN")
    if token and "api.github.com" in url:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.read()
    except urllib.error.HTTPError as err:
        if err.code == 404:
            return None
        raise


def latest_commit(path: str) -> tuple[str, str] | None:
    query = urllib.parse.urlencode({"path": path, "per_page": 1})
    body = fetch(f"https://api.github.com/repos/{REPO}/commits?{query}")
    commits = json.loads(body or b"[]")
    if not commits:
        return None
    return commits[0]["sha"], commits[0]["commit"]["committer"]["date"]


def spec_text(sha: str, path: str) -> str | None:
    body = fetch(f"https://raw.githubusercontent.com/{REPO}/{sha}/{path}", accept="text/plain")
    return body.decode("utf-8", "replace") if body is not None else None


def ratified_hint(name: str, text: str) -> str | None:
    """The un-prefixed name when the spec dropped the draft prefix."""
    bare = name.replace("draft/", "", 1)
    if bare == name or name in text:
        return None
    return bare if re.search(rf"(?<![\w/-]){re.escape(bare)}(?![\w-])", text) else None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--report", type=pathlib.Path, help="write a Markdown report here")
    parser.add_argument("--update", action="store_true", help="re-pin every entry to upstream")
    args = parser.parse_args()

    table_text = TABLE.read_text()
    specs = tomllib.loads(table_text)["spec"]
    findings: list[str] = []
    cache: dict[str, tuple[str, str] | None] = {}

    for spec in specs:
        name, path, pinned = spec["name"], spec["path"], spec.get("pinned", "")
        if path not in cache:
            cache[path] = latest_commit(path)
        latest = cache[path]
        if spec.get("status") == "proposed":
            # Implemented from an open upstream pull request: nothing to
            # compare until the spec lands in the repository.
            if latest is not None and not args.update:
                findings.append(
                    f"- **{name}**: `{path}` is now upstream — review it against the implementation,"
                    ' set `status = "draft"` and pin it'
                )
            continue
        if latest is None:
            findings.append(f"- **{name}**: `{path}` not found upstream (moved, renamed or removed?)")
            continue
        sha, date = latest
        if args.update:
            continue
        link = f"https://github.com/{REPO}/blob/{sha}/{path}"
        if not pinned:
            findings.append(f"- **{name}**: not pinned yet; upstream is [`{sha[:10]}`]({link}) ({date})")
        elif pinned != sha:
            compare = f"https://github.com/{REPO}/compare/{pinned}...{sha}"
            findings.append(f"- **{name}**: [`{path}`]({link}) changed since the pin ([diff]({compare}), {date})")
        text = spec_text(sha, path)
        if text is not None and spec.get("status") == "draft":
            bare = ratified_hint(name, text)
            if bare:
                findings.append(f"- **{name}**: the spec now uses `{bare}` — ratified? Follow the alias policy.")

    if args.update:
        out = table_text
        for spec in specs:
            latest = cache.get(spec["path"])
            if latest is None:
                continue
            pattern = re.compile(
                rf'(name = "{re.escape(spec["name"])}"\n(?:[^\[]*?\n)*?)pinned = "[^"]*"',
            )
            out = pattern.sub(lambda m, sha=latest[0]: f'{m.group(1)}pinned = "{sha}"', out, count=1)
        TABLE.write_text(out)
        print(f"re-pinned {len(specs)} entries in {TABLE.relative_to(ROOT)}")
        return 0

    report = "\n".join(
        [
            "The scheduled spec watch found IRCv3 draft specifications that need a look.",
            "",
            *findings,
            "",
            "Review each change, adapt ferrixd if needed, then run "
            "`python3 scripts/ircv3-drafts.py --update` and commit the re-pinned table.",
        ]
    )
    if args.report:
        args.report.write_text(report if findings else "")
    print(report if findings else f"all {len(specs)} tracked specs match their pins")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
