#!/usr/bin/env python3
"""Compare an irctest JUnit report with the expected-failures baseline.

Exit 1 when a test fails that is not listed in expected-failures.txt. Tests
listed there that now pass are reported so the list can shrink. While the
baseline file contains the line `# baseline: pending`, nothing fails: the
run only records the current failures (written to failures.txt) so they can
be reviewed and committed as the baseline.
"""

from __future__ import annotations

import os
import pathlib
import sys
import xml.etree.ElementTree as ET

HERE = pathlib.Path(__file__).resolve().parent


def outcomes(report: pathlib.Path) -> tuple[set[str], set[str]]:
    failed: set[str] = set()
    passed: set[str] = set()
    for case in ET.parse(report).getroot().iter("testcase"):
        test_id = f"{case.get('classname')}::{case.get('name')}"
        if case.find("failure") is not None or case.find("error") is not None:
            failed.add(test_id)
        elif case.find("skipped") is None:
            passed.add(test_id)
    return failed, passed


def main() -> int:
    report = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "irctest.xml")
    baseline_file = HERE / "expected-failures.txt"
    lines = baseline_file.read_text().splitlines()
    pending = any(line.strip() == "# baseline: pending" for line in lines)
    expected = {line.strip() for line in lines if line.strip() and not line.startswith("#")}

    failed, passed = outcomes(report)
    new = sorted(failed - expected)
    fixed = sorted(expected & passed)
    pathlib.Path("failures.txt").write_text("".join(f"{t}\n" for t in sorted(failed)))

    summary = [
        "## irctest",
        "",
        f"**{len(passed)} passed, {len(failed)} failed** "
        f"({len(expected)} expected failures{' — baseline pending' if pending else ''})",
        "",
    ]
    if new:
        summary += ["### New failures", "", *[f"- `{t}`" for t in new], ""]
    if fixed:
        summary += ["### Now passing (remove from expected-failures.txt)", "", *[f"- `{t}`" for t in fixed], ""]
    text = "\n".join(summary)
    print(text)
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(path, "a", encoding="utf-8") as out:
            out.write(text + "\n")
    if pending:
        print("baseline pending: not failing; commit failures.txt as expected-failures.txt after review")
        return 0
    return 1 if new else 0


if __name__ == "__main__":
    sys.exit(main())
