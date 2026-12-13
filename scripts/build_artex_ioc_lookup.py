#!/usr/bin/env python3
"""Build a private ARTEX_IOCS CSV from the original December 2026 playbook."""

import argparse
import csv
from ipaddress import IPv4Address
import os
from pathlib import Path
import re
import sys


SOURCE = "STOP ARTEX Defender Field Guide (Dec 2026), November 2026 IOC table"
FIRST_SEEN = "2026-11-01T00:00:00Z"
EXPIRY = "2026-12-31T00:00:00Z"
COLUMNS = ("indicator", "source", "confidence", "first_seen", "expiry")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("playbook", type=Path, help="Original local playbook with unredacted IOC rows")
    parser.add_argument("output", type=Path, help="New CSV path outside version control")
    args = parser.parse_args(argv)
    try:
        playbook = args.playbook.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        sys.stderr.write("Unable to read the private playbook.\n")
        return 2

    section = playbook.partition("## 8. Threat intel")[2].partition("## 9.")[0]
    raw_indicators = re.findall(r"^\|\s*IPv4\s*\|\s*([^|]+)\|", section, flags=re.MULTILINE)
    try:
        indicators = [IPv4Address(value.strip()) for value in raw_indicators]
    except ValueError:
        indicators = []
    if len(indicators) != 3 or len(set(indicators)) != 3:
        sys.stderr.write("Expected three distinct IPv4 indicators in the original playbook.\n")
        return 2

    try:
        descriptor = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(COLUMNS)
            writer.writerows((indicator, SOURCE, "low", FIRST_SEEN, EXPIRY) for indicator in indicators)
    except OSError:
        sys.stderr.write("Unable to write the private lookup. Use a new path in a writable directory.\n")
        return 2

    print(f"Wrote {len(indicators)} private IPv4 leads.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
