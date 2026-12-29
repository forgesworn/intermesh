#!/usr/bin/env bash
set -euo pipefail

# Verifies every external dependency in Cargo.lock carries an approved permissive SPDX licence.

cargo metadata --format-version 1 --locked | python3 -c '
import json, re, sys

ALLOWED_TOKENS = {
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Zlib",
    "Unicode-3.0",
    "CDLA-Permissive-2.0",
    "Unlicense",
    "0BSD",
    "BSL-1.0",
    "CC0-1.0",
    "LLVM-exception",
}

def strip_parens(expr: str) -> str:
    s = expr.strip()
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        matched = True
        for idx, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and idx < len(s) - 1:
                    matched = False
                    break
        if matched:
            s = s[1:-1].strip()
        else:
            break
    return s

def split_top_level(expr: str, op: str):
    parts = []
    depth = 0
    i = 0
    start = 0
    token = f" {op} "
    while i < len(expr):
        if expr[i] == "(":
            depth += 1
        elif expr[i] == ")":
            depth -= 1
        elif depth == 0 and expr.startswith(token, i):
            parts.append(expr[start:i])
            i += len(token)
            start = i
            continue
        i += 1
    parts.append(expr[start:])
    return parts

def is_permissive(expr: str) -> bool:
    s = strip_parens(expr).replace("/", " OR ")
    or_parts = split_top_level(s, "OR")
    if len(or_parts) > 1:
        return any(is_permissive(p) for p in or_parts)
    and_parts = split_top_level(s, "AND")
    if len(and_parts) > 1:
        return all(is_permissive(p) for p in and_parts)
    with_parts = split_top_level(s, "WITH")
    if len(with_parts) == 2:
        return with_parts[0].strip() in ALLOWED_TOKENS and with_parts[1].strip() in ALLOWED_TOKENS
    return s in ALLOWED_TOKENS

meta = json.load(sys.stdin)
ws = set(meta["workspace_members"])
bad = []
checked = 0
for pkg in meta["packages"]:
    if pkg["id"] in ws:
        continue
    checked += 1
    lic = pkg.get("license")
    if not lic or not is_permissive(lic):
        bad.append((pkg["name"], pkg["version"], lic))

if bad:
    for name, ver, lic in bad:
        print(f"FAIL non-permissive or missing licence: {name} {ver}: {lic}", file=sys.stderr)
    sys.exit(1)

print(f"OK {checked} external crates verified under permissive licences")
'
