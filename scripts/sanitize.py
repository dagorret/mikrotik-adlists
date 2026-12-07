#!/usr/bin/env python3
"""Compile DNS blocklists without silently widening conditional rules.

Run from scripts/ as before, or use --base to test in a separate directory.
Requires idna (same dependency as the original script).
"""
from __future__ import annotations

import argparse
from collections import Counter
from contextlib import ExitStack
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import tempfile

import idna

BASE = Path(__file__).resolve().parents[1]
DOMAIN_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z")
SINKS = {"0.0.0.0", "127.0.0.1", "::", "::1"}
OUT_FILES = (
    "domains.txt", "technitium-domains.txt", "pihole-hosts.txt",
    "technitium-hosts.txt", "unified-adblock.txt", "unified-adguard.txt",
    "dnsmasq.conf", "unbound.conf", "exact-hosts.txt", "domain-trees.txt",
    "allow-domains.txt", "unified-adguard-native.txt", "review-rules.txt",
    "build-report.json",
)


def normalize(value: str) -> str | None:
    value = value.strip().lower().removesuffix(".")
    try:
        ipaddress.ip_address(value)
        return None
    except ValueError:
        pass
    try:
        value = idna.encode(value, uts46=True, std3_rules=True).decode("ascii")
    except (idna.IDNAError, UnicodeError):
        return None
    if len(value) > 253 or not DOMAIN_RE.fullmatch(value):
        return None
    return value


def parse(line: str, plain_mode: str, hosts_mode: str):
    """Return (kind, domains). Never strip unknown Adblock modifiers."""
    s = line.strip().lstrip("\ufeff").strip()
    if not s or s.startswith(("!", "#", "[Adblock")):
        return "comment", []
    # DNS Adblock rules: accept only the exact grammar below.
    for prefix, kind in (("@@||", "allow"), ("||", "tree")):
        if s.startswith(prefix):
            body = s[len(prefix):]
            if body.endswith("^"):
                d = normalize(body[:-1])
                if d:
                    return kind, [d]
            if kind == "tree" and body.endswith("^$badfilter"):
                d = normalize(body[:-len("^$badfilter")])
                if d:
                    return "cancel", [d]
            return "complex", []
    # Hosts format can contain several aliases and inline comments.
    fields = s.split("#", 1)[0].split()
    if len(fields) >= 2:
        try:
            address = ipaddress.ip_address(fields[0])
        except ValueError:
            address = None
        if address is not None:
            if str(address) not in SINKS:
                return "mapping", []  # actual IP mapping, not a block
            names = [normalize(x) for x in fields[1:]]
            if any(x is None for x in names):
                # Preserve valid aliases, and report the partially invalid row.
                return hosts_mode + "_partial", [x for x in names if x]
            return hosts_mode, names
    if len(fields) == 1:
        d = normalize(fields[0])
        if d:
            return plain_mode, [d]
    return "complex" if any(x in s for x in ("*", "$", "^", "|", "@", "/")) else "invalid", []


def ancestors(domain: str):
    """Strict DNS-label ancestors; no substring matches."""
    while "." in domain:
        domain = domain.split(".", 1)[1]
        yield domain


def covered(domain: str, trees: set[str]) -> bool:
