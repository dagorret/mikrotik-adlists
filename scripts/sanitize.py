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
    # HaGeZi wildcard format: treat *.domain as a DNS subtree,
    # including the apex, as in the original generator's policy.
    if s.startswith("*."):
        d = normalize(s[2:].split("#", 1)[0].strip())
        return ("tree", [d]) if d else ("complex", [])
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
    return domain in trees or any(p in trees for p in ancestors(domain))


def prune(trees: set[str]) -> set[str]:
    return {d for d in trees if not any(p in trees for p in ancestors(d))}


def exact_regex(d: str) -> str:
    # Force exact-name matching on the complex path of Next-Gen.
    return "/^" + re.escape(d).replace(r"\-", "-") + "$/"


def browser_exact(d: str) -> str:
    # HTTP(S) and WebSocket URL hosts, not DNS query names.
    return r"/^(https?|wss?):\/\/" + re.escape(d).replace(r"\-", "-") + r"(:[0-9]+)?([\/?#]|$)/"


def sha256sum(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def compile_lists(base: Path, plain_mode: str = "tree", hosts_mode: str = "exact", strict: bool = False):
    raw, build = base / "tmp/raw.txt", base / "build"
    if not raw.is_file():
        raise SystemExit(f"ERROR: no existe {raw}")
    build.mkdir(parents=True, exist_ok=True)
    counts = Counter()
    trees, exact, allows, cancels = set(), set(), set(), set()
    # Do not touch the existing build until all inputs are parsed and validated.
    with tempfile.TemporaryDirectory(prefix=".sanitize-", dir=build.parent) as tmp:
        stage = Path(tmp)
        with (stage / "review-rules.txt").open("w", encoding="utf-8", newline="\n") as review:
            def read(path, manual=None):
                if not path.exists():
                    return
                with path.open(encoding="utf-8-sig", errors="replace") as fh:
                    for no, line in enumerate(fh, 1):
                        kind, names = parse(line, "tree" if manual else plain_mode, "exact" if manual else hosts_mode)
                        counts[f"{manual or 'raw'}_lines"] += 1
                        if kind == "comment":
                            continue
                        if kind.endswith("_partial") or kind in {"complex", "invalid", "mapping"}:
                            counts["review_lines"] += 1
                            review.write(f"{path.name}:{no}\t{kind}\t{line.rstrip()}\n")
                            if manual:
                                raise ValueError(f"Regla manual no admitida: {path.name}:{no}")
                        kind = kind.removesuffix("_partial")
                        counts[kind] += len(names) if names else 1
                        if manual == "whitelist":
                            # Administrative allow entries always denote a subtree.
                            if kind not in {"tree", "exact", "allow"}:
                                raise ValueError(f"Whitelist invalida: {path.name}:{no}")
                            allows.update(names)
                        elif manual == "blacklist":
                            if kind not in {"tree", "exact"}:
                                raise ValueError(f"Blacklist invalida: {path.name}:{no}")
                            (trees if kind == "tree" else exact).update(names)
                        elif kind in {"tree", "exact", "allow", "cancel"}:
                            {"tree": trees, "exact": exact, "allow": allows, "cancel": cancels}[kind].update(names)

            read(raw)
            counts["raw_duplicate_block_entries"] = counts["tree"] + counts["exact"] - len(trees) - len(exact)
            counts["source_badfilter_removed"] = len(trees & cancels)
            trees.difference_update(cancels)
            read(base / "blacklist.txt", "blacklist")
            read(base / "whitelist.txt", "whitelist")

        if strict and counts["review_lines"]:
            raise ValueError(f"{counts['review_lines']} reglas requieren revision; build anterior intacto")
        allows = prune(allows)
        before = len(trees) + len(exact)
        trees = {d for d in trees if not covered(d, allows)}
        exact = {d for d in exact if not covered(d, allows)}
        counts["removed_by_allow"] = before - len(trees) - len(exact)

        # Full DNS policy (ordinary AdGuard): ancestor blocks may have allow holes.
        native_trees = prune(trees)
        native_exact = {d for d in exact if not covered(d, native_trees)}
        native_exceptions = {a for a in allows if covered(a, native_trees)}

        # Conservative policy for backends without verified allow precedence.
        # Drop only trees containing an allow hole, BEFORE pruning descendants.
        conflicting = {p for a in allows for p in ancestors(a) if p in trees}
        safe_trees = prune(trees - conflicting)
        safe_exact = {d for d in exact if not covered(d, safe_trees)}
        # Preserve explicitly listed names for exact-only lists. Do NOT prune.
        flat = trees | exact
        counts.update({
            "allow_trees": len(allows), "unique_trees": len(trees),
            "unique_exact": len(exact), "native_trees": len(native_trees),
            "native_exact": len(native_exact), "native_exceptions": len(native_exceptions),
            "safe_trees": len(safe_trees), "safe_exact": len(safe_exact),
            "trees_with_allow_holes": len(conflicting),
            "safe_tree_redundancies_removed": len(trees - conflicting) - len(safe_trees),
            "native_tree_redundancies_removed": len(trees) - len(native_trees),
            "flat_names": len(flat), "nextgen_hash_bytes_64_estimate": 8 * len(safe_trees),
            "technitium_exact_omitted": len(safe_exact),
        })
        if not flat:
            raise ValueError("La lista quedo vacia; no se reemplaza el build anterior")

        with ExitStack() as stack:
            handles = {n: stack.enter_context((stage / n).open("w", encoding="utf-8", newline="\n"))
                       for n in OUT_FILES if n not in {"review-rules.txt", "build-report.json"}}
            def emit(name, text):
                handles[name].write(text + "\n")
            emit("unbound.conf", "server:")
            for d in sorted(flat):
                emit("domains.txt", d)
                emit("pihole-hosts.txt", f"0.0.0.0 {d}")
            for d in sorted(exact):
                emit("exact-hosts.txt", d)
            for d in sorted(trees):
                emit("domain-trees.txt", d)
            for d in sorted(allows):
                emit("allow-domains.txt", d)
            for d in sorted(safe_trees):
                emit("technitium-domains.txt", d)
                emit("technitium-hosts.txt", f"0.0.0.0 {d}")
                emit("unified-adguard.txt", f"||{d}^")
                emit("dnsmasq.conf", f"address=/{d}/#")
                emit("unbound.conf", f'  local-zone: "{d}." always_nxdomain')
            for d in sorted(safe_exact):
                emit("unified-adguard.txt", exact_regex(d))
                emit("dnsmasq.conf", f"host-record={d},0.0.0.0,::")
                emit("unbound.conf", f'  local-data: "{d}. A 0.0.0.0"')
                emit("unbound.conf", f'  local-data: "{d}. AAAA ::"')
            for d in sorted(native_trees):
                emit("unified-adguard-native.txt", f"||{d}^")
                emit("unified-adblock.txt", f"||{d}^")
            for d in sorted(native_exact):
                emit("unified-adguard-native.txt", d)
                emit("unified-adblock.txt", browser_exact(d))
            for d in sorted(native_exceptions):
                emit("unified-adguard-native.txt", f"@@||{d}^")
                emit("unified-adblock.txt", f"@@||{d}^")

        report = {"plain_mode": plain_mode, "hosts_mode": hosts_mode,
                  "allow_policy": "global subtree allow wins; manual blacklist overrides source badfilter only",
                  "counts": dict(sorted(counts.items()))}
        (stage / "build-report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        with (stage / "SHA256SUMS").open("w", encoding="utf-8", newline="\n") as sums:
            for n in OUT_FILES:
                sums.write(f"{sha256sum(stage / n)}  {n}\n")
        for n in (*OUT_FILES, "SHA256SUMS"):
            (stage / n).replace(build / n)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return report


def self_test():
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        (base / "tmp").mkdir()
        (base / "tmp/raw.txt").write_text("""||example.com^
||ads.example.com^
||other.example.com^
@@||mail.example.com^
||x.mail.example.com^
||clean.net^
||a.clean.net^
||prune.net^
||a.prune.net^
*.wildcard.example
*.child.wildcard.example
0.0.0.0 exact.org alias.org # aliases
||conditional.net^$client=foo
||cancel.net^
||cancel.net^$badfilter
@@||exception.net^
||exception.net^
0.0.0.0 exact.org
||manual.net^
||manual.net^$badfilter
plain.net
||bücher.de^
""", encoding="utf-8")
        (base / "blacklist.txt").write_text("manual.net\n")
        (base / "whitelist.txt").write_text("allowed.clean.net\n")
        report = compile_lists(base)
        build = base / "build"
        def lines(n):
            return set((build / n).read_text().splitlines())
        agh = lines("unified-adguard.txt")
        assert "||example.com^" not in agh and "||ads.example.com^" in agh
        assert "||clean.net^" not in agh and "||a.clean.net^" in agh
        assert "||prune.net^" in agh and "||a.prune.net^" not in agh
        assert "||wildcard.example^" in agh and "||child.wildcard.example^" not in agh
        assert parse("*.Bad*Pattern.net", "tree", "exact") == ("complex", [])
        assert parse("*.Example.com", "tree", "exact") == ("tree", ["example.com"])
        assert "0.0.0.0 a.prune.net" in lines("pihole-hosts.txt")
        assert exact_regex("exact.org") in agh and exact_regex("alias.org") in agh
        assert "||conditional.net^" not in agh and "||cancel.net^" not in agh
        assert "||manual.net^" in agh and "||plain.net^" in agh
        assert "||xn--bcher-kva.de^" in agh and "||exception.net^" not in agh
        native = lines("unified-adguard-native.txt")
        assert "||example.com^" in native and "@@||mail.example.com^" in native
        assert "||ads.example.com^" not in native and "exact.org" in native
        assert "0.0.0.0 ads.example.com" in lines("pihole-hosts.txt")
        assert "exact.org" not in lines("technitium-domains.txt")
        assert report["counts"]["review_lines"] == 1
        for row in lines("SHA256SUMS"):
            digest, name = row.split("  ", 1)
            assert sha256sum(build / name) == digest
        old = (build / "SHA256SUMS").read_bytes()
        try:
            compile_lists(base, strict=True)
        except ValueError:
            pass
        else:
            raise AssertionError("strict mode must reject complex rules")
        assert old == (build / "SHA256SUMS").read_bytes()
        assert parse("plain.net", "exact", "exact") == ("exact", ["plain.net"])
    print("SELF-TEST OK")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--base", type=Path, default=BASE)
    p.add_argument("--plain-mode", choices=("tree", "exact"), default="tree")
    p.add_argument("--hosts-mode", choices=("tree", "exact"), default="exact")
    p.add_argument("--strict", action="store_true", help="Fail instead of publishing when raw rules need review")
    p.add_argument("--self-test", action="store_true")
    args = p.parse_args()
    if args.self_test:
        self_test()
    else:
        compile_lists(args.base, args.plain_mode, args.hosts_mode, args.strict)
