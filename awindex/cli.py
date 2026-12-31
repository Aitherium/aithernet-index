"""awindex: resolve .aither keywords and read the AitherNet Index from the shell.

    awindex resolve neocities.aither      # route + trust tier, exit 1 = not indexed
    awindex search "digital garden"       # matching entries
    awindex show neocities.org            # one record with its evidence
    awindex check                         # validate a checkout (exit 0 / 1 / 2)
    awindex mcp                           # serve it to MCP agents over stdio
    awindex --self-test

Reads a local checkout when one exists (records/ beside the package, or
AWINDEX_ROOT, or --root). Otherwise it reads the published index at
https://index.aitherium.com, so a plain `pip install` works with no clone.
Stdlib only.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Optional

from . import __version__, netindex

BASE = "https://index.aitherium.com"
UA = f"awindex/{__version__}"


class IndexUnavailableError(RuntimeError):
    """Raised when the remote or local index cannot be read."""


def _fetch(path: str) -> Optional[dict]:
    req = urllib.request.Request(BASE + path, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise IndexUnavailableError(f"index HTTP {exc.code} for {path}") from exc
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise IndexUnavailableError(f"could not reach index ({exc})") from exc


def _local(root: Optional[Path]) -> Optional[netindex.Index]:
    root = root or netindex.DEFAULT_ROOT
    if Path(root).is_dir():
        records, _ = netindex.load(Path(root))
        if records:
            return netindex.Index(records)
    return None


def _record_dict(r: netindex.Record) -> dict:
    prov = r.provenance if isinstance(r.provenance, dict) else {}
    out = {
        "id": r.id,
        "kind": r.kind,
        "title": r.title,
        "url": r.url,
        "tags": r.tags,
        "names": r.names,
        "route": r.route,
        "edges": r.edges,
        "validated": prov.get("validated", {}) if isinstance(prov.get("validated"), dict) else {},
        "provenance": prov,
        "trust": netindex.TIERS[netindex.trust(r)],
    }
    if r.listing:
        out["listing"] = r.listing
    if r.download:
        out["download"] = r.download
    return out


def cmd_resolve(name: str, idx: Optional[netindex.Index]) -> int:
    norm = netindex.normalize_name(name)
    if norm is None:
        print(f"NXDOMAIN {name!r} (invalid .aither name)")
        return 1
    if idx is not None:
        hit = idx.resolve(norm)
        if hit:
            hit["trust"] = netindex.TIERS[netindex.trust(idx.records[hit["id"]])]
    else:
        hit = _fetch(f"/n/{norm}.json")
    if not hit:
        print(f"NXDOMAIN {norm}")
        return 1
    print(json.dumps(hit, indent=2))
    return 0


def _all(idx: Optional[netindex.Index]) -> list:
    if idx is not None:
        return [_record_dict(r) for r in idx.records.values()]
    data = _fetch("/index.json") or {}
    return data.get("records", [])


def _search_rows(rows: list, query: str, limit: int) -> list:
    toks = [t for t in (query or "").lower().split() if t]
    if not toks or limit <= 0:
        return []
    scored = []
    for r in rows:
        listing = r.get("listing") if isinstance(r.get("listing"), dict) else {}
        hay = " ".join([
            str(r.get("id") or ""),
            str(r.get("title") or ""),
            *(str(t) for t in r.get("tags", [])),
            *(str(n) for n in r.get("names", [])),
            str(listing.get("description") or ""),
            str(listing.get("category") or ""),
        ]).lower()
        s = sum(1 for t in toks if t in hay)
        if s:
            tier_rank = netindex.TIER_ORDER.get(str(r.get("trust") or ""), 0)
            scored.append((-s, -tier_rank, str(r.get("id") or ""), r))
    scored.sort(key=lambda x: (x[0], x[1], x[2]))
    return [r for _, _, _, r in scored[:limit]]


def cmd_search(query: str, idx: Optional[netindex.Index], limit: int) -> int:
    hits = _search_rows(_all(idx), query, limit)
    for r in hits:
        print(f"{r['trust']:<13} {r['kind']:<8} {r['title']}  {r.get('url', '')}")
    return 0 if hits else 1


def cmd_show(rid: str, idx: Optional[netindex.Index]) -> int:
    for r in _all(idx):
        if r["id"] == rid:
            print(json.dumps(r, indent=2))
            return 0
    print(f"not indexed: {rid}")
    return 1


def _neighbours_from_rows(rows: list, rid: str) -> Optional[list[dict]]:
    if not any(r.get("id") == rid for r in rows):
        return None
    out: list[dict] = []
    for r in rows:
        for e in r.get("edges") or []:
            if not isinstance(e, dict):
                continue
            if r.get("id") == rid:
                out.append({"direction": "out", "rel": e.get("rel", ""), "id": e.get("to", "")})
            elif e.get("to") == rid:
                out.append({"direction": "in", "rel": e.get("rel", ""), "id": r.get("id", "")})
    return out


def cmd_neighbours(rid: str, idx: Optional[netindex.Index]) -> int:
    if idx is not None:
        if rid not in idx.records:
            print(f"not indexed: {rid}")
            return 1
        edges = [{"direction": d, "rel": rel, "id": other}
                 for d, rel, other in idx.neighbours(rid)]
    else:
        edges = _neighbours_from_rows(_all(None), rid)
        if edges is None:
            print(f"not indexed: {rid}")
            return 1
    print(json.dumps({"id": rid, "neighbours": edges}, indent=2))
    return 0


def cmd_check(root: Optional[Path]) -> int:
    root = Path(root or netindex.DEFAULT_ROOT)
    if not root.is_dir():
        print(f"could not judge: {root} is not a directory")
        return 2
    records, findings = netindex.load(root)
    if not records:
        print(f"could not judge: no records under {root}")
        return 2
    findings += netindex.validate(records)
    for f in findings:
        print(f)
    print(f"awindex: {len(records)} records, {len(findings)} findings")
    return 1 if findings else 0


def self_test() -> int:
    good = netindex._parse(None, {
        "id": "a", "kind": "site", "title": "A", "url": "https://a.example",
        "tags": ["alpha"], "names": ["a.aither"],
        "route": {"type": "web", "target": "https://a.example"},
        "provenance": {"added_by": "t", "sources": ["x"],
                       "validated": {"at": "2026-01-01", "by": "t", "method": "http-200"}}})
    idx = netindex.Index([good])
    checks = {
        "resolve hit": idx.resolve("a.aither") is not None,
        "resolve miss": idx.resolve("zz.aither") is None,
        "name rejects traversal": netindex.normalize_name("../secret") is None,
        "trust reachable": netindex.TIERS[netindex.trust(good)] == "reachable",
        "search": [r.id for r in idx.search("alpha")] == ["a"],
    }
    for k, v in checks.items():
        print(f"{'PASS' if v else 'FAIL'} {k}")
    return 0 if all(checks.values()) else 1


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(prog="awindex", description=__doc__.splitlines()[0])
    ap.add_argument("--root", type=Path, help="a records/ directory (default: local or web)")
    ap.add_argument("--web", action="store_true", help="ignore any local checkout")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--version", action="version", version=f"awindex {__version__}")
    sub = ap.add_subparsers(dest="cmd")
    p_res = sub.add_parser(
        "resolve", help="resolve an .aither keyword to its route and trust tier"
    )
    p_res.add_argument("name")
    s = sub.add_parser("search", help="search indexed entries by words")
    s.add_argument("query")
    s.add_argument("--limit", type=int, default=20)
    p_show = sub.add_parser("show", help="show one record with full provenance and evidence")
    p_show.add_argument("id")
    p_nb = sub.add_parser("neighbours", help="walk inbound and outbound edges touching a record")
    p_nb.add_argument("id")
    sub.add_parser("check", help="validate a local records/ checkout")
    sub.add_parser("mcp", help="serve the index to MCP agents over stdio")
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if a.cmd == "check":
        return cmd_check(a.root)
    if a.cmd == "mcp":
        from .mcp_server import main as mcp_main
        return mcp_main(a.root, a.web)
    if a.cmd is None:
        ap.print_help()
        return 2
    if a.root is not None and not a.web:
        idx = _local(a.root)
        if idx is None:
            print(f"could not judge: no records under {a.root}", file=sys.stderr)
            return 2
    else:
        idx = None if a.web else _local(None)
    try:
        if a.cmd == "resolve":
            return cmd_resolve(a.name, idx)
        if a.cmd == "search":
            return cmd_search(a.query, idx, a.limit)
        if a.cmd == "show":
            return cmd_show(a.id, idx)
        if a.cmd == "neighbours":
            return cmd_neighbours(a.id, idx)
    except IndexUnavailableError as exc:
        print(f"could not judge: {exc}", file=sys.stderr)
        return 2
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
