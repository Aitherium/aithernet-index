#!/usr/bin/env python3
"""Sync public *.a30.run receipts from https://receipts.a30.run/sitemap.xml.

Fetches the live sitemap and each tenant's ``brand.config.json`` so every public
receipt hosted on ``*.a30.run`` is folded into ``index.aitherium.com`` (main
index table with ``kind=receipt``, dedicated ``/receipts/`` directory,
``/receipts.json``, ``/index.json``, and ``/llms.txt``).

Falls back cleanly to the committed ``receipts.json`` when offline or if the
upstream fetch fails, so static builds never break.

    python sync_receipts.py --out receipts.json --fallback receipts.json
    python sync_receipts.py --self-test
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

DEFAULT_SITEMAP = "https://receipts.a30.run/sitemap.xml"
DEFAULT_OUT = Path(__file__).resolve().parent / "receipts.json"
USER_AGENT = "aithernet-index-receipts-sync/1.0 (+https://index.aitherium.com/receipts/)"
SKIP_SLUGS = {"acme", "test", "demo"}
_TENANT_RE = re.compile(r"^https://([a-z0-9][a-z0-9-]*)\.a30\.run/$")


def _fetch_text(url: str, timeout: int = 15) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def parse_sitemap(xml_text: str) -> "list[tuple[str, str, str]]":
    """Return ``(slug, url, lastmod)`` tuples for public ``*.a30.run`` roots."""
    root = ET.fromstring(xml_text)
    seen: set = set()
    out: list = []
    for elem in root.iter():
        if not elem.tag.endswith("url"):
            continue
        loc = ""
        lastmod = ""
        for child in elem:
            if child.tag.endswith("loc") and child.text:
                loc = child.text.strip()
            elif child.tag.endswith("lastmod") and child.text:
                lastmod = child.text.strip()
        m = _TENANT_RE.match(loc)
        if not m:
            continue
        slug = m.group(1).lower()
        if slug in SKIP_SLUGS or slug in seen:
            continue
        seen.add(slug)
        out.append((slug, loc, lastmod))
    return out


def entry_from_config(slug: str, url: str, lastmod: str, cfg: dict) -> "dict | None":
    """Build a normalized receipt entry from a tenant's ``brand.config.json``."""
    seo = cfg.get("seo") if isinstance(cfg.get("seo"), dict) else {}
    if seo.get("noindex") is True:
        return None
    brand = cfg.get("brand") if isinstance(cfg.get("brand"), dict) else {}
    hero = cfg.get("hero") if isinstance(cfg.get("hero"), dict) else {}
    name = str(brand.get("name") or slug).strip()
    title = str(brand.get("pageTitle") or brand.get("name") or f"{slug}.a30.run").strip()
    desc = str(
        brand.get("description")
        or seo.get("description")
        or hero.get("subhead")
        or ""
    ).strip()
    tags = ["receipt", "a30.run"]
    if slug not in tags:
        tags.append(slug)
    return {
        "id": f"{slug}.a30.run",
        "slug": slug,
        "url": url,
        "name": name,
        "title": title,
        "description": desc,
        "updated_at": lastmod,
        "tags": tags,
    }


def _load_fallback(path: "Path | None") -> "dict | None":
    if path is None or not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("entries"), list):
            return data
    except (OSError, ValueError):
        return None
    return None


def sync(
    sitemap_url: str = DEFAULT_SITEMAP,
    fallback: "Path | None" = None,
    timeout: int = 15,
    fetcher=_fetch_text,
) -> dict:
    """Fetch live receipts from ``sitemap_url`` + ``brand.config.json``."""
    fb = _load_fallback(fallback)
    fb_by_slug = {
        str(e.get("slug") or ""): e
        for e in (fb.get("entries") if fb else [])
        if isinstance(e, dict)
    }
    xml_text = fetcher(sitemap_url, timeout=timeout)
    tenants = parse_sitemap(xml_text)
    entries = []
    for slug, url, lastmod in tenants:
        cfg_url = f"{url}brand.config.json"
        try:
            cfg = json.loads(fetcher(cfg_url, timeout=timeout))
            if not isinstance(cfg, dict):
                cfg = {}
            item = entry_from_config(slug, url, lastmod, cfg)
            if item is not None:
                entries.append(item)
        except Exception as exc:  # noqa: BLE001
            print(f"sync_receipts: warn: {cfg_url}: {exc}", file=sys.stderr)
            if slug in fb_by_slug:
                item = dict(fb_by_slug[slug])
                if lastmod:
                    item["updated_at"] = lastmod
                entries.append(item)
            else:
                entries.append(entry_from_config(slug, url, lastmod, {}))
    entries.sort(key=lambda e: (str(e.get("updated_at") or ""), str(e.get("slug") or "")), reverse=True)
    # Put receipts.a30.run at the end or keep chronological; keep chronological desc with slug tiebreak.
    entries.sort(key=lambda e: str(e.get("slug") or ""))
    entries.sort(key=lambda e: str(e.get("updated_at") or ""), reverse=True)
    if not entries:
        raise RuntimeError(f"no public receipts found in {sitemap_url}")
    return {
        "source": sitemap_url,
        "directory": "https://receipts.a30.run/directory",
        "synced_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "count": len(entries),
        "entries": entries,
    }


def _self_test() -> int:
    sample_xml = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://receipts.a30.run/</loc><lastmod>2026-12-09T21:00:00Z</lastmod></url>
  <url><loc>https://receipts.a30.run/directory</loc><lastmod>2026-12-09T21:00:00Z</lastmod></url>
  <url><loc>https://awzeal.a30.run/</loc><lastmod>2026-12-09T19:00:00Z</lastmod></url>
  <url><loc>https://acme.a30.run/</loc><lastmod>2026-12-09T18:00:00Z</lastmod></url>
  <url><loc>https://hidden.a30.run/</loc><lastmod>2026-12-09T17:00:00Z</lastmod></url>
</urlset>"""
    parsed = parse_sitemap(sample_xml)
    slugs = [s for s, _, _ in parsed]
    assert slugs == ["receipts", "awzeal", "hidden"], f"unexpected slugs: {slugs}"

    configs = {
        "https://receipts.a30.run/sitemap.xml": sample_xml,
        "https://receipts.a30.run/brand.config.json": json.dumps({
            "brand": {"name": "Aither Receipts", "pageTitle": "Aither Receipts", "description": "Default"}
        }),
        "https://awzeal.a30.run/brand.config.json": json.dumps({
            "brand": {"name": "awzeal", "pageTitle": "awzeal Live", "description": "174.37 tok/s"}
        }),
        "https://hidden.a30.run/brand.config.json": json.dumps({
            "brand": {"name": "Hidden"}, "seo": {"noindex": True}
        }),
    }
    res = sync(fetcher=lambda u, timeout=15: configs[u])
    assert res["count"] == 2, f"expected 2 entries, got {res['count']}"
    assert [e["slug"] for e in res["entries"]] == ["receipts", "awzeal"]
    assert res["entries"][1]["title"] == "awzeal Live"
    assert res["entries"][1]["description"] == "174.37 tok/s"
    print("PASS sync_receipts self-test")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--sitemap-url", default=DEFAULT_SITEMAP)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--fallback", type=Path, default=DEFAULT_OUT,
                    help="existing receipts.json to keep if live fetch fails")
    ap.add_argument("--timeout", type=int, default=15)
    ap.add_argument("--strict", action="store_true",
                    help="exit non-zero instead of falling back when live fetch fails")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.self_test:
        return _self_test()
    try:
        payload = sync(sitemap_url=a.sitemap_url, fallback=a.fallback, timeout=a.timeout)
    except Exception as exc:  # noqa: BLE001
        fb = _load_fallback(a.fallback)
        if not a.strict and fb is not None and fb.get("entries"):
            print(f"sync_receipts: live fetch failed ({exc}); using fallback {a.fallback} "
                  f"({len(fb['entries'])} receipts)", file=sys.stderr)
            if a.out.resolve() != a.fallback.resolve():
                a.out.write_text(json.dumps(fb, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            return 0
        print(f"sync_receipts: error: {exc}", file=sys.stderr)
        return 1
    a.out.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"sync_receipts: wrote {a.out} ({payload['count']} public receipts)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
