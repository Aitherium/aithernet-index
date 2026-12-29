#!/usr/bin/env python3
"""Render the AitherNet Index as a static public site (target: index.aitherium.com).

Static on purpose: Pages/CDN serve it, nothing to keep alive, and the git SHA
of the records IS the version every answer came from.

    out/index.html          the directory (keyword list, kinds, tags, edges)
    out/index.json          every record + the source SHA + its re-check status
    out/n/<name>.json       the resolver: GET /n/docs.aither.json -> route
    out/e/<id>/index.html   one page per entry, with schema.org JSON-LD
    out/r/<id>/index.html   the stable shortlink a listing points back to
    out/claim/index.html    how a business lists or claims itself
    out/llms.txt, robots.txt, sitemap.xml   for agents and crawlers
    out/CNAME               index.aitherium.com

``state/health.json`` (written by recheck.py) decides visibility: an entry that the
daily re-check has suspended or delisted is hidden from the listing and the sitemap,
still has its page (with the reason), and says ``status`` in index.json. Nothing is
ever deleted here.

Refuses to build (exit 1) when check_netindex finds anything: a public index
is never published past a failing gate. Exit 2 when there are no records.

    python build_site.py --out <dir>
"""

from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))

import netindex  # noqa: E402
import recheck  # noqa: E402

DOMAIN = "index.aitherium.com"
BASE = f"https://{DOMAIN}"
REPO = "https://github.com/Aitherium/aithernet-index"
HIDDEN = ("warn", "suspended", "delisted")


def _sha(root: Path) -> str:
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        r = subprocess.run(["git", "-C", str(root), "log", "-1", "--format=%H", "--", "."],
                           capture_output=True, text=True, encoding="utf-8",
                           timeout=30, creationflags=flags)
        return r.stdout.strip() or "uncommitted"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _record_dict(r: netindex.Record, health: "dict | None" = None) -> dict:
    e = (health or {}).get(r.id) or {}
    return {"id": r.id, "kind": r.kind, "title": r.title, "url": r.url, "tags": r.tags,
            "names": r.names, "route": r.route, "edges": r.edges,
            "validated": r.provenance.get("validated", {}),
            "trust": netindex.TIERS[netindex.trust(r)],
            # Where it lives, for explorers (BeadSpace, agents): the URL's host, and the
            # OSINT evidence (domain age, CT, sanctions, threat) that trust was judged on.
            "host": (urlsplit(r.url).hostname or "") if r.url else "",
            "evidence": r.provenance.get("evidence", {}),
            # The daily re-check (recheck.py). `status: delisted` and the artifact kind
            # are part of the public data, not a private note.
            "status": e.get("status") or "active",
            "last_checked": e.get("last_checked"),
            "artifact": e.get("artifact"),
            "status_reasons": [f.get("code") for f in e.get("failures") or []],
            "listing": r.listing,
            "download": r.download,
            "page": f"{BASE}/e/{_slug(r)}/"}


def _slug(r: netindex.Record) -> str:
    """Entry page path segment: the record's file stem (ids are host-like, url-safe)."""
    return r.id.replace(":", "_")


_SCHEMA_TYPE = {"business": "LocalBusiness", "org": "Organization", "dataset": "Dataset",
                "service": "WebApplication", "receipt": "TechArticle"}


def jsonld(r: netindex.Record) -> dict:
    """schema.org description of an entry: what search engines and AI agents read."""
    d: dict = {"@context": "https://schema.org", "@type": _SCHEMA_TYPE.get(r.kind, "WebSite"),
               "@id": f"{BASE}/e/{_slug(r)}/#entity", "name": r.title, "identifier": r.id}
    if r.url:
        d["url"] = r.url
    listing = r.listing or {}
    simple = {"description": "description", "phone": "telephone", "email": "email",
              "address": "address", "area_served": "areaServed"}
    for key, prop in simple.items():
        if isinstance(listing.get(key), str):
            d[prop] = listing[key]
    if listing.get("hours"):
        d["openingHours"] = list(listing["hours"])
    if listing.get("same_as"):
        d["sameAs"] = list(listing["same_as"])
    if isinstance(listing.get("geo"), dict):
        d["geo"] = {"@type": "GeoCoordinates", "latitude": listing["geo"].get("lat"),
                    "longitude": listing["geo"].get("lng")}
    if isinstance(listing.get("category"), str):
        d["keywords"] = listing["category"]
    elif r.tags:
        d["keywords"] = ", ".join(r.tags)
    return d


def _ld_script(obj: dict) -> str:
    # "<" is escaped so no value can close the script element early.
    body = json.dumps(obj, ensure_ascii=False).replace("<", "\u003c")
    return '<script type="application/ld+json">' + body + "</script>"


_STYLE = """<style>
:root{--bg:#fbfaf7;--fg:#1d1b18;--mute:#6b665d;--line:#e4e0d8;--acc:#3b5bdb}
@media (prefers-color-scheme:dark){:root{--bg:#141311;--fg:#ece8e1;--mute:#9a948a;
--line:#2c2a26;--acc:#8ea2ff}}
body{background:var(--bg);color:var(--fg);font:15px/1.55 system-ui,sans-serif;
margin:0 auto;max-width:760px;padding:24px 16px}
h1{margin:0 0 6px} h2{margin:28px 0 8px;font-size:18px}
.mute{color:var(--mute)} a{color:var(--acc)} code,pre{font-size:13px}
pre{background:rgba(127,127,127,.12);padding:10px;overflow-x:auto}
dl{display:grid;grid-template-columns:max-content 1fr;gap:6px 16px} dt{color:var(--mute)}
dd{margin:0;overflow-wrap:anywhere} nav a{margin-right:14px;display:inline-block}
</style>"""

_NAV = ('<nav><a href="/">Index</a><a href="/catalog/"><b>Catalog (a30.run)</b></a>'
        '<a href="/receipts/"><b>Receipts (a30.run)</b></a>'
        '<a href="/claim/">List or claim your business</a>'
        '<a href="/llms.txt">llms.txt</a><a href="/index.json">index.json</a>'
        f'<a href="{REPO}">Source</a></nav>')


def _health_bits(entry: dict, esc=html.escape) -> str:
    """Status, last check and backlink kind, as one muted line. Empty if never checked."""
    if not entry:
        return ""
    bits = [f"status: <b>{esc(str(entry.get('status') or 'active'))}</b>"]
    if entry.get("last_checked"):
        bits.append(f"last re-checked {esc(str(entry['last_checked']))}")
    bits.append(f"backlink: {esc(str(entry.get('artifact') or 'none'))}")
    return " &middot; ".join(bits)


def _status_notice(r: netindex.Record, entry: dict) -> str:
    """The reason box a suspended or delisted entry keeps on its own page."""
    status = (entry or {}).get("status")
    if status not in HIDDEN:
        return ""
    e = html.escape
    reasons = "; ".join(f"{f.get('code')}: {f.get('detail')}"
                        for f in entry.get("failures") or []) or "no reason recorded"
    return (f'<h2>Why this entry is hidden</h2><p>This listing is '
            f"<b>{e(status)}</b>: the daily re-check found a problem — the page was "
            f"unreachable, lost the backlink that proves it belongs to this index, or "
            f"no longer looks like the page that was approved — so it is not shown in "
            f"the main listing. Nothing has been deleted. Reason: {e(reasons)}. It "
            f"returns on its own once the check passes again. If this is yours, see "
            f'<a href="/claim/">how to fix it</a>.</p>')


def _entry_page(r: netindex.Record, sha: str, health: "dict | None" = None) -> str:
    e = html.escape
    v = r.provenance.get("validated", {})
    tier = netindex.TIERS[netindex.trust(r)]
    entry = (health or {}).get(r.id) or {}
    listing = r.listing or {}
    facts = []
    labels = [("description", "About"), ("category", "Category"), ("address", "Address"),
              ("area_served", "Area served"), ("phone", "Phone"), ("email", "Email")]
    for key, label in labels:
        if isinstance(listing.get(key), str):
            facts.append(f"<dt>{label}</dt><dd>{e(listing[key])}</dd>")
    if listing.get("hours"):
        facts.append("<dt>Hours</dt><dd>" + "<br>".join(e(h) for h in listing["hours"]) + "</dd>")
    if listing.get("same_as"):
        links = "<br>".join(f'<a href="{e(u, quote=True)}" rel="nofollow">{e(u)}</a>'
                            for u in listing["same_as"])
        facts.append(f"<dt>Also at</dt><dd>{links}</dd>")
    site = f'<a href="{e(r.url, quote=True)}">{e(r.url)}</a>' if r.url else "none"
    dl = r.download or {}
    if dl.get("short"):
        facts.append(f'<dt>Short link</dt><dd><a href="{e(dl["short"], quote=True)}">'
                     f'{e(dl["short"])}</a></dd>')
    if dl.get("target"):
        facts.append(f'<dt>Goes to</dt><dd><a href="{e(dl["target"], quote=True)}" '
                     f'rel="nofollow">{e(dl["target"])}</a></dd>')
    if dl.get("sha256"):
        facts.append(f"<dt>SHA-256</dt><dd><code>{e(dl['sha256'])}</code>"
                     + (f" ({e(dl['asset'])})" if dl.get("asset") else "") + "</dd>")
    src = f"{REPO}/blob/main/records/{_slug(r)}.json"
    source_note = (
        f'This receipt is synced from <a href="https://receipts.a30.run/sitemap.xml">'
        f'receipts.a30.run/sitemap.xml</a> and <a href="{REPO}/blob/main/receipts.json">'
        f'receipts.json</a>. Built from <code>{e(sha[:12])}</code>.'
        if r.kind == "receipt" and r.path is None else
        f'This listing is one file in a public git repository: '
        f'<a href="{e(src, quote=True)}">records/{e(_slug(r))}.json</a>. Every change to it is a '
        f'reviewed commit with an author. Built from <code>{e(sha[:12])}</code>.'
    )
    desc = str(listing.get("description") or r.title)
    robots = ("<meta name='robots' content='noindex'>"
              if entry.get("status") in HIDDEN else "")
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(r.title)} | AitherNet Index</title>
<link rel="canonical" href="{BASE}/e/{e(_slug(r), quote=True)}/">{robots}
<meta name="description" content="{e(desc, quote=True)}">
{_ld_script(jsonld(r))}
{_STYLE}</head><body>{_NAV}
<h1>{e(r.title)}</h1>
<p class="mute">{e(r.kind)} &middot; trust: <b>{e(tier)}</b> &middot; checked {e(str(v.get('at', '')))}
by {e(str(v.get('by', '')))} ({e(str(v.get('method', '')))})</p>
<p class="mute">{_health_bits(entry, e)}</p>
{_status_notice(r, entry)}
<dl><dt>Website</dt><dd>{site}</dd>{''.join(facts)}</dl>
<h2>Where this comes from</h2>
<p>{source_note}</p>
<p>Is this yours? <a href="/claim/">Claim it or correct it</a>. It costs nothing and
asks you to give up nothing.</p>
</body></html>
"""


_CLAIM = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>List or claim your business | AitherNet Index</title>
<link rel="canonical" href="{base}/claim/">
<meta name="description" content="Put your business where people and AI agents look, without signing away any legal rights.">
{style}</head><body>{nav}
<h1>List or claim your business</h1>
<p>Being findable should not cost you your legal rights. Listing here asks for none of them.
Your listing is a small JSON file in a public git repository, and your listing page
publishes it as schema.org data, the format search engines and AI agents read.</p>

<h2>1. Submit it</h2>
<p>Open the <a href="{repo}/issues/new?template=submit-a-site.yml">Submit a site</a> form
and pick the kind <code>business</code>. A bot turns it into a pull request that adds
<code>records/&lt;your-host&gt;.json</code>. You can also open the pull request yourself.</p>

<h2>2. Prove it is yours</h2>
<p>Serve this file from your own site, at
<code>https://&lt;your-host&gt;/.well-known/aithernet.json</code>:</p>
<pre>{{"records": ["&lt;your-id&gt;"]}}</pre>
<p>Only whoever controls the site can put that file there. The verifier then marks the
listing <b>owner-proven</b>. That is the whole claim process. There is nothing to sign.</p>

<h2>3. Add the facts you want found</h2>
<pre>"listing": {{
  "description": "Neighbourhood bakery, sourdough and pastries",
  "category": "bakery",
  "address": "1 Main St, Springfield",
  "area_served": "Springfield",
  "phone": "+1 555 010 0000",
  "hours": ["Mo-Fr 07:00-15:00", "Sa,Su 08:00-12:00"],
  "same_as": ["https://social.example/yourbakery"]
}}</pre>
<p>Hours use the schema.org form shown. The index validator (rule NI010) rejects any
field it does not know, so a listing can only ever hold the facts you chose to publish.</p>

<h2>What you give, and what you keep</h2>
<ul>
<li>No account here and no terms to click. You need a GitHub account to open the issue
or pull request, and GitHub's own terms cover that account.</li>
<li>The facts in your listing file are published under
<a href="https://creativecommons.org/licenses/by/4.0/">CC BY 4.0</a>, like every record
here. That license covers that file and nothing else.</li>
<li>Listing asks you to release no legal claim: not about your website, not about
anything else you have published, not about past or future work, and not for any company
you own.</li>
<li>To leave, delete your file in a pull request, or open an issue and a maintainer
deletes it. Copies other people already made under CC BY stay valid; that is how open
data works.</li>
</ul>
<p class="mute">This page explains how the index works. It is not legal advice.</p>
</body></html>
"""


def _llms(records: list, sha: str, health: "dict | None" = None) -> str:
    biz = [r for r in records if r.kind in ("business", "org")
           and ((health or {}).get(r.id) or {}).get("status") not in HIDDEN]
    receipts = [r for r in records if r.kind == "receipt"
                and ((health or {}).get(r.id) or {}).get("status") not in HIDDEN]
    lines = [
        "# AitherNet Index",
        "",
        "> A hand-curated map of the internet, kept in git. Every entry records who checked it "
        "and how. Data is CC BY 4.0; code is MIT.",
        "",
        f"Built from commit {sha[:12]} of {REPO}.",
        "",
        "## Read it",
        f"- [Service / Agent / Tool / Pack / Skill / Shop Catalog]({BASE}/catalog/) "
        f"([JSON]({BASE}/catalog.json)): every public Aitherium service, agent, pack, "
        "brick/tool, skill, and shop item with auto-generated `https://a30.run/<slug>` one-liners.",
        f"- [Public Receipts Directory]({BASE}/receipts/) ([JSON]({BASE}/receipts.json)): "
        "verified engineering dossiers, field notes, and live production receipts hosted on `*.a30.run`.",
        f"- [Every record as JSON]({BASE}/index.json): each record, its trust tier, its "
        "re-check status and the source commit.",
        f"- Resolve a keyword: GET {BASE}/n/<name>.aither.json (404 means not in the index; "
        "the resolver never guesses).",
        f"- Entry pages: {BASE}/e/<id>/ carry schema.org JSON-LD (LocalBusiness, Organization, TechArticle, WebSite).",
        f"- [Sitemap]({BASE}/sitemap.xml)",
        "- Python and MCP: `pip install awindex`, then `awindex resolve <name>` or "
        "`awindex mcp` (an MCP server over stdio).",
        "",
        "## Trust tiers",
        "- submitted: someone proposed it.",
        "- reachable: a bot fetched the URL and got HTTP 200.",
        "- owner-proven: the site serves /.well-known/aithernet.json naming the record id.",
        "- vouched: reachable or better, and two people other than the submitter vouched.",
        "",
        "## Kept honest",
        "Every entry is re-checked daily. It must carry a backlink artifact — the "
        "well-known file above, or a link back to "
        f"{BASE}/r/<id> from the page — and its content must still match what was "
        "approved. Entries that fail move to warn, then suspended, then delisted; "
        "delisted entries are hidden from this index (their page stays, with the reason). "
        "`index.json` carries `status` and `last_checked` for each entry.",
        "",
        "## List or claim a business",
        f"- [How it works]({BASE}/claim/): submit, prove control of your own domain, add your facts. "
        "No terms to accept and no release of legal claims.",
        f"- [Contribution guide]({REPO}/blob/main/CONTRIBUTING.md)",
    ]
    if receipts:
        lines += ["", "## Public receipts (*.a30.run)"]
        for r in receipts:
            desc = str((r.listing or {}).get("description") or "").strip()
            suffix = f" — {desc}" if desc else ""
            lines.append(f"- [{r.title}]({r.url}) ([index]({BASE}/e/{_slug(r)}/)){suffix}")
    if biz:
        lines += ["", "## Businesses and organisations"]
        for r in sorted(biz, key=lambda x: x.title.lower()):
            lines.append(f"- [{r.title}]({BASE}/e/{_slug(r)}/): {netindex.TIERS[netindex.trust(r)]}")
    return "\n".join(lines) + "\n"


_ROBOTS = """# The AitherNet Index is open data (CC BY 4.0). People, search engines and AI agents
# are all welcome to read it.
User-agent: *
Allow: /
Disallow: /go/

Sitemap: {base}/sitemap.xml
"""


def _sitemap(records: list) -> str:
    urls = [f"{BASE}/", f"{BASE}/catalog/", f"{BASE}/receipts/", f"{BASE}/claim/"] + [
        f"{BASE}/e/{_slug(r)}/" for r in records
    ]
    body = "".join(f"<url><loc>{html.escape(u)}</loc></url>" for u in sorted(set(urls)))
    return ('<?xml version="1.0" encoding="UTF-8"?>'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' + body + "</urlset>\n")


def _write_agent_files(out: Path, records: list, sha: str, health: "dict | None" = None) -> None:
    for r in records:
        page = out / "e" / _slug(r)
        page.mkdir(parents=True, exist_ok=True)
        (page / "index.html").write_text(_entry_page(r, sha, health), encoding="utf-8")
    _write_shortlinks(out, records)
    (out / "claim").mkdir(parents=True, exist_ok=True)
    (out / "claim" / "index.html").write_text(
        _CLAIM.format(base=BASE, repo=REPO, style=_STYLE, nav=_NAV), encoding="utf-8")
    (out / "llms.txt").write_text(_llms(records, sha, health), encoding="utf-8")
    (out / "robots.txt").write_text(_ROBOTS.format(base=BASE), encoding="utf-8")
    (out / "sitemap.xml").write_text(_sitemap(_visible(records, health)), encoding="utf-8")


def _visible(records: list, health: "dict | None" = None) -> list:
    """Entries the main listing shows: everything the re-check has not suspended."""
    return [r for r in records
            if ((health or {}).get(r.id) or {}).get("status") not in HIDDEN]


def _write_shortlinks(out: Path, records: list) -> None:
    """``/r/<id>/`` — the stable backlink URL a listed page is asked to carry.

    A listing can point at ``/r/<id>`` and never change again, whatever an entry page
    is called. It redirects to the entry page, and is never hidden by the re-check
    (the artifact must keep working even while an entry is being fixed).
    """
    for r in records:
        dest = f"{BASE}/e/{_slug(r)}/"
        for seg in {r.id, _slug(r)}:
            page = out / "r" / seg
            page.mkdir(parents=True, exist_ok=True)
            (page / "index.html").write_text(
                _GO_PAGE.format(title=html.escape(r.title), href=dest), encoding="utf-8")


def _page(records: list, sha: str, health: "dict | None" = None) -> str:
    e = html.escape
    hidden = {r.id for r in records
              if ((health or {}).get(r.id) or {}).get("status") in HIDDEN}
    rows = []
    for r in sorted(_visible(records, health), key=lambda x: (x.kind, x.title.lower())):
        h = (health or {}).get(r.id) or {}
        link = f'<a href="/e/{e(_slug(r), quote=True)}/">{e(r.title)}</a>'
        names = " ".join(f"<code>{e(n)}</code>" for n in r.names)
        tags = " ".join(f'<span class="tag">{e(t)}</span>' for t in r.tags)
        edges = "; ".join(f"{e(x.get('rel', ''))} &rarr; {e(x.get('to', ''))}" for x in r.edges)
        v = r.provenance.get("validated", {})
        tier = netindex.TIERS[netindex.trust(r)]
        status = e(str(h.get("status") or "active"))
        checked = e(str(h.get("last_checked") or v.get("at", "")))
        rows.append(f"<tr id=\"{e(r.id, quote=True)}\"><td>{e(r.kind)}</td><td>{link}<div class='t'>{tags}</div></td>"
                    f"<td>{names}</td><td class='m'>{edges}</td>"
                    f"<td class='m'>{e(str(v.get('at', '')))} &middot; "
                    f"{e(str(v.get('method', '')))} &middot; <b>{e(tier)}</b></td>"
                    f"<td class='m'>{status} &middot; {checked}</td></tr>")
    note = ""
    if hidden:
        one = len(hidden) == 1
        note = (f'<p class="m" style="font-size:13px">{len(hidden)} '
                + ("entry is" if one else "entries are")
                + " hidden: the daily re-check found the page changed or went away. "
                + ("Its page still explains" if one else "Their pages still explain")
                + " why.</p>")
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AitherNet Index</title>
<meta name="description" content="Public searchable AitherNet directory of verified services, agents, tools, skills, shop SKUs, and live *.a30.run production receipts.">
<link rel="canonical" href="https://index.aitherium.com/">
<meta property="og:type" content="website">
<meta property="og:site_name" content="AitherNet Index">
<meta property="og:url" content="https://index.aitherium.com/">
<meta property="og:title" content="AitherNet Index — Sovereign Directory, Catalog &amp; Receipts">
<meta property="og:description" content="Public searchable AitherNet directory of verified services, agents, tools, skills, shop SKUs, and live *.a30.run production receipts.">
<meta property="og:image" content="https://blog.aitherium.com/blog-covers/_default.png">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="AitherNet Index — Sovereign Directory, Catalog &amp; Receipts">
<meta name="twitter:description" content="Public searchable AitherNet directory of verified services, agents, tools, skills, shop SKUs, and live *.a30.run production receipts.">
<meta name="twitter:image" content="https://blog.aitherium.com/blog-covers/_default.png">
<link rel="search" type="application/opensearchdescription+xml" title="AitherNet"
 href="/opensearch.xml">
<style>
:root{{--bg:#fbfaf7;--fg:#1d1b18;--mute:#6b665d;--line:#e4e0d8;--acc:#3b5bdb}}
@media (prefers-color-scheme:dark){{:root{{--bg:#141311;--fg:#ece8e1;--mute:#9a948a;
--line:#2c2a26;--acc:#8ea2ff}}}}
body{{background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif;
margin:0 auto;max-width:1100px;padding:24px 16px}}
h1{{margin:0 0 4px}} p{{color:var(--mute);margin:0 0 20px}}
.wrap{{overflow-x:auto}} table{{border-collapse:collapse;width:100%}}
td,th{{border-bottom:1px solid var(--line);padding:8px;text-align:left;vertical-align:top}}
a{{color:var(--acc)}} code{{font-size:13px}} .m{{color:var(--mute);font-size:13px}}
.tag{{border:1px solid var(--line);border-radius:9px;font-size:12px;margin-right:4px;padding:0 6px}}
</style></head><body>
<nav style="margin-bottom:12px"><a href="/catalog/"><b>Service / Agent / Tool / Skill / Shop Catalog (a30.run)</b></a> &middot;
<a href="/receipts/"><b>Receipts (a30.run)</b></a> &middot;
<a href="/claim/">List or claim your business</a> &middot;
<a href="/llms.txt">llms.txt</a> &middot; <a href="/index.json">index.json</a> &middot;
<a href="/catalog.json">catalog.json</a> &middot;
<a href="/receipts.json">receipts.json</a> &middot;
<a href="https://github.com/Aitherium/aithernet-index">source</a></nav>
<h1>AitherNet Index</h1>
<p>A hand-curated map of the internet, kept in git. Every entry records who checked it
and how. Go to a keyword at <code>/go/&lt;keyword&gt;</code>; look one up at
<code>/n/&lt;name&gt;.json</code>. Built from {e(sha[:12])}.</p>
{note}
<div class="wrap"><table><thead><tr><th>kind</th><th>entry</th><th>keywords</th>
<th>links</th><th>checked</th><th>re-check</th></tr></thead><tbody>
{''.join(rows)}
</tbody></table></div></body></html>
"""


_GO_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="robots" content="noindex"><title>{title}</title>
<meta http-equiv="refresh" content="0; url={href}"><link rel="canonical" href="{href}">
</head><body><p>Going to <a href="{href}">{title}</a>&hellip;</p></body></html>
"""

# /go/?q=<keyword> is the browser-keyword entry point. The site is static, so the page
# resolves in the browser: fetch /n/<q>.aither.json and follow a web route; anything
# else lands on the directory. Only an https target is ever followed.
_GO_INDEX = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>AitherNet keyword</title></head>
<body style="font:15px system-ui;padding:24px"><p id="m">Resolving&hellip;</p><script>
(async () => {
  const m = document.getElementById("m");
  let q = (new URLSearchParams(location.search).get("q") || "").trim().toLowerCase();
  q = q.replace(/\\.aither$/, "");
  if (!/^[a-z0-9-]{2,40}$/.test(q)) { m.textContent = "Type a keyword, like neocities."; return; }
  try {
    const r = await fetch("/n/" + q + ".aither.json");
    if (!r.ok) { m.textContent = q + ".aither is not in the index yet."; return; }
    const hit = await r.json();
    if ((hit.type === "web" || hit.type === "space") && /^https:\\/\\//.test(hit.target)) {
      location.replace(hit.target); return; }
    location.replace("/#" + encodeURIComponent(hit.id));
  } catch (e) { m.textContent = "Could not reach the index."; }
})();
</script></body></html>
"""

_OPENSEARCH = """<?xml version="1.0" encoding="UTF-8"?>
<OpenSearchDescription xmlns="http://a9.com/-/spec/opensearch/1.1/">
<ShortName>AitherNet</ShortName><Description>Go to an .aither keyword</Description>
<InputEncoding>UTF-8</InputEncoding>
<Url type="text/html" template="https://{domain}/go/?q={{searchTerms}}"/>
</OpenSearchDescription>
"""


def _write_go(out: Path, idx: "netindex.Index") -> None:
    """/go/<keyword>/ redirects for every .aither name, plus /go/?q= and opensearch.xml."""
    (out / "go").mkdir(parents=True, exist_ok=True)
    (out / "go" / "index.html").write_text(_GO_INDEX, encoding="utf-8")
    (out / "opensearch.xml").write_text(_OPENSEARCH.format(domain=DOMAIN), encoding="utf-8")
    for name, rid in idx.names.items():
        rec = idx.records[rid]
        target = str(rec.route.get("target", ""))
        web = rec.route.get("type") in ("web", "space") and target.startswith("https://")
        href = target if web else f"/#{rid}"
        page = out / "go" / name[: -len(netindex.NAME_SUFFIX)]
        page.mkdir(parents=True, exist_ok=True)
        (page / "index.html").write_text(
            _GO_PAGE.format(title=html.escape(rec.title),
                            href=html.escape(href, quote=True)),
            encoding="utf-8")


def _render_catalog_page(cat: dict, sha: str) -> str:
    e = html.escape
    entries = list(cat.get("entries") or [])
    counts = cat.get("counts") or {}
    kind_labels = [
        ("all", f"All ({len(entries)})"),
        ("launcher", f"Launchers ({counts.get('launcher', 0)})"),
        ("shop", f"Shop ({counts.get('shop', 0)})"),
        ("service", f"Services ({counts.get('service', 0)})"),
        ("agent", f"Agents ({counts.get('agent', 0)})"),
        ("pack", f"Packs ({counts.get('pack', 0)})"),
        ("tool", f"Tools / Bricks ({counts.get('tool', 0)})"),
        ("skill", f"Skills ({counts.get('skill', 0)})"),
        ("stack", f"Stacks ({counts.get('stack', 0)})"),
        ("app", f"Apps ({counts.get('app', 0)})"),
        ("integration", f"Integrations ({counts.get('integration', 0)})"),
    ]
    pills = "".join(
        f'<button type="button" class="pill{" on" if k == "all" else ""}" data-kind="{e(k)}">{e(lbl)}</button>'
        for k, lbl in kind_labels
        if k == "all" or counts.get(k, 0) > 0
    )
    cards = []
    for item in entries:
        iid = str(item.get("id") or "")
        kind = str(item.get("kind") or "")
        tier = str(item.get("tier") or "")
        install_kind = str(item.get("install_kind") or "")
        is_sovereign_core = (install_kind == "sovereign_core" or tier == "sovereign-core")
        title = str(item.get("title") or iid)
        what = str(item.get("what") or "")
        price = str(item.get("price") or ("AitherOS Core Platform" if is_sovereign_core else "free"))
        slug = str(item.get("slug") or "")
        a30_url = str(item.get("a30_url") or f"https://a30.run/{slug}")
        a30_sh_url = str(item.get("a30_sh_url") or f"https://a30.sh/{slug}")
        src = str(item.get("source") or item.get("site") or "")
        tags = [str(t) for t in (item.get("tags") or [])]
        hay = " ".join([iid, slug, kind, tier, title, what, price] + tags).lower()
        tag_html = "".join(f'<span class="tag">{e(t)}</span>' for t in tags[:5])

        if is_sovereign_core:
            cta_url = str(item.get("cta_url") or item.get("site") or "https://aitherium.com/")
            partners_url = str(item.get("partners_url") or "https://developer.aitherium.com/partners")
            top_right = '<span class="a30 core-lbl">AitherOS Sovereign Core</span>'
            badge_html = (
                f'<span class="badge k-sovereign-core">sovereign-core</span>'
                f'<span class="price price-core">{e(price)}</span>'
            )
            action_html = (
                '<div class="cta">'
                '<span class="cta-note">Ships with AitherOS Sovereign Core &amp; Enterprise Appliance</span>'
                '<div class="cta-links">'
                f'<a class="cta-btn" href="{e(cta_url, quote=True)}" rel="noopener">Explore AitherOS &rarr;</a>'
                f'<a class="cta-sec" href="{e(partners_url, quote=True)}" rel="noopener">Appliance &amp; Partners</a>'
                '</div></div>'
            )
            src_link = f'<a href="{e(cta_url, quote=True)}" rel="noopener">platform</a>'
        else:
            ps_cmd = str(item.get("ps_cmd") or f"irm a30.run/{slug} | iex")
            sh_oneliner = str(item.get("sh_oneliner") or f"curl -fsSL a30.sh/{slug} | sh")
            top_right = (
                f'<span class="a30"><a href="{e(a30_url, quote=True)}">a30.run/{e(slug)}</a> &middot; '
                f'<a href="{e(a30_sh_url, quote=True)}">a30.sh/{e(slug)}</a></span>'
            )
            badge_html = (
                f'<span class="badge k-{e(kind)}">{e(kind)}</span>'
                f'<span class="price">{e(price)}</span>'
            )
            action_html = (
                f'<div class="cmd"><span class="clbl">ps1</span><code>{e(ps_cmd)}</code>'
                f'<button type="button" class="cp" data-copy="{e(ps_cmd, quote=True)}">copy</button></div>'
                f'<div class="cmd"><span class="clbl">sh</span><code>{e(sh_oneliner)}</code>'
                f'<button type="button" class="cp" data-copy="{e(sh_oneliner, quote=True)}">copy</button></div>'
            )
            src_link = f'<a href="{e(src, quote=True)}" rel="noopener">source</a>' if src.startswith("https://") else ""

        cards.append(
            f'<article class="card{" card-core" if is_sovereign_core else ""}" id="{e(iid, quote=True)}" data-kind="{e(kind)}" data-tier="{e(tier or "standard")}" data-hay="{e(hay, quote=True)}">'
            f'<div class="top">{badge_html}{top_right}</div>'
            f'<h3>{e(title)}</h3>'
            f'<p class="what">{e(what)}</p>'
            f'{action_html}'
            f'<div class="foot"><div>{tag_html}</div><div>{src_link}</div></div>'
            f'</article>'
        )
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AitherNet Catalog -- Services, Agents, Tools, Packs, Skills &amp; Shop</title>
<link rel="canonical" href="{BASE}/catalog/">
<meta name="description" content="Auto-generated Aitherium service, agent, tool, pack, skill, and shop catalog with a30.run one-liners.">
<style>
:root{{--bg:#07080b;--surface:#0c0e13;--surface2:#12151d;--fg:#eef1f6;--mute:#8e97a8;--line:#1e2330;--acc:#6ea8fe;--acc2:#2ad7d7;--warm:#f08a59}}
@media (prefers-color-scheme:light){{:root{{--bg:#fbfaf7;--surface:#ffffff;--surface2:#f2efe9;--fg:#1d1b18;--mute:#635e56;--line:#e0dbd1;--acc:#2b4fc2;--acc2:#0f766e;--warm:#c2410c}}}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--bg);color:var(--fg);font:15px/1.55 Inter,system-ui,sans-serif}}
main{{max-width:1180px;margin:0 auto;padding:24px 16px 64px}}
nav{{display:flex;flex-wrap:wrap;gap:14px;margin-bottom:18px;font-size:14px}}
nav a{{color:var(--acc);text-decoration:none}} nav a:hover{{text-decoration:underline}}
h1{{margin:0 0 6px;font-size:clamp(26px,4vw,38px);letter-spacing:-.02em}}
.sub{{color:var(--mute);margin:0 0 18px;max-width:780px}}
.bar{{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin:0 0 14px}}
#q{{flex:1;min-width:240px;padding:10px 14px;border-radius:10px;border:1px solid var(--line);background:var(--surface);color:var(--fg);font:15px inherit}}
#q:focus{{outline:2px solid var(--acc);outline-offset:1px}}
.meta{{font:13px ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--mute)}}
.pills{{display:flex;flex-wrap:wrap;gap:6px;margin:0 0 18px}}
.pill{{border:1px solid var(--line);background:var(--surface);color:var(--fg);padding:6px 12px;border-radius:999px;font:13px inherit;cursor:pointer}}
.pill.on{{background:var(--acc);color:#fff;border-color:var(--acc)}}
.grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(330px,1fr));gap:12px}}
.card{{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:14px;display:flex;flex-direction:column;gap:8px}}
.card.hi{{border-color:var(--acc2);box-shadow:0 0 0 2px rgba(42,215,215,.25)}}
.card[hidden]{{display:none}}
.top{{display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:12px}}
.badge{{font:600 11px ui-monospace,monospace;text-transform:uppercase;letter-spacing:.04em;padding:2px 7px;border-radius:6px;background:var(--surface2);border:1px solid var(--line)}}
.k-launcher{{color:var(--warm)}} .k-shop{{color:#f59e0b}} .k-agent{{color:var(--acc2)}} .k-service{{color:var(--acc)}}
.k-sovereign-core{{color:#c084fc;border-color:rgba(192,132,252,.45);background:rgba(192,132,252,.10)}}
.price{{font:12px ui-monospace,monospace;color:var(--mute)}}
.price-core{{color:#c084fc;font-weight:600}}
.core-lbl{{color:#c084fc}}
.card-core{{border-color:rgba(192,132,252,.30)}}
.cta{{display:flex;flex-direction:column;gap:6px;background:var(--surface2);border:1px solid rgba(192,132,252,.30);border-radius:8px;padding:8px 10px}}
.cta-note{{font-size:12px;color:var(--mute)}}
.cta-links{{display:flex;flex-wrap:wrap;gap:8px;align-items:center}}
.cta-btn{{display:inline-block;padding:4px 10px;border-radius:6px;background:var(--acc);color:#fff;text-decoration:none;font:600 12px inherit}}
.cta-btn:hover{{opacity:.9}}
.cta-sec{{display:inline-block;padding:4px 10px;border-radius:6px;border:1px solid var(--line);color:var(--fg);text-decoration:none;font:12px inherit}}
.cta-sec:hover{{border-color:var(--acc)}}
.a30{{margin-left:auto;font:12px ui-monospace,monospace;color:var(--mute)}}
.a30 a{{color:var(--acc2);text-decoration:none}}
.a30 a:hover{{text-decoration:underline}}
h3{{margin:0;font-size:16px;line-height:1.3}}
.what{{margin:0;color:var(--mute);font-size:13.5px;flex:1}}
.cmd{{display:flex;align-items:center;gap:6px;background:var(--surface2);border:1px solid var(--line);border-radius:8px;padding:6px 8px}}
.clbl{{font:600 11px ui-monospace,monospace;color:var(--mute);flex:none;text-transform:uppercase}}
.cmd code{{font:12.5px ui-monospace,SFMono-Regular,Menlo,monospace;overflow-x:auto;white-space:nowrap;flex:1}}
.cp{{flex:none;border:1px solid var(--line);background:var(--surface);color:var(--fg);border-radius:6px;padding:3px 8px;font:11.5px ui-monospace,monospace;cursor:pointer}}
.cp:hover{{border-color:var(--acc)}}
.foot{{display:flex;justify-content:space-between;align-items:center;gap:8px;font-size:12px;margin-top:2px}}
.foot a{{color:var(--acc);text-decoration:none}}
.tag{{border:1px solid var(--line);border-radius:8px;padding:1px 6px;margin-right:4px;color:var(--mute);font-size:11px}}
</style></head><body><main>
{_NAV}
<h1>AitherNet Catalog</h1>
<p class="sub">Every public Aitherium launcher, shop item, service, agent, pack, brick/tool, and skill — auto-generated with live <code>a30.run/&lt;slug&gt;</code> (PowerShell) and <code>a30.sh/&lt;slug&gt;</code> (Linux/macOS POSIX sh) one-liners. Machine-readable JSON: <a href="/catalog.json">/catalog.json</a> &middot; <a href="https://a30.run/catalog.json">a30.run/catalog.json</a> &middot; <a href="https://a30.sh/catalog.json">a30.sh/catalog.json</a>. Built from <code>{e(sha[:12])}</code>.</p>
<div class="bar">
  <input id="q" type="search" placeholder="Filter by name, slug, skill, pack, agent, service, or shop item... (press /)" autocomplete="off">
  <span class="meta" id="shown">{len(entries)} of {len(entries)} shown</span>
</div>
<div class="pills" id="pills">{pills}</div>
<div class="grid" id="grid">{''.join(cards)}</div>
</main>
<script>
(() => {{
  const q = document.getElementById("q");
  const shown = document.getElementById("shown");
  const cards = Array.from(document.querySelectorAll(".card"));
  const pills = Array.from(document.querySelectorAll(".pill"));
  let kind = "all";
  function apply() {{
    const term = (q.value || "").trim().toLowerCase();
    let n = 0;
    for (const c of cards) {{
      const ok = (kind === "all" || c.dataset.kind === kind) && (!term || c.dataset.hay.includes(term));
      c.hidden = !ok;
      if (ok) n++;
    }}
    shown.textContent = n + " of " + cards.length + " shown";
  }}
  pills.forEach(p => p.addEventListener("click", () => {{
    kind = p.dataset.kind;
    pills.forEach(x => x.classList.toggle("on", x === p));
    apply();
  }}));
  q.addEventListener("input", apply);
  document.addEventListener("keydown", ev => {{
    if (ev.key === "/" && document.activeElement !== q) {{ ev.preventDefault(); q.focus(); }}
  }});
  document.addEventListener("click", ev => {{
    const b = ev.target.closest(".cp");
    if (!b) return;
    navigator.clipboard?.writeText(b.dataset.copy).then(() => {{
      const old = b.textContent; b.textContent = "copied"; setTimeout(() => b.textContent = old, 1200);
    }});
  }});
  function hiHash() {{
    cards.forEach(c => c.classList.remove("hi"));
    const id = decodeURIComponent((location.hash || "").slice(1));
    if (!id) return;
    const el = document.getElementById(id);
    if (el) {{ el.hidden = false; el.classList.add("hi"); el.scrollIntoView({{block: "center"}}); }}
  }}
  window.addEventListener("hashchange", hiHash);
  hiHash();
}})();
</script></body></html>
"""


def _load_receipts(root: Path) -> "tuple[dict | None, list[netindex.Record]]":
    """Load public *.a30.run receipts from ``receipts.json`` beside ``records/``."""
    rec_file = root.parent / "receipts.json"
    if not rec_file.is_file():
        return None, []
    data = json.loads(rec_file.read_text(encoding="utf-8"))
    entries = list(data.get("entries") or [])
    today_iso = dt.date.today().isoformat()
    out: list = []
    for item in entries:
        if not isinstance(item, dict):
            continue
        slug = str(item.get("slug") or "").strip().lower()
        url = str(item.get("url") or (f"https://{slug}.a30.run/" if slug else "")).strip()
        rid = str(item.get("id") or (f"{slug}.a30.run" if slug else "")).strip()
        title = str(item.get("title") or item.get("name") or rid).strip()
        if not rid or not title or not url.startswith("https://"):
            continue
        updated = str(item.get("updated_at") or "").strip()
        at = updated[:10] if len(updated) >= 10 else today_iso
        try:
            if dt.date.fromisoformat(at) > dt.date.today():
                at = today_iso
        except ValueError:
            at = today_iso
        desc = " ".join(str(item.get("description") or "").split())[:500]
        listing: dict = {"category": "receipt"}
        if desc:
            listing["description"] = desc
        tags = [str(t) for t in (item.get("tags") or ["receipt", "a30.run"]) if t]
        out.append(netindex.Record(
            id=rid,
            kind="receipt",
            title=title,
            url=url,
            tags=tags,
            names=[],
            route={"type": "web", "target": url},
            edges=[],
            provenance={
                "added_by": "receipts.a30.run",
                "sources": [str(data.get("source") or "https://receipts.a30.run/sitemap.xml")],
                "validated": {"at": at, "by": "receipts.a30.run", "method": "owner-asserted"},
            },
            listing=listing,
            download={},
            path=None,
        ))
    return data, out


def _render_receipts_page(rec_data: dict, sha: str) -> str:
    e = html.escape
    entries = list(rec_data.get("entries") or [])
    synced_at = str(rec_data.get("synced_at") or "")
    cards = []
    for item in entries:
        slug = str(item.get("slug") or "")
        rid = str(item.get("id") or f"{slug}.a30.run")
        url = str(item.get("url") or f"https://{slug}.a30.run/")
        title = str(item.get("title") or item.get("name") or rid)
        desc = str(item.get("description") or "")
        updated = str(item.get("updated_at") or "")[:10]
        tags = [str(t) for t in (item.get("tags") or [])]
        hay = " ".join([slug, rid, title, desc] + tags).lower()
        tag_html = "".join(f'<span class="tag">{e(t)}</span>' for t in tags[:5])
        cards.append(
            f'<article class="card" id="{e(rid, quote=True)}" data-hay="{e(hay, quote=True)}">'
            f'<div class="top"><span class="badge k-receipt">receipt</span>'
            f'<span class="slug">{e(slug)}.a30.run</span>'
            f'<span class="date">{e(updated)}</span></div>'
            f'<h3><a href="{e(url, quote=True)}" rel="noopener">{e(title)}</a></h3>'
            f'<p class="what">{e(desc)}</p>'
            f'<div class="foot"><div>{tag_html}</div>'
            f'<div class="links"><a href="/e/{e(rid.replace(":", "_"), quote=True)}/">record</a> &middot; '
            f'<a class="cta" href="{e(url, quote=True)}" rel="noopener">Open receipt &rarr;</a></div></div>'
            f'</article>'
        )
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Public Receipts Directory (*.a30.run) | AitherNet Index</title>
<link rel="canonical" href="{BASE}/receipts/">
<meta name="description" content="Public index of verified engineering dossiers, field notes, and live production receipts hosted on *.a30.run.">
<style>
:root{{--bg:#07080b;--surface:#0c0e13;--surface2:#12151d;--fg:#eef1f6;--mute:#8e97a8;--line:#1e2330;--acc:#6ea8fe;--acc2:#2ad7d7}}
@media (prefers-color-scheme:light){{:root{{--bg:#fbfaf7;--surface:#ffffff;--surface2:#f2efe9;--fg:#1d1b18;--mute:#635e56;--line:#e0dbd1;--acc:#2b4fc2;--acc2:#0f766e}}}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--bg);color:var(--fg);font:15px/1.55 Inter,system-ui,sans-serif}}
main{{max-width:1180px;margin:0 auto;padding:24px 16px 64px}}
nav{{display:flex;flex-wrap:wrap;gap:14px;margin-bottom:18px;font-size:14px}}
nav a{{color:var(--acc);text-decoration:none}} nav a:hover{{text-decoration:underline}}
h1{{margin:0 0 6px;font-size:clamp(26px,4vw,38px);letter-spacing:-.02em}}
.sub{{color:var(--mute);margin:0 0 18px;max-width:820px}}
.sub a{{color:var(--acc)}}
.bar{{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin:0 0 18px}}
#q{{flex:1;min-width:240px;padding:10px 14px;border-radius:10px;border:1px solid var(--line);background:var(--surface);color:var(--fg);font:15px inherit}}
#q:focus{{outline:2px solid var(--acc);outline-offset:1px}}
.meta{{font:13px ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--mute)}}
.grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(330px,1fr));gap:14px}}
.card{{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:16px;display:flex;flex-direction:column;gap:10px}}
.card[hidden]{{display:none}}
.top{{display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:12px}}
.badge{{font:600 11px ui-monospace,monospace;text-transform:uppercase;letter-spacing:.04em;padding:2px 7px;border-radius:6px;background:var(--surface2);border:1px solid var(--line)}}
.k-receipt{{color:var(--acc2);border-color:rgba(42,215,215,.35)}}
.slug{{font:12px ui-monospace,Menlo,monospace;color:var(--acc)}}
.date{{margin-left:auto;font:12px ui-monospace,Menlo,monospace;color:var(--mute)}}
h3{{margin:0;font-size:17px;line-height:1.35}}
h3 a{{color:var(--fg);text-decoration:none}} h3 a:hover{{text-decoration:underline}}
.what{{margin:0;color:var(--mute);font-size:13.5px;flex:1}}
.foot{{display:flex;justify-content:space-between;align-items:center;gap:8px;font-size:12px;margin-top:4px;flex-wrap:wrap}}
.links a{{color:var(--acc);text-decoration:none}} .links a:hover{{text-decoration:underline}}
.cta{{font:600 12.5px ui-monospace,Menlo,monospace}}
.tag{{border:1px solid var(--line);border-radius:8px;padding:1px 6px;margin-right:4px;color:var(--mute);font-size:11px}}
</style></head><body><main>
{_NAV}
<h1>Public Receipts Directory</h1>
<p class="sub">Verified engineering dossiers, field notes, and live production receipts hosted on <code>*.a30.run</code> — automatically synced from <a href="https://receipts.a30.run/directory">receipts.a30.run/directory</a> and <a href="https://receipts.a30.run/sitemap.xml">sitemap.xml</a>. Machine-readable JSON: <a href="/receipts.json">/receipts.json</a> &middot; <a href="/index.json">/index.json</a>. Synced <code>{e(synced_at)}</code> &middot; built from <code>{e(sha[:12])}</code>.</p>
<div class="bar">
  <input id="q" type="search" placeholder="Filter public *.a30.run receipts by slug, title, or topic... (press /)" autocomplete="off">
  <span class="meta" id="shown">{len(entries)} of {len(entries)} shown</span>
</div>
<div class="grid" id="grid">{''.join(cards)}</div>
</main>
<script>
(() => {{
  const q = document.getElementById("q");
  const shown = document.getElementById("shown");
  const cards = Array.from(document.querySelectorAll(".card"));
  function apply() {{
    const term = (q.value || "").trim().toLowerCase();
    let n = 0;
    for (const c of cards) {{
      const ok = !term || c.dataset.hay.includes(term);
      c.hidden = !ok;
      if (ok) n++;
    }}
    shown.textContent = n + " of " + cards.length + " shown";
  }}
  q.addEventListener("input", apply);
  document.addEventListener("keydown", ev => {{
    if (ev.key === "/" && document.activeElement !== q) {{ ev.preventDefault(); q.focus(); }}
  }});
}})();
</script></body></html>
"""


def _write_receipts(out: Path, sha: str, rec_data: "dict | None") -> int:
    """Publish /receipts/ and /receipts.json when receipts.json sits alongside records/."""
    if not rec_data:
        return 0
    (out / "receipts").mkdir(parents=True, exist_ok=True)
    (out / "receipts.json").write_text(
        json.dumps(rec_data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (out / "receipts" / "index.html").write_text(
        _render_receipts_page(rec_data, sha), encoding="utf-8"
    )
    return len(rec_data.get("entries") or [])


def _write_catalog(root: Path, out: Path, sha: str) -> int:
    """Publish /catalog/ and /catalog.json when catalog.json sits alongside records/."""
    cat_file = root.parent / "catalog.json"
    if not cat_file.is_file():
        return 0
    cat = json.loads(cat_file.read_text(encoding="utf-8"))
    (out / "catalog").mkdir(parents=True, exist_ok=True)
    (out / "catalog.json").write_text(json.dumps(cat, indent=1, sort_keys=True), encoding="utf-8")
    (out / "catalog" / "index.html").write_text(_render_catalog_page(cat, sha), encoding="utf-8")
    return len(cat.get("entries") or [])


def build(root: Path, out: Path, state: "Path | None" = None) -> int:
    records, findings = netindex.load(root)
    if not records:
        print(f"could not build: no records under {root}")
        return 2
    findings += netindex.validate(records)
    health_path = state if state is not None else recheck.DEFAULT_STATE
    health: dict = {}
    if Path(health_path).exists():
        st = recheck.load_state(health_path)
        health = st["entries"]
        findings += recheck.state_findings(st, records)
    if findings:
        for f in findings:
            print(f)
        print("refusing to publish a failing index")
        return 1
    rec_data, receipt_records = _load_receipts(root)
    existing_ids = {r.id for r in records}
    merged_receipts = [r for r in receipt_records if r.id not in existing_ids]
    if merged_receipts:
        rec_findings = netindex.validate(merged_receipts)
        if rec_findings:
            for f in rec_findings:
                print(f)
            print("refusing to publish failing receipt records")
            return 1
    all_records = records + merged_receipts
    sha = _sha(root)
    idx = netindex.Index(all_records)
    (out / "n").mkdir(parents=True, exist_ok=True)
    payload = {"source_sha": sha, "records": [_record_dict(r, health) for r in all_records]}
    (out / "index.json").write_text(json.dumps(payload, indent=1), encoding="utf-8")
    for name in idx.names:
        hit = idx.resolve(name)
        hit["source_sha"] = sha
        hit["trust"] = netindex.TIERS[netindex.trust(idx.records[hit["id"]])]
        (out / "n" / f"{name}.json").write_text(json.dumps(hit, indent=1), encoding="utf-8")
    (out / "index.html").write_text(_page(all_records, sha, health), encoding="utf-8")
    _write_go(out, idx)
    _write_agent_files(out, all_records, sha, health)
    cat_n = _write_catalog(root, out, sha)
    rec_n = _write_receipts(out, sha, rec_data)
    (out / "CNAME").write_text(DOMAIN + "\n", encoding="utf-8")
    hidden = sum(1 for r in all_records
                 if (health.get(r.id) or {}).get("status") in HIDDEN)
    print(f"built {out}: {len(all_records)} records ({rec_n} receipts, {hidden} hidden by the re-check), "
          f"{len(idx.names)} names, {cat_n} catalog items, sha {sha[:12]}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", type=Path, default=netindex.DEFAULT_ROOT)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--state", type=Path, default=recheck.DEFAULT_STATE,
                    help="re-check state (state/health.json) that decides visibility")
    a = ap.parse_args()
    return build(a.root, a.out, a.state)


if __name__ == "__main__":
    sys.exit(main())
