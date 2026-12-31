"""An MCP server for awindex: resolve .aither keywords and search the AitherNet Index.

    pip install "awindex[mcp]"

then point a client at `awindex mcp`:

    {"mcpServers": {"awindex": {"command": "awindex", "args": ["mcp"]}}}

Read-only. The index location is fixed when the server starts (a local checkout via
--root / AWINDEX_ROOT, else https://index.aitherium.com) and is never a tool argument,
so a model cannot point the server at a host of its choosing. Every answer carries the
entry's trust tier, which is computed from evidence and never typed in by a submitter.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Optional

from . import cli, netindex

_INSTALL_HINT = 'awindex mcp needs the MCP SDK: pip install "awindex[mcp]"'
_INSTRUCTIONS = (
    "awindex answers from a hand-curated, git-reviewed map of the internet. Use "
    "index_resolve for an .aither keyword (like an old AOL keyword) and index_search to "
    "find reviewed sites, digital gardens, rooms and spaces. Each hit has a trust tier: "
    "submitted < reachable < owner-proven < vouched. Prefer higher tiers."
)
_MAX_QUERY = 256


class Tools:
    """The tool bodies, plain functions so they are testable without the MCP SDK."""

    def __init__(self, root: Optional[Path] = None, web: bool = False):
        if web:
            self._idx = None
        elif root is not None:
            self._idx = cli._local(root) or netindex.Index([])
        else:
            self._idx = cli._local(None)

    def _rows(self) -> list:
        return cli._all(self._idx)

    def resolve(self, name: str) -> dict:
        norm = netindex.normalize_name(name or "")
        if norm is None:
            return {"name": (name or "").strip(), "found": False, "error": "invalid .aither name"}
        if self._idx is not None:
            hit = self._idx.resolve(norm)
            if hit:
                hit["trust"] = netindex.TIERS[netindex.trust(self._idx.records[hit["id"]])]
        else:
            hit = cli._fetch(f"/n/{norm}.json")
        return hit or {"name": norm, "found": False}

    def search(self, query: str, limit: int = 10) -> list:
        query = (query or "")[:_MAX_QUERY]
        try:
            lim = max(1, min(int(limit), 50))
        except (TypeError, ValueError):
            lim = 10
        hits = cli._search_rows(self._rows(), query, lim)
        return [{k: r.get(k) for k in ("id", "kind", "title", "url", "names", "tags", "trust")}
                for r in hits]

    def show(self, entry_id: str) -> dict:
        for r in self._rows():
            if r["id"] == entry_id:
                return r
        return {"id": entry_id, "found": False}

    def neighbours(self, entry_id: str) -> dict:
        if self._idx is not None:
            if entry_id not in self._idx.records:
                return {"id": entry_id, "found": False}
            edges = [{"direction": d, "rel": rel, "id": other}
                     for d, rel, other in self._idx.neighbours(entry_id)]
            return {"id": entry_id, "found": True, "neighbours": edges}
        edges = cli._neighbours_from_rows(self._rows(), entry_id)
        if edges is None:
            return {"id": entry_id, "found": False}
        return {"id": entry_id, "found": True, "neighbours": edges}


def _build_mcp_server(name: str, instructions: str):
    """The 2.x MCPServer when present, else the 1.x FastMCP. Same tool surface."""
    try:
        from mcp.server import MCPServer  # type: ignore[attr-defined]
        return MCPServer(name=name, instructions=instructions)
    except ImportError:
        pass
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError as exc:
        raise ImportError(_INSTALL_HINT) from exc
    return FastMCP(name=name, instructions=instructions)


def build_server(root: Optional[Path] = None, web: bool = False):
    tools = Tools(root, web)
    server = _build_mcp_server("awindex", _INSTRUCTIONS)

    @server.tool()
    def index_resolve(name: str) -> dict:
        """Resolve an .aither keyword (e.g. "neocities" or "neocities.aither") to its route
        and trust tier. Returns {"found": false} when the keyword is not indexed."""
        return tools.resolve(name)

    @server.tool()
    def index_search(query: str, limit: int = 10) -> list:
        """Search reviewed entries (sites, digital gardens, rooms, spaces) by words.
        Each result carries its trust tier (ties prefer higher tiers)."""
        return tools.search(query, limit)

    @server.tool()
    def index_show(entry_id: str) -> dict:
        """One entry by id, with its links (edges), listing/download metadata, and provenance."""
        return tools.show(entry_id)

    @server.tool()
    def index_neighbours(entry_id: str) -> dict:
        """Walk inbound and outbound edges touching an entry id."""
        return tools.neighbours(entry_id)

    return server


def main(root: Optional[Path] = None, web: bool = False) -> int:
    """Serve over stdio. Blocks until the client disconnects."""
    try:
        server = build_server(root, web)
    except ImportError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    try:
        asyncio.run(server.run_stdio_async())
    except KeyboardInterrupt:
        return 130
    return 0
