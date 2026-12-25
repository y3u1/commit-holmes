"""Zero-dependency HTTP server backed directly by SQLite ``HolmesStore``."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from pydantic import ValidationError

from commit_holmes.config import HolmesConfig
from commit_holmes.models import ReviewRecord
from commit_holmes.pipeline.screen import materialize_code_slices
from commit_holmes.store.repository import HolmesStore

_INDEX_HTML = Path(__file__).with_name("index.html")
_MAX_BODY_BYTES = 1 << 20


def _make_handler(store: HolmesStore, config: HolmesConfig) -> type[BaseHTTPRequestHandler]:
    class HolmesHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def _send_json(self, status: int, payload: Any) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, html: str) -> None:
            body = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path == "/" or path == "/index.html":
                self._send_html(_INDEX_HTML.read_text(encoding="utf-8"))
                return

            if path == "/api/stats":
                summary = store.get_status_summary()
                summary["tags"] = store.list_tags()
                self._send_json(200, summary)
                return

            if path == "/api/units":

                def first(key: str) -> str | None:
                    vals = qs.get(key)
                    return vals[0] if vals and vals[0] else None

                limit = min(500, max(1, int(first("limit") or "100")))
                offset = max(0, int(first("offset") or "0"))
                data = store.query_units_summary(
                    repo=first("repo"),
                    layer=first("layer"),
                    fix_kind=first("fix_kind"),
                    review_verdict=first("verdict"),
                    source=first("source"),
                    seed_only=(first("seed_only") in ("1", "true")),
                    query=first("q"),
                    limit=limit,
                    offset=offset,
                )
                self._send_json(200, data)
                return

            if path.startswith("/api/units/"):
                ident = path.removeprefix("/api/units/").strip("/")
                if not ident or "/" in ident:
                    self._send_json(404, {"error": "not found"})
                    return
                dossier = store.get_unit_dossier(ident)
                if dossier is None:
                    self._send_json(404, {"error": f"unit not found: {ident}"})
                    return
                if dossier["code_slice"] is None and dossier["unit"]["kind"] == "commit":
                    units = [u for u in store.list_units() if u.id == dossier["unit"]["id"]]
                    if units:
                        slices = materialize_code_slices(config, store, units)
                        if units[0].id in slices:
                            dossier["code_slice"] = slices[units[0].id].model_dump()
                self._send_json(200, dossier)
                return

            self._send_json(404, {"error": "not found"})

        def do_PUT(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            if path.startswith("/api/units/") and path.endswith("/review"):
                ident = path.removeprefix("/api/units/").removesuffix("/review").strip("/")
                uid = store.resolve_unit_id(ident)
                if uid is None:
                    self._send_json(404, {"error": f"unit not found: {ident}"})
                    return
                length = int(self.headers.get("Content-Length") or "0")
                if length <= 0 or length > _MAX_BODY_BYTES:
                    self._send_json(400, {"error": "invalid body length"})
                    return
                try:
                    raw = json.loads(self.rfile.read(length).decode("utf-8"))
                    raw["unit_id"] = uid
                    review = ReviewRecord.model_validate(raw)
                except (ValueError, ValidationError) as exc:
                    self._send_json(400, {"error": str(exc)})
                    return
                saved = store.upsert_review(review)
                self._send_json(200, saved.model_dump())
                return

            self._send_json(404, {"error": "not found"})

    return HolmesHandler


def create_server(
    store: HolmesStore,
    config: HolmesConfig,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
) -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer ready to call ``serve_forever()``."""
    handler = _make_handler(store, config)
    return ThreadingHTTPServer((host, port), handler)
