"""Chirp Paste: a small, capability-managed snippet vault."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time
from collections import defaultdict, deque
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

from chirp import OOB, App, AppConfig, Fragment, MutationResult, Page, Request, Response
from chirp.middleware.csrf import CSRFConfig
from chirp.middleware.security_headers import SecurityHeadersConfig
from chirp.middleware.sessions import get_session
from chirp.middleware.stack import secure_stack
from pygments import highlight
from pygments.formatters import HtmlFormatter
from pygments.lexers import TextLexer, get_lexer_by_name
from pygments.util import ClassNotFound

ROOT = Path(__file__).parent
MIGRATIONS = ROOT / "migrations"
MAX_BODY = 80 * 1024
MAX_CONTENT = 64 * 1024
MAX_TITLE = 100
RATE_LIMIT = 12
RATE_WINDOW_SECONDS = 60.0
LANGUAGES = {
    "text": "Plain text",
    "python": "Python",
    "javascript": "JavaScript",
    "html": "HTML",
    "css": "CSS",
    "json": "JSON",
    "bash": "Shell",
    "markdown": "Markdown",
    "sql": "SQL",
}
VISIBILITIES = {"public", "unlisted"}
EXPIRIES = {
    "never": None,
    "hour": timedelta(hours=1),
    "day": timedelta(days=1),
    "week": timedelta(days=7),
    "month": timedelta(days=30),
}


@dataclass(frozen=True, slots=True)
class Paste:
    id: str
    slug: str
    title: str
    content: str
    language: str
    visibility: str
    token_hash: str
    created_at: str
    updated_at: str
    expires_at: str | None


@dataclass(frozen=True, slots=True)
class PasteStats:
    active: int
    public: int
    expiring: int


def _now() -> datetime:
    return datetime.now(UTC)


def _stamp(value: datetime | None = None) -> str:
    return (value or _now()).isoformat(timespec="seconds")


def _expires(choice: str) -> str | None:
    delta = EXPIRIES[choice]
    return _stamp(_now() + delta) if delta else None


def _expired(paste: Paste) -> bool:
    return paste.expires_at is not None and datetime.fromisoformat(paste.expires_at) <= _now()


def _highlighted(content: str, language: str) -> str:
    try:
        lexer = get_lexer_by_name(language)
    except ClassNotFound:
        lexer = TextLexer()
    return highlight(content, lexer, HtmlFormatter(nowrap=True)).rstrip("\n")


def create_app(
    database_url: str | None = None,
    *,
    admin_token: str | None = None,
    secret_key: str | None = None,
) -> App:
    """Build an isolated Chirp Paste application for production or tests."""

    config = AppConfig.from_env(
        template_dir=ROOT / "templates",
        worker_mode="async",
        workers=1,
        htmx=True,
        csp_nonce_enabled=True,
    )
    config = replace(config, max_request_body_size=MAX_BODY)
    if secret_key:
        config = replace(config, secret_key=secret_key)
    if not config.secret_key:
        config = replace(config, secret_key="paste-local-signing-key")

    resolved_admin_token = admin_token or os.environ.get("PASTE_ADMIN_TOKEN")
    if not resolved_admin_token:
        if config.env != "development":
            raise RuntimeError("PASTE_ADMIN_TOKEN is required outside development")
        resolved_admin_token = "paste-local-admin"

    resolved_database_url = database_url or os.environ.get(
        "DATABASE_URL", f"sqlite:///{ROOT / 'paste.db'}"
    )
    application = App(config, db=resolved_database_url, migrations=str(MIGRATIONS))
    for middleware in secure_stack(
        application.config,
        csrf=CSRFConfig(),
        headers=SecurityHeadersConfig(content_security_policy=None),
    ):
        application.add_middleware(middleware)

    rate_windows: dict[str, deque[float]] = defaultdict(deque)

    def is_admin() -> bool:
        return get_session().get("paste_admin") is True

    def token_hash(token: str) -> str:
        return hmac.new(
            str(application.config.secret_key).encode(), token.encode(), hashlib.sha256
        ).hexdigest()

    def can_manage(paste: Paste, token: str) -> bool:
        return is_admin() or (
            bool(token) and hmac.compare_digest(paste.token_hash, token_hash(token))
        )

    async def fetch_paste(slug: str) -> Paste | None:
        return await application.db.fetch_one(
            Paste,
            "SELECT id, slug, title, content, language, visibility, token_hash, created_at, "
            "updated_at, expires_at FROM pastes WHERE slug = ?",
            slug,
        )

    async def stats() -> dict[str, int]:
        now = _stamp()
        row = await application.db.fetch_one(
            PasteStats,
            "SELECT COUNT(*) AS active, "
            "COALESCE(SUM(CASE WHEN visibility = 'public' THEN 1 ELSE 0 END), 0) AS public, "
            "COALESCE(SUM(CASE WHEN expires_at IS NOT NULL THEN 1 ELSE 0 END), 0) AS expiring "
            "FROM pastes WHERE expires_at IS NULL OR expires_at > ?",
            now,
        )
        if row is None:
            return {"active": 0, "public": 0, "expiring": 0}
        return {
            "active": int(row.active),
            "public": int(row.public),
            "expiring": int(row.expiring),
        }

    async def list_pastes(*, search: str = "", public_only: bool = False) -> list[Paste]:
        now = _stamp()
        like = f"%{search.casefold()}%"
        visibility = "public" if public_only else ""
        return await application.db.fetch(
            Paste,
            "SELECT id, slug, title, content, language, visibility, token_hash, created_at, "
            "updated_at, expires_at FROM pastes "
            "WHERE (expires_at IS NULL OR expires_at > ?) "
            "AND (? = '' OR visibility = ?) "
            "AND (? = '' OR LOWER(title) LIKE ? OR LOWER(slug) LIKE ? OR LOWER(language) LIKE ?) "
            "ORDER BY created_at DESC LIMIT 50",
            now,
            visibility,
            visibility,
            search,
            like,
            like,
            like,
        )

    async def context(
        *,
        notice: str = "",
        error: bool = False,
        search: str = "",
        created: dict[str, str] | None = None,
        paste: Paste | None = None,
        manage_token: str = "",
        page_mode: str = "home",
    ) -> dict[str, Any]:
        admin = is_admin()
        return {
            "admin": admin,
            "can_manage": bool(paste and can_manage(paste, manage_token)),
            "created": created,
            "error": error,
            "expiries": EXPIRIES,
            "highlighted": _highlighted(paste.content, paste.language) if paste else "",
            "languages": LANGUAGES,
            "manage_token": manage_token,
            "notice": notice,
            "owner_pastes": await list_pastes(search=search) if admin else [],
            "page_mode": page_mode,
            "paste": paste,
            "public_base": (
                f"https://{os.environ['RAILWAY_PUBLIC_DOMAIN']}"
                if os.environ.get("RAILWAY_PUBLIC_DOMAIN")
                else "http://localhost:8000"
            ),
            "public_pastes": await list_pastes(public_only=True),
            "search": search,
            "stats": await stats(),
        }

    async def owner_result(notice: str, *, error: bool = False, search: str = ""):
        current = await context(notice=notice, error=error, search=search)
        return MutationResult(
            "/#owner",
            Fragment("paste.html", "owner_panel", **current),
            Fragment("paste.html", "stats", target="live-stats", **current),
            Fragment("paste.html", "notice", target="notice", **current),
            trigger="pasteChanged",
        )

    async def compose_result(notice: str, *, error: bool = False):
        current = await context(notice=notice, error=error)
        return MutationResult(
            "/",
            Fragment("paste.html", "compose_panel", **current),
            Fragment("paste.html", "stats", target="live-stats", **current),
            Fragment("paste.html", "notice", target="notice", **current),
            trigger="pasteChanged",
        )

    async def create_result(slug: str, token: str):
        created = {
            "slug": slug,
            "view_url": f"/p/{slug}",
            "manage_url": f"/p/{slug}?manage={token}",
        }
        current = await context(
            notice="Paste sealed. Save the management link now; it is not recoverable.",
            created=created,
        )
        return MutationResult(
            created["manage_url"],
            Fragment("paste.html", "create_receipt", **current),
            Fragment("paste.html", "stats", target="live-stats", **current),
            Fragment("paste.html", "notice", target="notice", **current),
            trigger="pasteChanged",
        )

    def rate_key(request: Request) -> str:
        forwarded = request.headers.get("x-forwarded-for", "unknown").split(",", 1)[0].strip()
        return hmac.new(
            str(application.config.secret_key).encode(), forwarded.encode(), hashlib.sha256
        ).hexdigest()[:24]

    def rate_allowed(key: str) -> bool:
        now = time.monotonic()
        window = rate_windows[key]
        while window and now - window[0] >= RATE_WINDOW_SECONDS:
            window.popleft()
        if len(window) >= RATE_LIMIT:
            return False
        window.append(now)
        return True

    @application.on_startup
    async def validate_schema() -> None:
        await stats()

    @application.route("/", name="home")
    async def index(request: Request) -> Page | OOB:
        search = (request.query.get("q", "") or "")[:100]
        current = await context(search=search)
        if request.is_narrow_fragment:
            return OOB(
                Fragment("paste.html", "owner_panel", **current),
                Fragment("paste.html", "stats", target="live-stats", **current),
            )
        return Page("paste.html", "compose_panel", page_block_name="page_root", **current)

    @application.route("/stats", name="stats")
    async def live_stats() -> Fragment:
        return Fragment("paste.html", "stats", **(await context()))

    @application.route("/paste", methods=["POST"], name="paste.create")
    async def create_paste(request: Request):
        if not rate_allowed(rate_key(request)):
            return Response(
                "Too many paste attempts. Please wait a minute and try again.",
                status=429,
                content_type="text/plain; charset=utf-8",
                headers=(("Cache-Control", "no-store"),),
            )
        try:
            form = await request.form()
        except UnicodeDecodeError, ValueError:
            return await compose_result("That paste could not be read.", error=True)
        if str(form.get("company") or "").strip():
            return await compose_result("Paste sealed.")
        title = str(form.get("title") or "").strip()
        content = str(form.get("content") or "")
        language = str(form.get("language") or "text")
        visibility = str(form.get("visibility") or "unlisted")
        expiry = str(form.get("expiry") or "never")
        if not title or len(title) > MAX_TITLE:
            return await compose_result(
                f"Use a title between 1 and {MAX_TITLE} characters.", error=True
            )
        if not content.strip() or len(content.encode()) > MAX_CONTENT:
            return await compose_result(
                "Paste content is required and must stay at or below 64 KiB.", error=True
            )
        if language not in LANGUAGES or visibility not in VISIBILITIES or expiry not in EXPIRIES:
            return await compose_result(
                "Choose supported language, visibility, and expiry values.", error=True
            )

        token = secrets.token_urlsafe(24)
        paste_id = uuid4().hex
        slug = ""
        for _ in range(8):
            candidate = secrets.token_urlsafe(9).replace("_", "").replace("-", "")[:12]
            if await fetch_paste(candidate) is None:
                slug = candidate
                break
        if not slug:
            return await compose_result(
                "Could not allocate a safe paste address. Try again.", error=True
            )
        now = _stamp()
        await application.db.execute(
            "INSERT INTO pastes (id, slug, title, content, language, visibility, token_hash, "
            "created_at, updated_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            paste_id,
            slug,
            title,
            content,
            language,
            visibility,
            token_hash(token),
            now,
            now,
            _expires(expiry),
        )
        return await create_result(slug, token)

    @application.route("/p/{slug}", name="paste.detail")
    async def paste_detail(slug: str, request: Request):
        paste = await fetch_paste(slug)
        if paste is None:
            return Response("Paste not found", status=404, content_type="text/plain; charset=utf-8")
        if _expired(paste):
            return Response("Paste expired", status=410, content_type="text/plain; charset=utf-8")
        manage_token = (request.query.get("manage", "") or "")[:128]
        current = await context(paste=paste, manage_token=manage_token, page_mode="detail")
        return Page("paste.html", "detail_panel", page_block_name="page_root", **current)

    @application.route("/raw/{slug}", name="paste.raw")
    async def raw_paste(slug: str) -> Response:
        paste = await fetch_paste(slug)
        if paste is None:
            return Response("Paste not found", status=404, content_type="text/plain; charset=utf-8")
        if _expired(paste):
            return Response("Paste expired", status=410, content_type="text/plain; charset=utf-8")
        return Response(
            paste.content,
            content_type="text/plain; charset=utf-8",
            headers=(
                ("Content-Disposition", f'inline; filename="{paste.slug}.txt"'),
                ("X-Content-Type-Options", "nosniff"),
                ("Cache-Control", "no-store" if paste.visibility == "unlisted" else "no-cache"),
            ),
        )

    @application.route("/p/{slug}/edit", methods=["POST"], name="paste.edit")
    async def edit_paste(slug: str, request: Request):
        paste = await fetch_paste(slug)
        if paste is None or _expired(paste):
            return Response("Paste not found", status=404, content_type="text/plain; charset=utf-8")
        form = await request.form()
        manage_token = str(form.get("manage_token") or "")[:128]
        if not can_manage(paste, manage_token):
            return Response("Management capability required", status=403, content_type="text/plain")
        title = str(form.get("title") or "").strip()
        content = str(form.get("content") or "")
        language = str(form.get("language") or "text")
        if (
            not title
            or len(title) > MAX_TITLE
            or not content.strip()
            or len(content.encode()) > MAX_CONTENT
        ):
            return Response("Invalid paste update", status=422, content_type="text/plain")
        if language not in LANGUAGES:
            return Response("Unsupported language", status=422, content_type="text/plain")
        await application.db.execute(
            "UPDATE pastes SET title = ?, content = ?, language = ?, updated_at = ? WHERE id = ?",
            title,
            content,
            language,
            _stamp(),
            paste.id,
        )
        return MutationResult(f"/p/{slug}?manage={manage_token}", trigger="pasteChanged")

    @application.route("/p/{slug}/delete", methods=["POST"], name="paste.delete")
    async def delete_paste(slug: str, request: Request):
        paste = await fetch_paste(slug)
        if paste is None:
            return Response("Paste not found", status=404, content_type="text/plain; charset=utf-8")
        form = await request.form()
        manage_token = str(form.get("manage_token") or "")[:128]
        if not can_manage(paste, manage_token):
            return Response("Management capability required", status=403, content_type="text/plain")
        await application.db.execute("DELETE FROM pastes WHERE id = ?", paste.id)
        if is_admin():
            return await owner_result("Paste deleted.")
        return MutationResult("/", trigger="pasteChanged")

    @application.route("/admin/login", methods=["POST"], name="admin.login")
    async def admin_login(request: Request):
        form = await request.form()
        if hmac.compare_digest(str(form.get("token") or ""), resolved_admin_token):
            get_session()["paste_admin"] = True
            return await owner_result("Archive unlocked for this browser.")
        return await owner_result("That owner token was not accepted.", error=True)

    @application.route("/admin/logout", methods=["POST"], name="admin.logout")
    async def admin_logout():
        get_session().pop("paste_admin", None)
        return await owner_result("Archive locked.")

    @application.route("/styles.css", referenced=True)
    def styles(request: Request) -> Response:
        return Response(
            (ROOT / "styles.css").read_text(encoding="utf-8"),
            content_type="text/css; charset=utf-8",
        )

    @application.route("/favicon.svg", referenced=True)
    def favicon(request: Request) -> Response:
        return Response(
            (ROOT / "favicon.svg").read_text(encoding="utf-8"),
            content_type="image/svg+xml",
        )

    return application


app = create_app()


if __name__ == "__main__":
    app.run()
