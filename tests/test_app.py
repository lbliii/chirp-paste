from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlencode

import pytest
from chirp.testing import TestClient

import app as paste_app
from app import MAX_BODY, MAX_CONTENT, RATE_LIMIT, create_app

pytestmark = pytest.mark.issue(814)
_CSRF_RE = re.compile(r'name="_csrf_token" value="([^"]+)"')
_MANAGE_RE = re.compile(r"/p/([A-Za-z0-9]+)/?\?manage=([A-Za-z0-9_-]+)")


def _application(database: Path):
    return create_app(
        f"sqlite:///{database}",
        admin_token="test-owner-token",
        secret_key="test-signing-key-with-enough-entropy",
    )


def _cookie(response) -> str:
    value = response.header("set-cookie", "")
    assert value.startswith("chirp_session=")
    return value.split(";", 1)[0]


def _updated_cookie(response, fallback: str) -> str:
    value = response.header("set-cookie", "")
    return value.split(";", 1)[0] if value.startswith("chirp_session=") else fallback


async def _page_context(client: TestClient, path: str = "/", cookie: str = "") -> tuple[str, str]:
    response = await client.get(path, headers={"Cookie": cookie} if cookie else None)
    match = _CSRF_RE.search(response.text)
    assert match is not None
    return match.group(1), _updated_cookie(response, cookie) if cookie else _cookie(response)


async def _create(
    client: TestClient,
    title: str,
    content: str = "print('ready')",
    *,
    language: str = "python",
    visibility: str = "unlisted",
    expiry: str = "never",
    cookie: str = "",
    htmx: bool = True,
    forwarded_for: str = "203.0.113.10",
    company: str = "",
):
    csrf, cookie = await _page_context(client, cookie=cookie)
    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Cookie": cookie,
        "X-Forwarded-For": forwarded_for,
    }
    if htmx:
        headers.update({"HX-Request": "true", "HX-Target": "compose-panel"})
    response = await client.post(
        "/paste",
        body=urlencode(
            {
                "title": title,
                "content": content,
                "language": language,
                "visibility": visibility,
                "expiry": expiry,
                "company": company,
                "_csrf_token": csrf,
            }
        ).encode(),
        headers=headers,
    )
    return response, _updated_cookie(response, cookie)


async def _login(client: TestClient) -> tuple[str, str]:
    csrf, cookie = await _page_context(client)
    response = await client.post(
        "/admin/login",
        body=urlencode({"token": "test-owner-token", "_csrf_token": csrf}).encode(),
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Cookie": cookie,
            "HX-Request": "true",
            "HX-Target": "owner-dashboard",
        },
    )
    assert "Archive unlocked" in response.text
    owner_cookie = _updated_cookie(response, cookie)
    csrf, owner_cookie = await _page_context(client, cookie=owner_cookie)
    return csrf, owner_cookie


async def test_full_page_health_readiness_assets_and_security_contract(tmp_path: Path) -> None:
    application = _application(tmp_path / "paste.db")
    async with TestClient(application) as client:
        page = await client.get("/")
        health = await client.get("/health")
        ready = await client.get("/ready")
        ready_head = await client.request("HEAD", "/ready")
        css = await client.get("/styles.css")
        favicon = await client.get("/favicon.svg")

    assert page.status == health.status == ready.status == ready_head.status == 200
    assert css.status == favicon.status == 200
    assert favicon.content_type == "image/svg+xml"
    assert '<link rel="icon" href="/favicon.svg" type="image/svg+xml">' in page.text
    assert "Pin the useful bit" in page.text
    assert "Capability managed" in page.text and "Zero-input deploy" in page.text
    assert "Tiny deploy checklist" in page.text
    assert page.text.count('data-chirp="htmx"') == 1
    csp = page.header("content-security-policy", "")
    assert "'unsafe-inline'" not in csp
    assert "--accent:" in css.text and "--signal:" in css.text


async def test_plain_and_htmx_creation_return_durable_management_receipt(tmp_path: Path) -> None:
    application = _application(tmp_path / "create.db")
    async with TestClient(application) as client:
        htmx, _ = await _create(client, "HTMX sheet")
        plain, _ = await _create(
            client,
            "Plain sheet",
            language="text",
            visibility="public",
            htmx=False,
            forwarded_for="203.0.113.11",
        )

    assert htmx.status == 200
    assert "Save this management URL" in htmx.text
    assert "hx-swap-oob" in htmx.text
    assert plain.status in {200, 303}
    assert (
        await application.db.fetch_val(
            "SELECT COUNT(*) FROM pastes WHERE title IN (?, ?)", "HTMX sheet", "Plain sheet"
        )
        == 2
    )


async def test_public_is_listed_while_unlisted_requires_its_address(tmp_path: Path) -> None:
    application = _application(tmp_path / "visibility.db")
    async with TestClient(application) as client:
        await _create(client, "Open sheet", visibility="public")
        await _create(client, "Quiet sheet", visibility="unlisted", forwarded_for="203.0.113.12")
        home = await client.get("/")
        quiet_slug = await application.db.fetch_val(
            "SELECT slug FROM pastes WHERE title = ?", "Quiet sheet"
        )
        quiet = await client.get(f"/p/{quiet_slug}")

    assert "Open sheet" in home.text
    assert "Quiet sheet" not in home.text
    assert quiet.status == 200 and "Quiet sheet" in quiet.text
    assert "Read-only sheet" in quiet.text


async def test_xss_shaped_content_is_escaped_and_raw_delivery_is_plain_text(tmp_path: Path) -> None:
    application = _application(tmp_path / "xss.db")
    content = '<script>alert("owned")</script>\n<img src=x onerror=alert(1)>'
    async with TestClient(application) as client:
        await _create(client, "Hostile sheet", content, language="html")
        slug = await application.db.fetch_val(
            "SELECT slug FROM pastes WHERE title = ?", "Hostile sheet"
        )
        detail = await client.get(f"/p/{slug}")
        raw = await client.get(f"/raw/{slug}")

    assert "<script>alert" not in detail.text
    assert "&lt;" in detail.text and "script" in detail.text and "img" in detail.text
    assert raw.text == content
    assert raw.content_type == "text/plain; charset=utf-8"
    assert raw.header("x-content-type-options") == "nosniff"
    assert raw.header("content-disposition") == f'inline; filename="{slug}.txt"'


async def test_capability_token_controls_edit_and_delete(tmp_path: Path) -> None:
    application = _application(tmp_path / "capability.db")
    async with TestClient(application) as client:
        created, cookie = await _create(client, "Managed sheet")
        match = _MANAGE_RE.search(created.text)
        assert match is not None
        slug, token = match.groups()
        csrf, cookie = await _page_context(client, f"/p/{slug}?manage={token}", cookie)
        denied = await client.post(
            f"/p/{slug}/edit",
            body=urlencode(
                {
                    "title": "Denied",
                    "content": "no",
                    "language": "text",
                    "manage_token": "wrong-token",
                    "_csrf_token": csrf,
                }
            ).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie},
        )
        allowed = await client.post(
            f"/p/{slug}/edit",
            body=urlencode(
                {
                    "title": "Updated sheet",
                    "content": "safe update",
                    "language": "text",
                    "manage_token": token,
                    "_csrf_token": csrf,
                }
            ).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie},
        )
        page = await client.get(f"/p/{slug}?manage={token}", headers={"Cookie": cookie})
        csrf = _CSRF_RE.search(page.text).group(1)
        deleted = await client.post(
            f"/p/{slug}/delete",
            body=urlencode({"manage_token": token, "_csrf_token": csrf}).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie},
        )

    assert denied.status == 403
    assert allowed.status in {200, 303}
    assert deleted.status in {200, 303}
    assert await application.db.fetch_val("SELECT COUNT(*) FROM pastes WHERE slug = ?", slug) == 0


async def test_expired_pastes_fail_closed_for_highlighted_and_raw_views(tmp_path: Path) -> None:
    application = _application(tmp_path / "expiry.db")
    async with TestClient(application) as client:
        await _create(client, "Timed sheet", expiry="hour")
        slug = await application.db.fetch_val(
            "SELECT slug FROM pastes WHERE title = ?", "Timed sheet"
        )
        old = (datetime.now(UTC) - timedelta(seconds=1)).isoformat(timespec="seconds")
        await application.db.execute("UPDATE pastes SET expires_at = ? WHERE slug = ?", old, slug)
        detail = await client.get(f"/p/{slug}")
        raw = await client.get(f"/raw/{slug}")
        home = await client.get("/")

    assert detail.status == raw.status == 410
    assert "Timed sheet" not in home.text


async def test_invalid_and_oversized_pastes_do_not_store_content(tmp_path: Path) -> None:
    application = _application(tmp_path / "invalid.db")
    async with TestClient(application) as client:
        invalid, cookie = await _create(client, "", content="", language="nope")
        csrf, cookie = await _page_context(client, cookie=cookie)
        oversized = await client.post(
            "/paste",
            body=(
                urlencode({"title": "Large", "_csrf_token": csrf}).encode()
                + b"&content="
                + b"x" * MAX_BODY
            ),
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Cookie": cookie,
                "X-Forwarded-For": "203.0.113.20",
            },
        )

    assert invalid.status == 200 and "title between 1 and 100" in invalid.text
    assert oversized.status == 413
    assert (
        await application.db.fetch_val("SELECT COUNT(*) FROM pastes WHERE id NOT LIKE 'starter-%'")
        == 0
    )


async def test_unicode_and_long_lines_round_trip_without_truncation(tmp_path: Path) -> None:
    application = _application(tmp_path / "unicode.db")
    content = "こんにちは 🐦\n" + "x" * 8000
    async with TestClient(application) as client:
        await _create(client, "Unicode sheet", content, language="text")
        slug = await application.db.fetch_val(
            "SELECT slug FROM pastes WHERE title = ?", "Unicode sheet"
        )
        raw = await client.get(f"/raw/{slug}")

    assert raw.text == content
    assert len(raw.text) == len(content)


async def test_slug_collisions_retry_without_overwriting_existing_paste(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    application = _application(tmp_path / "collision.db")
    original_token_urlsafe = paste_app.secrets.token_urlsafe
    candidates = iter(["deploycheck", "freshslug999"])

    def token_urlsafe(length: int) -> str:
        if length == 24:
            return "management-token"
        if length == 9:
            return next(candidates)
        return original_token_urlsafe(length)

    monkeypatch.setattr(paste_app.secrets, "token_urlsafe", token_urlsafe)
    async with TestClient(application) as client:
        response, _ = await _create(client, "Collision sheet")

    assert "freshslug999" in response.text
    assert (
        await application.db.fetch_val("SELECT title FROM pastes WHERE slug = ?", "deploycheck")
        == "Tiny deploy checklist"
    )
    assert (
        await application.db.fetch_val("SELECT title FROM pastes WHERE slug = ?", "freshslug999")
        == "Collision sheet"
    )


async def test_honeypot_is_silent_and_bursts_are_bounded(tmp_path: Path) -> None:
    application = _application(tmp_path / "abuse.db")
    async with TestClient(application) as client:
        honeypot, cookie = await _create(
            client,
            "Bot sheet",
            company="crawler",
            forwarded_for="198.51.100.50",
        )
        responses = []
        for index in range(RATE_LIMIT - 1):
            response, cookie = await _create(
                client,
                f"Burst {index}",
                cookie=cookie,
                forwarded_for="198.51.100.50",
            )
            responses.append(response)
        limited, _ = await _create(
            client,
            "Burst limited",
            cookie=cookie,
            forwarded_for="198.51.100.50",
        )

    assert honeypot.status == 200 and "Paste sealed" in honeypot.text
    assert all(response.status == 200 for response in responses)
    assert limited.status == 429
    assert (
        await application.db.fetch_val("SELECT COUNT(*) FROM pastes WHERE title = ?", "Bot sheet")
        == 0
    )


async def test_owner_auth_search_and_override_delete_are_enumeration_safe(tmp_path: Path) -> None:
    application = _application(tmp_path / "owner.db")
    async with TestClient(application) as client:
        csrf, cookie = await _page_context(client)
        denied = await client.post(
            "/admin/login",
            body=urlencode({"token": "wrong", "_csrf_token": csrf}).encode(),
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Cookie": cookie,
                "HX-Request": "true",
                "HX-Target": "owner-dashboard",
            },
        )
        csrf, owner_cookie = await _login(client)
        search = await client.get(
            "/?q=deploycheck",
            headers={"Cookie": owner_cookie, "HX-Request": "true", "HX-Target": "owner-dashboard"},
        )
        deleted = await client.post(
            "/p/deploycheck/delete",
            body=urlencode({"manage_token": "", "_csrf_token": csrf}).encode(),
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Cookie": owner_cookie,
                "HX-Request": "true",
                "HX-Target": "owner-dashboard",
            },
        )

    assert "owner token was not accepted" in denied.text
    assert (
        "Tiny deploy checklist" in search.text and "Small Python health server" not in search.text
    )
    assert "Paste deleted" in deleted.text


async def test_data_persists_across_application_restart(tmp_path: Path) -> None:
    database = tmp_path / "restart.db"
    first = _application(database)
    async with TestClient(first) as client:
        await _create(client, "Persistent sheet", "keep me", visibility="public")
    second = _application(database)
    async with TestClient(second) as client:
        page = await client.get("/")
        slug = await second.db.fetch_val(
            "SELECT slug FROM pastes WHERE title = ?", "Persistent sheet"
        )
        raw = await client.get(f"/raw/{slug}")

    assert "Persistent sheet" in page.text
    assert raw.text == "keep me"


async def test_driver_without_rowcounts_still_creates_edits_and_deletes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    application = _application(tmp_path / "rowcounts.db")
    async with TestClient(application) as client:
        original_execute = type(application.db).execute

        async def execute_without_rowcount(database, *args):
            await original_execute(database, *args)
            return 0

        monkeypatch.setattr(type(application.db), "execute", execute_without_rowcount)
        created, cookie = await _create(client, "Portable sheet")
        match = _MANAGE_RE.search(created.text)
        assert match is not None
        slug, token = match.groups()
        csrf, cookie = await _page_context(client, f"/p/{slug}?manage={token}", cookie)
        edited = await client.post(
            f"/p/{slug}/edit",
            body=urlencode(
                {
                    "title": "Portable edited",
                    "content": "portable",
                    "language": "text",
                    "manage_token": token,
                    "_csrf_token": csrf,
                }
            ).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie},
        )
        detail = await client.get(f"/p/{slug}?manage={token}", headers={"Cookie": cookie})
        csrf = _CSRF_RE.search(detail.text).group(1)
        deleted = await client.post(
            f"/p/{slug}/delete",
            body=urlencode({"manage_token": token, "_csrf_token": csrf}).encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie},
        )

    assert edited.status in {200, 303} and deleted.status in {200, 303}
    assert await application.db.fetch_val("SELECT COUNT(*) FROM pastes WHERE slug = ?", slug) == 0


async def test_htmx_narrow_home_and_live_stats_return_named_oob_blocks(tmp_path: Path) -> None:
    application = _application(tmp_path / "fragments.db")
    async with TestClient(application) as client:
        narrow = await client.get(
            "/?q=python",
            headers={"HX-Request": "true", "HX-Target": "owner-dashboard"},
        )
        live = await client.get(
            "/stats",
            headers={"HX-Request": "true", "HX-Target": "live-stats"},
        )

    assert 'id="owner-dashboard"' in narrow.text
    assert 'id="live-stats"' in narrow.text and "hx-swap-oob" in narrow.text
    assert 'id="live-stats"' in live.text
    assert "Active sheets" in live.text and "Timed expiry" in live.text


def test_content_limit_is_smaller_than_request_limit() -> None:
    assert MAX_CONTENT < MAX_BODY
