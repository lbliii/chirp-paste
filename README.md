# Chirp Paste

Chirp Paste is a small self-hosted snippet vault for text and code. Create a public or unlisted sheet, choose its lifetime, share the read-only URL, and retain a separate capability URL for editing or deletion.

[![Deploy on Railway](https://railway.com/button.svg)](https://railway.com/deploy/chirp-paste)

## Product boundary

- Public and unlisted paste sharing without user accounts
- Safe server-side syntax highlighting for nine common text/code formats
- Raw `text/plain` delivery with nosniff and explicit cache posture
- Generated management capabilities stored only as one-way digests
- One-hour, one-day, seven-day, thirty-day, or permanent lifetimes
- Owner archive with search and deletion override
- PostgreSQL persistence and zero-input Railway deployment

Unlisted links are hard to guess, not end-to-end encrypted. Anyone with a read URL can view that paste; anyone with its management URL can edit or delete it.

## Local development

Chirp Paste requires Python 3.14.

```bash
uv sync
uv run python app.py
```

Development defaults use SQLite plus local signing and owner tokens. Production requires:

- `DATABASE_URL`
- `CHIRP_SECRET_KEY`
- `PASTE_ADMIN_TOKEN`

Railway generates and wires all three automatically through the published template.

## Verification

```bash
uv run pytest
uv run ruff check .
uv run ruff format . --check
```

Every behavioral test is traceable to [Chirp issue #814](https://github.com/lbliii/chirp/issues/814).

## License

MIT
