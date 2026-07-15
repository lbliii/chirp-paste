CREATE TABLE IF NOT EXISTS pastes (
    id TEXT PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    language TEXT NOT NULL,
    visibility TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    expires_at TEXT
);

CREATE INDEX IF NOT EXISTS pastes_created_idx ON pastes(created_at DESC);
CREATE INDEX IF NOT EXISTS pastes_visibility_idx ON pastes(visibility, created_at DESC);
CREATE INDEX IF NOT EXISTS pastes_expiry_idx ON pastes(expires_at);

INSERT INTO pastes (
    id, slug, title, content, language, visibility, token_hash,
    created_at, updated_at, expires_at
) VALUES (
    'starter-deploy-checklist',
    'deploycheck',
    'Tiny deploy checklist',
    '- readiness returns 200\n- secrets are generated\n- database survives restart\n- rollback keeps the data',
    'markdown',
    'public',
    'owner-only-starter-sheet',
    '2026-07-15T00:00:00+00:00',
    '2026-07-15T00:00:00+00:00',
    NULL
) ON CONFLICT(id) DO NOTHING;

INSERT INTO pastes (
    id, slug, title, content, language, visibility, token_hash,
    created_at, updated_at, expires_at
) VALUES (
    'starter-python-server',
    'tinyserver',
    'Small Python health server',
    'from http.server import BaseHTTPRequestHandler, HTTPServer\n\nclass Health(BaseHTTPRequestHandler):\n    def do_GET(self):\n        self.send_response(200)\n        self.end_headers()\n        self.wfile.write(b"ready")\n\nHTTPServer(("0.0.0.0", 8000), Health).serve_forever()',
    'python',
    'public',
    'owner-only-starter-sheet',
    '2026-07-15T00:01:00+00:00',
    '2026-07-15T00:01:00+00:00',
    NULL
) ON CONFLICT(id) DO NOTHING;
