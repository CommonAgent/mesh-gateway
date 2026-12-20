-- State of the interop test host. Nothing here holds a secret or the content of any work.
CREATE TABLE IF NOT EXISTS kv (
    key   TEXT PRIMARY KEY,
    value JSONB NOT NULL
);

CREATE TABLE IF NOT EXISTS connections (
    id         TEXT PRIMARY KEY,
    from_mesh  TEXT NOT NULL,
    from_org   TEXT NOT NULL,
    to_mesh    TEXT NOT NULL,
    to_org     TEXT NOT NULL,
    doc        JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS connections_from ON connections (from_mesh, to_org);
CREATE INDEX IF NOT EXISTS connections_to ON connections (to_mesh, from_org);

CREATE TABLE IF NOT EXISTS tasks (
    id         TEXT PRIMARY KEY,
    doc        JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS records (
    id         BIGSERIAL PRIMARY KEY,
    doc        JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS seen_envelopes (
    from_key TEXT NOT NULL,
    env_id   TEXT NOT NULL,
    seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (from_key, env_id)
);
CREATE INDEX IF NOT EXISTS seen_envelopes_at ON seen_envelopes (seen_at);
