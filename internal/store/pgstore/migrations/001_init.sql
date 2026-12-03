-- Pi-Stone v0.1 schema. Every table has tenant_id (default 'default'); no row-level security yet.
-- Entities with nested data keep it in a jsonb column; the columns beside it are what queries need.

CREATE TABLE tokens (
    id         text PRIMARY KEY,
    tenant_id  text NOT NULL DEFAULT 'default',
    name       text NOT NULL,
    hash       text NOT NULL UNIQUE,
    created    timestamptz NOT NULL,
    revoked    boolean NOT NULL DEFAULT false
);

CREATE TABLE enroll_tokens (
    id         text PRIMARY KEY,
    tenant_id  text NOT NULL DEFAULT 'default',
    hash       text NOT NULL UNIQUE,
    expires    timestamptz NOT NULL,
    created    timestamptz NOT NULL,
    uses_left  integer NOT NULL,
    labels     jsonb NOT NULL DEFAULT '{}'
);

CREATE TABLE hosts (
    seq        bigserial NOT NULL UNIQUE,
    id         text PRIMARY KEY,
    tenant_id  text NOT NULL DEFAULT 'default',
    data       jsonb NOT NULL
);
CREATE INDEX hosts_labels ON hosts USING gin ((data->'labels'));

CREATE TABLE recipes (
    tenant_id  text NOT NULL DEFAULT 'default',
    name       text NOT NULL,
    version    integer NOT NULL,
    checksum   text NOT NULL,
    data       jsonb NOT NULL,
    PRIMARY KEY (tenant_id, name, version),
    UNIQUE (tenant_id, name, checksum)
);

CREATE TABLE jobs (
    seq        bigserial NOT NULL UNIQUE,
    id         text PRIMARY KEY,
    tenant_id  text NOT NULL DEFAULT 'default',
    host_id    text NOT NULL,
    state      text NOT NULL,
    data       jsonb NOT NULL
);
CREATE INDEX jobs_host_state ON jobs (host_id, state);
CREATE INDEX jobs_state ON jobs (state);

-- Append-only: the application only INSERTs. detail is text so the exact bytes hashed are kept.
CREATE TABLE audit (
    seq        bigint PRIMARY KEY,
    tenant_id  text NOT NULL DEFAULT 'default',
    time       timestamptz NOT NULL,
    actor      text NOT NULL,
    action     text NOT NULL,
    target     text NOT NULL,
    detail     text NOT NULL,
    prev_hash  text NOT NULL,
    hash       text NOT NULL
);
