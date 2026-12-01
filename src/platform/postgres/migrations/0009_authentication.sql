CREATE TABLE identity.password_credentials (
    principal_id uuid PRIMARY KEY REFERENCES identity.principals(id),
    password_hash text NOT NULL CHECK (char_length(password_hash) BETWEEN 80 AND 256 AND password_hash LIKE '$argon2id$%'),
    credential_version bigint NOT NULL DEFAULT 1 CHECK (credential_version > 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE identity.sessions (
    id uuid PRIMARY KEY,
    principal_id uuid NOT NULL REFERENCES identity.principals(id),
    token_digest bytea NOT NULL UNIQUE CHECK (octet_length(token_digest)=32),
    credential_version bigint NOT NULL CHECK (credential_version > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    UNIQUE (id,principal_id)
);
CREATE INDEX sessions_by_principal ON identity.sessions(principal_id,expires_at);
CREATE TABLE identity.authentication_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    principal_id uuid NOT NULL REFERENCES identity.principals(id),
    actor_id uuid NOT NULL CHECK (actor_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    session_id uuid,
    event text NOT NULL CHECK (event IN ('password_set','session_created','session_revoked')),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (session_id,principal_id) REFERENCES identity.sessions(id,principal_id),
    CHECK ((event='password_set') = (session_id IS NULL))
);
REVOKE ALL ON identity.password_credentials, identity.sessions, identity.authentication_events FROM PUBLIC;
GRANT SELECT ON identity.password_credentials, identity.sessions, identity.authentication_events TO rsuite_catalog_runtime;
GRANT INSERT (principal_id,password_hash) ON identity.password_credentials TO rsuite_catalog_runtime;
GRANT UPDATE (password_hash,credential_version,updated_at) ON identity.password_credentials TO rsuite_catalog_runtime;
GRANT INSERT (id,principal_id,token_digest,credential_version,expires_at) ON identity.sessions TO rsuite_catalog_runtime;
GRANT UPDATE (revoked_at) ON identity.sessions TO rsuite_catalog_runtime;
GRANT INSERT (principal_id,actor_id,session_id,event) ON identity.authentication_events TO rsuite_catalog_runtime;
GRANT USAGE ON SEQUENCE identity.authentication_events_id_seq TO rsuite_catalog_runtime;
