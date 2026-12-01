-- Existing sessions have no trusted transport metadata: internal only.
ALTER TABLE identity.sessions ADD COLUMN audience text NOT NULL DEFAULT 'internal'
    CHECK (audience IN ('internal','native','web'));
-- Require an explicit server-selected audience for every new session.
ALTER TABLE identity.sessions ALTER COLUMN audience DROP DEFAULT;
GRANT INSERT (audience) ON identity.sessions TO rsuite_catalog_runtime;
-- No UPDATE grant for audience. Drain all old binaries before migration.
