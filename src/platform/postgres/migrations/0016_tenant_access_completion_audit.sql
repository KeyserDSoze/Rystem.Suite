-- Completion events for explicit tenant access commands. No credential data.
CREATE TABLE identity.tenant_access_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES identity.organizations(id) ON DELETE RESTRICT,
    action text NOT NULL CHECK (action IN ('revoked', 'restored')),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX tenant_access_events_organization_idx
    ON identity.tenant_access_events (organization_id, id);
REVOKE ALL ON identity.tenant_access_events FROM PUBLIC, rsuite_catalog_runtime, rsuite_catalog_worker;
GRANT SELECT ON identity.tenant_access_events TO rsuite_catalog_worker;
GRANT INSERT (organization_id, action) ON identity.tenant_access_events TO rsuite_catalog_worker;
