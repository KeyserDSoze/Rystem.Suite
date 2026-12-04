-- Retry state is scoped to an immutable organization and lifecycle generation.
CREATE TABLE identity.tenant_access_schedule (
    organization_id uuid NOT NULL REFERENCES identity.organizations(id) ON DELETE RESTRICT,
    lifecycle_generation bigint NOT NULL CHECK (lifecycle_generation >= 0),
    attempts integer NOT NULL CHECK (attempts >= 0),
    next_attempt_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (organization_id, lifecycle_generation),
    CHECK ((attempts = 0 AND next_attempt_at IS NULL)
        OR (attempts > 0 AND next_attempt_at IS NOT NULL))
);
REVOKE ALL ON identity.tenant_access_schedule FROM PUBLIC, rsuite_catalog_runtime, rsuite_catalog_worker;
GRANT SELECT ON identity.tenant_access_schedule TO rsuite_catalog_worker;
GRANT INSERT (organization_id, lifecycle_generation, attempts, next_attempt_at)
    ON identity.tenant_access_schedule TO rsuite_catalog_worker;
GRANT UPDATE (attempts, next_attempt_at, updated_at)
    ON identity.tenant_access_schedule TO rsuite_catalog_worker;
