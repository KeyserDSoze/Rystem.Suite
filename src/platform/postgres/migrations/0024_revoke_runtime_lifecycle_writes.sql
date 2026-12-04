-- The authenticated lifecycle command is the runtime's only lifecycle write path.
-- Keep default pending organization inserts and metadata-only updates.
REVOKE INSERT (lifecycle_state), UPDATE (lifecycle_state)
    ON identity.organizations FROM PUBLIC, rsuite_catalog_runtime, rsuite_catalog_worker;
