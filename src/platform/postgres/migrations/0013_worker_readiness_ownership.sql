-- Organization provisioning and schema readiness are control-plane facts.
-- The dedicated worker already holds these grants from migration 0012.
-- Keep runtime lifecycle/metadata updates and default-only organization inserts.
REVOKE UPDATE (provisioning_state, schema_version, schema_last_result)
    ON identity.organizations FROM rsuite_catalog_runtime;
