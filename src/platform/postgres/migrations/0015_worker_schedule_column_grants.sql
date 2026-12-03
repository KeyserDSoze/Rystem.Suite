-- The scheduler owns retry outcomes, not the identity of an existing row.
-- Preserve the actual Rust INSERT ... ON CONFLICT DO UPDATE contract.
REVOKE INSERT, UPDATE ON identity.provisioning_schedule FROM rsuite_catalog_worker;
GRANT INSERT (organization_id, attempts, last_result, next_attempt_at)
    ON identity.provisioning_schedule TO rsuite_catalog_worker;
GRANT UPDATE (attempts, last_result, next_attempt_at, updated_at)
    ON identity.provisioning_schedule TO rsuite_catalog_worker;
