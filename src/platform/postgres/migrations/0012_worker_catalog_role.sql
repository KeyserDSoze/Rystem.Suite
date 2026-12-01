-- Bootstrap rsuite_catalog_worker as a restricted independent LOGIN before
-- applying this immutable migration. Never grant membership in other roles.
-- Stop older workers before migration: the runtime loses these writes.
GRANT USAGE ON SCHEMA identity, subscriptions TO rsuite_catalog_worker;
GRANT SELECT ON identity.organizations TO rsuite_catalog_worker;
GRANT UPDATE (provisioning_state, schema_version, schema_last_result, updated_at)
    ON identity.organizations TO rsuite_catalog_worker;
GRANT SELECT, INSERT (organization_id,outcome)
    ON identity.provisioning_attempts TO rsuite_catalog_worker;
GRANT USAGE ON SEQUENCE identity.provisioning_attempts_id_seq TO rsuite_catalog_worker;
GRANT SELECT, INSERT, UPDATE ON identity.provisioning_schedule TO rsuite_catalog_worker;
GRANT SELECT, INSERT (organization_id,target_version,outcome)
    ON identity.schema_upgrade_attempts TO rsuite_catalog_worker;
GRANT USAGE ON SEQUENCE identity.schema_upgrade_attempts_id_seq TO rsuite_catalog_worker;

-- The existing subscription reconciler shares the control-plane process.
-- It reads requests and records outcomes, not new purchases or plan changes.
GRANT SELECT ON subscriptions.organization_subscriptions TO rsuite_catalog_worker;
GRANT UPDATE (state, attempts, last_result, next_attempt_at, updated_at)
    ON subscriptions.organization_subscriptions TO rsuite_catalog_worker;
GRANT INSERT (organization_id,product,event,source,actor_id)
    ON subscriptions.activation_events TO rsuite_catalog_worker;
GRANT USAGE ON SEQUENCE subscriptions.activation_events_id_seq TO rsuite_catalog_worker;

REVOKE INSERT (organization_id,outcome)
    ON identity.provisioning_attempts FROM rsuite_catalog_runtime;
REVOKE USAGE ON SEQUENCE identity.provisioning_attempts_id_seq FROM rsuite_catalog_runtime;
REVOKE INSERT, UPDATE ON identity.provisioning_schedule FROM rsuite_catalog_runtime;
REVOKE INSERT (organization_id,target_version,outcome)
    ON identity.schema_upgrade_attempts FROM rsuite_catalog_runtime;
REVOKE USAGE ON SEQUENCE identity.schema_upgrade_attempts_id_seq FROM rsuite_catalog_runtime;
