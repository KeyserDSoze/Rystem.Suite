-- Bootstrap rsuite_catalog_grantor independently before migration.
GRANT USAGE ON SCHEMA identity TO rsuite_catalog_grantor;
REVOKE ALL ON FUNCTION identity.manage_platform_admin_grant(uuid,boolean)
    FROM PUBLIC, rsuite_catalog_runtime, rsuite_catalog_worker, rsuite_catalog_admin,
         rsuite_catalog_issuer, rsuite_catalog_grantor;
GRANT EXECUTE ON FUNCTION identity.manage_platform_admin_grant(uuid,boolean)
    TO rsuite_catalog_grantor;
REVOKE ALL ON FUNCTION identity.issue_platform_admin_session(uuid,uuid,bytea,integer,boolean),
    identity.revoke_platform_admin_session(uuid,uuid),
    identity.change_privileged_organization_lifecycle(bytea,uuid,text)
    FROM rsuite_catalog_grantor;
REVOKE ALL ON identity.platform_lifecycle_admins, identity.platform_admin_sessions,
    identity.platform_admin_issuance_events, identity.organization_lifecycle_admin_events
    FROM rsuite_catalog_grantor;
