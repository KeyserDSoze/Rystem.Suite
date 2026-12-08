//! Exact initial identity-outbox writer boundary. No enrollment or grants.
use crate::{application_access::AccessError, provisioning::DatabaseNames};
use r_i_domain::OrganizationId;
use sqlx::PgConnection;

/// Validate the authenticated physical connection before it can be used
/// as an insert-only identity writer. This is not a continuous ACL check,
/// catalog lifecycle admission, entitlement check or credential provider.
pub async fn verify_writer(conn: &mut PgConnection, id: OrganizationId) -> Result<(), AccessError> {
    let names = DatabaseNames::new(id);
    let valid: Result<bool, _> = sqlx::query_scalar(
        "SELECT current_database()=$1 AND current_user=$2 AND session_user=current_user
         AND rolcanlogin AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls OR rolinherit)
         AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member=pg_roles.oid)
         AND has_database_privilege(current_user,current_database(),'CONNECT')
         AND NOT has_database_privilege(current_user,current_database(),'CREATE,TEMP,CONNECT WITH GRANT OPTION')
         AND EXISTS (SELECT 1 FROM pg_database d WHERE d.datname=current_database()
                     AND pg_get_userbyid(d.datdba)='rsuite_provisioner')
         AND NOT EXISTS (SELECT 1 FROM pg_database d
                         WHERE d.datname ~ '^rs_org_[0-9a-f]{32}$'
                         AND d.datname<>current_database()
                         AND has_database_privilege(current_user,d.oid,'CONNECT'))
         AND EXISTS (SELECT 1 FROM r_suite.organization_identity
                     WHERE singleton AND organization_id=$3::uuid)
         AND NOT EXISTS (SELECT 1 FROM pg_namespace n
             WHERE n.nspname !~ '^pg_' AND n.nspname<>'information_schema'
               AND (has_schema_privilege(current_user,n.oid,'USAGE') <> (n.nspname IN ('identity','r_suite'))
                    OR has_schema_privilege(current_user,n.oid,'CREATE,USAGE WITH GRANT OPTION')
                    OR n.nspowner=pg_roles.oid))
         AND NOT EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
             WHERE n.nspname !~ '^pg_' AND n.nspname<>'information_schema'
               AND (c.relowner=pg_roles.oid OR
                    (c.relkind='S' AND has_sequence_privilege(current_user,c.oid,'USAGE,SELECT,UPDATE'))))
         AND NOT EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
             WHERE n.nspname !~ '^pg_' AND n.nspname<>'information_schema'
               AND (p.proowner=pg_roles.oid OR has_function_privilege(current_user,p.oid,'EXECUTE')))
         FROM pg_roles WHERE rolname=current_user",
    )
    .bind(names.database())
    .bind(names.outbox_roles()[0])
    .bind(id.to_string())
    .fetch_one(&mut *conn)
    .await;
    if !matches!(valid, Ok(true)) {
        return Err(AccessError::IdentityMismatch);
    }

    // Table-level and column-level grants are separate in PostgreSQL.
    // In particular, INSERT on the whole outbox would permit forged state.
    let allowed: Result<bool, _> = sqlx::query_scalar(
        "SELECT to_regclass('identity.settings') IS NOT NULL
         AND to_regclass('identity.event_outbox') IS NOT NULL
         AND (SELECT count(*)=3 FROM pg_attribute
              WHERE attrelid='identity.event_outbox'::regclass
                AND attnum>0 AND NOT attisdropped
                AND attname IN ('organization_id','event_id','frame'))
         AND NOT EXISTS (
             SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
             WHERE n.nspname !~ '^pg_' AND n.nspname<>'information_schema'
               AND c.relkind IN ('r','p','v','m','f')
               AND (
                 has_table_privilege(current_user,c.oid,'SELECT') <>
                     (n.nspname='r_suite' AND c.relname='organization_identity')
                 OR has_table_privilege(current_user,c.oid,'INSERT') <>
                     (n.nspname='identity' AND c.relname='settings')
                 OR has_table_privilege(current_user,c.oid,'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
                 OR has_table_privilege(current_user,c.oid,'SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION')))
         AND NOT EXISTS (
             SELECT 1 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid
                  JOIN pg_namespace n ON n.oid=c.relnamespace
             WHERE n.nspname !~ '^pg_' AND n.nspname<>'information_schema'
               AND c.relkind IN ('r','p','v','m','f') AND a.attnum>0 AND NOT a.attisdropped
               AND (
                 has_column_privilege(current_user,c.oid,a.attnum,'SELECT') <>
                     (n.nspname='r_suite' AND c.relname='organization_identity')
                 OR has_column_privilege(current_user,c.oid,a.attnum,'INSERT') <>
                     (n.nspname='identity' AND (c.relname='settings'
                        OR (c.relname='event_outbox' AND a.attname IN ('organization_id','event_id','frame'))))
                 OR has_column_privilege(current_user,c.oid,a.attnum,'UPDATE,REFERENCES,SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION')))",
    )
    .fetch_one(&mut *conn)
    .await;
    if !matches!(allowed, Ok(true)) {
        return Err(AccessError::IdentityMismatch);
    }
    Ok(())
}
