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

/// Check the relay login and the dedicated no-login owner of its three
/// lifecycle routines. No role creation, grants or catalog admission.
pub async fn verify_relay(conn: &mut PgConnection, id: OrganizationId) -> Result<(), AccessError> {
    let names = DatabaseNames::new(id);
    let executor = format!("rs_ox_{}", id.to_string().replace('-', ""));
    let claim = reviewed_body("claim_outbox")?;
    let release = reviewed_body("release_outbox")?;
    let complete = reviewed_body("complete_outbox")?;
    let allowed: Result<bool, _> = sqlx::query_scalar(
        "WITH principals AS (
             SELECT oid,rolname FROM pg_roles WHERE rolname IN ($2,$4)
         ), expected AS (
             SELECT to_regprocedure(signature)::oid AS oid, body
             FROM (VALUES
                 ('identity.claim_outbox(uuid,integer)', $5::text),
                 ('identity.release_outbox(uuid,uuid,bigint,integer)', $6::text),
                 ('identity.complete_outbox(uuid,uuid,bigint,bigint)', $7::text)
             ) AS signatures(signature,body)
         )
         SELECT current_database()=$1 AND current_user=$2 AND session_user=current_user
         AND EXISTS (SELECT 1 FROM r_suite.organization_identity
                     WHERE singleton AND organization_id=$3::uuid)
         AND EXISTS (SELECT 1 FROM pg_database d WHERE d.datname=current_database()
                     AND pg_get_userbyid(d.datdba)='rsuite_provisioner')
         AND (SELECT count(*)=2 FROM principals)
         AND NOT EXISTS (
             SELECT 1 FROM pg_roles r JOIN principals x ON x.oid=r.oid
             WHERE r.rolcanlogin <> (r.rolname=$2)
                OR r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication
                OR r.rolbypassrls OR r.rolinherit
                OR EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid)
                OR EXISTS (SELECT 1 FROM pg_auth_members m JOIN pg_roles u ON u.oid=m.member
                           WHERE m.roleid=r.oid
                             AND (u.rolname<>'rsuite_provisioner' OR NOT m.admin_option
                                  OR m.set_option OR m.inherit_option)))
         AND NOT EXISTS (
             SELECT 1 FROM principals x CROSS JOIN pg_database d
             WHERE d.datname ~ '^rs_org_[0-9a-f]{32}$'
               AND (has_database_privilege(x.oid,d.oid,'CONNECT') <>
                      (d.datname=current_database() AND x.rolname=$2)
                    OR has_database_privilege(x.oid,d.oid,'CREATE,TEMP,CONNECT WITH GRANT OPTION')))
         AND NOT EXISTS (
             SELECT 1 FROM principals x CROSS JOIN pg_namespace n
             WHERE n.nspname !~ '^pg_' AND n.nspname<>'information_schema'
               AND (has_schema_privilege(x.oid,n.oid,'USAGE') <>
                       (n.nspname='identity' OR (n.nspname='r_suite' AND x.rolname=$2))
                    OR has_schema_privilege(x.oid,n.oid,'CREATE,USAGE WITH GRANT OPTION')
                    OR n.nspowner=x.oid))
         AND NOT EXISTS (
             SELECT 1 FROM principals x CROSS JOIN pg_class c
             JOIN pg_namespace n ON n.oid=c.relnamespace
             WHERE n.nspname !~ '^pg_' AND n.nspname<>'information_schema'
               AND (c.relowner=x.oid
                    OR CASE WHEN c.relkind='S' THEN
                       has_sequence_privilege(x.oid,c.oid,'USAGE,SELECT,UPDATE')
                       WHEN c.relkind IN ('r','p','v','m','f') THEN
                       has_table_privilege(x.oid,c.oid,'SELECT') <>
                         ((x.rolname=$2 AND n.nspname='r_suite' AND c.relname='organization_identity')
                          OR (x.rolname=$4 AND n.nspname='identity' AND c.relname='event_outbox'))
                       OR has_table_privilege(x.oid,c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN,SELECT WITH GRANT OPTION')
                       ELSE false END))
         AND (SELECT count(*)=6 FROM pg_attribute
              WHERE attrelid='identity.event_outbox'::regclass
                AND attnum>0 AND NOT attisdropped
                AND attname IN ('state','due_at','generation','lease_until','broker_sequence','published_at'))
         AND NOT EXISTS (
             SELECT 1 FROM principals x CROSS JOIN pg_attribute a
             JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace
             WHERE n.nspname !~ '^pg_' AND n.nspname<>'information_schema'
               AND c.relkind IN ('r','p','v','m','f') AND a.attnum>0 AND NOT a.attisdropped
               AND (has_column_privilege(x.oid,c.oid,a.attnum,'SELECT') <>
                      ((x.rolname=$2 AND n.nspname='r_suite' AND c.relname='organization_identity')
                       OR (x.rolname=$4 AND n.nspname='identity' AND c.relname='event_outbox'))
                    OR has_column_privilege(x.oid,c.oid,a.attnum,'UPDATE') <>
                      (x.rolname=$4 AND n.nspname='identity' AND c.relname='event_outbox'
                       AND a.attname IN ('state','due_at','generation','lease_until','broker_sequence','published_at'))
                    OR has_column_privilege(x.oid,c.oid,a.attnum,'INSERT,REFERENCES,SELECT WITH GRANT OPTION,UPDATE WITH GRANT OPTION')))
         AND (SELECT count(*)=3 FROM expected e JOIN pg_proc p ON p.oid=e.oid
              JOIN pg_language l ON l.oid=p.prolang
              WHERE p.proowner=(SELECT oid FROM principals WHERE rolname=$4)
                AND p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog']
                AND replace(p.prosrc, chr(13)||chr(10), chr(10))=e.body
                AND p.prokind='f' AND p.provolatile='v' AND l.lanname='sql'
                AND CASE WHEN p.proname='claim_outbox' THEN
                    p.proretset AND p.prorettype='identity.event_outbox'::regtype
                    ELSE NOT p.proretset AND p.prorettype='boolean'::regtype END
                AND has_function_privilege(current_user,p.oid,'EXECUTE')
                AND NOT has_function_privilege(current_user,p.oid,'EXECUTE WITH GRANT OPTION')
                AND NOT EXISTS (SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner)))
                                WHERE privilege_type='EXECUTE'
                                  AND (grantee NOT IN (SELECT oid FROM principals)
                                       OR grantor<>p.proowner
                                       OR (grantee<>(SELECT oid FROM principals WHERE rolname=$4)
                                           AND is_grantable))))
         AND NOT EXISTS (
             SELECT 1 FROM principals x CROSS JOIN pg_proc p
             JOIN pg_namespace n ON n.oid=p.pronamespace
             WHERE n.nspname !~ '^pg_' AND n.nspname<>'information_schema'
               AND NOT EXISTS (SELECT 1 FROM expected e WHERE e.oid=p.oid)
               AND (p.proowner=x.oid OR has_function_privilege(x.oid,p.oid,'EXECUTE')))
         AND NOT EXISTS (SELECT 1 FROM pg_proc p JOIN expected e ON e.oid=p.oid
                         WHERE p.proowner=(SELECT oid FROM principals WHERE rolname=$2))",
    )
    .bind(names.database())
    .bind(names.outbox_roles()[1])
    .bind(id.to_string())
    .bind(executor)
    .bind(claim)
    .bind(release)
    .bind(complete)
    .fetch_one(&mut *conn)
    .await;
    if !matches!(allowed, Ok(true)) {
        return Err(AccessError::IdentityMismatch);
    }
    Ok(())
}

/// Source is the immutable registered migration, not the current database.
/// Normalize line endings only so a Windows checkout has the same contract.
fn reviewed_body(name: &str) -> Result<String, AccessError> {
    let source = include_str!("../organization-migrations/identity/0003_outbox.sql");
    let prefix = format!("CREATE FUNCTION identity.{name}(");
    let mut definitions = source.split(&prefix);
    let _ = definitions.next();
    let definition = definitions.next().ok_or(AccessError::IdentityMismatch)?;
    if definitions.next().is_some() {
        return Err(AccessError::IdentityMismatch);
    }
    let (_, body) = definition
        .split_once("AS $$")
        .ok_or(AccessError::IdentityMismatch)?;
    let (body, _) = body
        .split_once("$$;")
        .ok_or(AccessError::IdentityMismatch)?;
    if body.trim().is_empty() {
        return Err(AccessError::IdentityMismatch);
    }
    Ok(body.replace("\r\n", "\n"))
}
