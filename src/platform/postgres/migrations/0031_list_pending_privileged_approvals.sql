-- Read-only, bounded approval discovery for the separate grant authority.
-- No token, digest, session identifier or underlying table access is exposed.
CREATE FUNCTION identity.list_pending_platform_admin_approvals(
    p_principal uuid,p_after bigint,p_limit integer
) RETURNS TABLE (
    approval_id bigint,ttl_seconds integer,rotate boolean,expires_at_unix_seconds bigint
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    IF p_after IS NULL OR p_after<0 OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100 THEN
        RAISE EXCEPTION 'invalid approval page' USING ERRCODE='22023';
    END IF;
    RETURN QUERY
        SELECT a.id,a.ttl_seconds,a.rotate,floor(extract(epoch FROM a.expires_at))::bigint
        FROM identity.platform_admin_issuance_approvals a
        JOIN identity.platform_lifecycle_admins g
          ON g.principal_id=a.principal_id AND g.grant_id=a.grant_id
        JOIN identity.principals p ON p.id=a.principal_id
        WHERE a.principal_id=p_principal AND p.status='active'
          AND a.id>p_after AND a.consumed_session_id IS NULL
          AND a.cancelled_at IS NULL AND a.expires_at>statement_timestamp()
        ORDER BY a.id LIMIT p_limit;
END;
$$;
REVOKE ALL ON FUNCTION identity.list_pending_platform_admin_approvals(uuid,bigint,integer)
    FROM PUBLIC, rsuite_catalog_runtime, rsuite_catalog_worker, rsuite_catalog_admin,
         rsuite_catalog_issuer, rsuite_catalog_grantor;
GRANT EXECUTE ON FUNCTION identity.list_pending_platform_admin_approvals(uuid,bigint,integer)
    TO rsuite_catalog_grantor;
