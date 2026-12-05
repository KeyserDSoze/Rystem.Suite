-- Recover a possibly committed issuance by its known approval identity.
-- This does not cancel pending approvals or expose session IDs or digests.
CREATE FUNCTION identity.revoke_platform_admin_approval_session(
    p_principal uuid,p_approval bigint
) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    v_count bigint;
BEGIN
    IF p_approval IS NULL OR p_approval<=0 THEN RETURN 'unchanged'; END IF;
    -- Match issuance/rotation/cancellation lock order; do not require a current grant
    -- since an already consumed approval may belong to a revoked historical grant.
    PERFORM 1 FROM identity.principals WHERE id=p_principal FOR UPDATE;
    IF NOT FOUND THEN RETURN 'unchanged'; END IF;
    UPDATE identity.platform_admin_sessions s SET revoked_at=clock_timestamp()
      FROM identity.platform_admin_issuance_approvals a
      WHERE a.id=p_approval AND a.principal_id=p_principal
        AND s.id=a.consumed_session_id AND s.principal_id=a.principal_id
        AND s.grant_id=a.grant_id AND s.revoked_at IS NULL;
    GET DIAGNOSTICS v_count = ROW_COUNT;
    RETURN CASE WHEN v_count=1 THEN 'changed' ELSE 'unchanged' END;
END;
$$;
REVOKE ALL ON FUNCTION identity.revoke_platform_admin_approval_session(uuid,bigint)
    FROM PUBLIC, rsuite_catalog_runtime, rsuite_catalog_worker, rsuite_catalog_admin,
         rsuite_catalog_grantor, rsuite_catalog_issuer;
GRANT EXECUTE ON FUNCTION identity.revoke_platform_admin_approval_session(uuid,bigint)
    TO rsuite_catalog_issuer;
