-- Retire implicit approval selection: the caller must identify the exact approval.
DROP FUNCTION identity.issue_platform_admin_session(uuid,uuid,bytea,integer,boolean);

CREATE FUNCTION identity.issue_platform_admin_session(
    p_principal uuid, p_session uuid, p_digest bytea, p_ttl integer, p_rotate boolean, p_approval bigint
) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    v_status text;
    v_grant bigint;
    v_issued timestamptz;
    v_approval bigint;
BEGIN
    IF p_ttl IS NULL OR p_ttl NOT BETWEEN 60 AND 900 THEN
        RETURN 'invalid_lifetime';
    END IF;
    IF p_session IS NULL OR p_session='00000000-0000-0000-0000-000000000000'::uuid
        OR p_approval IS NULL OR p_approval<=0
        OR p_digest IS NULL OR octet_length(p_digest)<>32 OR p_rotate IS NULL THEN
        RETURN 'denied';
    END IF;
    SELECT status INTO v_status FROM identity.principals
      WHERE id=p_principal FOR UPDATE;
    IF NOT FOUND OR v_status<>'active' THEN RETURN 'denied'; END IF;
    SELECT grant_id INTO v_grant FROM identity.platform_lifecycle_admins
      WHERE principal_id=p_principal FOR UPDATE;
    IF NOT FOUND THEN RETURN 'denied'; END IF;
    SELECT id INTO v_approval FROM identity.platform_admin_issuance_approvals
      WHERE id=p_approval AND principal_id=p_principal AND grant_id=v_grant
        AND ttl_seconds=p_ttl AND rotate=p_rotate
        AND consumed_session_id IS NULL AND cancelled_at IS NULL
        AND expires_at>clock_timestamp()
      FOR UPDATE;
    IF NOT FOUND THEN RETURN 'denied'; END IF;
    IF p_rotate THEN
        UPDATE identity.platform_admin_sessions SET revoked_at=clock_timestamp()
          WHERE principal_id=p_principal AND grant_id=v_grant AND revoked_at IS NULL;
    END IF;
    v_issued := clock_timestamp();
    INSERT INTO identity.platform_admin_sessions
      (id,principal_id,grant_id,token_digest,issued_at,expires_at)
      VALUES(p_session,p_principal,v_grant,p_digest,v_issued,
             v_issued+make_interval(secs=>p_ttl));
    UPDATE identity.platform_admin_issuance_approvals
      SET consumed_session_id=p_session,consumed_at=clock_timestamp()
      WHERE id=v_approval;
    RETURN 'changed';
END;
$$;
REVOKE ALL ON FUNCTION identity.issue_platform_admin_session(uuid,uuid,bytea,integer,boolean,bigint)
    FROM PUBLIC, rsuite_catalog_runtime, rsuite_catalog_worker, rsuite_catalog_admin,
         rsuite_catalog_grantor, rsuite_catalog_issuer;
GRANT EXECUTE ON FUNCTION identity.issue_platform_admin_session(uuid,uuid,bytea,integer,boolean,bigint)
    TO rsuite_catalog_issuer;
