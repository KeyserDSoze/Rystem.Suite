-- Requires pre-created, independent rsuite_catalog_issuer login with CONNECT.
GRANT USAGE ON SCHEMA identity TO rsuite_catalog_issuer;
REVOKE ALL ON identity.platform_lifecycle_admins, identity.platform_admin_sessions,
    identity.platform_admin_issuance_events, identity.organization_lifecycle_admin_events
    FROM rsuite_catalog_issuer;

CREATE FUNCTION identity.manage_platform_admin_grant(p_principal uuid, p_add boolean)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    v_status text;
    v_count bigint;
BEGIN
    IF p_add IS NULL THEN RETURN 'denied'; END IF;
    SELECT status INTO v_status FROM identity.principals
      WHERE id=p_principal FOR UPDATE;
    IF p_add THEN
        IF NOT FOUND OR v_status<>'active' THEN RETURN 'denied'; END IF;
        INSERT INTO identity.platform_lifecycle_admins(principal_id)
          VALUES(p_principal) ON CONFLICT(principal_id) DO NOTHING;
    ELSE
        DELETE FROM identity.platform_lifecycle_admins WHERE principal_id=p_principal;
    END IF;
    GET DIAGNOSTICS v_count = ROW_COUNT;
    RETURN CASE WHEN v_count=1 THEN 'changed' ELSE 'unchanged' END;
END;
$$;

CREATE FUNCTION identity.issue_platform_admin_session(
    p_principal uuid, p_session uuid, p_digest bytea, p_ttl integer, p_rotate boolean
) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    v_status text;
    v_grant bigint;
    v_issued timestamptz;
BEGIN
    IF p_ttl IS NULL OR p_ttl NOT BETWEEN 60 AND 900 THEN
        RETURN 'invalid_lifetime';
    END IF;
    IF p_session IS NULL OR p_session='00000000-0000-0000-0000-000000000000'::uuid
        OR p_digest IS NULL OR octet_length(p_digest)<>32 OR p_rotate IS NULL THEN
        RETURN 'denied';
    END IF;
    SELECT status INTO v_status FROM identity.principals
      WHERE id=p_principal FOR UPDATE;
    IF NOT FOUND OR v_status<>'active' THEN RETURN 'denied'; END IF;
    SELECT grant_id INTO v_grant FROM identity.platform_lifecycle_admins
      WHERE principal_id=p_principal FOR UPDATE;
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
    RETURN 'changed';
END;
$$;

CREATE FUNCTION identity.revoke_platform_admin_session(p_principal uuid,p_session uuid)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    v_count bigint;
BEGIN
    PERFORM 1 FROM identity.principals WHERE id=p_principal FOR UPDATE;
    UPDATE identity.platform_admin_sessions SET revoked_at=clock_timestamp()
      WHERE principal_id=p_principal AND id=p_session AND revoked_at IS NULL;
    GET DIAGNOSTICS v_count = ROW_COUNT;
    RETURN CASE WHEN v_count=1 THEN 'changed' ELSE 'unchanged' END;
END;
$$;

REVOKE ALL ON FUNCTION identity.manage_platform_admin_grant(uuid,boolean),
    identity.issue_platform_admin_session(uuid,uuid,bytea,integer,boolean),
    identity.revoke_platform_admin_session(uuid,uuid)
    FROM PUBLIC, rsuite_catalog_runtime, rsuite_catalog_worker, rsuite_catalog_admin, rsuite_catalog_issuer;
GRANT EXECUTE ON FUNCTION identity.manage_platform_admin_grant(uuid,boolean),
    identity.issue_platform_admin_session(uuid,uuid,bytea,integer,boolean),
    identity.revoke_platform_admin_session(uuid,uuid)
    TO rsuite_catalog_issuer;
