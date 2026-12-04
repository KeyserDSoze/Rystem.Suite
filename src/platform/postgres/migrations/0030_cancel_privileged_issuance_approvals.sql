-- Pending approvals can be cancelled by the independent grant authority.
-- Keep consumed and cancelled outcomes mutually exclusive.
ALTER TABLE identity.platform_admin_issuance_approvals
    ADD COLUMN cancelled_at timestamptz,
    ADD COLUMN cancelled_by_role text,
    ADD CONSTRAINT platform_admin_approval_cancel_pair CHECK (
        (cancelled_at IS NULL)=(cancelled_by_role IS NULL)),
    ADD CONSTRAINT platform_admin_approval_terminal_state CHECK (
        cancelled_at IS NULL OR (consumed_session_id IS NULL
            AND cancelled_at>=approved_at AND cancelled_at<expires_at));

DROP INDEX identity.platform_admin_issuance_approvals_pending_idx;
CREATE INDEX platform_admin_issuance_approvals_pending_idx
    ON identity.platform_admin_issuance_approvals(principal_id,grant_id,ttl_seconds,rotate,id)
    WHERE consumed_session_id IS NULL AND cancelled_at IS NULL;

CREATE FUNCTION identity.cancel_platform_admin_issuance(p_principal uuid,p_approval bigint)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    v_grant bigint;
    v_now timestamptz;
    v_count bigint;
BEGIN
    IF p_approval IS NULL OR p_approval<=0 THEN RETURN 'unchanged'; END IF;
    -- Serialize with grant removal, approval, issuance and rotation.
    PERFORM 1 FROM identity.principals WHERE id=p_principal FOR UPDATE;
    IF NOT FOUND THEN RETURN 'unchanged'; END IF;
    SELECT grant_id INTO v_grant FROM identity.platform_lifecycle_admins
      WHERE principal_id=p_principal FOR UPDATE;
    IF NOT FOUND THEN RETURN 'unchanged'; END IF;
    v_now := clock_timestamp();
    UPDATE identity.platform_admin_issuance_approvals
      SET cancelled_at=v_now,cancelled_by_role=session_user
      WHERE id=p_approval AND principal_id=p_principal AND grant_id=v_grant
        AND consumed_session_id IS NULL AND cancelled_at IS NULL
        AND approved_at<=v_now AND expires_at>v_now;
    GET DIAGNOSTICS v_count = ROW_COUNT;
    RETURN CASE WHEN v_count=1 THEN 'changed' ELSE 'unchanged' END;
END;
$$;
REVOKE ALL ON FUNCTION identity.cancel_platform_admin_issuance(uuid,bigint)
    FROM PUBLIC, rsuite_catalog_runtime, rsuite_catalog_worker, rsuite_catalog_admin,
         rsuite_catalog_issuer, rsuite_catalog_grantor;
GRANT EXECUTE ON FUNCTION identity.cancel_platform_admin_issuance(uuid,bigint)
    TO rsuite_catalog_grantor;

CREATE OR REPLACE FUNCTION identity.issue_platform_admin_session(
    p_principal uuid, p_session uuid, p_digest bytea, p_ttl integer, p_rotate boolean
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
      WHERE principal_id=p_principal AND grant_id=v_grant
        AND ttl_seconds=p_ttl AND rotate=p_rotate
        AND consumed_session_id IS NULL AND cancelled_at IS NULL
        AND expires_at>clock_timestamp()
      ORDER BY id LIMIT 1 FOR UPDATE;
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
REVOKE ALL ON FUNCTION identity.issue_platform_admin_session(uuid,uuid,bytea,integer,boolean)
    FROM PUBLIC, rsuite_catalog_runtime, rsuite_catalog_worker, rsuite_catalog_admin,
         rsuite_catalog_grantor, rsuite_catalog_issuer;
GRANT EXECUTE ON FUNCTION identity.issue_platform_admin_session(uuid,uuid,bytea,integer,boolean)
    TO rsuite_catalog_issuer;
