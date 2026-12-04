-- Requires pre-created rsuite_catalog_admin with independent login and CONNECT.
-- Old ordinary-session commands are retired; preserve historical audit rows.
DROP FUNCTION identity.change_organization_lifecycle(bytea,uuid,text);

ALTER TABLE identity.platform_lifecycle_admins
    ADD COLUMN grant_id bigint GENERATED ALWAYS AS IDENTITY UNIQUE;

CREATE TABLE identity.platform_admin_sessions (
    id uuid PRIMARY KEY,
    principal_id uuid NOT NULL REFERENCES identity.principals(id) ON DELETE RESTRICT,
    grant_id bigint NOT NULL CHECK (grant_id > 0),
    token_digest bytea NOT NULL UNIQUE CHECK (octet_length(token_digest)=32),
    issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '15 minutes')
);
-- No FK to the mutable allowlist: revocation deletes the grant while retaining
-- historical sessions and audit. New grants receive a distinct identity.
REVOKE ALL ON identity.platform_admin_sessions
    FROM PUBLIC, rsuite_catalog_runtime, rsuite_catalog_worker, rsuite_catalog_admin;
ALTER TABLE identity.organization_lifecycle_admin_events
    ALTER COLUMN session_id DROP NOT NULL,
    ADD COLUMN privileged_session_id uuid REFERENCES identity.platform_admin_sessions(id) ON DELETE RESTRICT,
    ADD CONSTRAINT lifecycle_admin_event_session_source CHECK (
        (session_id IS NOT NULL AND privileged_session_id IS NULL)
        OR (session_id IS NULL AND privileged_session_id IS NOT NULL)
    );

GRANT USAGE ON SCHEMA identity TO rsuite_catalog_admin;
CREATE FUNCTION identity.change_privileged_organization_lifecycle(
    p_digest bytea, p_organization uuid, p_target text
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    v_actor uuid;
    v_session uuid;
    v_status text;
    v_revoked timestamptz;
    v_expires timestamptz;
    v_previous text;
BEGIN
    IF p_digest IS NULL OR octet_length(p_digest) <> 32 THEN
        RETURN 'denied';
    END IF;
    SELECT s.principal_id INTO v_actor FROM identity.platform_admin_sessions s
      WHERE s.token_digest=p_digest;
    IF NOT FOUND THEN RETURN 'denied'; END IF;

    SELECT p.status INTO v_status FROM identity.principals p
      WHERE p.id=v_actor FOR SHARE;
    IF NOT FOUND OR v_status <> 'active' THEN RETURN 'denied'; END IF;

    SELECT s.id,s.revoked_at,s.expires_at
      INTO v_session,v_revoked,v_expires
      FROM identity.platform_admin_sessions s
      JOIN identity.platform_lifecycle_admins a
        ON a.principal_id=s.principal_id AND a.grant_id=s.grant_id
      WHERE s.token_digest=p_digest AND s.principal_id=v_actor
      FOR SHARE OF s,a;
    IF NOT FOUND OR v_revoked IS NOT NULL OR v_expires<=clock_timestamp() THEN
        RETURN 'denied';
    END IF;
    IF p_target IS NULL OR p_target NOT IN ('active','suspended','archived') THEN
        RETURN 'invalid_transition';
    END IF;

    SELECT o.lifecycle_state INTO v_previous FROM identity.organizations o
      WHERE o.id=p_organization FOR UPDATE;
    IF v_expires<=clock_timestamp() THEN RETURN 'denied'; END IF;
    IF NOT FOUND THEN RETURN 'not_found'; END IF;
    IF v_previous=p_target THEN RETURN 'unchanged'; END IF;

    UPDATE identity.organizations SET lifecycle_state=p_target
      WHERE id=p_organization;
    INSERT INTO identity.organization_lifecycle_admin_events
        (organization_id,actor_id,privileged_session_id,from_state,to_state)
      VALUES (p_organization,v_actor,v_session,v_previous,p_target);
    RETURN 'applied';
END;
$$;
REVOKE ALL ON FUNCTION identity.change_privileged_organization_lifecycle(bytea,uuid,text)
    FROM PUBLIC, rsuite_catalog_runtime, rsuite_catalog_worker, rsuite_catalog_admin;
GRANT EXECUTE ON FUNCTION identity.change_privileged_organization_lifecycle(bytea,uuid,text)
    TO rsuite_catalog_admin;
