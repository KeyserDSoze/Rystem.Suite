-- Owner-managed platform authorization, distinct from tenant membership.
CREATE TABLE identity.platform_lifecycle_admins (
    principal_id uuid PRIMARY KEY REFERENCES identity.principals(id) ON DELETE RESTRICT,
    granted_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE identity.organization_lifecycle_admin_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES identity.organizations(id) ON DELETE RESTRICT,
    actor_id uuid NOT NULL REFERENCES identity.principals(id) ON DELETE RESTRICT,
    session_id uuid NOT NULL REFERENCES identity.sessions(id) ON DELETE RESTRICT,
    from_state text NOT NULL CHECK (from_state IN ('pending','active','suspended','archived')),
    to_state text NOT NULL CHECK (to_state IN ('active','suspended','archived')),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (from_state <> to_state)
);
CREATE INDEX organization_lifecycle_admin_events_org_idx
    ON identity.organization_lifecycle_admin_events (organization_id,id);
REVOKE ALL ON identity.platform_lifecycle_admins, identity.organization_lifecycle_admin_events
    FROM PUBLIC, rsuite_catalog_runtime, rsuite_catalog_worker;

-- Internal trusted runtime capability. Actor and session come from the digest,
-- never from a supplied actor ID. Principal lock precedes credential/session
-- locks, matching the existing password-rotation lock order.
CREATE FUNCTION identity.change_organization_lifecycle(
    p_digest bytea, p_organization uuid, p_target text
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    v_actor uuid;
    v_session uuid;
    v_status text;
    v_revoked timestamptz;
    v_expires timestamptz;
    v_session_version bigint;
    v_credential_version bigint;
    v_previous text;
BEGIN
    IF p_digest IS NULL OR octet_length(p_digest) <> 32 THEN
        RETURN 'denied';
    END IF;
    SELECT s.principal_id INTO v_actor FROM identity.sessions s
      WHERE s.token_digest=p_digest AND s.audience='internal';
    IF NOT FOUND THEN RETURN 'denied'; END IF;

    SELECT p.status INTO v_status FROM identity.principals p
      WHERE p.id=v_actor FOR SHARE;
    IF NOT FOUND OR v_status <> 'active' THEN RETURN 'denied'; END IF;

    SELECT s.id,s.revoked_at,s.expires_at,s.credential_version,c.credential_version
      INTO v_session,v_revoked,v_expires,v_session_version,v_credential_version
      FROM identity.sessions s
      JOIN identity.password_credentials c ON c.principal_id=s.principal_id
      JOIN identity.platform_lifecycle_admins a ON a.principal_id=s.principal_id
      WHERE s.token_digest=p_digest AND s.principal_id=v_actor AND s.audience='internal'
      FOR SHARE OF s,c,a;
    IF NOT FOUND OR v_revoked IS NOT NULL OR v_expires<=clock_timestamp()
        OR v_session_version<>v_credential_version THEN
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

    -- The lifecycle guard validates the domain graph. The existing triggers
    -- advance generation and enqueue the request in this same transaction.
    UPDATE identity.organizations SET lifecycle_state=p_target
      WHERE id=p_organization;
    INSERT INTO identity.organization_lifecycle_admin_events
        (organization_id,actor_id,session_id,from_state,to_state)
      VALUES (p_organization,v_actor,v_session,v_previous,p_target);
    RETURN 'applied';
END;
$$;
REVOKE ALL ON FUNCTION identity.change_organization_lifecycle(bytea,uuid,text)
    FROM PUBLIC, rsuite_catalog_runtime, rsuite_catalog_worker;
GRANT EXECUTE ON FUNCTION identity.change_organization_lifecycle(bytea,uuid,text)
    TO rsuite_catalog_runtime;
