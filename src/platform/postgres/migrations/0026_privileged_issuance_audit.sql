-- Append-only operational history; no bearer or digest is retained here.
CREATE TABLE identity.platform_admin_issuance_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    principal_id uuid NOT NULL REFERENCES identity.principals(id) ON DELETE RESTRICT,
    grant_id bigint NOT NULL CHECK (grant_id > 0),
    session_id uuid REFERENCES identity.platform_admin_sessions(id) ON DELETE RESTRICT,
    event text NOT NULL CHECK (event IN ('grant_added','grant_removed','session_issued','session_revoked')),
    operator_role text NOT NULL DEFAULT session_user,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK ((session_id IS NULL) = (event IN ('grant_added','grant_removed')))
);
CREATE INDEX platform_admin_issuance_events_principal_idx
    ON identity.platform_admin_issuance_events (principal_id,id);
REVOKE ALL ON identity.platform_admin_issuance_events
    FROM PUBLIC, rsuite_catalog_runtime, rsuite_catalog_worker, rsuite_catalog_admin;

-- Invoker rights: only trusted writers of the underlying tables can audit.
CREATE FUNCTION identity.audit_platform_admin_grant() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO identity.platform_admin_issuance_events(principal_id,grant_id,event)
        VALUES (NEW.principal_id,NEW.grant_id,'grant_added');
        RETURN NEW;
    END IF;
    INSERT INTO identity.platform_admin_issuance_events(principal_id,grant_id,event)
    VALUES (OLD.principal_id,OLD.grant_id,'grant_removed');
    RETURN OLD;
END;
$$;
REVOKE ALL ON FUNCTION identity.audit_platform_admin_grant() FROM PUBLIC;
CREATE TRIGGER audit_platform_admin_grant
    AFTER INSERT OR DELETE ON identity.platform_lifecycle_admins
    FOR EACH ROW EXECUTE FUNCTION identity.audit_platform_admin_grant();

CREATE FUNCTION identity.audit_platform_admin_session() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO identity.platform_admin_issuance_events(principal_id,grant_id,session_id,event)
        VALUES (NEW.principal_id,NEW.grant_id,NEW.id,'session_issued');
    ELSIF OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL THEN
        INSERT INTO identity.platform_admin_issuance_events(principal_id,grant_id,session_id,event)
        VALUES (NEW.principal_id,NEW.grant_id,NEW.id,'session_revoked');
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION identity.audit_platform_admin_session() FROM PUBLIC;
CREATE TRIGGER audit_platform_admin_session
    AFTER INSERT OR UPDATE OF revoked_at ON identity.platform_admin_sessions
    FOR EACH ROW EXECUTE FUNCTION identity.audit_platform_admin_session();
