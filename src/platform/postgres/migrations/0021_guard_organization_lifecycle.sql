-- Mirror Organization aggregate lifecycle invariants at the catalog boundary.
-- Invoker rights: no additional role or table access is granted.
CREATE FUNCTION identity.guard_organization_lifecycle() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF OLD.lifecycle_state IS NOT DISTINCT FROM NEW.lifecycle_state THEN
        RETURN NEW;
    END IF;
    IF (NEW.lifecycle_state = 'active'
            AND OLD.lifecycle_state IN ('pending', 'suspended')
            AND NEW.provisioning_state = 'ready')
        OR (NEW.lifecycle_state = 'suspended'
            AND OLD.lifecycle_state = 'active'
            AND NEW.provisioning_state = 'ready')
        OR (NEW.lifecycle_state = 'archived'
            AND OLD.lifecycle_state IN ('pending', 'suspended')
            AND NEW.provisioning_state <> 'running') THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'organization lifecycle transition not allowed'
        USING ERRCODE = '23514';
END;
$$;
REVOKE ALL ON FUNCTION identity.guard_organization_lifecycle() FROM PUBLIC;
CREATE TRIGGER guard_organization_lifecycle
    BEFORE UPDATE OF lifecycle_state ON identity.organizations
    FOR EACH ROW EXECUTE FUNCTION identity.guard_organization_lifecycle();
