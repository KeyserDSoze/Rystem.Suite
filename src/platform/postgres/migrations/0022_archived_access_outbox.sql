-- An archive supersedes older generation requests, including pending revocations.
-- Preserve the owner capability and revoked caller EXECUTE from migration 0020.
CREATE OR REPLACE FUNCTION identity.enqueue_lifecycle_access() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    IF OLD.lifecycle_state IS DISTINCT FROM NEW.lifecycle_state
        AND (NEW.lifecycle_state = 'suspended'
            OR (NEW.lifecycle_state = 'archived' AND NEW.provisioning_state = 'ready')) THEN
        INSERT INTO identity.lifecycle_access_outbox (organization_id, lifecycle_generation, action)
        VALUES (NEW.id, NEW.lifecycle_generation, 'revoked');
    ELSIF OLD.lifecycle_state = 'suspended' AND NEW.lifecycle_state = 'active' THEN
        INSERT INTO identity.lifecycle_access_outbox (organization_id, lifecycle_generation, action)
        VALUES (NEW.id, NEW.lifecycle_generation, 'restored');
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION identity.enqueue_lifecycle_access() FROM PUBLIC, rsuite_catalog_runtime, rsuite_catalog_worker;
