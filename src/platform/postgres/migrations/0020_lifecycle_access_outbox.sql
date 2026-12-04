-- Lifecycle transitions and their access requests commit atomically.
CREATE TABLE identity.lifecycle_access_outbox (
    organization_id uuid NOT NULL REFERENCES identity.organizations(id) ON DELETE RESTRICT,
    lifecycle_generation bigint NOT NULL CHECK (lifecycle_generation >= 0),
    action text NOT NULL CHECK (action IN ('revoked', 'restored')),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, lifecycle_generation)
);
REVOKE ALL ON identity.lifecycle_access_outbox FROM PUBLIC, rsuite_catalog_runtime, rsuite_catalog_worker;
GRANT SELECT ON identity.lifecycle_access_outbox TO rsuite_catalog_worker;

-- Deliberately narrow owner capability: no caller-supplied SQL or parameters.
CREATE FUNCTION identity.enqueue_lifecycle_access() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    IF NEW.lifecycle_state = 'suspended' AND OLD.lifecycle_state IS DISTINCT FROM NEW.lifecycle_state THEN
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
CREATE TRIGGER enqueue_lifecycle_access
    AFTER UPDATE OF lifecycle_state ON identity.organizations
    FOR EACH ROW EXECUTE FUNCTION identity.enqueue_lifecycle_access();
