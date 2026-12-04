-- Fence stale access intents even when the lifecycle returns to the same state.
ALTER TABLE identity.organizations
    ADD COLUMN lifecycle_generation bigint NOT NULL DEFAULT 0
        CHECK (lifecycle_generation >= 0);

CREATE FUNCTION identity.guard_lifecycle_generation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.lifecycle_generation IS DISTINCT FROM 0::bigint THEN
            RAISE EXCEPTION 'lifecycle generation is server managed';
        END IF;
    ELSE
        IF NEW.lifecycle_generation IS DISTINCT FROM OLD.lifecycle_generation THEN
            RAISE EXCEPTION 'lifecycle generation is server managed';
        END IF;
        IF NEW.lifecycle_state IS DISTINCT FROM OLD.lifecycle_state THEN
            NEW.lifecycle_generation := OLD.lifecycle_generation + 1;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER guard_lifecycle_generation
    BEFORE INSERT OR UPDATE ON identity.organizations
    FOR EACH ROW EXECUTE FUNCTION identity.guard_lifecycle_generation();

ALTER TABLE identity.tenant_access_intents
    ADD COLUMN lifecycle_generation bigint;
CREATE FUNCTION identity.stamp_access_intent_generation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF NEW.lifecycle_generation IS NOT NULL THEN
        RAISE EXCEPTION 'intent generation is server managed';
    END IF;
    SELECT o.lifecycle_generation INTO STRICT NEW.lifecycle_generation
      FROM identity.organizations o WHERE o.id=NEW.organization_id FOR SHARE;
    RETURN NEW;
END;
$$;
CREATE TRIGGER stamp_access_intent_generation
    BEFORE INSERT ON identity.tenant_access_intents
    FOR EACH ROW EXECUTE FUNCTION identity.stamp_access_intent_generation();
-- Historical intents have no trustworthy generation; preserve them unchanged.
ALTER TABLE identity.tenant_access_intents
    ADD CONSTRAINT tenant_access_intents_generation_required
        CHECK (lifecycle_generation IS NOT NULL AND lifecycle_generation >= 0) NOT VALID;
