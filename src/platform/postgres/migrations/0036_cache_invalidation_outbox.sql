-- Non-security organization display metadata only. No cache payload or auth data.
-- Allocate one durable request in the same transaction as the authoritative write.
CREATE TABLE identity.cache_invalidation_outbox (
    event_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES identity.organizations(id) ON DELETE RESTRICT,
    application text NOT NULL CHECK (application='identity'),
    namespace text NOT NULL CHECK (namespace='organization-summary'),
    resource_id uuid NOT NULL CHECK (resource_id=organization_id),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (organization_id<>'00000000-0000-0000-0000-000000000000'::uuid)
);
REVOKE ALL ON identity.cache_invalidation_outbox
    FROM PUBLIC,rsuite_catalog_runtime,rsuite_catalog_worker,rsuite_catalog_admin,
         rsuite_catalog_issuer,rsuite_catalog_grantor;
REVOKE ALL ON SEQUENCE identity.cache_invalidation_outbox_event_id_seq
    FROM PUBLIC,rsuite_catalog_runtime,rsuite_catalog_worker,rsuite_catalog_admin,
         rsuite_catalog_issuer,rsuite_catalog_grantor;
GRANT SELECT ON identity.cache_invalidation_outbox TO rsuite_catalog_worker;

-- No caller-supplied event fields. The trigger owns the exact cache address.
CREATE FUNCTION identity.enqueue_organization_summary_invalidation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    IF TG_OP='UPDATE' THEN
        IF NEW.slug IS NOT DISTINCT FROM OLD.slug
           AND NEW.display_name IS NOT DISTINCT FROM OLD.display_name THEN
            RETURN NEW;
        END IF;
    END IF;
    INSERT INTO identity.cache_invalidation_outbox
        (organization_id,application,namespace,resource_id)
    VALUES (NEW.id,'identity','organization-summary',NEW.id);
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION identity.enqueue_organization_summary_invalidation()
    FROM PUBLIC,rsuite_catalog_runtime,rsuite_catalog_worker,rsuite_catalog_admin,
         rsuite_catalog_issuer,rsuite_catalog_grantor;
CREATE TRIGGER enqueue_organization_summary_invalidation
    AFTER INSERT OR UPDATE OF slug,display_name ON identity.organizations
    FOR EACH ROW EXECUTE FUNCTION identity.enqueue_organization_summary_invalidation();
