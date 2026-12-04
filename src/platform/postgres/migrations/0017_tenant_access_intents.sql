-- Durable intent before tenant effects; historical completion rows remain readable.
CREATE TABLE identity.tenant_access_intents (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES identity.organizations(id) ON DELETE RESTRICT,
    action text NOT NULL CHECK (action IN ('revoked', 'restored')),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (id, organization_id, action)
);
CREATE INDEX tenant_access_intents_organization_idx
    ON identity.tenant_access_intents (organization_id, id);
REVOKE ALL ON identity.tenant_access_intents FROM PUBLIC, rsuite_catalog_runtime, rsuite_catalog_worker;
GRANT SELECT ON identity.tenant_access_intents TO rsuite_catalog_worker;
GRANT INSERT (organization_id, action) ON identity.tenant_access_intents TO rsuite_catalog_worker;

ALTER TABLE identity.tenant_access_events
    ADD COLUMN intent_id bigint,
    ADD CONSTRAINT tenant_access_events_intent_unique UNIQUE (intent_id),
    ADD CONSTRAINT tenant_access_events_intent_fk
        FOREIGN KEY (intent_id, organization_id, action)
        REFERENCES identity.tenant_access_intents (id, organization_id, action)
        ON DELETE RESTRICT;
-- NOT VALID preserves historical rows but requires a linked intent on new writes.
ALTER TABLE identity.tenant_access_events
    ADD CONSTRAINT tenant_access_events_intent_required
        CHECK (intent_id IS NOT NULL) NOT VALID;
GRANT INSERT (intent_id) ON identity.tenant_access_events TO rsuite_catalog_worker;
