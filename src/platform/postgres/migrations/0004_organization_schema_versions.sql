ALTER TABLE identity.organizations
    ADD COLUMN schema_version integer NOT NULL DEFAULT 0 CHECK (schema_version >= 0),
    ADD COLUMN schema_last_result text NOT NULL DEFAULT 'pending'
        CHECK (schema_last_result IN ('pending','ready','failed'));
GRANT UPDATE (schema_version, schema_last_result)
    ON identity.organizations TO rsuite_catalog_runtime;
CREATE TABLE identity.schema_upgrade_attempts (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES identity.organizations(id),
    target_version integer NOT NULL CHECK (target_version > 0),
    outcome text NOT NULL CHECK (outcome IN ('ready','failed')),
    occurred_at timestamptz NOT NULL DEFAULT now()
);
REVOKE ALL ON identity.schema_upgrade_attempts FROM PUBLIC;
GRANT SELECT, INSERT (organization_id,target_version,outcome)
    ON identity.schema_upgrade_attempts TO rsuite_catalog_runtime;
GRANT USAGE ON SEQUENCE identity.schema_upgrade_attempts_id_seq TO rsuite_catalog_runtime;
