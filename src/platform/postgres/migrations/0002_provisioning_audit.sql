CREATE TABLE identity.provisioning_attempts (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES identity.organizations(id),
    outcome text NOT NULL CHECK (outcome IN ('ready', 'failed')),
    occurred_at timestamptz NOT NULL DEFAULT now()
);
REVOKE ALL ON identity.provisioning_attempts FROM PUBLIC;
GRANT INSERT (organization_id, outcome), SELECT
    ON identity.provisioning_attempts TO rsuite_catalog_runtime;
GRANT USAGE ON SEQUENCE identity.provisioning_attempts_id_seq TO rsuite_catalog_runtime;
