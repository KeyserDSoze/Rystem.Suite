CREATE TABLE identity.provisioning_schedule (
    organization_id uuid PRIMARY KEY REFERENCES identity.organizations(id),
    attempts integer NOT NULL CHECK (attempts > 0),
    last_result text NOT NULL CHECK (last_result IN ('ready','secret_unavailable','provisioning_failed')),
    next_attempt_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK ((last_result = 'ready') = (next_attempt_at IS NULL))
);
REVOKE ALL ON identity.provisioning_schedule FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON identity.provisioning_schedule TO rsuite_catalog_runtime;
