-- Verified binding creation is reserved for the trusted verification flow.
CREATE TABLE identity.verified_emails (
    principal_id uuid PRIMARY KEY REFERENCES identity.principals(id),
    email text NOT NULL UNIQUE CHECK (char_length(email) BETWEEN 3 AND 254),
    verified_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE identity.invitations (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES identity.organizations(id),
    recipient_email text NOT NULL CHECK (char_length(recipient_email) BETWEEN 3 AND 254),
    token_digest bytea NOT NULL UNIQUE CHECK (octet_length(token_digest)=32),
    issued_by uuid NOT NULL CHECK (issued_by <> '00000000-0000-0000-0000-000000000000'::uuid),
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','accepted','revoked')),
    issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    accepted_by uuid REFERENCES identity.principals(id),
    completed_at timestamptz,
    CHECK ((state='accepted') = (accepted_by IS NOT NULL)),
    CHECK ((state='pending') = (completed_at IS NULL)),
    UNIQUE (id,organization_id)
);
CREATE INDEX invitations_by_organization ON identity.invitations(organization_id,state,expires_at);
CREATE TABLE identity.invitation_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    invitation_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    actor_id uuid NOT NULL CHECK (actor_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    principal_id uuid REFERENCES identity.principals(id),
    event text NOT NULL CHECK (event IN ('issued','accepted','revoked')),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (invitation_id,organization_id) REFERENCES identity.invitations(id,organization_id),
    CHECK ((event='accepted') = (principal_id IS NOT NULL))
);
REVOKE ALL ON identity.verified_emails, identity.invitations, identity.invitation_events FROM PUBLIC;
GRANT SELECT ON identity.verified_emails, identity.invitations, identity.invitation_events TO rsuite_catalog_runtime;
GRANT INSERT (id,organization_id,recipient_email,token_digest,issued_by,expires_at)
    ON identity.invitations TO rsuite_catalog_runtime;
GRANT UPDATE (state,accepted_by,completed_at) ON identity.invitations TO rsuite_catalog_runtime;
GRANT INSERT (invitation_id,organization_id,actor_id,principal_id,event)
    ON identity.invitation_events TO rsuite_catalog_runtime;
GRANT USAGE ON SEQUENCE identity.invitation_events_id_seq TO rsuite_catalog_runtime;
