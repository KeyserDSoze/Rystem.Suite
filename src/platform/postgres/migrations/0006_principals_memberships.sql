CREATE TABLE identity.principals (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'::uuid),
    login_handle text NOT NULL UNIQUE CHECK (login_handle ~ '^[a-z0-9][a-z0-9._-]{1,62}[a-z0-9]$'),
    display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 200 AND btrim(display_name) <> '' AND display_name !~ '[[:cntrl:]]'),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE identity.memberships (
    principal_id uuid NOT NULL REFERENCES identity.principals(id),
    organization_id uuid NOT NULL REFERENCES identity.organizations(id),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (principal_id,organization_id)
);
CREATE INDEX memberships_by_organization ON identity.memberships(organization_id,principal_id);

CREATE TABLE identity.principal_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    principal_id uuid NOT NULL REFERENCES identity.principals(id),
    organization_id uuid REFERENCES identity.organizations(id),
    actor_id uuid NOT NULL CHECK (actor_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    event text NOT NULL CHECK (event IN ('principal_created','principal_disabled','membership_added','membership_disabled')),
    occurred_at timestamptz NOT NULL DEFAULT now(),
    CHECK ((event IN ('membership_added','membership_disabled')) = (organization_id IS NOT NULL))
);
REVOKE ALL ON identity.principals, identity.memberships, identity.principal_events FROM PUBLIC;
GRANT SELECT ON identity.principals, identity.memberships, identity.principal_events TO rsuite_catalog_runtime;
GRANT INSERT (id,login_handle,display_name) ON identity.principals TO rsuite_catalog_runtime;
GRANT UPDATE (status,updated_at) ON identity.principals TO rsuite_catalog_runtime;
GRANT INSERT (principal_id,organization_id) ON identity.memberships TO rsuite_catalog_runtime;
GRANT UPDATE (status,updated_at) ON identity.memberships TO rsuite_catalog_runtime;
GRANT INSERT (principal_id,organization_id,actor_id,event) ON identity.principal_events TO rsuite_catalog_runtime;
GRANT USAGE ON SEQUENCE identity.principal_events_id_seq TO rsuite_catalog_runtime;
