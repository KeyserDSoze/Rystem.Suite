-- Run with the catalog owner role, not the API role.
CREATE SCHEMA identity;
REVOKE ALL ON SCHEMA identity FROM PUBLIC;

CREATE TABLE identity.organizations (
    id uuid PRIMARY KEY,
    slug text NOT NULL UNIQUE CHECK (
        char_length(slug) BETWEEN 1 AND 63
        AND slug ~ '^[a-z0-9]([a-z0-9-]*[a-z0-9])?$'
    ),
    display_name text NOT NULL CHECK (
        char_length(display_name) BETWEEN 1 AND 200
        AND btrim(display_name) <> ''
    ),
    lifecycle_state text NOT NULL DEFAULT 'pending'
        CHECK (lifecycle_state IN ('pending', 'active', 'suspended', 'archived')),
    provisioning_state text NOT NULL DEFAULT 'pending'
        CHECK (provisioning_state IN ('pending', 'running', 'ready', 'failed')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

REVOKE ALL ON identity.organizations FROM PUBLIC;
GRANT USAGE ON SCHEMA identity TO rsuite_catalog_runtime;
GRANT SELECT ON identity.organizations TO rsuite_catalog_runtime;
GRANT INSERT (id, slug, display_name) ON identity.organizations TO rsuite_catalog_runtime;
GRANT UPDATE (slug, display_name, lifecycle_state, provisioning_state, updated_at)
    ON identity.organizations TO rsuite_catalog_runtime;
