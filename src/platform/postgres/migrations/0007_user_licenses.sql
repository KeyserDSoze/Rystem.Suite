-- Free plans default to unlimited reserved seats. No price changes.
ALTER TABLE subscriptions.product_plans ADD COLUMN seat_limit integer
    CHECK (seat_limit BETWEEN 0 AND 1000000);
ALTER TABLE subscriptions.organization_subscriptions ADD COLUMN seat_limit integer
    CHECK (seat_limit BETWEEN 0 AND 1000000);
GRANT UPDATE (seat_limit) ON subscriptions.organization_subscriptions TO rsuite_catalog_runtime;

CREATE TABLE subscriptions.user_licenses (
    organization_id uuid NOT NULL,
    product text NOT NULL,
    principal_id uuid NOT NULL,
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','revoked')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id,product,principal_id),
    FOREIGN KEY (organization_id,product)
        REFERENCES subscriptions.organization_subscriptions(organization_id,product),
    FOREIGN KEY (principal_id,organization_id)
        REFERENCES identity.memberships(principal_id,organization_id)
);
CREATE INDEX user_licenses_reserved_idx ON subscriptions.user_licenses(organization_id,product)
    WHERE status='active';

CREATE TABLE subscriptions.license_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id uuid NOT NULL,
    product text NOT NULL,
    principal_id uuid,
    actor_id uuid NOT NULL CHECK (actor_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    event text NOT NULL CHECK (event IN ('granted','revoked','limit_changed')),
    previous_limit integer CHECK (previous_limit BETWEEN 0 AND 1000000),
    new_limit integer CHECK (new_limit BETWEEN 0 AND 1000000),
    occurred_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id,product)
        REFERENCES subscriptions.organization_subscriptions(organization_id,product),
    FOREIGN KEY (principal_id,organization_id)
        REFERENCES identity.memberships(principal_id,organization_id),
    CHECK ((event='limit_changed') = (principal_id IS NULL)),
    CHECK (event='limit_changed' OR (previous_limit IS NULL AND new_limit IS NULL))
);
REVOKE ALL ON subscriptions.user_licenses, subscriptions.license_events FROM PUBLIC;
GRANT SELECT ON subscriptions.user_licenses, subscriptions.license_events TO rsuite_catalog_runtime;
GRANT INSERT (organization_id,product,principal_id) ON subscriptions.user_licenses TO rsuite_catalog_runtime;
GRANT UPDATE (status,updated_at) ON subscriptions.user_licenses TO rsuite_catalog_runtime;
GRANT INSERT (organization_id,product,principal_id,actor_id,event,previous_limit,new_limit)
    ON subscriptions.license_events TO rsuite_catalog_runtime;
GRANT USAGE ON SEQUENCE subscriptions.license_events_id_seq TO rsuite_catalog_runtime;
