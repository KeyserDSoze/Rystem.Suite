CREATE SCHEMA subscriptions;
REVOKE ALL ON SCHEMA subscriptions FROM PUBLIC;

CREATE TABLE subscriptions.product_plans (
    product text NOT NULL CHECK (product IN ('identity','mail','drive','connect')),
    plan_key text NOT NULL,
    version integer NOT NULL CHECK (version > 0),
    price_minor bigint NOT NULL CHECK (price_minor >= 0),
    currency text NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
    billing_interval text NOT NULL CHECK (billing_interval IN ('none','month','year')),
    available boolean NOT NULL DEFAULT true,
    PRIMARY KEY (product,plan_key,version)
);
INSERT INTO subscriptions.product_plans(product,plan_key,version,price_minor,currency,billing_interval)
VALUES ('identity','free',1,0,'EUR','none'),('mail','free',1,0,'EUR','none'),
       ('drive','free',1,0,'EUR','none'),('connect','free',1,0,'EUR','none');

CREATE TABLE subscriptions.organization_subscriptions (
    organization_id uuid NOT NULL REFERENCES identity.organizations(id),
    product text NOT NULL,
    plan_key text NOT NULL,
    plan_version integer NOT NULL,
    price_minor bigint NOT NULL CHECK (price_minor = 0),
    currency text NOT NULL CHECK (currency = 'EUR'),
    billing_status text NOT NULL CHECK (billing_status = 'approved_free'),
    state text NOT NULL CHECK (state IN ('pending','active','disabled')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    last_result text NOT NULL CHECK (last_result IN ('requested','ready','secret_unavailable','enrollment_failed','disabled')),
    next_attempt_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id,product),
    FOREIGN KEY (product,plan_key,plan_version) REFERENCES subscriptions.product_plans(product,plan_key,version),
    CHECK ((state = 'pending') = (next_attempt_at IS NOT NULL)),
    CHECK ((state = 'active') = (last_result = 'ready')),
    CHECK ((state = 'disabled') = (last_result = 'disabled'))
);
CREATE INDEX subscriptions_due_idx ON subscriptions.organization_subscriptions(next_attempt_at,organization_id,product)
    WHERE state='pending';

CREATE TABLE subscriptions.activation_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id uuid NOT NULL,
    product text NOT NULL,
    event text NOT NULL CHECK (event IN ('requested','reactivated','disabled','activated','retry')),
    source text NOT NULL CHECK (source IN ('platform_admin','organization_admin','worker')),
    actor_id uuid,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id,product) REFERENCES subscriptions.organization_subscriptions(organization_id,product),
    CHECK ((source='worker') = (actor_id IS NULL))
);
REVOKE ALL ON ALL TABLES IN SCHEMA subscriptions FROM PUBLIC;
GRANT USAGE ON SCHEMA subscriptions TO rsuite_catalog_runtime;
GRANT SELECT ON subscriptions.product_plans TO rsuite_catalog_runtime;
GRANT SELECT, INSERT ON subscriptions.organization_subscriptions TO rsuite_catalog_runtime;
GRANT UPDATE (state, attempts, last_result, next_attempt_at, updated_at)
    ON subscriptions.organization_subscriptions TO rsuite_catalog_runtime;
GRANT SELECT, INSERT (organization_id,product,event,source,actor_id)
    ON subscriptions.activation_events TO rsuite_catalog_runtime;
GRANT USAGE ON SEQUENCE subscriptions.activation_events_id_seq TO rsuite_catalog_runtime;
