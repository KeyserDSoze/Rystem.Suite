-- Organization-specific R-I configuration; global identity remains in shared catalog.
CREATE TABLE identity.settings (
    key text PRIMARY KEY CHECK (char_length(key) BETWEEN 1 AND 128),
    value jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);
REVOKE ALL ON identity.settings FROM PUBLIC;
