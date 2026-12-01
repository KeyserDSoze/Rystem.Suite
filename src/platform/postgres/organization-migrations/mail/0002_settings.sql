-- Organization-specific R-E configuration, in the same organization database.
CREATE TABLE mail.settings (
    key text PRIMARY KEY CHECK (char_length(key) BETWEEN 1 AND 128),
    value jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);
REVOKE ALL ON mail.settings FROM PUBLIC;
