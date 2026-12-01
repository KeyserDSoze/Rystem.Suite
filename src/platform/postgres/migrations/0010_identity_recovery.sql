CREATE TABLE identity.recovery_challenges (
    id uuid PRIMARY KEY,
    principal_id uuid NOT NULL REFERENCES identity.principals(id),
    recipient_email text NOT NULL CHECK (char_length(recipient_email) BETWEEN 3 AND 254),
    credential_version bigint NOT NULL CHECK (credential_version>0),
    purpose text NOT NULL CHECK (purpose IN ('verify_email','reset_password')),
    token_digest bytea NOT NULL UNIQUE CHECK (octet_length(token_digest)=32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    UNIQUE (id,principal_id)
);
CREATE INDEX recovery_by_principal ON identity.recovery_challenges(principal_id,purpose,expires_at);
CREATE TABLE identity.recovery_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    challenge_id uuid NOT NULL,
    principal_id uuid NOT NULL,
    event text NOT NULL CHECK (event IN ('verification_requested','email_verified','reset_requested','password_reset')),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (challenge_id,principal_id) REFERENCES identity.recovery_challenges(id,principal_id)
);
REVOKE ALL ON identity.recovery_challenges, identity.recovery_events FROM PUBLIC;
GRANT SELECT ON identity.recovery_challenges, identity.recovery_events TO rsuite_catalog_runtime;
GRANT INSERT (id,principal_id,recipient_email,credential_version,purpose,token_digest,expires_at)
    ON identity.recovery_challenges TO rsuite_catalog_runtime;
GRANT UPDATE (consumed_at) ON identity.recovery_challenges TO rsuite_catalog_runtime;
GRANT INSERT (challenge_id,principal_id,event) ON identity.recovery_events TO rsuite_catalog_runtime;
GRANT USAGE ON SEQUENCE identity.recovery_events_id_seq TO rsuite_catalog_runtime;

-- Only the restricted binding function writes the verified email registry.
-- The runtime remains trusted to issue challenge and session rows; this
-- is not an adversarial boundary against a compromised runtime (#55).
CREATE FUNCTION identity.confirm_email(session_hash bytea, challenge_hash bytea)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog
AS $function$
DECLARE
    subject uuid;
    active boolean;
    challenge uuid;
    recipient text;
BEGIN
    SELECT principal_id INTO subject FROM identity.sessions WHERE token_digest=session_hash;
    IF subject IS NULL THEN RETURN false; END IF;
    SELECT status='active' INTO active FROM identity.principals WHERE id=subject FOR NO KEY UPDATE;
    IF active IS DISTINCT FROM true THEN RETURN false; END IF;
    IF EXISTS (SELECT 1 FROM identity.verified_emails WHERE principal_id=subject) THEN
        RETURN false;
    END IF;
    BEGIN
        UPDATE identity.recovery_challenges q SET consumed_at=clock_timestamp()
        FROM identity.sessions s,identity.password_credentials c
        WHERE q.token_digest=challenge_hash AND q.principal_id=subject
          AND q.purpose='verify_email' AND q.consumed_at IS NULL
          AND q.expires_at>clock_timestamp()
          AND s.token_digest=session_hash AND s.principal_id=subject
          AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()
          AND c.principal_id=subject AND c.credential_version=s.credential_version
          AND q.credential_version=c.credential_version
        RETURNING q.id,q.recipient_email INTO challenge,recipient;
        IF challenge IS NULL THEN RETURN false; END IF;
        INSERT INTO identity.verified_emails(principal_id,email) VALUES(subject,recipient);
        INSERT INTO identity.recovery_events(challenge_id,principal_id,event)
            VALUES(challenge,subject,'email_verified');
    EXCEPTION WHEN unique_violation THEN
        RETURN false;
    END;
    RETURN true;
END;
$function$;
REVOKE ALL ON FUNCTION identity.confirm_email(bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION identity.confirm_email(bytea,bytea) TO rsuite_catalog_runtime;
