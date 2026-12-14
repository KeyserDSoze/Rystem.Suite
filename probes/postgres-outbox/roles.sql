-- Fixture-only privilege experiment. Install as the isolated bootstrap
-- administrator, with distinct pre-created roles for this database.
-- The schema/table owner remains trusted and is not a service identity.
REVOKE ALL ON SCHEMA identity FROM PUBLIC;
REVOKE ALL ON identity.event_outbox FROM PUBLIC;
REVOKE ALL ON identity.settings FROM PUBLIC;

GRANT USAGE ON SCHEMA identity TO :"writer", :"relay", :"executor";
-- The domain fixture uses only INSERT; actual domain grants are separate.
GRANT INSERT ON identity.settings TO :"writer";
GRANT INSERT (organization_id,event_id,frame) ON identity.event_outbox TO :"writer";

-- Only the non-login function owner receives the necessary table access.
-- No immutable-column UPDATE, direct INSERT, DELETE or TRUNCATE.
GRANT SELECT ON identity.event_outbox TO :"executor";
GRANT UPDATE (state,due_at,generation,lease_until,broker_sequence,published_at)
    ON identity.event_outbox TO :"executor";

ALTER FUNCTION identity.claim_outbox(uuid,integer) OWNER TO :"executor";
ALTER FUNCTION identity.release_outbox(uuid,uuid,bigint,integer) OWNER TO :"executor";
ALTER FUNCTION identity.complete_outbox(uuid,uuid,bigint,bigint) OWNER TO :"executor";
ALTER FUNCTION identity.claim_outbox(uuid,integer) SECURITY DEFINER;
ALTER FUNCTION identity.release_outbox(uuid,uuid,bigint,integer) SECURITY DEFINER;
ALTER FUNCTION identity.complete_outbox(uuid,uuid,bigint,bigint) SECURITY DEFINER;

REVOKE ALL ON FUNCTION identity.claim_outbox(uuid,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION identity.release_outbox(uuid,uuid,bigint,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION identity.complete_outbox(uuid,uuid,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION identity.claim_outbox(uuid,integer),
    identity.release_outbox(uuid,uuid,bigint,integer),
    identity.complete_outbox(uuid,uuid,bigint,bigint)
    TO :"relay", outbox_fixture_owner;

-- Read only an exact caller-supplied event; no table access for the relay.
ALTER FUNCTION identity.inspect_outbox_publication(uuid,uuid,bytea) OWNER TO :"executor";
ALTER FUNCTION identity.inspect_outbox_publication(uuid,uuid,bytea) SECURITY DEFINER;
REVOKE ALL ON FUNCTION identity.inspect_outbox_publication(uuid,uuid,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION identity.inspect_outbox_publication(uuid,uuid,bytea)
    TO :"relay", outbox_fixture_owner;
