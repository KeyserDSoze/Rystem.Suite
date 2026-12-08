-- Isolated inbox candidate. Not a registered migration or runtime grant.
CREATE TABLE identity.event_inbox (
    organization_id uuid NOT NULL REFERENCES r_suite.organization_identity(organization_id),
    consumer text COLLATE "C" NOT NULL CHECK (
        octet_length(consumer) BETWEEN 1 AND 48
        AND consumer ~ '^[a-z][a-z0-9]*(-[a-z0-9]+)*$'),
    event_id uuid NOT NULL CHECK (event_id <> '00000000-0000-0000-0000-000000000000'),
    frame bytea NOT NULL CHECK (
        octet_length(frame) BETWEEN 53 AND 65636
        AND substring(frame FROM 1 FOR 4)=decode('52534501','hex')
        AND substring(frame FROM 5 FOR 16)=uuid_send(event_id)
        AND substring(frame FROM 21 FOR 16)=uuid_send(organization_id)
        AND substring(frame FROM 37 FOR 1)=decode('01','hex')),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, consumer, event_id)
);
REVOKE ALL ON identity.event_inbox FROM PUBLIC;

-- The caller owns the transaction: apply the local effect only for 'new',
-- commit both receipt and effect, then acknowledge delivery outside SQL.
-- READ COMMITTED plus VOLATILE ensures the lookup after a conflicting
-- insert gets a fresh snapshot once the competing transaction commits.
CREATE FUNCTION identity.register_inbox(
    p_org uuid, p_consumer text, p_event uuid, p_frame bytea
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    stored bytea;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'inbox requires read committed' USING ERRCODE='25000';
    END IF;
    INSERT INTO identity.event_inbox(organization_id,consumer,event_id,frame)
        VALUES(p_org,p_consumer,p_event,p_frame)
        ON CONFLICT (organization_id,consumer,event_id) DO NOTHING;
    IF FOUND THEN
        RETURN 'new';
    END IF;
    SELECT i.frame INTO STRICT stored FROM identity.event_inbox i
        WHERE i.organization_id=p_org AND i.consumer=p_consumer AND i.event_id=p_event;
    IF stored IS DISTINCT FROM p_frame THEN
        RAISE EXCEPTION 'inbox event identity collision' USING ERRCODE='23505';
    END IF;
    RETURN 'duplicate';
END;
$body$;
REVOKE ALL ON FUNCTION identity.register_inbox(uuid,text,uuid,bytea) FROM PUBLIC;
