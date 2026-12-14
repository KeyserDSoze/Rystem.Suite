-- Isolated combined candidate only. No migration or relay grant.
-- The exact durable confirmation and leased outbox transition share one
-- database transaction. A sequence or terminal handler receipt alone is
-- not authority. The caller must bind the original generation and pin.
CREATE FUNCTION identity.complete_outbox_from_confirmed_admission(
    p_org uuid,p_id uuid,p_frame bytea,p_lease_generation bigint,
    p_admission_generation bigint,p_sequence bigint,p_events text,p_exhaustion text,p_durable text
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
    changed boolean;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'outbox admission completion requires read committed' USING ERRCODE='25000';
    END IF;
    IF p_org IS NULL OR p_id IS NULL OR p_id='00000000-0000-0000-0000-000000000000'
       OR p_frame IS NULL OR p_lease_generation IS NULL OR p_lease_generation<1
       OR p_admission_generation IS NULL OR p_admission_generation<1
       OR p_sequence IS NULL OR p_sequence<1 THEN
        RAISE EXCEPTION 'invalid outbox admission reference' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity m
                    WHERE m.singleton AND m.organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign outbox scope' USING ERRCODE='23503';
    END IF;
    SELECT q.* INTO c FROM identity.recovery_checkpoint q
        WHERE q.organization_id=p_org AND q.consumer='identity' FOR UPDATE;
    IF NOT FOUND OR c.generation IS DISTINCT FROM p_admission_generation
       OR c.events_created IS DISTINCT FROM p_events OR c.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR c.consumer_created IS DISTINCT FROM p_durable
       OR p_sequence>c.admission_floor
       OR (c.admission_sequence IS NOT NULL AND c.admission_sequence<=p_sequence)
       OR NOT identity.maintenance_openings_consistent(p_org,'identity',c.maintenance_hold_id)
       OR NOT identity.replay_intents_consistent(p_org,'identity',c.generation)
       OR NOT EXISTS (SELECT 1 FROM identity.admission_confirmation a
           WHERE a.organization_id=p_org AND a.consumer='identity'
             AND a.generation=p_admission_generation AND a.source_sequence=p_sequence
             AND a.event_id=p_id AND a.frame=p_frame
             AND a.events_created=p_events AND a.exhaustion_created=p_exhaustion
             AND a.consumer_created=p_durable)
       OR EXISTS (SELECT 1 FROM identity.admission_cancellation k
           WHERE k.organization_id=p_org AND k.consumer='identity'
             AND k.generation=p_admission_generation AND k.source_sequence=p_sequence) THEN
        RAISE EXCEPTION 'outbox admission evidence conflict' USING ERRCODE='55000';
    END IF;
    WITH updated AS (
        UPDATE identity.event_outbox
           SET state='published',lease_until=NULL,broker_sequence=p_sequence,published_at=clock_timestamp()
         WHERE organization_id=p_org AND event_id=p_id AND frame=p_frame
           AND generation=p_lease_generation AND state='leased' AND lease_until>clock_timestamp()
        RETURNING 1
    )
    SELECT EXISTS(SELECT 1 FROM updated) INTO changed;
    RETURN changed;
END;
$$;
REVOKE ALL ON FUNCTION identity.complete_outbox_from_confirmed_admission(uuid,uuid,bytea,bigint,bigint,bigint,text,text,text) FROM PUBLIC;
