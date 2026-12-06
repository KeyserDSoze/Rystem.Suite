-- Successful offline remediation audit, retained independently of the outbox.
-- No foreign key: pruning an acknowledged event must preserve its audit.
CREATE TABLE identity.cache_invalidation_remediation_audit (
    audit_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_id bigint NOT NULL CHECK (event_id>0),
    generation bigint NOT NULL CHECK (generation>=7),
    previous_available_at timestamptz NOT NULL,
    expedited_at timestamptz NOT NULL,
    actor_role name NOT NULL,
    CHECK (previous_available_at>expedited_at)
);
CREATE INDEX cache_remediation_audit_by_event
    ON identity.cache_invalidation_remediation_audit(event_id,audit_id);
REVOKE ALL ON identity.cache_invalidation_remediation_audit
    FROM PUBLIC,rsuite_catalog_runtime,rsuite_catalog_worker,rsuite_catalog_admin,
         rsuite_catalog_issuer,rsuite_catalog_grantor;
REVOKE ALL ON SEQUENCE identity.cache_invalidation_remediation_audit_audit_id_seq
    FROM PUBLIC,rsuite_catalog_runtime,rsuite_catalog_worker,rsuite_catalog_admin,
         rsuite_catalog_issuer,rsuite_catalog_grantor;

-- Preserve the existing owner-only function grants and state fence.
CREATE OR REPLACE FUNCTION identity.expedite_cache_invalidation(
    p_event_id bigint,p_generation bigint
) RETURNS boolean
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE
    v_row identity.cache_invalidation_outbox%ROWTYPE;
    v_now timestamptz;
BEGIN
    IF p_event_id IS NULL OR p_event_id<=0 OR p_generation IS NULL
        OR p_generation<7 OR p_generation=9223372036854775807
        THEN RETURN false; END IF;
    SELECT q.* INTO v_row FROM identity.cache_invalidation_outbox q
        WHERE q.event_id=p_event_id FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    v_now := clock_timestamp();
    IF v_row.generation<>p_generation OR v_row.delivered_at IS NOT NULL
        OR v_row.lease_until IS NOT NULL OR v_row.available_at<=v_now
        THEN RETURN false; END IF;
    UPDATE identity.cache_invalidation_outbox
        SET available_at=v_now WHERE event_id=p_event_id;
    INSERT INTO identity.cache_invalidation_remediation_audit
        (event_id,generation,previous_available_at,expedited_at,actor_role)
    VALUES (p_event_id,p_generation,v_row.available_at,v_now,session_user);
    RETURN true;
END;
$$;
REVOKE ALL ON FUNCTION identity.expedite_cache_invalidation(bigint,bigint)
    FROM PUBLIC,rsuite_catalog_runtime,rsuite_catalog_worker,rsuite_catalog_admin,
         rsuite_catalog_issuer,rsuite_catalog_grantor;
