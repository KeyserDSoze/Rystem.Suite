-- Owner-only ceremony staging. Retirement is not authentication or authorization.
CREATE TABLE identity.platform_operator_scopes (
    nonce bytea PRIMARY KEY CHECK (octet_length(nonce)=32 AND nonce<>decode(repeat('00',32),'hex')),
    commitment bytea NOT NULL CHECK (octet_length(commitment)=32),
    operator_id uuid NOT NULL,
    generation bigint NOT NULL CHECK (generation>0),
    role text NOT NULL CHECK (role IN ('grantor','issuer')),
    issued_at_seconds bigint NOT NULL CHECK (issued_at_seconds>=0),
    expires_at_seconds bigint NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    retired_at timestamptz,
    retired_by_role text,
    CHECK (expires_at_seconds-issued_at_seconds BETWEEN 1 AND 300),
    CHECK ((retired_at IS NULL)=(retired_by_role IS NULL)),
    FOREIGN KEY(operator_id,generation)
        REFERENCES identity.platform_operator_credentials(operator_id,generation)
);
REVOKE ALL ON identity.platform_operator_scopes
    FROM PUBLIC,rsuite_catalog_runtime,rsuite_catalog_worker,rsuite_catalog_admin,
         rsuite_catalog_issuer,rsuite_catalog_grantor;

CREATE FUNCTION identity.record_platform_operator_scope(
    p_operator uuid,p_generation bigint,p_role text,p_nonce bytea,p_commitment bytea,
    p_issued bigint,p_expires bigint
) RETURNS boolean LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE
    v_now bigint;
    v_count bigint;
BEGIN
    -- Serialize with credential rotation, disable and retirement.
    PERFORM 1 FROM identity.platform_operators
      WHERE id=p_operator AND generation=p_generation AND role=p_role
        AND disabled_at IS NULL FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    v_now := floor(extract(epoch FROM clock_timestamp()))::bigint;
    IF p_issued IS NULL OR p_expires IS NULL OR p_issued<0
        OR p_issued>v_now OR p_expires<=v_now
        OR p_expires-p_issued NOT BETWEEN 1 AND 300 THEN RETURN false; END IF;
    INSERT INTO identity.platform_operator_scopes
      (nonce,commitment,operator_id,generation,role,issued_at_seconds,expires_at_seconds)
      VALUES(p_nonce,p_commitment,p_operator,p_generation,p_role,p_issued,p_expires)
      ON CONFLICT(nonce) DO NOTHING;
    GET DIAGNOSTICS v_count = ROW_COUNT;
    RETURN v_count=1;
END;
$$;

CREATE FUNCTION identity.retire_platform_operator_scope(
    p_operator uuid,p_nonce bytea,p_commitment bytea
) RETURNS boolean LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE
    v_generation bigint;
    v_role text;
    v_clock timestamptz;
    v_now bigint;
    v_count bigint;
BEGIN
    SELECT generation,role INTO v_generation,v_role FROM identity.platform_operators
      WHERE id=p_operator AND disabled_at IS NULL FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    v_clock := clock_timestamp();
    v_now := floor(extract(epoch FROM v_clock))::bigint;
    UPDATE identity.platform_operator_scopes
      SET retired_at=v_clock,retired_by_role=session_user
      WHERE nonce=p_nonce AND commitment=p_commitment AND operator_id=p_operator
        AND generation=v_generation AND role=v_role AND retired_at IS NULL
        AND issued_at_seconds<=v_now AND expires_at_seconds>v_now;
    GET DIAGNOSTICS v_count = ROW_COUNT;
    RETURN v_count=1;
END;
$$;
REVOKE ALL ON FUNCTION identity.record_platform_operator_scope(uuid,bigint,text,bytea,bytea,bigint,bigint),
    identity.retire_platform_operator_scope(uuid,bytea,bytea)
    FROM PUBLIC,rsuite_catalog_runtime,rsuite_catalog_worker,rsuite_catalog_admin,
         rsuite_catalog_issuer,rsuite_catalog_grantor;
