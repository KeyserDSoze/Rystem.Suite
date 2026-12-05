-- Trusted owner-only staging registry. No authentication or operational grant.
CREATE TABLE identity.platform_operators (
    id uuid PRIMARY KEY CHECK (id<>'00000000-0000-0000-0000-000000000000'::uuid),
    role text NOT NULL CHECK (role IN ('grantor','issuer')),
    generation bigint NOT NULL CHECK (generation>0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    disabled_at timestamptz
);
CREATE TABLE identity.platform_operator_credentials (
    operator_id uuid NOT NULL REFERENCES identity.platform_operators(id) ON DELETE RESTRICT,
    generation bigint NOT NULL CHECK (generation>0),
    credential_id bytea NOT NULL UNIQUE CHECK (octet_length(credential_id) BETWEEN 1 AND 1024),
    public_material bytea NOT NULL CHECK (octet_length(public_material) BETWEEN 1 AND 4096),
    registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (operator_id,generation)
);
ALTER TABLE identity.platform_operators ADD CONSTRAINT platform_operator_current_credential
    FOREIGN KEY(id,generation) REFERENCES identity.platform_operator_credentials(operator_id,generation)
    DEFERRABLE INITIALLY DEFERRED;
CREATE TABLE identity.platform_operator_enrollment_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    operator_id uuid NOT NULL,
    generation bigint NOT NULL,
    event text NOT NULL CHECK (event IN ('registered','rotated','disabled')),
    operator_role text NOT NULL DEFAULT session_user,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY(operator_id,generation)
        REFERENCES identity.platform_operator_credentials(operator_id,generation)
);
REVOKE ALL ON identity.platform_operators,identity.platform_operator_credentials,
    identity.platform_operator_enrollment_events
    FROM PUBLIC,rsuite_catalog_runtime,rsuite_catalog_worker,rsuite_catalog_admin,
         rsuite_catalog_issuer,rsuite_catalog_grantor;

-- Invoker rights, owner only. Verified enrollment must be supplied by a future
-- trusted verifier; material is opaque and must never contain a private key.
CREATE FUNCTION identity.register_platform_operator(
    p_operator uuid,p_role text,p_credential bytea,p_material bytea
) RETURNS void LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    INSERT INTO identity.platform_operators(id,role,generation)
        VALUES(p_operator,p_role,1);
    INSERT INTO identity.platform_operator_credentials(operator_id,generation,credential_id,public_material)
        VALUES(p_operator,1,p_credential,p_material);
    INSERT INTO identity.platform_operator_enrollment_events(operator_id,generation,event)
        VALUES(p_operator,1,'registered');
END;
$$;
CREATE FUNCTION identity.rotate_platform_operator(
    p_operator uuid,p_expected bigint,p_credential bytea,p_material bytea
) RETURNS bigint LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE
    v_generation bigint;
    v_disabled timestamptz;
BEGIN
    SELECT generation,disabled_at INTO v_generation,v_disabled
      FROM identity.platform_operators WHERE id=p_operator FOR UPDATE;
    IF NOT FOUND OR p_expected IS DISTINCT FROM v_generation OR v_disabled IS NOT NULL THEN
        RETURN NULL;
    END IF;
    v_generation := v_generation+1;
    INSERT INTO identity.platform_operator_credentials(operator_id,generation,credential_id,public_material)
        VALUES(p_operator,v_generation,p_credential,p_material);
    UPDATE identity.platform_operators SET generation=v_generation WHERE id=p_operator;
    INSERT INTO identity.platform_operator_enrollment_events(operator_id,generation,event)
        VALUES(p_operator,v_generation,'rotated');
    RETURN v_generation;
END;
$$;
CREATE FUNCTION identity.disable_platform_operator(p_operator uuid,p_expected bigint)
RETURNS boolean LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE
    v_generation bigint;
    v_disabled timestamptz;
BEGIN
    SELECT generation,disabled_at INTO v_generation,v_disabled
      FROM identity.platform_operators WHERE id=p_operator FOR UPDATE;
    IF NOT FOUND OR p_expected IS DISTINCT FROM v_generation THEN RETURN NULL; END IF;
    IF v_disabled IS NOT NULL THEN RETURN false; END IF;
    UPDATE identity.platform_operators SET disabled_at=clock_timestamp() WHERE id=p_operator;
    INSERT INTO identity.platform_operator_enrollment_events(operator_id,generation,event)
        VALUES(p_operator,v_generation,'disabled');
    RETURN true;
END;
$$;
REVOKE ALL ON FUNCTION identity.register_platform_operator(uuid,text,bytea,bytea),
    identity.rotate_platform_operator(uuid,bigint,bytea,bytea),
    identity.disable_platform_operator(uuid,bigint)
    FROM PUBLIC,rsuite_catalog_runtime,rsuite_catalog_worker,rsuite_catalog_admin,
         rsuite_catalog_issuer,rsuite_catalog_grantor;
