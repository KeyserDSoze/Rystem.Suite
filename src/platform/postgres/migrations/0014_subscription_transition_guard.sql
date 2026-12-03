-- Restrict transition values, not just columns: runtime administration and
-- worker reconciliation both update state but must not impersonate each other.
-- Invoker rights; no elevated callable procedure. Owner maintenance is trusted.
CREATE FUNCTION subscriptions.guard_subscription_transition()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog
AS $function$
BEGIN
    IF current_user = 'rsuite_catalog_owner' THEN
        RETURN NEW;
    END IF;
    IF current_user = 'rsuite_catalog_runtime' THEN
        IF TG_OP = 'INSERT' THEN
            IF NEW.state = 'pending' AND NEW.last_result = 'requested'
               AND NEW.attempts = 0 AND NEW.next_attempt_at IS NOT NULL THEN
                RETURN NEW;
            END IF;
        ELSIF TG_OP = 'UPDATE' THEN
            -- License seat-limit changes and timestamp-only writes must not
            -- change reconciliation state, result, attempt count or schedule.
            IF NEW.state = OLD.state AND NEW.last_result = OLD.last_result
               AND NEW.attempts = OLD.attempts
               AND NEW.next_attempt_at IS NOT DISTINCT FROM OLD.next_attempt_at THEN
                RETURN NEW;
            END IF;
            IF OLD.state <> 'disabled' AND NEW.state = 'disabled'
               AND NEW.last_result = 'disabled' AND NEW.next_attempt_at IS NULL
               AND NEW.attempts = OLD.attempts
               AND NEW.seat_limit IS NOT DISTINCT FROM OLD.seat_limit THEN
                RETURN NEW;
            END IF;
            IF OLD.state = 'disabled' AND NEW.state = 'pending'
               AND NEW.last_result = 'requested' AND NEW.attempts = 0
               AND NEW.next_attempt_at IS NOT NULL
               AND NEW.seat_limit IS NOT DISTINCT FROM OLD.seat_limit THEN
                RETURN NEW;
            END IF;
        END IF;
    ELSIF current_user = 'rsuite_catalog_worker' AND TG_OP = 'UPDATE' THEN
        -- Mirror saturating_add in the Rust reconciler.
        IF OLD.state = 'pending'
           AND NEW.attempts = LEAST(OLD.attempts::bigint + 1, 2147483647)
           AND NEW.seat_limit IS NOT DISTINCT FROM OLD.seat_limit
           AND ((NEW.state = 'active' AND NEW.last_result = 'ready'
                 AND NEW.next_attempt_at IS NULL)
                OR (NEW.state = 'pending'
                    AND NEW.last_result IN ('secret_unavailable','enrollment_failed')
                    AND NEW.next_attempt_at IS NOT NULL)) THEN
            RETURN NEW;
        END IF;
    END IF;
    RAISE EXCEPTION 'subscription transition denied' USING ERRCODE = '42501';
END;
$function$;
REVOKE ALL ON FUNCTION subscriptions.guard_subscription_transition() FROM PUBLIC;
CREATE TRIGGER subscription_transition_guard
BEFORE INSERT OR UPDATE ON subscriptions.organization_subscriptions
FOR EACH ROW EXECUTE FUNCTION subscriptions.guard_subscription_transition();

CREATE FUNCTION subscriptions.guard_activation_event()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog
AS $function$
BEGIN
    IF current_user = 'rsuite_catalog_owner' THEN
        RETURN NEW;
    END IF;
    IF current_user = 'rsuite_catalog_worker' AND NEW.source = 'worker'
       AND NEW.actor_id IS NULL AND NEW.event IN ('activated','retry') THEN
        RETURN NEW;
    END IF;
    IF current_user = 'rsuite_catalog_runtime' AND NEW.actor_id IS NOT NULL
       AND ((NEW.event = 'requested' AND NEW.source IN ('platform_admin','organization_admin'))
            OR (NEW.event IN ('reactivated','disabled') AND NEW.source = 'platform_admin')) THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'subscription audit source denied' USING ERRCODE = '42501';
END;
$function$;
REVOKE ALL ON FUNCTION subscriptions.guard_activation_event() FROM PUBLIC;
CREATE TRIGGER activation_event_guard
BEFORE INSERT ON subscriptions.activation_events
FOR EACH ROW EXECUTE FUNCTION subscriptions.guard_activation_event();

-- Avoid runtime-supplied initial timestamps or other unrelated columns.
REVOKE INSERT ON subscriptions.organization_subscriptions FROM rsuite_catalog_runtime;
GRANT INSERT (organization_id,product,plan_key,plan_version,price_minor,currency,
              billing_status,state,last_result,next_attempt_at,seat_limit)
    ON subscriptions.organization_subscriptions TO rsuite_catalog_runtime;
