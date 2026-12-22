-- Run as trusted database owner, not as a runtime worker.
BEGIN;
CREATE SCHEMA agentic AUTHORIZATION agentic_owner;
SET LOCAL ROLE agentic_owner;
REVOKE ALL ON SCHEMA agentic FROM PUBLIC;
CREATE TABLE agentic.grants (
    id text PRIMARY KEY CHECK (id ~ '^[0-9a-f]{64}$'),
    principal text NOT NULL CHECK (principal ~ '^[0-9a-f]{64}$'),
    proposal text NOT NULL CHECK (proposal ~ '^[0-9a-f]{64}$'),
    expires_at timestamptz NOT NULL,
    state text NOT NULL DEFAULT 'READY' CHECK (state IN ('PENDING','READY','CLAIMED','COMPLETE')),
    requires_review boolean NOT NULL DEFAULT false,
    approved_at timestamptz,
    CHECK (NOT requires_review OR state = 'PENDING' OR approved_at IS NOT NULL),
    nonce text CHECK (nonce ~ '^[0-9a-f]{64}$'),
    claimed_at timestamptz,
    completed_at timestamptz
);
REVOKE ALL ON TABLE agentic.grants FROM PUBLIC;
CREATE TABLE agentic.events (
    event_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    grant_id text NOT NULL REFERENCES agentic.grants(id),
    event_type text NOT NULL CHECK (event_type IN ('ISSUED','APPROVED','CLAIMED','COMPLETE')),
    principal text NOT NULL,
    proposal text NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    database_actor name NOT NULL DEFAULT session_user
);
REVOKE ALL ON TABLE agentic.events FROM PUBLIC;
CREATE FUNCTION agentic.record_transition() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
BEGIN
    IF TG_OP='INSERT' THEN
        INSERT INTO agentic.events(grant_id,event_type,principal,proposal)
        VALUES(NEW.id,'ISSUED',NEW.principal,NEW.proposal);
    ELSIF OLD.state IS DISTINCT FROM NEW.state THEN
        INSERT INTO agentic.events(grant_id,event_type,principal,proposal)
        VALUES(NEW.id,CASE WHEN NEW.state='READY' THEN 'APPROVED' ELSE NEW.state END,NEW.principal,NEW.proposal);
    END IF;
    RETURN NEW;
END;
$function$;
REVOKE ALL ON FUNCTION agentic.record_transition() FROM PUBLIC;
CREATE TRIGGER grant_transition AFTER INSERT OR UPDATE OF state ON agentic.grants
FOR EACH ROW EXECUTE FUNCTION agentic.record_transition();
GRANT USAGE ON SCHEMA agentic TO agentic_auditor;
GRANT SELECT ON agentic.events TO agentic_auditor;
-- Shared, durable admission state. Provision a bounded per-principal budget
-- through the trusted owner; absent policy or control row denies admission.
CREATE TABLE agentic.runtime_control (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    stopped_at timestamptz
);
INSERT INTO agentic.runtime_control(singleton) VALUES (true);
CREATE TABLE agentic.claim_limits (
    principal text PRIMARY KEY CHECK (principal ~ '^[0-9a-f]{64}$'),
    max_claims integer NOT NULL CHECK (max_claims BETWEEN 1 AND 1000),
    window_seconds integer NOT NULL CHECK (window_seconds BETWEEN 60 AND 3600),
    window_started_at timestamptz,
    used integer NOT NULL DEFAULT 0 CHECK (used >= 0 AND used <= max_claims),
    CHECK (window_started_at IS NOT NULL OR used = 0)
);
CREATE TABLE agentic.control_events (
    event_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_type text NOT NULL CHECK (event_type = 'STOPPED'),
    occurred_at timestamptz NOT NULL,
    database_actor name NOT NULL DEFAULT session_user
);
REVOKE ALL ON TABLE agentic.runtime_control,agentic.claim_limits,agentic.control_events FROM PUBLIC;
GRANT SELECT ON agentic.control_events TO agentic_auditor;

-- Deliberately new function name: a new worker cannot silently use a legacy
-- schema without the shared guard, and old workers fail on this fresh schema.
CREATE FUNCTION agentic.claim_guarded(g text,p text,a text,n text,review_required boolean) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
DECLARE
    stopped timestamptz;
    budget agentic.claim_limits%ROWTYPE;
    observed_at timestamptz;
BEGIN
    IF g IS NULL OR p IS NULL OR a IS NULL OR n IS NULL OR review_required IS NULL
       OR g !~ '^[0-9a-f]{64}$' OR p !~ '^[0-9a-f]{64}$'
       OR a !~ '^[0-9a-f]{64}$' OR n !~ '^[0-9a-f]{64}$' THEN
        RETURN false;
    END IF;
    -- Lock order is global control -> budget -> grant. STOP and approval
    -- share the global lock; no claim can pass after a committed stop.
    SELECT stopped_at INTO stopped FROM agentic.runtime_control WHERE singleton FOR UPDATE;
    IF NOT FOUND OR stopped IS NOT NULL THEN RETURN false; END IF;
    SELECT * INTO budget FROM agentic.claim_limits WHERE principal=p FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    observed_at := clock_timestamp();
    -- A backward database clock cannot silently replenish a budget.
    IF budget.window_started_at IS NOT NULL AND observed_at < budget.window_started_at THEN
        RETURN false;
    END IF;
    IF budget.window_started_at IS NULL OR
       observed_at >= budget.window_started_at + make_interval(secs => budget.window_seconds) THEN
        budget.window_started_at := observed_at;
        budget.used := 0;
    END IF;
    IF budget.used >= budget.max_claims THEN RETURN false; END IF;
    UPDATE agentic.grants SET state='CLAIMED',nonce=n,claimed_at=clock_timestamp()
    WHERE id=g AND principal=p AND proposal=a AND state='READY'
          AND expires_at>clock_timestamp() AND (NOT requires_review OR approved_at IS NOT NULL)
          AND (NOT review_required OR (requires_review AND approved_at IS NOT NULL));
    IF NOT FOUND THEN RETURN false; END IF;
    -- The grant transition, budget charge and its audit commit together.
    UPDATE agentic.claim_limits SET window_started_at=budget.window_started_at,used=budget.used+1
    WHERE principal=p;
    IF NOT FOUND THEN RAISE EXCEPTION 'Admission budget disappeared'; END IF;
    RETURN true;
END;
$function$;

-- Separate operator role, no worker/reviewer reset or direct table access.
-- An already claimed operation may finish its audit; STOP does not cancel
-- external side effects or release uncertain grants.
CREATE FUNCTION agentic.stop_runtime() RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
DECLARE stopped timestamptz;
BEGIN
    SELECT stopped_at INTO stopped FROM agentic.runtime_control WHERE singleton FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    IF stopped IS NULL THEN
        stopped := clock_timestamp();
        UPDATE agentic.runtime_control SET stopped_at=stopped WHERE singleton;
        IF NOT FOUND THEN RAISE EXCEPTION 'Admission control disappeared'; END IF;
        INSERT INTO agentic.control_events(event_type,occurred_at) VALUES ('STOPPED',stopped);
    END IF;
    RETURN true;
END;
$function$;
REVOKE ALL ON FUNCTION agentic.stop_runtime() FROM PUBLIC;
GRANT USAGE ON SCHEMA agentic TO agentic_operator;
GRANT EXECUTE ON FUNCTION agentic.stop_runtime() TO agentic_operator;

CREATE FUNCTION agentic.complete(g text,n text) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
  WITH changed AS (
    UPDATE agentic.grants SET state='COMPLETE',completed_at=clock_timestamp()
    WHERE id=g AND nonce=n AND state='CLAIMED' RETURNING 1
  ) SELECT EXISTS(SELECT 1 FROM changed);
$$;
CREATE FUNCTION agentic.approve_guarded(g text,p text,a text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
DECLARE stopped timestamptz;
BEGIN
    SELECT stopped_at INTO stopped FROM agentic.runtime_control WHERE singleton FOR UPDATE;
    IF NOT FOUND OR stopped IS NOT NULL THEN RETURN false; END IF;
    UPDATE agentic.grants SET state='READY',approved_at=clock_timestamp()
    WHERE id=g AND principal=p AND proposal=a AND state='PENDING'
          AND requires_review AND expires_at>clock_timestamp();
    RETURN FOUND;
END;
$function$;
REVOKE ALL ON FUNCTION agentic.approve_guarded(text,text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA agentic TO agentic_reviewer;
GRANT EXECUTE ON FUNCTION agentic.approve_guarded(text,text,text) TO agentic_reviewer;
REVOKE ALL ON FUNCTION agentic.claim_guarded(text,text,text,text,boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION agentic.complete(text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA agentic TO agentic_worker;
GRANT EXECUTE ON FUNCTION agentic.claim_guarded(text,text,text,text,boolean),agentic.complete(text,text) TO agentic_worker;
COMMIT;
