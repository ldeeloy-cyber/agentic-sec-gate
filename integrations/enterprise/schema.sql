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
CREATE FUNCTION agentic.claim(g text,p text,a text,n text,review_required boolean) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
  WITH changed AS (
    UPDATE agentic.grants SET state='CLAIMED',nonce=n,claimed_at=clock_timestamp()
    WHERE id=g AND principal=p AND proposal=a AND state='READY'
          AND expires_at>clock_timestamp() AND (NOT requires_review OR approved_at IS NOT NULL)
          AND (NOT review_required OR (requires_review AND approved_at IS NOT NULL)) AND n ~ '^[0-9a-f]{64}$'
    RETURNING 1
  ) SELECT EXISTS(SELECT 1 FROM changed);
$$;
CREATE FUNCTION agentic.complete(g text,n text) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
  WITH changed AS (
    UPDATE agentic.grants SET state='COMPLETE',completed_at=clock_timestamp()
    WHERE id=g AND nonce=n AND state='CLAIMED' RETURNING 1
  ) SELECT EXISTS(SELECT 1 FROM changed);
$$;
CREATE FUNCTION agentic.approve(g text,p text,a text) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $function$
  WITH changed AS (
    UPDATE agentic.grants SET state='READY',approved_at=clock_timestamp()
    WHERE id=g AND principal=p AND proposal=a AND state='PENDING'
          AND requires_review AND expires_at>clock_timestamp()
    RETURNING 1
  ) SELECT EXISTS(SELECT 1 FROM changed);
$function$;
REVOKE ALL ON FUNCTION agentic.approve(text,text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA agentic TO agentic_reviewer;
GRANT EXECUTE ON FUNCTION agentic.approve(text,text,text) TO agentic_reviewer;
REVOKE ALL ON FUNCTION agentic.claim(text,text,text,text,boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION agentic.complete(text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA agentic TO agentic_worker;
GRANT EXECUTE ON FUNCTION agentic.claim(text,text,text,text,boolean),agentic.complete(text,text) TO agentic_worker;
COMMIT;
