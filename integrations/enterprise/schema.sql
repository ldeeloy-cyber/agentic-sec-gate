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
CREATE FUNCTION agentic.claim(g text,p text,a text,n text) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
  WITH changed AS (
    UPDATE agentic.grants SET state='CLAIMED',nonce=n,claimed_at=clock_timestamp()
    WHERE id=g AND principal=p AND proposal=a AND state='READY'
          AND expires_at>clock_timestamp() AND (NOT requires_review OR approved_at IS NOT NULL) AND n ~ '^[0-9a-f]{64}$'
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
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $
  WITH changed AS (
    UPDATE agentic.grants SET state='READY',approved_at=clock_timestamp()
    WHERE id=g AND principal=p AND proposal=a AND state='PENDING'
          AND requires_review AND expires_at>clock_timestamp()
    RETURNING 1
  ) SELECT EXISTS(SELECT 1 FROM changed);
$;
REVOKE ALL ON FUNCTION agentic.approve(text,text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA agentic TO agentic_reviewer;
GRANT EXECUTE ON FUNCTION agentic.approve(text,text,text) TO agentic_reviewer;
REVOKE ALL ON FUNCTION agentic.claim(text,text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION agentic.complete(text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA agentic TO agentic_worker;
GRANT EXECUTE ON FUNCTION agentic.claim(text,text,text,text),agentic.complete(text,text) TO agentic_worker;
COMMIT;
