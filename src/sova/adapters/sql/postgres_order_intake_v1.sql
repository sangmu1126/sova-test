-- Install as the owner of the independent order intake database.
CREATE SCHEMA IF NOT EXISTS sova_order_intake;
REVOKE ALL ON SCHEMA sova_order_intake FROM PUBLIC;

CREATE TABLE IF NOT EXISTS sova_order_intake.run_roles (
    role_name name PRIMARY KEY,
    role_oid oid UNIQUE NOT NULL,
    tenant_id text NOT NULL,
    run_id text NOT NULL,
    can_dispatch boolean NOT NULL
);
REVOKE ALL ON sova_order_intake.run_roles FROM PUBLIC;

CREATE OR REPLACE FUNCTION sova_order_intake.run_allowed(tenant text, run text, dispatch boolean)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog AS $function$
    SELECT EXISTS (SELECT 1 FROM sova_order_intake.run_roles r
                   WHERE r.role_name=session_user AND r.role_oid=to_regrole(quote_ident(session_user))::oid
                     AND r.tenant_id=tenant AND r.run_id=run
                     AND (NOT dispatch OR r.can_dispatch))
$function$;
REVOKE ALL ON FUNCTION sova_order_intake.run_allowed(text, text, boolean) FROM PUBLIC;

CREATE TABLE IF NOT EXISTS sova_order_intake.orders (
    tenant_id text NOT NULL,
    run_id text NOT NULL,
    customer text NOT NULL CHECK (customer ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$'),
    idempotency_key text NOT NULL CHECK (idempotency_key ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$'),
    amount numeric(14,2) NOT NULL CHECK (amount > 0),
    acceptance_id uuid NOT NULL DEFAULT gen_random_uuid(),
    accepted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL CHECK (expires_at > accepted_at AND expires_at <= accepted_at + interval '1 hour'),
    ready_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','leased','confirmed','review')),
    attempts smallint NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 64),
    lease_token uuid,
    lease_until timestamptz,
    receipt jsonb,
    served_by text CHECK (served_by IN ('source','target')),
    PRIMARY KEY (tenant_id, run_id, customer, idempotency_key),
    UNIQUE (tenant_id, run_id, acceptance_id),
    CHECK ((state='leased' AND lease_token IS NOT NULL AND lease_until IS NOT NULL)
           OR (state<>'leased' AND lease_token IS NULL AND lease_until IS NULL)),
    CHECK ((state='confirmed' AND receipt IS NOT NULL AND served_by IS NOT NULL)
           OR (state<>'confirmed' AND receipt IS NULL AND served_by IS NULL))
);
CREATE INDEX IF NOT EXISTS order_intake_pending ON sova_order_intake.orders
    (tenant_id, run_id, ready_at, accepted_at) WHERE state IN ('pending','leased');

CREATE OR REPLACE FUNCTION sova_order_intake.enforce_storage_bound()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $function$
BEGIN
    IF current_setting('fsync') <> 'on' OR current_setting('synchronous_commit') = 'off' THEN
        RAISE EXCEPTION 'Unsafe PostgreSQL durability configuration' USING ERRCODE='55000';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext(NEW.tenant_id),hashtext(NEW.run_id));
    IF (SELECT count(*) FROM sova_order_intake.orders
         WHERE tenant_id=NEW.tenant_id AND run_id=NEW.run_id) >= 4096 THEN
        RAISE EXCEPTION 'Order intake storage limit reached' USING ERRCODE='54000';
    END IF;
    RETURN NEW;
END
$function$;
REVOKE ALL ON FUNCTION sova_order_intake.enforce_storage_bound() FROM PUBLIC;

ALTER TABLE sova_order_intake.orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE sova_order_intake.orders FORCE ROW LEVEL SECURITY;
REVOKE ALL ON sova_order_intake.orders FROM PUBLIC;

DO $migration$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='sova_order_intake' AND tablename='orders'
                   AND policyname='registered_read') THEN
        CREATE POLICY registered_read ON sova_order_intake.orders FOR SELECT
            USING (sova_order_intake.run_allowed(tenant_id, run_id, false));
        CREATE POLICY registered_intake ON sova_order_intake.orders FOR INSERT
            WITH CHECK (sova_order_intake.run_allowed(tenant_id, run_id, false));
        CREATE POLICY registered_dispatch ON sova_order_intake.orders FOR UPDATE
            USING (sova_order_intake.run_allowed(tenant_id, run_id, true))
            WITH CHECK (sova_order_intake.run_allowed(tenant_id, run_id, true));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid='sova_order_intake.orders'::regclass
                   AND tgname='order_intake_storage_bound') THEN
        CREATE TRIGGER order_intake_storage_bound BEFORE INSERT ON sova_order_intake.orders
            FOR EACH ROW EXECUTE FUNCTION sova_order_intake.enforce_storage_bound();
    END IF;
END
$migration$;
