-- Resolve the scope once per policy expression instead of once per order.
CREATE OR REPLACE FUNCTION sova_order_intake.admitted_scope(dispatch boolean)
RETURNS TABLE (tenant_id text, run_id text) LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog AS $function$
    SELECT r.tenant_id, r.run_id FROM sova_order_intake.run_roles r
    WHERE r.role_name=session_user AND r.role_oid=to_regrole(quote_ident(session_user))::oid
      AND (NOT dispatch OR r.can_dispatch)
$function$;
REVOKE ALL ON FUNCTION sova_order_intake.admitted_scope(boolean) FROM PUBLIC;

-- Upgrade registered logins only. A replacement role with the same name is a different identity.
DO $migration$
DECLARE login_name name;
BEGIN
    FOR login_name IN
        SELECT p.rolname FROM pg_catalog.pg_roles p
        JOIN sova_order_intake.run_roles r ON p.oid=r.role_oid AND p.rolname=r.role_name
    LOOP
        EXECUTE format('GRANT EXECUTE ON FUNCTION sova_order_intake.admitted_scope(boolean) TO %I', login_name);
    END LOOP;
END
$migration$;

ALTER POLICY registered_read ON sova_order_intake.orders
    USING ((tenant_id, run_id) IN (SELECT s.tenant_id, s.run_id FROM sova_order_intake.admitted_scope(false) s));
ALTER POLICY registered_intake ON sova_order_intake.orders
    WITH CHECK ((tenant_id, run_id) IN (SELECT s.tenant_id, s.run_id FROM sova_order_intake.admitted_scope(false) s));
ALTER POLICY registered_dispatch ON sova_order_intake.orders
    USING ((tenant_id, run_id) IN (SELECT s.tenant_id, s.run_id FROM sova_order_intake.admitted_scope(true) s))
    WITH CHECK ((tenant_id, run_id) IN (SELECT s.tenant_id, s.run_id FROM sova_order_intake.admitted_scope(true) s));
