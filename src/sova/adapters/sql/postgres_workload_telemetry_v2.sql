-- A connection's tenant context is necessary but cannot create an entitlement.
CREATE TABLE sova_observability.tenant_roles (
    role_name name NOT NULL,
    tenant_id text NOT NULL CHECK (length(tenant_id) BETWEEN 1 AND 256),
    may_ingest boolean NOT NULL,
    may_expire boolean NOT NULL,
    CHECK (NOT (may_ingest AND may_expire)),
    PRIMARY KEY (role_name, tenant_id)
);
REVOKE ALL ON sova_observability.tenant_roles FROM PUBLIC;

CREATE FUNCTION sova_observability.tenant_allowed(evaluated_tenant text, permission text)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path TO pg_catalog
AS $function$
    SELECT EXISTS (
        SELECT 1 FROM sova_observability.tenant_roles AS binding
        WHERE binding.role_name = session_user AND binding.tenant_id = evaluated_tenant
          AND CASE permission WHEN 'read' THEN true WHEN 'ingest' THEN binding.may_ingest
                              WHEN 'expire' THEN binding.may_expire ELSE false END
    )
$function$;
REVOKE ALL ON FUNCTION sova_observability.tenant_allowed(text, text) FROM PUBLIC;

DROP POLICY workload_sample_tenant ON sova_observability.workload_samples;
CREATE POLICY workload_sample_reader ON sova_observability.workload_samples FOR SELECT
    USING (tenant_id = current_setting('sova.tenant_id', true)
       AND sova_observability.tenant_allowed(tenant_id, 'read'));
CREATE POLICY workload_sample_ingestor ON sova_observability.workload_samples FOR INSERT
    WITH CHECK (tenant_id = current_setting('sova.tenant_id', true)
        AND sova_observability.tenant_allowed(tenant_id, 'ingest'));
CREATE POLICY workload_sample_retention ON sova_observability.workload_samples FOR DELETE
    USING (tenant_id = current_setting('sova.tenant_id', true)
       AND sova_observability.tenant_allowed(tenant_id, 'expire')
       AND timestamp_ns < floor(extract(epoch FROM statement_timestamp() - interval '24 hours') * 1000000000));
