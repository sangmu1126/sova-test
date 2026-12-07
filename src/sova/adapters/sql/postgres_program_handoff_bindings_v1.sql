CREATE TABLE sova_control.program_handoff_bindings (
    tenant_id text NOT NULL,
    application_id text NOT NULL,
    program_digest text NOT NULL,
    plan_id text NOT NULL,
    plan_digest text NOT NULL,
    compiled_digest text NOT NULL CHECK (compiled_digest ~ '^[a-f0-9]{64}$'),
    PRIMARY KEY (tenant_id, application_id, program_digest),
    UNIQUE (tenant_id, application_id, plan_id),
    FOREIGN KEY (tenant_id, application_id, program_digest)
        REFERENCES sova_control.migration_programs(tenant_id, application_id, program_digest),
    FOREIGN KEY (tenant_id, application_id, plan_id, plan_digest)
        REFERENCES sova_control.plans(tenant_id, application_id, plan_id, digest),
    FOREIGN KEY (tenant_id, compiled_digest)
        REFERENCES sova_control.compiled_plans(tenant_id, compiled_digest)
);
ALTER TABLE sova_control.program_handoff_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE sova_control.program_handoff_bindings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON sova_control.program_handoff_bindings
    USING (tenant_id = current_setting('sova.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('sova.tenant_id', true));
REVOKE ALL ON sova_control.program_handoff_bindings FROM PUBLIC;
