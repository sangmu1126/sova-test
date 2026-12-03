-- Immutable registration of a placement review against an existing phase plan.
CREATE TABLE sova_control.placement_intake_bindings (
 tenant_id text NOT NULL, application_id text NOT NULL, plan_id text NOT NULL,
 plan_digest text NOT NULL CHECK(plan_digest ~ '^[0-9a-f]{64}$'),
 program_digest text NOT NULL CHECK(program_digest ~ '^[0-9a-f]{64}$'),
 scenario_digest text NOT NULL CHECK(scenario_digest ~ '^[0-9a-f]{64}$'),
 intake_digest text NOT NULL CHECK(intake_digest ~ '^[0-9a-f]{64}$'),
 unit_id text NOT NULL,
 registered_by text NOT NULL, registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,application_id,plan_id),
 FOREIGN KEY(tenant_id,application_id,plan_id)
   REFERENCES sova_control.migration_phase_bindings(tenant_id,application_id,plan_id),
 FOREIGN KEY(tenant_id,application_id,plan_id,plan_digest)
   REFERENCES sova_control.plans(tenant_id,application_id,plan_id,digest),
 FOREIGN KEY(tenant_id,application_id,program_digest)
   REFERENCES sova_control.migration_programs(tenant_id,application_id,program_digest)
);
ALTER TABLE sova_control.placement_intake_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE sova_control.placement_intake_bindings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON sova_control.placement_intake_bindings
 USING (tenant_id=current_setting('sova.tenant_id',true))
 WITH CHECK (tenant_id=current_setting('sova.tenant_id',true));
REVOKE ALL ON sova_control.placement_intake_bindings FROM PUBLIC;
