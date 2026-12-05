CREATE TABLE sova_control.ai_text_dispatches (
    tenant_id text NOT NULL,
    application_id text NOT NULL,
    request_id text NOT NULL CHECK (length(request_id) BETWEEN 1 AND 256),
    endpoint_id text NOT NULL CHECK (length(endpoint_id) BETWEEN 1 AND 256),
    policy_digest text NOT NULL CHECK (policy_digest ~ '^[a-f0-9]{64}$'),
    deployment_revision text NOT NULL CHECK (deployment_revision ~ '^[a-f0-9]{64}$'),
    reserved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, application_id, request_id)
);
CREATE INDEX ai_text_dispatches_usage_idx
    ON sova_control.ai_text_dispatches (tenant_id, application_id, reserved_at);
ALTER TABLE sova_control.ai_text_dispatches ENABLE ROW LEVEL SECURITY;
ALTER TABLE sova_control.ai_text_dispatches FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON sova_control.ai_text_dispatches
    USING (tenant_id = current_setting('sova.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('sova.tenant_id', true));
REVOKE ALL ON sova_control.ai_text_dispatches FROM PUBLIC;
