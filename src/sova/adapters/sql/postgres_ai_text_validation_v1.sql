CREATE TABLE sova_control.ai_text_validations (
    tenant_id text NOT NULL,
    application_id text NOT NULL,
    request_id text NOT NULL,
    validated_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, application_id, request_id),
    FOREIGN KEY (tenant_id, application_id, request_id)
        REFERENCES sova_control.ai_text_dispatches (tenant_id, application_id, request_id)
);
ALTER TABLE sova_control.ai_text_validations ENABLE ROW LEVEL SECURITY;
ALTER TABLE sova_control.ai_text_validations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON sova_control.ai_text_validations
    USING (tenant_id = current_setting('sova.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('sova.tenant_id', true));
REVOKE ALL ON sova_control.ai_text_validations FROM PUBLIC;
