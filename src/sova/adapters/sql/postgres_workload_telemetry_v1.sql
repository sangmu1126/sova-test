-- Operational samples are isolated from lifecycle, evidence, and audit tables.
CREATE SCHEMA IF NOT EXISTS sova_observability;
REVOKE ALL ON SCHEMA sova_observability FROM PUBLIC;

CREATE TABLE sova_observability.workload_samples (
    tenant_id text NOT NULL,
    application_id text NOT NULL,
    environment_id text NOT NULL,
    resource_id text NOT NULL,
    deployment_digest text NOT NULL CHECK (deployment_digest ~ '^[0-9a-f]{64}$'),
    trace_id text NOT NULL CHECK (trace_id ~ '^[0-9a-f]{32}$' AND trace_id <> repeat('0', 32)),
    span_id text NOT NULL CHECK (span_id ~ '^[0-9a-f]{16}$' AND span_id <> repeat('0', 16)),
    signal text NOT NULL CHECK (signal IN ('span', 'health')),
    timestamp_ns bigint NOT NULL CHECK (timestamp_ns > 0),
    end_ns bigint,
    event_code text,
    status_code smallint,
    route_template text,
    PRIMARY KEY (tenant_id, application_id, environment_id, resource_id, deployment_digest, trace_id, span_id, signal),
    CHECK (
        (signal = 'span' AND status_code IS NOT NULL AND status_code BETWEEN 100 AND 599
          AND end_ns IS NOT NULL AND end_ns >= timestamp_ns AND end_ns - timestamp_ns <= 3600000000000
          AND event_code IS NULL AND route_template IS NOT NULL AND length(route_template) BETWEEN 1 AND 128)
        OR (signal = 'health' AND status_code IS NULL AND end_ns IS NULL AND route_template IS NULL
          AND event_code IS NOT NULL AND event_code IN ('sova.workload.ready', 'sova.workload.degraded', 'sova.workload.recovered'))
    )
);
CREATE INDEX workload_health_window ON sova_observability.workload_samples
    (tenant_id, application_id, environment_id, resource_id, deployment_digest, timestamp_ns DESC)
    WHERE signal = 'health';
CREATE INDEX workload_sample_retention ON sova_observability.workload_samples (tenant_id, timestamp_ns);

ALTER TABLE sova_observability.workload_samples ENABLE ROW LEVEL SECURITY;
ALTER TABLE sova_observability.workload_samples FORCE ROW LEVEL SECURITY;
CREATE POLICY workload_sample_tenant ON sova_observability.workload_samples
    USING (tenant_id = current_setting('sova.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('sova.tenant_id', true));
REVOKE ALL ON sova_observability.workload_samples FROM PUBLIC;
