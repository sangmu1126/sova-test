-- Generated columns make the bounded lookup usable under forced RLS without
-- evaluating JSON expressions on unauthorized source rows. These hashes only
-- select candidates. The reader also compares all identifiers and signatures.
ALTER TABLE sova_control.signed_security_evidence
    ADD COLUMN program_channel_key text COLLATE "C" GENERATED ALWAYS AS (
        md5(tenant_id) || md5(application_id) || md5(issuer_id)
        || md5(document #>> '{evidence,scope,environment_id}')
        || md5(document #>> '{evidence,scope,resource_id}')
        || md5(document #>> '{evidence,obligation_id}')
    ) STORED,
    ADD COLUMN program_observed_key text COLLATE "C" GENERATED ALWAYS AS (
        left(document #>> '{evidence,observed_at}', 32)
    ) STORED;

CREATE INDEX program_evidence_channel_observed
    ON sova_control.signed_security_evidence (program_channel_key, program_observed_key DESC);
