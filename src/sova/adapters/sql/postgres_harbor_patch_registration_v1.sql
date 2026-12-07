ALTER TABLE sova_control.registration_heads
    DROP CONSTRAINT registration_heads_kind_check,
    ADD CONSTRAINT registration_heads_kind_check CHECK (kind IN (
        'service_contract', 'dependency_snapshot', 'environment_profile',
        'capability_manifest', 'strategy_qualification', 'harbor_patch'
    ));

-- Candidate registration is audited in the immutable receipt history. The
-- patch guard reads its current revision; it does not describe a deployed change.
DROP TRIGGER registry_change_outbox_v1 ON sova_control.registrations;
CREATE TRIGGER registry_change_outbox_v1 AFTER INSERT ON sova_control.registrations
    FOR EACH ROW WHEN (NEW.kind <> 'harbor_patch')
    EXECUTE FUNCTION sova_control.registry_change_outbox_v1();
