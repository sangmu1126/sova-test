-- A signed observation that would displace a worker's current result cannot
-- enter the signed evidence stream during a phase completion transaction.
CREATE FUNCTION sova_control.program_evidence_publication_barrier_v1()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog AS $function$
BEGIN
    IF current_setting('sova.tenant_id', true) IS DISTINCT FROM NEW.tenant_id THEN
        RAISE EXCEPTION 'Signed evidence tenant mismatch' USING ERRCODE='42501';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('sova.program.evidence/v1/' ||
        jsonb_build_array(NEW.tenant_id,NEW.application_id)::text,0));
    RETURN NEW;
END
$function$;
REVOKE ALL ON FUNCTION sova_control.program_evidence_publication_barrier_v1() FROM PUBLIC;
CREATE TRIGGER program_evidence_publication_barrier_v1 BEFORE INSERT ON sova_control.signed_security_evidence
    FOR EACH ROW EXECUTE FUNCTION sova_control.program_evidence_publication_barrier_v1();
