-- Preserve old reservations and their replay/budget protection. Historical
-- reservations with unknown environment cannot be attributed to an audit route.
ALTER TABLE sova_control.ai_text_dispatches ADD COLUMN environment_id text
    CHECK (environment_id IS NULL OR length(environment_id) BETWEEN 1 AND 256);
