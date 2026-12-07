ALTER TABLE sova_control.ai_text_dispatches
    ADD COLUMN reserved_output_tokens integer
        CHECK (reserved_output_tokens BETWEEN 1 AND 512);
