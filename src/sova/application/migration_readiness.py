"""Trusted boundary for six-area assessments, separate from execution approval."""

from sova.domain.contracts import ContractError, utc
from sova.domain.migration_program import MigrationProgram
from sova.domain.evidence import EvidenceRecord
from sova_security.contracts.authority import require_accept, require_authentication


class MigrationReadinessService:
    def __init__(
        self,
        *,
        program_provider,
        evidence_provider,
        authorize,
        authenticate_program,
        authenticate_evidence,
        clock,
    ):
        self.program_provider = program_provider
        self.evidence_provider = evidence_provider
        self.authorize = authorize
        self.authenticate_program = authenticate_program
        self.authenticate_evidence = authenticate_evidence
        self.clock = clock

    def assess(self, actor, scope, gate):
        require_accept(self.authorize, actor, scope, "migration:assess")
        program = self.program_provider(scope)
        if not isinstance(program, MigrationProgram):
            raise ContractError("Typed migration program required")
        require_authentication(self.authenticate_program, program)
        started = utc(self.clock())
        if not program.issued_at <= started < program.valid_until:
            raise ContractError("Program expired or from future")
        if scope not in (program.source_scope, program.target_scope):
            raise ContractError("Assessment scope differs from registered program")
        endpoints = (program.source_scope, program.target_scope)
        for endpoint in endpoints:
            require_accept(self.authorize, actor, endpoint, "migration:assess")
        evidence = self.evidence_provider(program)
        if (
            type(evidence) is not tuple
            or len(evidence) > 4096
            or any(not isinstance(e, EvidenceRecord) for e in evidence)
        ):
            raise ContractError("Immutable evidence snapshot required")
        for record in evidence:
            require_authentication(self.authenticate_evidence, record)
        for endpoint in endpoints:
            require_accept(self.authorize, actor, endpoint, "migration:assess")
        require_authentication(self.authenticate_program, program)
        finished = utc(self.clock())
        if finished < started:
            raise ContractError("Assessment clock moved backwards")
        current_evidence = tuple(record for record in evidence if record.observed_at >= program.issued_at)
        return program.assess(current_evidence, gate, now=finished)
