import type { Candidate } from "./workspace";

export type Intake = {
  candidate_id: string;
  status: "NEEDS_EVIDENCE";
  units: {
    id: string;
    members: string[];
    source_scope: { environment_id: string; resource_id: string };
    target_scope: { environment_id: string; resource_id: string };
    program_digest: string;
    requirements: {
      id: string;
      title: string;
      requirements: {
        id: string;
        objective: string;
        verifier: string;
        due_gate: number;
      }[];
    }[];
  }[];
  unsettled_write_boundaries: {
    dependency: string;
    writer_unit: string | null;
    storage_unit: string | null;
  }[];
};

type Row = Record<string, unknown>;
const object = (value: unknown): value is Row =>
  typeof value === "object" && value !== null && !Array.isArray(value);
const string = (value: unknown): value is string =>
  typeof value === "string" && value.length > 0 && value.length <= 2048;
const digest = (value: unknown) =>
  typeof value === "string" && /^[a-f0-9]{64}$/.test(value);

function checksMatch(area: Row, definition: Row) {
  if (
    area.title !== definition.title ||
    area.fully_verified !== false ||
    !Array.isArray(area.requirements) ||
    !Array.isArray(definition.requirements) ||
    !definition.requirements.every(object) ||
    area.requirements.length !== definition.requirements.length
  )
    return false;
  const checks = new Map(
    definition.requirements.map((row: Row) => [row.id, row]),
  );
  return area.requirements.every((row: unknown) => {
    if (!object(row) || row.result !== "unknown" || row.evidence_id !== null)
      return false;
    const check = checks.get(row.id);
    return (
      check &&
      string(row.verifier) &&
      string(row.objective) &&
      row.verifier === check.verifier &&
      row.objective === check.objective &&
      row.due_gate === check.due_gate &&
      Number.isInteger(row.due_gate) &&
      Number(row.due_gate) >= 0 &&
      Number(row.due_gate) <= 8 &&
      checks.delete(row.id)
    );
  });
}

export function validIntake(
  value: unknown,
  forecast: Row,
  candidates: Candidate[],
) {
  if (value === undefined || value === null) return true;
  if (
    !object(value) ||
    !string(value.candidate_id) ||
    value.live_verified !== false ||
    value.authorizes_execution !== false ||
    value.status !== "NEEDS_EVIDENCE" ||
    value.gate_accepted !== false ||
    value.scenario_digest !== forecast.scenario_digest ||
    !digest(value.binding_digest) ||
    !Array.isArray(value.units) ||
    value.units.length < 1 ||
    value.units.length > 32 ||
    !Array.isArray(value.unsettled_write_boundaries) ||
    !Array.isArray(forecast.verification_requirements)
  )
    return false;
  const candidate = candidates.find((row) => row.id === value.candidate_id);
  if (!candidate) return false;
  const moving = new Map(
    candidate.resources
      .filter((row) => row.offer_id !== row.source_offer_id)
      .map((row) => [row.id, row]),
  );
  const owners = new Map<string, string>();
  const unitIds = new Set<string>();
  for (const unit of value.units) {
    if (
      !object(unit) ||
      !string(unit.id) ||
      unitIds.has(unit.id) ||
      !digest(unit.program_digest) ||
      !Array.isArray(unit.members) ||
      !unit.members.length ||
      !unit.members.every(string) ||
      !object(unit.source_scope) ||
      !string(unit.source_scope.resource_id) ||
      !object(unit.target_scope) ||
      !string(unit.target_scope.resource_id) ||
      !Array.isArray(unit.requirements) ||
      unit.requirements.length !== forecast.verification_requirements.length
    )
      return false;
    unitIds.add(unit.id);
    for (const member of unit.members) {
      const assigned = moving.get(member);
      if (
        !assigned ||
        assigned.source_environment !== unit.source_scope.environment_id ||
        assigned.environment !== unit.target_scope.environment_id
      )
        return false;
      moving.delete(member);
      owners.set(member, unit.id);
    }
    const expected = new Map(
      forecast.verification_requirements.map((area: Row) => [area.id, area]),
    );
    for (const area of unit.requirements) {
      if (!object(area)) return false;
      const definition = expected.get(area.id);
      if (!definition || !checksMatch(area, definition)) return false;
      expected.delete(area.id);
    }
  }
  const crossing = new Map(
    candidate.dependencies
      .filter(
        (link) =>
          link.required &&
          link.kind === "writes" &&
          owners.get(link.from) !== owners.get(link.to),
      )
      .map((link) => [link.id, link]),
  );
  return (
    moving.size === 0 &&
    crossing.size === value.unsettled_write_boundaries.length &&
    value.unsettled_write_boundaries.every((boundary: unknown) => {
      if (!object(boundary) || !string(boundary.dependency)) return false;
      const link = crossing.get(boundary.dependency);
      return (
        !!link &&
        boundary.writer_unit === (owners.get(link.from) ?? null) &&
        boundary.storage_unit === (owners.get(link.to) ?? null) &&
        crossing.delete(boundary.dependency)
      );
    })
  );
}
