import type { Candidate } from "./workspace";

type Seed = { type: "environment" | "resource"; id: string };
export type Impact =
  | "DIRECT"
  | "REQUIRED_DEPENDENCY"
  | "OPTIONAL_DEPENDENCY"
  | "NO_DECLARED_IMPACT";

export function placementImpact(candidate: Candidate, failure: Seed) {
  if (candidate.dependencies.some((edge) => edge.required === undefined))
    return null;
  const direct = new Set(
    candidate.resources
      .filter(
        (node) =>
          node[failure.type === "environment" ? "environment" : "id"] ===
          failure.id,
      )
      .map((node) => node.id),
  );
  if (!direct.size) return null;

  const inbound = new Map<string, string[]>();
  for (const edge of candidate.dependencies) {
    if (!edge.required) continue;
    const callers = inbound.get(edge.to) ?? [];
    callers.push(edge.from);
    inbound.set(edge.to, callers);
  }
  const unavailable = new Set(direct);
  const queue = [...direct];
  for (let index = 0; index < queue.length; index++) {
    for (const caller of inbound.get(queue[index]) ?? []) {
      if (unavailable.has(caller)) continue;
      unavailable.add(caller);
      queue.push(caller);
    }
  }
  const degraded = new Set(
    candidate.dependencies
      .filter(
        (edge) =>
          !edge.required &&
          unavailable.has(edge.to) &&
          !unavailable.has(edge.from),
      )
      .map((edge) => edge.from),
  );
  return new Map(
    candidate.resources.map(({ id }): [string, Impact] => [
      id,
      direct.has(id)
        ? "DIRECT"
        : unavailable.has(id)
          ? "REQUIRED_DEPENDENCY"
          : degraded.has(id)
            ? "OPTIONAL_DEPENDENCY"
            : "NO_DECLARED_IMPACT",
    ]),
  );
}
