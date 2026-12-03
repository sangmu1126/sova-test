import { useMemo, useState } from "react";
import { WorkloadMap } from "../../components/WorkloadMap";
import type { Topology } from "../../types";
import type { Candidate } from "./workspace";

const nodeKey = (id: string) => `placement:${id}`;
const linkState: Record<string, "flow" | "error" | "idle"> = {
  supported: "flow",
  unsupported: "error",
  unknown: "idle",
};
const linkLabel: Record<string, string> = {
  supported: "가정 충족",
  unsupported: "조건 위반",
  unknown: "미확인",
};

export function PlacementMap({
  candidate,
  identity,
}: {
  candidate: Candidate;
  identity: string;
}) {
  const [selected, setSelected] = useState<string | null>(null);
  const focus = candidate.resources.find((row) => nodeKey(row.id) === selected);
  const topology = useMemo<Topology>(
    () => ({
      nodes: candidate.resources.map((row) => ({
        key: nodeKey(row.id),
        label: row.id,
        subtitle: row.environment,
        detail: row.backend,
        kind: ["database", "storage"].includes(row.kind) ? "storage" : row.kind,
        health: "unknown",
      })),
      edges: candidate.dependencies.map((row) => {
        const related = focus
          ? row.from === focus.id || row.to === focus.id
          : row.cross_environment;
        return {
          id: nodeKey(row.id),
          source: nodeKey(row.from),
          target: nodeKey(row.to),
          label: related ? linkLabel[row.support] : "",
          state: linkState[row.support],
        };
      }),
    }),
    [candidate, focus],
  );
  const links = focus
    ? candidate.dependencies.filter(
        (row) => row.from === focus.id || row.to === focus.id,
      )
    : [];
  return (
    <section
      className="planning-topology"
      aria-labelledby="placement-map-title"
    >
      <div className="planning-map-heading">
        <h3 id="placement-map-title">예상 워크로드 지도</h3>
        <label>
          구성 요소
          <select
            value={selected ?? ""}
            onChange={(event) => setSelected(event.target.value || null)}
          >
            <option value="">전체 보기</option>
            {candidate.resources.map((row) => (
              <option key={row.id} value={nodeKey(row.id)}>
                {row.id} · {row.environment}
              </option>
            ))}
          </select>
        </label>
      </div>
      <WorkloadMap
        topology={topology}
        selected={selected ? [selected] : []}
        onSelect={(id) =>
          setSelected((current) => (current === id ? null : id))
        }
        identity={identity}
        connected={false}
        view="planned"
      />
      {focus && (
        <div className="planning-node-detail" aria-live="polite">
          <strong>
            {focus.id} · {focus.backend}
          </strong>
          <p>
            배치 위치 {focus.source_environment} → {focus.environment}
          </p>
          {!!links.length && (
            <ul>
              {links.map((row) => (
                <li key={row.id}>
                  {row.from} → {row.to} · {linkLabel[row.support]}
                  {row.path_binding === "stale" && " · 이전 배치에 결속된 경로"}
                  {row.path_binding === "missing" && " · 경로 입력 없음"}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  );
}
