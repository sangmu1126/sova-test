import { describe, expect, it } from "vitest";
import { programReference } from "./programReference";

const valid = {
  program_sha256: "a".repeat(64),
  run: {
    run_id: "run-verification",
    cutover_operation_id: "cutover-operation",
    postcheck_operation_id: "postcheck-operation",
  },
};

describe("migration program references", () => {
  it("preserves identifiers byte for byte and omits blank references", () => {
    expect(programReference(JSON.stringify(valid))).toEqual(valid);
    expect(programReference("  \n")).toBeUndefined();
  });

  it.each([
    null,
    { ...valid, action: "approve" },
    { ...valid, program_sha256: "A".repeat(64) },
    { ...valid, run: { ...valid.run, run_id: " run " } },
    { ...valid, run: { ...valid.run, run_id: "b".repeat(129) } },
    { ...valid, run: { ...valid.run, run_id: "run\u0000" } },
    {
      ...valid,
      run: {
        ...valid.run,
        postcheck_operation_id: valid.run.cutover_operation_id,
      },
    },
  ])("rejects malformed or unrelated reference fields", (input) => {
    expect(() => programReference(JSON.stringify(input))).toThrow("참조 JSON");
  });

  it("rejects oversized pasted input and invalid JSON", () => {
    expect(() => programReference(" ".repeat(8193))).toThrow("참조 JSON");
    expect(() => programReference("{")).toThrow("참조 JSON");
  });
});
