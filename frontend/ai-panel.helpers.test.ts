import { describe, expect, it, vi } from "vitest";

describe("AI Playwright fixture helpers", () => {
  it("refuses every pre-existing fixture-user credential instead of adopting or deleting it", async () => {
    const { requireCleanFixtureCredential } = await import("./tests/ai-panel.helpers");

    expect(() => requireCleanFixtureCredential(null)).not.toThrow();
    expect(() => requireCleanFixtureCredential({ provider: "openai", model: "operator-owned" }))
      .toThrow(/clean seeded database/i);
  });

  it("attempts every cleanup operation after failures and reports all failures", async () => {
    const { runCleanup } = await import("./tests/ai-panel.helpers");
    const attempted: string[] = [];

    const failures = await runCleanup([
      {
        name: "credential",
        run: async () => { attempted.push("credential"); throw new Error("credential delete failed"); },
      },
      {
        name: "settings",
        run: async () => { attempted.push("settings"); },
      },
      {
        name: "tasks",
        run: async () => { attempted.push("tasks"); throw new Error("task delete failed"); },
      },
      {
        name: "device",
        run: async () => { attempted.push("device"); },
      },
      {
        name: "finding",
        run: async () => { attempted.push("finding"); },
      },
    ]);

    expect(attempted).toEqual(["credential", "settings", "tasks", "device", "finding"]);
    expect(failures.map((failure) => failure.name)).toEqual(["credential", "tasks"]);
    expect(failures[0]?.message).toContain("credential delete failed");
    expect(failures[1]?.message).toContain("task delete failed");
  });

  it("returns no failures when every cleanup operation succeeds", async () => {
    const { runCleanup } = await import("./tests/ai-panel.helpers");
    await expect(runCleanup([{ name: "credential", run: async () => undefined }])).resolves.toEqual([]);
  });

  it("claims credential ownership before an ambiguous save so finally cleanup still deletes it", async () => {
    const { runCleanup, saveFixtureCredential } = await import("./tests/ai-panel.helpers");
    let owned = false;
    let deleted = false;
    const save = vi.fn(async () => {
      expect(owned, "ownership must be claimed before the PUT is issued").toBe(true);
      throw new Error("response lost after commit");
    });

    await expect(saveFixtureCredential(null, () => { owned = true; }, save))
      .rejects.toThrow(/response lost/);
    expect(save).toHaveBeenCalledTimes(1);
    expect(owned).toBe(true);

    // The spec's existing finally path runs every owned cleanup even though no
    // OK response was ever observed.
    await expect(runCleanup(owned ? [{
      name: "credential" as const,
      run: async () => { deleted = true; },
    }] : [])).resolves.toEqual([]);
    expect(deleted).toBe(true);
  });
});
