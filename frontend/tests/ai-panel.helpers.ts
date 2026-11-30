export interface CleanupOperation {
  name: "credential" | "threads" | "settings" | "tasks" | "device" | "finding" | "pricing";
  run: () => Promise<void>;
}

export interface CleanupFailure {
  name: CleanupOperation["name"];
  message: string;
}

/** The smoke never adopts or removes a user's existing personal credential. */
export function requireCleanFixtureCredential(existing: unknown): void {
  if (existing !== null) {
    throw new Error("The selected AI fixture user already has a credential; use a clean seeded database for the AI Playwright smoke.");
  }
}

/**
 * Claim the fixture credential BEFORE the PUT is issued. A committed save whose
 * response is lost is therefore still deleted by the caller's finally path.
 */
export async function saveFixtureCredential<T>(
  existing: unknown,
  claimOwnership: () => void,
  save: () => Promise<T>,
): Promise<T> {
  requireCleanFixtureCredential(existing);
  claimOwnership();
  return save();
}

/** Attempt every cleanup independently, then return all failures in operation order. */
export async function runCleanup(operations: readonly CleanupOperation[]): Promise<CleanupFailure[]> {
  const failures: CleanupFailure[] = [];
  for (const operation of operations) {
    try {
      await operation.run();
    } catch (error) {
      failures.push({
        name: operation.name,
        message: error instanceof Error ? error.message : String(error),
      });
    }
  }
  return failures;
}
