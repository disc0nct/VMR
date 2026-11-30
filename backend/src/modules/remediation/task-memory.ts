/**
 * F-18 stage 5: the in-memory remediation task ledger.
 *
 * It lived on `remediationRouter.memoryTasks`, which made every consumer of the
 * store depend on the HTTP module. The router property is kept as an accessor
 * over this one array, so the routes and the tests that replace the array keep
 * reading and writing the same store, while the store itself no longer imports
 * the router.
 */
export const taskMemory: { tasks: any[] } = { tasks: [] };

/**
 * Point `router.memoryTasks` at the shared store. A later assignment (the
 * routes and several tests do this) replaces the backing array, and every
 * reader follows it through the getter.
 */
export function bindMemoryTasks(router: any): void {
  Object.defineProperty(router, 'memoryTasks', {
    configurable: true,
    enumerable: true,
    get: () => taskMemory.tasks,
    set: (value: any[]) => {
      taskMemory.tasks = value || [];
    },
  });
}
