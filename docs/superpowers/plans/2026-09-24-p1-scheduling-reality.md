# P1 scheduling reality (measured, not assumed)

Recorded because rediscovering it costs an hour and the plan's own dependency
text is prose, not a machine-readable graph.

> **READ BEFORE DISPATCHING ANY TASK IN EITHER PLAN.** Twelve tasks in these
> plans pre-write an example test that **cannot fail**: the example defines a
> local helper which returns a hard-coded literal and never calls the route,
> worker or library it is supposed to be testing. P1 Task 8's is the clearest:
>
> ```ts
> async function invokeWriteRoute(route: string) {
>   return { status: failWrite ? 503 : 200, body: { route, source: failWrite ? "memory" : "db" } };
> }
> async function durableRowsFor(_route: string) { return failWrite ? [] : [{ id: "durable" }]; }
> ```
>
> That asserts that a function returning a ternary returns the ternary. It passes
> with `withDbWrite` entirely absent. Affected tasks: **P1 7, 8, 17, 18, 19, 20,
> 23, 30** and **P2 1, 4, 16, 25**. The example code in these plans is
> ILLUSTRATIVE SHAPE, NOT A TEMPLATE TO COPY — treat every one of them as a
> description of the assertion to make, and write the test against the real
> system. Six vacuous tests have already been caught and shipped in this
> campaign; a seventh written from a plan example is avoidable.

## Method

Task file lists were extracted from `docs/superpowers/plans/2026-09-24-p1-remediation.md`
and compared pairwise. Two warnings about the extraction:

- Stripping `:NN` from `path:line` matters, or `routes.ts:12` and `routes.ts:340`
  look like different files.
- The `**Dependencies:**` field is **prose** ("Requires Task 13's durable
  run/lock primitives"), not a list. A regex for `Requires Task \d+` reports
  Tasks 15, 20, 28 and 31 as having no dependencies. They all do. Do not trust
  that regex — it produced a false positive that would have dispatched four
  blocked tasks.

## The graph is one large connected component

Tasks 2, 3, 4, 5, 8, 10, 11, 13, 14, 15, 19, 23, 24, 26, 27, 30, 31, 32 share
files and form a single component that must run substantially in sequence. This
is the throughput ceiling, and it is a property of the plan, not of the tooling.
Fragmenting it into more parallel lanes would produce merge conflicts, not
speed.

Tasks 22, 33 and 36 are singletons in the conflict graph (no shared files at
all), which is why they can run fully in parallel.

## What is actually runnable, in order

| Wave | Tasks | Gate |
| --- | --- | --- |
| 1 (done) | 1, 2, 3 | roots |
| 2 (running) | 5, 33, 36 | needs 1 and 2 |
| 3 | 4, 22 | 4 needs 5; 22 needs 2. 8 and 15 each conflict with both 4 and 22, so they cannot join this wave |
| 4 | 8 **or** 15 | mutually conflicting (`remediation/routes.ts`); pick one |
| 5 | the rest of the component, in dependency order | |

Task 15 is the hub — it conflicts with 5, 33, 36, 20, 31 and more. It is the
single biggest serialization point in the remaining plan.

## Frontend is separate capacity

Tasks 5, 33 and 36 touch no frontend source (33 only `frontend/.env.example`).
The frontend is therefore free to run as its own lane while the backend
component grinds — that is how the 13-finding frontend batch
(`.superpowers/sdd/2026-09-24-p1-remediation/frontend-batch-brief.md`) is being
absorbed without adding a single backend merge conflict.
