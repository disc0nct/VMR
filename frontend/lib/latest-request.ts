/**
 * Request IDENTITY for the console's refreshable reads (FE-037).
 *
 * THE DEFECT. `fetchApi` carried no request identity of any kind - no abort, no
 * signal, no sequence number, no in-flight registry - so in `app/users/page.tsx`,
 * where ONE `load()` is fired from FOUR places (mount, after create, after
 * patch, after disable/delete), two reads can be in flight at once and
 * whichever RESOLVED LAST wrote the state. A slow mount read that landed after
 * a fast post-create read replaced a roster already containing the new account
 * with a snapshot taken before it, while the message strip still read
 * "Created alice@corp (Analyst)". The console reverted to a pre-mutation state
 * and said the mutation succeeded.
 *
 * WHERE THE "IS THIS STILL THE NEWEST?" CHECK BELONGS - and why it is not the
 * other two candidates:
 *
 *   1. In `fetchApi` - NO. The transport sees a flat stream of requests and
 *      cannot know that the second `GET /users` exists *because a POST
 *      succeeded*; that ordering is a property of the page, not of the wire.
 *      Policy in a transport is also policy every caller inherits, including
 *      the ones that legitimately want the older answer (a poll that must not
 *      be cancelled by an unrelated refresh).
 *   2. A counter inlined in each page - correct, and exactly what this module
 *      was extracted from. Four call sites in this one page plus five in three
 *      sibling pages is eight restatements of one rule, and a restated
 *      expression that then drifts is a defect class this repo has already
 *      paid for four times.
 *   3. HERE - one tested place; adoption is one `begin()` and one
 *      `isCurrent()` guard per state write.
 *
 * TWO MECHANISMS, DELIBERATELY NOT INTERCHANGEABLE. They fail differently and
 * neither substitutes for the other:
 *
 *   - The VERSION (`isCurrent`) prevents the WRONG ANSWER. This is the
 *     correctness mechanism.
 *   - The ABORT (the `AbortController` `begin()` hands back) prevents the
 *     WASTED WORK. A response that has already been read cannot be un-read, an
 *     abort that arrives after the body landed is ignored, and a transport that
 *     never aborts at all still needs the version check. So the abort is an
 *     optimisation only, and the page is written to stay correct with every
 *     abort removed.
 *
 * THE CONTRACT, in full, because a partial adoption is worse than none:
 *   - `begin()` returns a ticket AND that read's signal, and aborts the read
 *     still in flight - so at most ONE read per instance is ever live.
 *   - EVERY handler that writes state asks `isCurrent(ticket)` FIRST: `then`,
 *     `catch` AND `finally`. `finally` is not optional. A superseded read that
 *     cleared `loading` would pull the spinner down while the newer read is
 *     still outstanding - the same lie in a different field.
 *   - `dispose()` (wired to unmount by `useLatestRequest`) invalidates
 *     everything OUTSTANDING, so a response landing after the page went away
 *     writes nothing at all. It is deliberately not a sticky "dead instance"
 *     flag, so a React StrictMode double-invoke cannot leave a remounted page
 *     permanently unable to read; see `dispose()`.
 *   - NEVER route a MUTATION through this. `begin()` cancels the previous
 *     request, and cancelling a POST abandons a write the operator was already
 *     told succeeded. Mutations get no signal; only the refresh that FOLLOWS
 *     them is versioned.
 */
import { useEffect, useState } from "react";

/** The version a read was issued as. Monotonic; never reused, never reset. */
export type RequestTicket = number;

export type LatestRead = {
  /** The version this read was issued as - what `isCurrent` is asked about. */
  readonly ticket: RequestTicket;
  /** Pass to `fetchApi` as `init.signal` so a superseded read stops early. */
  readonly signal: AbortSignal;
};

/**
 * One refreshable resource, and the authority on which read of it is newest.
 *
 * Deliberately framework-light: the ordering rule is a property of the
 * resource, not of any one component, so it is testable on its own and
 * reusable from a non-React caller. React appears in this module only in
 * `useLatestRequest`, the thin hook that owns the instance's lifetime.
 */
export class LatestRequest {
  /**
   * Bumped by `begin()` AND by `dispose()`, which is why unmount needs no
   * separate "am I still mounted?" flag: invalidating in flight reads is the
   * same operation as superseding one. Nothing has to be undone on a remount,
   * so a React StrictMode double-invoke cannot leave the instance permanently
   * dead.
   */
  private generation: RequestTicket = 0;

  /** The single live read, if any. Cleared on supersede, settle and dispose. */
  private live: { ticket: RequestTicket; controller: AbortController } | null = null;

  /**
   * Start a read. Returns its version and the signal to hand the transport.
   *
   * Two separate things happen here, and only one of them is correctness: the
   * generation is INCREMENTED, which is what permanently retires every earlier
   * ticket, and the previous read is ABORTED, which is only wasted-work
   * suppression. The abort is issued first so the request is already signalled
   * by the time the caller holds a ticket that claims to be the newest.
   */
  begin(): LatestRead {
    const previous = this.live;
    this.live = null;
    try {
      previous?.controller.abort();
    } catch {
      // An abort must not be able to break the read that supersedes it. A
      // real AbortController cannot throw here; a test double might.
    }
    this.generation += 1;
    const controller = new AbortController();
    this.live = { ticket: this.generation, controller };
    return { ticket: this.generation, signal: controller.signal };
  }

  /** May this read's handlers write state? The ONLY gate on a state write. */
  isCurrent(ticket: RequestTicket): boolean {
    return ticket === this.generation;
  }

  /**
   * Mark a read finished so the next `begin()` does not bother aborting it.
   * Purely an optimisation: aborting an already-settled request is a no-op, so
   * forgetting this costs nothing but correctness never depends on it.
   */
  settle(ticket: RequestTicket): void {
    if (this.live && this.live.ticket === ticket) this.live = null;
  }

  /**
   * Invalidate everything outstanding and stop the live read. Call on unmount:
   * a response that arrives afterwards writes nothing, and cannot report a
   * failure either, because both handlers are gated on `isCurrent`.
   *
   * SCOPE, stated so it is not over-claimed: this retires the reads that were
   * in flight WHEN IT WAS CALLED. A `begin()` after that is current again by
   * construction, which is what makes a StrictMode remount work without a
   * re-arm step. Nothing on an unmounted page can call `begin()` (the component
   * is gone), and even if a straggler timer did, its writes land on state React
   * no longer renders.
   */
  dispose(): void {
    this.generation += 1;
    const live = this.live;
    this.live = null;
    try {
      live?.controller.abort();
    } catch {
      // See begin().
    }
  }
}

/**
 * The hook form: one `LatestRequest` for the component's lifetime, disposed on
 * unmount. One instance per resource, so a page refreshing two different
 * endpoints cannot cancel one with the other.
 */
export function useLatestRequest(): LatestRequest {
  // `useState`'s lazy initializer, not a ref read during render: it yields the
  // same "exactly one instance for the component's lifetime" guarantee without
  // touching `ref.current` mid-render (which `react-hooks/refs` rejects, and
  // which the React Compiler is free to reorder).
  const [instance] = useState(() => new LatestRequest());
  useEffect(() => () => instance.dispose(), [instance]);
  return instance;
}
