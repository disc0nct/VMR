export interface SseEvent {
  event: string;
  data: string;
  id?: string;
}

function parseFrame(frame: string): SseEvent | null {
  let event = "message";
  let id: string | undefined;
  const data: string[] = [];

  for (const line of frame.split(/\r?\n/)) {
    if (line === "" || line.startsWith(":")) continue;
    const colon = line.indexOf(":");
    const field = colon === -1 ? line : line.slice(0, colon);
    let value = colon === -1 ? "" : line.slice(colon + 1);
    if (value.startsWith(" ")) value = value.slice(1);
    if (field === "event") event = value || "message";
    else if (field === "data") data.push(value);
    else if (field === "id") id = value;
  }

  if (data.length === 0) return null;
  return { event, data: data.join("\n"), ...(id === undefined ? {} : { id }) };
}

/** Drain only complete SSE frames; the caller carries `rest` into the next chunk. */
export function drainSseFrames(buffer: string): { events: SseEvent[]; rest: string } {
  const events: SseEvent[] = [];
  let rest = buffer;
  let delimiter = /\r?\n\r?\n/.exec(rest);

  while (delimiter) {
    const frame = rest.slice(0, delimiter.index);
    rest = rest.slice(delimiter.index + delimiter[0].length);
    const event = parseFrame(frame);
    if (event) events.push(event);
    delimiter = /\r?\n\r?\n/.exec(rest);
  }

  return { events, rest };
}
