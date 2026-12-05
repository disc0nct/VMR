import { useEffect, useState } from "react";
import type { Dispatch, SetStateAction } from "react";

export function useRemediationSelection() {
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [expanded, setExpanded] = useState<string | null>(null);
  const [mounted, setMounted] = useState(false);
  useEffect(() => { setMounted(true); }, []);

  function onSelectionChange(keys: any, paged: any[]) {
    setSelected((prev) => {
      const next = new Set(prev);
      paged.forEach((task) => next.delete(task.id));
      if (keys === "all") paged.forEach((task) => next.add(task.id));
      else keys.forEach((key: any) => next.add(String(key)));
      return next;
    });
  }

  return { selected, setSelected, expanded, setExpanded, mounted, onSelectionChange };
}

export type RemediationSelection = ReturnType<typeof useRemediationSelection>;
export type SelectionSetter = Dispatch<SetStateAction<Set<string>>>;
