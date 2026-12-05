import { useEffect, useState } from "react";
import { fetchApi } from "../components/api";

export function useRemediationDigest() {
  const [digest, setDigest] = useState<any | null>(null);
  const [digestHidden, setDigestHidden] = useState(true);

  useEffect(() => {
    let alive = true;
    fetchApi("/remediations/digest")
      .then((body) => {
        if (!alive || !body) return;
        setDigest(body);
        try {
          const key = `vmr-digest-ack-${new Date().toISOString().slice(0, 10)}`;
          const interesting = body.autoCreated > 0 || body.timedOut > 0 || body.needsAttention?.length > 0 || body.breaker?.tripped;
          setDigestHidden(localStorage.getItem(key) === "1" || !interesting);
        } catch {
          setDigestHidden(true);
        }
      })
      .catch(() => {});
    return () => { alive = false; };
  }, []);

  function ackDigest() {
    try { localStorage.setItem(`vmr-digest-ack-${new Date().toISOString().slice(0, 10)}`, "1"); } catch {}
    setDigestHidden(true);
  }

  return { digest, digestHidden, ackDigest };
}
