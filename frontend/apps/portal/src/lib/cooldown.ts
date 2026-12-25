import { useEffect, useState } from "react";

/** Seconds until another code may be requested (the server enforces 30 s). */
export function useCooldown(sentAt: string | undefined, seconds = 30): number {
  const [now, setNow] = useState(() => Date.now());
  const until = sentAt ? new Date(sentAt).getTime() + seconds * 1000 : 0;
  const left = Math.max(0, Math.ceil((until - now) / 1000));
  useEffect(() => {
    if (left <= 0) return;
    const id = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [left]);
  return left;
}
