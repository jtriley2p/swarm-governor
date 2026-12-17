import { useEffect, useState } from "react";

/**
 * 1-second Unix epoch seconds clock for live client-side TTL and sortition T_replace countdowns.
 */
export function useUnixNow(): number {
  const [now, setNow] = useState(() => Math.floor(Date.now() / 1000));

  useEffect(() => {
    const id = setInterval(() => {
      setNow(Math.floor(Date.now() / 1000));
    }, 1000);
    return () => clearInterval(id);
  }, []);

  return now;
}
