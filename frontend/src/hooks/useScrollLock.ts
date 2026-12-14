import { useEffect } from "react";

let lockDepth = 0;

/**
 * Reference-counted page scroll lock so overlapping modals or open dropdowns
 * cleanly prevent the background viewport from scrolling.
 */
export function useScrollLock(locked: boolean) {
  useEffect(() => {
    if (!locked) return;
    lockDepth += 1;
    document.documentElement.style.overflow = "hidden";
    document.body.style.overflow = "hidden";
    return () => {
      lockDepth = Math.max(0, lockDepth - 1);
      if (lockDepth === 0) {
        document.documentElement.style.overflow = "";
        document.body.style.overflow = "";
      }
    };
  }, [locked]);
}
