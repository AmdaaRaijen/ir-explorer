"use client";
import { useEffect, useState } from "react";

/** true when the dark theme is active (toggle in the top bar, or the OS setting when the toggle was never used) */
export function useIsDark() {
  const [dark, setDark] = useState(false);
  useEffect(() => {
    const read = () => {
      const forced = document.documentElement.getAttribute("data-theme");
      setDark(forced ? forced === "dark" : matchMedia("(prefers-color-scheme: dark)").matches);
    };
    read();
    const mo = new MutationObserver(read);
    mo.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    const mq = matchMedia("(prefers-color-scheme: dark)");
    mq.addEventListener("change", read);
    return () => { mo.disconnect(); mq.removeEventListener("change", read); };
  }, []);
  return dark;
}
