"use client";

import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import type { Health } from "@/lib/types";

export default function StatusBanner() {
  const [health, setHealth] = useState<Health | null>(null);
  const [down, setDown] = useState(false);

  useEffect(() => {
    let alive = true;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      try {
        const h = await api.health();
        if (!alive) return;
        setHealth(h);
        setDown(false);
        timer = setTimeout(tick, h.model_status === "ready" ? 30000 : 4000);
      } catch {
        if (!alive) return;
        setDown(true);
        timer = setTimeout(tick, 4000);
      }
    };
    tick();
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, []);

  if (down) {
    return <div className="banner warn">Waiting for the API service to start… (this page retries automatically)</div>;
  }
  if (!health) return null;
  if (health.model_status === "starting" || health.model_status === "training") {
    return (
      <div className="banner info">
        <span className="spinner" /> &nbsp;The triage model is being trained on the synthetic benchmark (first start
        only, usually 1–3 minutes). Scans become available when it finishes.
      </div>
    );
  }
  if (health.model_status === "error") {
    return <div className="banner error">Model failed to load: {health.model_error}</div>;
  }
  return null;
}
