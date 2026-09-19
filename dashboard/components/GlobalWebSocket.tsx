"use client";

import { useEffect, useRef } from "react";
import { WS_URL } from "@/lib/api";
import { addSessionToStore, addAlertToStore, clearStore } from "@/lib/liveStore";

export function GlobalWebSocket() {
  const wsRef = useRef<WebSocket | null>(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;

    const connectWs = () => {
      if (!mountedRef.current) return;
      const ws = new WebSocket(WS_URL);
      wsRef.current = ws;

      ws.onopen = () => {
        window.dispatchEvent(new CustomEvent('ws-status', { detail: 'connected' }));
      };
      
      ws.onclose = () => {
        window.dispatchEvent(new CustomEvent('ws-status', { detail: 'disconnected' }));
      };
      
      ws.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data);
          
          if (data.event === "session_update") {
             addSessionToStore(data);
             if (data.top_alert && data.risk_score >= 0.7) {
                addAlertToStore({
                  id: data.session_id,
                  message: data.top_alert,
                  severity: data.risk_score >= 0.9 ? "CRITICAL" : "HIGH",
                  timestamp: data.timestamp || new Date().toISOString()
                });
             }
          }
          
          window.dispatchEvent(new CustomEvent('ws-message', { detail: data }));
        } catch (err) {
          console.error("Failed to parse WS message", err);
        }
      };
    };

    connectWs();
    
    const interval = setInterval(() => {
      if (mountedRef.current && wsRef.current?.readyState === WebSocket.CLOSED) {
        connectWs();
      }
    }, 5000);

    return () => {
      mountedRef.current = false;
      clearInterval(interval);
      if (wsRef.current) wsRef.current.close();
    };
  }, []);

  return null;
}
