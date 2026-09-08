"use client";

import React, { useEffect, useState, useRef } from "react";
import { RiskGauge } from "@/components/RiskGauge";
import { AlertTicker } from "@/components/AlertTicker";
import { SessionTable, Session } from "@/components/SessionTable";
import { Activity, Zap } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

interface Alert {
  id: string;
  message: string;
  severity: "HIGH" | "CRITICAL";
  timestamp: string;
}

export default function Home() {
  const [sessions, setSessions] = useState<Session[]>([]);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [overallRisk, setOverallRisk] = useState(0);
  const [wsStatus, setWsStatus] = useState<"connecting" | "connected" | "disconnected">("connecting");
  const wsRef = useRef<WebSocket | null>(null);

  useEffect(() => {
    // Fetch initial sessions
    const fetchInitial = async () => {
      try {
        const res = await fetch("http://localhost:8000/sessions?limit=50");
        const data = await res.json();
        if (data.items) {
          setSessions(data.items);
          if (data.items.length > 0) {
            setOverallRisk(data.items[0].risk_score || 0);
          }
        }
      } catch (err) {
        console.error("Failed to fetch initial sessions", err);
      }
    };
    fetchInitial();

    // Connect to WebSocket
    const connectWs = () => {
      const ws = new WebSocket("ws://localhost:8000/ws/stream");
      wsRef.current = ws;

      ws.onopen = () => setWsStatus("connected");
      ws.onclose = () => setWsStatus("disconnected");
      
      ws.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data);
          if (data.event === "session_update") {
            setSessions((prev) => {
              const idx = prev.findIndex((s) => s.session_id === data.session_id);
              if (idx >= 0) {
                const newSessions = [...prev];
                newSessions[idx] = { ...newSessions[idx], ...data };
                return newSessions;
              }
              return [data, ...prev].slice(0, 50);
            });
            setOverallRisk(data.risk_score);
            
            if (data.top_alert && data.risk_score >= 0.7) {
              setAlerts((prev) => [
                {
                  id: Math.random().toString(),
                  message: data.top_alert,
                  severity: "CRITICAL",
                  timestamp: data.timestamp || new Date().toISOString()
                } as Alert,
                ...prev
              ].slice(0, 10));
            }
          } else if (data.event === "flow_update") {
            setSessions((prev) => 
              prev.map((session) => {
                const isMatch = 
                  (session.src_ip === data.src_ip && session.dst_ip === data.dst_ip) ||
                  (session.src_ip === data.dst_ip && session.dst_ip === data.src_ip);
                
                if (isMatch) {
                  return {
                    ...session,
                    traffic_type: data.traffic_type,
                    traffic_confidence: data.confidence
                  };
                }
                return session;
              })
            );
          }
        } catch (err) {
          console.error("Failed to parse WS message", err);
        }
      };
    };

    connectWs();
    
    // Attempt reconnect every 5s if disconnected
    const interval = setInterval(() => {
      if (wsRef.current?.readyState === WebSocket.CLOSED) {
        connectWs();
      }
    }, 5000);

    return () => {
      clearInterval(interval);
      if (wsRef.current) wsRef.current.close();
    };
  }, []);

  useEffect(() => {
    if (typeof window !== "undefined") {
      window.dispatchEvent(new CustomEvent('ws-status', { detail: wsStatus }));
    }
  }, [wsStatus]);

  return (
    <div className="flex flex-col h-full bg-background p-6 space-y-6">
      <div className="flex flex-col space-y-2">
        <h1 className="text-3xl font-bold tracking-tight">Live Capture Feed</h1>
        <p className="text-muted-foreground">Real-time analysis of IPsec handshakes and ESP flows.</p>
      </div>

      <AlertTicker alerts={alerts} />

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <Card className="col-span-1 bg-card">
          <CardHeader>
            <CardTitle className="text-sm font-medium flex items-center gap-2">
              <Activity className="h-4 w-4 text-primary" /> Current Risk Level
            </CardTitle>
          </CardHeader>
          <CardContent className="flex justify-center py-6">
            <RiskGauge score={overallRisk} size={220} />
          </CardContent>
        </Card>

        <Card className="col-span-1 md:col-span-2 bg-card">
          <CardHeader>
            <CardTitle className="text-sm font-medium flex items-center gap-2">
              <Zap className="h-4 w-4 text-primary" /> Live Sessions
            </CardTitle>
          </CardHeader>
          <CardContent>
            <SessionTable sessions={sessions} />
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
