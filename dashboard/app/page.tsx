"use client";

import React, { useEffect, useState, useRef } from "react";
import { RiskGauge } from "@/components/RiskGauge";
import { AlertTicker } from "@/components/AlertTicker";
import { SessionTable, Session } from "@/components/SessionTable";
import { Activity, Zap, Database } from "lucide-react";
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
            setSessions((prev) => [data, ...prev].slice(0, 50));
            setOverallRisk(data.risk_score);
            
            if (data.top_alert && data.risk_score >= 0.7) {
              setAlerts((prev) => [
                {
                  id: Math.random().toString(),
                  message: data.top_alert,
                  severity: "CRITICAL",
                  timestamp: data.timestamp || new Date().toISOString()
                },
                ...prev
              ].slice(0, 10));
            }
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

      <div className="flex items-center gap-4 text-xs text-muted-foreground border-t border-border/50 pt-4 mt-auto">
        <div className="flex items-center gap-2">
          <div className={`h-2 w-2 rounded-full ${wsStatus === 'connected' ? 'bg-safe animate-pulse' : 'bg-critical'}`} />
          Engine: {wsStatus === 'connected' ? 'Connected' : 'Disconnected'}
        </div>
        <div className="flex items-center gap-2 ml-4">
          <Database className="h-3 w-3" />
          {sessions.length} sessions in memory
        </div>
      </div>
    </div>
  );
}
