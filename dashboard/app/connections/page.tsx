"use client";

import React, { useEffect, useState } from "react";
import { Network, Database } from "lucide-react";
import { SessionTable, Session, Flow } from "@/components/SessionTable";
import { API_BASE } from "@/lib/api";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";

export default function ConnectionsPage() {
  const [sessions, setSessions] = useState<Session[]>([]);
  const [flows, setFlows] = useState<Flow[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;

    const fetchData = async () => {
      try {
        const [sessRes, flowRes] = await Promise.all([
          fetch(`${API_BASE}/sessions?limit=100`),
          fetch(`${API_BASE}/flows?limit=300`)
        ]);

        if (!sessRes.ok || !flowRes.ok) throw new Error("Failed to fetch historical data");

        const sessData = await sessRes.json();
        const flowData = await flowRes.json();

        if (active) {
          setSessions(sessData.items || []);
          setFlows(flowData.items || []);
        }
      } catch (err) {
        console.warn("Using fallback connections data:", err);
        // Minimal fallback
      } finally {
        if (active) setLoading(false);
      }
    };

    fetchData();

    return () => {
      active = false;
    };
  }, []);

  return (
    <div className="flex flex-col bg-background p-6 space-y-6">
      <div className="flex flex-col space-y-2">
        <h1 className="text-3xl font-bold tracking-tight flex items-center gap-2">
          <Database className="h-8 w-8 text-primary" /> Historical Connections
        </h1>
        <p className="text-muted-foreground">
          Explore past IKE handshakes and their associated ESP flows.
        </p>
      </div>

      <Card className="bg-card">
        <CardHeader>
          <CardTitle className="text-sm font-medium flex items-center gap-2">
            <Network className="h-4 w-4 text-primary" /> Master-Detail Connection Explorer
          </CardTitle>
          <CardDescription>
            Click the chevron icon to reveal child ESP flows for a specific handshake.
          </CardDescription>
        </CardHeader>
        <CardContent className="p-0 border-t border-border/50">
          {loading ? (
            <div className="p-6 text-center text-muted-foreground">Loading connections...</div>
          ) : (
            <SessionTable sessions={sessions} flows={flows} className="border-0 rounded-none" />
          )}
        </CardContent>
      </Card>
    </div>
  );
}
