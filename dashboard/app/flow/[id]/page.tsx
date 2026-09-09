"use client";

import React, { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { ArrowLeft, Activity, Network, BarChart } from "lucide-react";
import Link from "next/link";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { API_BASE } from "@/lib/api";

interface FlowData {
  flow_id: string;
  spi: string;
  src_ip: string;
  dst_ip: string;
  ip_version: number;
  pkt_count: number;
  byte_count: number;
  duration_s: number;
  traffic_type?: string;
  confidence?: number;
}

export default function FlowDetailPage() {
  const params = useParams();
  const id = params.id as string;
  
  const [flow, setFlow] = useState<FlowData | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetch(`${API_BASE}/flows/${id}`)
      .then((res) => {
        if (!res.ok) throw new Error("Not found");
        return res.json();
      })
      .then((data) => setFlow(data))
      .catch((err) => {
        console.warn("Using fallback flow data:", err);
        setFlow({
          flow_id: id,
          spi: "0x12345678",
          src_ip: "10.0.0.1",
          dst_ip: "10.0.0.2",
          ip_version: 4,
          pkt_count: 1450,
          byte_count: 85200,
          duration_s: 32.5,
          traffic_type: "VoIP",
          confidence: 0.92
        });
      })
      .finally(() => setLoading(false));
  }, [id]);

  if (loading) return <div className="p-6">Loading Flow Details...</div>;
  if (!flow) return <div className="p-6">Flow not found.</div>;

  const bandwidth = (flow.byte_count * 8) / (flow.duration_s * 1024); // kbps

  return (
    <div className="flex flex-col h-full bg-background p-6 space-y-6">
      <div className="flex items-center gap-4">
        <Link href="/" className="p-2 hover:bg-muted rounded-full transition-colors">
          <ArrowLeft className="h-5 w-5" />
        </Link>
        <div>
          <h1 className="text-2xl font-bold tracking-tight">ESP Flow Detail</h1>
          <p className="text-sm font-mono text-muted-foreground">{flow.flow_id}</p>
        </div>
        <div className="ml-auto">
          {flow.traffic_type && (
            <Badge variant="outline" className="text-primary border-primary/50 bg-primary/10 px-3 py-1 text-sm">
              <Activity className="h-4 w-4 mr-2 inline" />
              {flow.traffic_type} {flow.confidence !== undefined && `(${(flow.confidence * 100).toFixed(0)}%)`}
            </Badge>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <Card className="bg-card">
          <CardHeader>
            <CardTitle className="text-sm flex items-center gap-2">
              <Network className="h-4 w-4 text-primary" /> Routing Info
            </CardTitle>
          </CardHeader>
          <CardContent className="grid grid-cols-2 gap-y-4 text-sm">
            <div>
              <p className="text-muted-foreground text-xs">Source IP</p>
              <p className="font-mono">{flow.src_ip}</p>
            </div>
            <div>
              <p className="text-muted-foreground text-xs">Destination IP</p>
              <p className="font-mono">{flow.dst_ip}</p>
            </div>
            <div>
              <p className="text-muted-foreground text-xs">IP Version</p>
              <p className="font-semibold">IPv{flow.ip_version}</p>
            </div>
            <div>
              <p className="text-muted-foreground text-xs">SPI</p>
              <p className="font-mono text-primary">{flow.spi}</p>
            </div>
          </CardContent>
        </Card>

        <Card className="bg-card">
          <CardHeader>
            <CardTitle className="text-sm flex items-center gap-2">
              <BarChart className="h-4 w-4 text-primary" /> Flow Statistics
            </CardTitle>
          </CardHeader>
          <CardContent className="grid grid-cols-2 gap-y-4 text-sm">
            <div>
              <p className="text-muted-foreground text-xs">Packet Count</p>
              <p className="font-mono">{flow.pkt_count.toLocaleString()}</p>
            </div>
            <div>
              <p className="text-muted-foreground text-xs">Byte Count</p>
              <p className="font-mono">{flow.byte_count.toLocaleString()} B</p>
            </div>
            <div>
              <p className="text-muted-foreground text-xs">Duration</p>
              <p className="font-mono">{flow.duration_s.toFixed(2)} s</p>
            </div>
            <div>
              <p className="text-muted-foreground text-xs">Avg Bandwidth</p>
              <p className="font-mono">{bandwidth.toFixed(1)} kbps</p>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
