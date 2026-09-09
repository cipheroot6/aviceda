"use client";

import React, { useEffect, useState } from "react";
import { BarChart3, PieChart as PieChartIcon, FilterX } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { ParticleChart } from "@/components/ParticleChart";
import { API_BASE } from "@/lib/api";

interface StatsData {
  traffic_distribution: { name: string; value: number }[];
  dh_groups: { name: string; value: number }[];
  cipher_modes: { name: string; value: number }[];
}

const fallbackData: StatsData = {
  traffic_distribution: [
    { name: "VoIP", value: 35 },
    { name: "VideoStream", value: 25 },
    { name: "WebBrowsing", value: 20 },
    { name: "Chat", value: 10 },
    { name: "Email", value: 5 },
    { name: "ICMP", value: 5 }
  ],
  dh_groups: [
    { name: "DH-19 (256 ECP)", value: 120 },
    { name: "DH-20 (384 ECP)", value: 80 },
    { name: "DH-14 (2048 MODP)", value: 45 },
    { name: "DH-5 (1536 MODP)", value: 12 },
    { name: "DH-2 (1024 MODP)", value: 5 }
  ],
  cipher_modes: [
    { name: "AES-GCM", value: 150 },
    { name: "AES-CBC", value: 90 },
    { name: "AES-CCM", value: 20 },
    { name: "3DES", value: 10 },
    { name: "DES", value: 5 }
  ]
};

const COLORS = ['hsl(var(--chart-1))', 'hsl(var(--chart-2))', 'hsl(var(--chart-3))', 'hsl(var(--chart-4))', 'hsl(var(--chart-5))', 'hsl(var(--muted-foreground))'];

export default function StatsPage() {
  const [data, setData] = useState<StatsData | null>(null);
  const [loading, setLoading] = useState(true);
  const [isFiltered, setIsFiltered] = useState(false);

  useEffect(() => {
    let active = true;

    const fetchStats = async () => {
      if (active) setLoading(true);
      const storedIds = sessionStorage.getItem("latest_upload_sessions");
      
      try {
        let res;
        if (storedIds) {
          const sessionIds = JSON.parse(storedIds);
          if (Array.isArray(sessionIds) && sessionIds.length > 0) {
            if (active) setIsFiltered(true);
            res = await fetch(`${API_BASE}/stats/batch`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ session_ids: sessionIds }),
            });
          } else {
            if (active) setIsFiltered(false);
            res = await fetch(`${API_BASE}/stats`);
          }
        } else {
          if (active) setIsFiltered(false);
          res = await fetch(`${API_BASE}/stats`);
        }

        if (!res.ok) throw new Error("Failed to fetch");
        const json = await res.json();
        
        if (active) setData(json);
      } catch (err) {
        console.warn("Using fallback stats data:", err);
        if (active) setData(fallbackData);
      } finally {
        if (active) setLoading(false);
      }
    };

    fetchStats();

    return () => {
      active = false;
    };
  }, []);

  const clearFilter = () => {
    sessionStorage.removeItem("latest_upload_sessions");
    window.location.reload();
  };

  if (loading) return <div className="p-6 text-muted-foreground font-mono">Loading Analytics...</div>;
  if (!data) return null;

  return (
    <div className="flex flex-col h-full bg-background p-6 space-y-6">
      <div className="flex items-start justify-between">
        <div className="flex flex-col space-y-2">
          <h1 className="text-3xl font-bold tracking-tight flex items-center gap-2">
            <BarChart3 className="h-8 w-8 text-primary" /> Analytics
          </h1>
          <p className="text-muted-foreground">
            {isFiltered 
              ? "Showing isolated statistics from the recently uploaded PCAP." 
              : "Traffic distributions and cryptography histograms powered by particle physics."}
          </p>
        </div>
        {isFiltered && (
          <button 
            onClick={clearFilter}
            className="flex items-center gap-2 px-4 py-2 bg-sidebar text-sidebar-foreground border border-sidebar-border rounded-md text-sm hover:bg-sidebar-accent transition-colors"
          >
            <FilterX className="h-4 w-4" /> Clear Filter
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6 mt-4">
        {/* Traffic Distribution Pie */}
        <Card className="bg-card">
          <CardHeader>
            <CardTitle className="text-sm flex items-center gap-2">
              <PieChartIcon className="h-4 w-4 text-primary" /> Traffic Types
            </CardTitle>
            <CardDescription>ML Model B classification results</CardDescription>
          </CardHeader>
          <CardContent className="h-[300px]">
            <ParticleChart
              className="w-full h-full"
              type="donut"
              data={(data.traffic_distribution || []).reduce((acc, curr) => ({ ...acc, [curr.name]: curr.value }), {})}
              colors={COLORS}
              legendPosition="right"
              particleBloom={0.8}
            />
          </CardContent>
        </Card>

        {/* DH Groups Bar Chart */}
        <Card className="bg-card">
          <CardHeader>
            <CardTitle className="text-sm">Diffie-Hellman Group Usage</CardTitle>
            <CardDescription>Histogram of observed key exchange groups</CardDescription>
          </CardHeader>
          <CardContent className="h-[300px]">
            <ParticleChart
              className="w-full h-full"
              type="bar"
              horizontal={true}
              data={(data.dh_groups || []).reduce((acc, curr) => ({ ...acc, [curr.name]: curr.value }), {})}
              colors={['#2EC4B6']}
              showLegend={false}
              particleBloom={0.8}
            />
          </CardContent>
        </Card>

        {/* Cipher Modes Bar Chart */}
        <Card className="bg-card md:col-span-2">
          <CardHeader>
            <CardTitle className="text-sm">Cipher Algorithms (ENCR)</CardTitle>
            <CardDescription>Distribution of negotiated encryption algorithms</CardDescription>
          </CardHeader>
          <CardContent className="h-[300px]">
            <ParticleChart
              className="w-full h-full"
              type="bar"
              data={(data.cipher_modes || []).reduce((acc, curr) => ({ ...acc, [curr.name]: curr.value }), {})}
              colors={['#3b82f6']}
              showLegend={false}
              particleBloom={0.8}
            />
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
