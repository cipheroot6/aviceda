"use client";

import React, { useEffect, useState } from "react";
import { BrainCircuit, PieChart as PieChartIcon, Activity, Key, Network, Cpu, ShieldAlert, CheckCircle2 } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip as RechartsTooltip, Legend, BarChart, Bar, XAxis, YAxis, CartesianGrid } from 'recharts';
import { Badge } from "@/components/ui/badge";
import { API_BASE } from "@/lib/api";

interface StatsData {
  session_count: number;
  flow_count: number;
  verdict_counts: {
    SAFE: number;
    WARN: number;
    CRITICAL: number;
  };
  traffic_distribution: { name: string; value: number }[];
  cipher_modes: { name: string; value: number }[];
  dh_groups: { name: string; value: number }[];
}

const fallbackData: StatsData = {
  session_count: 0,
  flow_count: 0,
  verdict_counts: { SAFE: 0, WARN: 0, CRITICAL: 0 },
  traffic_distribution: [],
  cipher_modes: [],
  dh_groups: []
};

const COLORS = ['#22c55e', '#3b82f6', '#f59e0b', '#ef4444', '#8b5cf6', '#64748b'];

export default function AIEnginesPage() {
  const [data, setData] = useState<StatsData | null>(null);
  const [loading, setLoading] = useState(true);
  const [isFiltered, setIsFiltered] = useState(false);

  useEffect(() => {
    let active = true;

    const fetchStats = async () => {
      const urlParams = new URLSearchParams(window.location.search);
      const isUploadRedirect = urlParams.has("upload");
      let storedIds = sessionStorage.getItem("latest_upload_sessions");
      
      if (!isUploadRedirect && storedIds) {
        sessionStorage.removeItem("latest_upload_sessions");
        storedIds = null;
      }
      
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
        console.warn("Using fallback AI stats data:", err);
        if (active) setData(fallbackData);
      } finally {
        if (active) setLoading(false);
      }
    };

    fetchStats();
    return () => { active = false; };
  }, []);

  const clearFilter = () => {
    sessionStorage.removeItem("latest_upload_sessions");
    window.location.href = "/ai";
  };

  if (loading) return (
    <div className="p-6 text-sm text-muted-foreground flex items-center gap-2">
      <Cpu className="h-4 w-4 animate-pulse" /> Querying ML inference engines...
    </div>
  );
  if (!data) return null;

  const totalInferences = data.session_count + data.flow_count;
  const threatRatio = data.session_count > 0 ? ((data.verdict_counts.WARN + data.verdict_counts.CRITICAL) / data.session_count * 100).toFixed(1) : "0.0";

  return (
    <div className="flex flex-col bg-background p-6 lg:p-8 space-y-4 h-full">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div className="flex flex-col space-y-1">
          <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
            <BrainCircuit className="h-6 w-6 text-primary" /> ML Inference Engines
          </h1>
          <p className="text-xs text-muted-foreground">
            {isFiltered 
              ? "Showing isolated AI inferences from the recently uploaded PCAP." 
              : "Global aggregate outputs from the 1D-CNN (Anomaly), XGBoost (Traffic), and LR (Cipher) models."}
          </p>
        </div>
        
        <div className="flex items-center gap-2">
          {isFiltered && (
            <button onClick={clearFilter} className="px-3 py-1.5 bg-sidebar text-xs text-sidebar-foreground border border-sidebar-border rounded-md hover:bg-sidebar-accent transition-colors">
              Clear Isolation Filter
            </button>
          )}
          <Badge variant="outline" className="font-mono text-[10px] py-1 bg-black/40 border-primary/50 text-primary">
            {totalInferences.toLocaleString()} Total Inferences
          </Badge>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        {/* Model A: IKE Anomaly */}
        <Card className="bg-card border-l-4 border-l-destructive/80 flex flex-col">
          <CardHeader className="p-3 pb-2 border-b border-border/50">
            <CardTitle className="text-xs font-bold uppercase tracking-wider flex items-center gap-2">
              <Activity className="h-4 w-4 text-destructive" /> Model A: IKE Anomaly (1D-CNN)
            </CardTitle>
          </CardHeader>
          <CardContent className="p-3 flex-1 flex flex-col justify-center">
            <div className="flex justify-between items-end mb-2">
              <span className="text-xs text-muted-foreground">Anomaly Distribution</span>
              <span className="text-lg font-bold font-mono">{threatRatio}% Risk</span>
            </div>
            
            <div className="h-4 w-full bg-muted rounded-sm overflow-hidden flex">
              <div style={{ width: `${(data.verdict_counts.SAFE / data.session_count) * 100 || 0}%` }} className="bg-safe h-full" title={`SAFE: ${data.verdict_counts.SAFE}`} />
              <div style={{ width: `${(data.verdict_counts.WARN / data.session_count) * 100 || 0}%` }} className="bg-warn h-full" title={`WARN: ${data.verdict_counts.WARN}`} />
              <div style={{ width: `${(data.verdict_counts.CRITICAL / data.session_count) * 100 || 0}%` }} className="bg-destructive h-full" title={`CRITICAL: ${data.verdict_counts.CRITICAL}`} />
            </div>
            
            <div className="flex justify-between mt-3 text-[10px] font-mono">
              <div className="flex items-center gap-1"><div className="w-2 h-2 bg-safe rounded-full" /> {data.verdict_counts.SAFE} Safe</div>
              <div className="flex items-center gap-1"><div className="w-2 h-2 bg-warn rounded-full" /> {data.verdict_counts.WARN} Warn</div>
              <div className="flex items-center gap-1"><div className="w-2 h-2 bg-destructive rounded-full" /> {data.verdict_counts.CRITICAL} Critical</div>
            </div>
          </CardContent>
        </Card>

        {/* Model B: Traffic Profiler */}
        <Card className="bg-card border-l-4 border-l-blue-500/80 flex flex-col">
          <CardHeader className="p-3 pb-2 border-b border-border/50">
            <CardTitle className="text-xs font-bold uppercase tracking-wider flex items-center gap-2">
              <Network className="h-4 w-4 text-blue-500" /> Model B: Traffic (XGBoost)
            </CardTitle>
          </CardHeader>
          <CardContent className="p-3 flex-1 flex items-center">
            <div className="w-1/2 h-[100px]">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={data.traffic_distribution} innerRadius={30} outerRadius={45} paddingAngle={2} dataKey="value" stroke="none">
                    {data.traffic_distribution.map((entry, index) => <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />)}
                  </Pie>
                  <RechartsTooltip contentStyle={{ backgroundColor: '#09090b', border: '1px solid #27272a', fontSize: '10px', padding: '4px' }} itemStyle={{ color: '#fafafa' }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
            <div className="w-1/2 flex flex-col gap-1.5 justify-center pl-2">
              {data.traffic_distribution.slice(0, 4).map((t, i) => (
                <div key={i} className="flex justify-between items-center text-[10px] font-mono">
                  <div className="flex items-center gap-1 truncate max-w-[80px]">
                    <div className="w-2 h-2 rounded-full shrink-0" style={{ backgroundColor: COLORS[i % COLORS.length] }} />
                    <span className="truncate">{t.name}</span>
                  </div>
                  <span className="text-muted-foreground">{t.value}</span>
                </div>
              ))}
              {data.traffic_distribution.length > 4 && (
                <span className="text-[9px] text-muted-foreground pl-3">+{data.traffic_distribution.length - 4} more...</span>
              )}
            </div>
          </CardContent>
        </Card>

        {/* Model C: Cipher Inference */}
        <Card className="bg-card border-l-4 border-l-purple-500/80 flex flex-col">
          <CardHeader className="p-3 pb-2 border-b border-border/50">
            <CardTitle className="text-xs font-bold uppercase tracking-wider flex items-center gap-2">
              <Key className="h-4 w-4 text-purple-500" /> Model C: Cipher (LR)
            </CardTitle>
          </CardHeader>
          <CardContent className="p-3 flex-1 flex flex-col justify-center gap-2">
            {data.cipher_modes.length === 0 ? (
               <span className="text-xs text-muted-foreground italic text-center">No ciphers inferred</span>
            ) : (
              data.cipher_modes.slice(0, 4).map((c, i) => {
                const maxVal = Math.max(...data.cipher_modes.map(x => x.value));
                const pct = (c.value / maxVal) * 100;
                const isWeak = c.name.includes("DES") || c.name.includes("NULL");
                return (
                  <div key={i} className="flex flex-col gap-1">
                    <div className="flex justify-between items-center text-[10px] font-mono">
                      <span className={isWeak ? "text-destructive font-bold" : "text-foreground"}>{c.name}</span>
                      <span className="text-muted-foreground">{c.value} flows</span>
                    </div>
                    <div className="h-1.5 w-full bg-muted rounded-full overflow-hidden">
                      <div className={`h-full rounded-full ${isWeak ? 'bg-destructive' : 'bg-purple-500/80'}`} style={{ width: `${pct}%` }} />
                    </div>
                  </div>
                );
              })
            )}
          </CardContent>
        </Card>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-3 flex-1">
        {/* Full Traffic Distribution Bar */}
        <Card className="bg-card flex flex-col">
          <CardHeader className="p-3 pb-2 border-b border-border/50">
            <CardTitle className="text-xs font-bold flex items-center gap-2">
              <Network className="h-4 w-4 text-primary" /> Comprehensive Traffic Analysis
            </CardTitle>
          </CardHeader>
          <CardContent className="p-3 flex-1 min-h-[250px]">
             {data.traffic_distribution.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.traffic_distribution} layout="vertical" margin={{ top: 0, right: 10, left: 10, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#27272a" horizontal={false} />
                  <XAxis type="number" stroke="#a1a1aa" fontSize={10} tickLine={false} axisLine={false} />
                  <YAxis dataKey="name" type="category" stroke="#a1a1aa" fontSize={10} tickLine={false} axisLine={false} width={80} />
                  <RechartsTooltip contentStyle={{ backgroundColor: '#09090b', border: '1px solid #27272a', borderRadius: '4px', fontSize: '10px', padding: '4px' }} cursor={{ fill: '#27272a' }} />
                  <Bar dataKey="value" fill="#3b82f6" radius={[0, 4, 4, 0]} barSize={16} />
                </BarChart>
              </ResponsiveContainer>
             ) : (
               <div className="flex h-full items-center justify-center text-xs text-muted-foreground">No traffic data available.</div>
             )}
          </CardContent>
        </Card>

        {/* DH Groups */}
        <Card className="bg-card flex flex-col">
          <CardHeader className="p-3 pb-2 border-b border-border/50">
            <CardTitle className="text-xs font-bold flex items-center gap-2">
              <Key className="h-4 w-4 text-primary" /> Key Exchange (Diffie-Hellman)
            </CardTitle>
          </CardHeader>
          <CardContent className="p-3 flex-1 min-h-[250px]">
             {data.dh_groups.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.dh_groups} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#27272a" vertical={false} />
                  <XAxis dataKey="name" stroke="#a1a1aa" fontSize={10} tickLine={false} axisLine={false} />
                  <YAxis stroke="#a1a1aa" fontSize={10} tickLine={false} axisLine={false} />
                  <RechartsTooltip contentStyle={{ backgroundColor: '#09090b', border: '1px solid #27272a', borderRadius: '4px', fontSize: '10px', padding: '4px' }} cursor={{ fill: '#27272a' }} />
                  <Bar dataKey="value" fill="#ffffff" radius={[4, 4, 0, 0]} barSize={30}>
                    {data.dh_groups.map((entry, index) => {
                      const isWeak = entry.name.includes("MODP-768") || entry.name.includes("MODP-1024");
                      return <Cell key={`cell-${index}`} fill={isWeak ? '#ef4444' : '#ffffff'} />;
                    })}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
             ) : (
               <div className="flex h-full items-center justify-center text-xs text-muted-foreground">No key exchange data available.</div>
             )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
