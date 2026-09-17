"use client";

import React, { useEffect, useState } from "react";
import { BrainCircuit, PieChart as PieChartIcon, Activity, Key, Network } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip as RechartsTooltip, Legend, BarChart, Bar, XAxis, YAxis, CartesianGrid } from 'recharts';
import { API_BASE } from "@/lib/api";

interface StatsData {
  traffic_distribution: { name: string; value: number }[];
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
  cipher_modes: [
    { name: "AES-GCM", value: 150 },
    { name: "AES-CBC", value: 90 },
    { name: "AES-CCM", value: 20 },
    { name: "3DES", value: 10 },
    { name: "DES", value: 5 }
  ]
};

const COLORS = ['#ffffff', '#e5e5e5', '#cccccc', '#b3b3b3', '#999999', '#808080'];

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

  if (loading) return <div className="p-6 text-muted-foreground font-mono">Loading AI Insights...</div>;
  if (!data) return null;

  return (
    <div className="flex flex-col bg-background p-6 space-y-6">
      <div className="flex items-start justify-between">
        <div className="flex flex-col space-y-2">
          <h1 className="text-3xl font-bold tracking-tight flex items-center gap-2">
            <BrainCircuit className="h-8 w-8 text-primary" /> ML Insights
          </h1>
          <p className="text-muted-foreground">
            {isFiltered 
              ? "Showing isolated AI inferences from the recently uploaded PCAP." 
              : "Deep-learning inferences powering the behavioral anomaly detection and ESP flow classifications."}
          </p>
        </div>
        {isFiltered && (
          <button 
            onClick={clearFilter}
            className="flex items-center gap-2 px-4 py-2 bg-sidebar text-sidebar-foreground border border-sidebar-border rounded-md text-sm hover:bg-sidebar-accent transition-colors"
          >
            Clear Filter
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mt-4">
        {/* Model A */}
        <Card className="bg-card border-l-4 border-l-[#F4A261]">
          <CardHeader>
            <CardTitle className="text-sm flex items-center gap-2">
              <Activity className="h-4 w-4" /> Model A: IKE Anomaly
            </CardTitle>
            <CardDescription className="text-xs">1D CNN for handshake behaviors</CardDescription>
          </CardHeader>
          <CardContent>
            <p className="text-xs text-muted-foreground mb-4">
              Analyzes a 28-dimensional feature vector (payload sequences, timing, retransmissions) from the IKEv1/IKEv2 handshake to output an anomaly score [0.0 - 1.0].
            </p>
            <div className="flex items-center justify-between">
              <span className="text-xs font-mono">Label output:</span>
              <span className="text-xs font-bold bg-muted px-2 py-1 rounded">benign | suspicious | malicious</span>
            </div>
          </CardContent>
        </Card>

        {/* Model B */}
        <Card className="bg-card border-l-4 border-l-[#2EC4B6]">
          <CardHeader>
            <CardTitle className="text-sm flex items-center gap-2">
              <Network className="h-4 w-4" /> Model B: Traffic Profiler
            </CardTitle>
            <CardDescription className="text-xs">XGBoost for ESP flow analysis</CardDescription>
          </CardHeader>
          <CardContent>
            <p className="text-xs text-muted-foreground mb-4">
              Analyzes 16-dimensional packet length and inter-arrival time (IAT) statistics to classify encrypted ESP traffic profiles without decryption.
            </p>
            <div className="flex items-center justify-between">
              <span className="text-xs font-mono">Confidence:</span>
              <span className="text-xs font-bold text-[#2EC4B6]">High accuracy</span>
            </div>
          </CardContent>
        </Card>

        {/* Model C */}
        <Card className="bg-card border-l-4 border-l-[#E63946]">
          <CardHeader>
            <CardTitle className="text-sm flex items-center gap-2">
              <Key className="h-4 w-4" /> Model C: Cipher Inference
            </CardTitle>
            <CardDescription className="text-xs">Logistic Regression</CardDescription>
          </CardHeader>
          <CardContent>
            <p className="text-xs text-muted-foreground mb-4">
              Infers the actual symmetric cipher (e.g. AES-GCM vs AES-CBC) in use based on ESP padding patterns and block size heuristics. Used to detect downgrades.
            </p>
            <div className="flex items-center justify-between">
              <span className="text-xs font-mono">Status:</span>
              <span className="text-xs font-bold text-safe">Active</span>
            </div>
          </CardContent>
        </Card>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6 mt-4">
        {/* Traffic Distribution Pie */}
        <Card className="bg-card">
          <CardHeader>
            <CardTitle className="text-sm flex items-center gap-2">
              <PieChartIcon className="h-4 w-4 text-primary" /> Global Traffic Profile
            </CardTitle>
            <CardDescription>Aggregate outputs from Model B</CardDescription>
          </CardHeader>
          <CardContent className="h-[300px]">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={data.traffic_distribution || []}
                  innerRadius={60}
                  outerRadius={100}
                  paddingAngle={5}
                  dataKey="value"
                  stroke="none"
                >
                  {(data.traffic_distribution || []).map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                  ))}
                </Pie>
                <RechartsTooltip
                  contentStyle={{ backgroundColor: '#09090b', border: '1px solid #27272a', color: '#fafafa', borderRadius: '6px' }}
                  itemStyle={{ color: '#fafafa' }}
                />
                <Legend verticalAlign="middle" align="right" layout="vertical" wrapperStyle={{ color: '#fafafa', fontSize: '12px' }} />
              </PieChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>

        {/* Cipher Modes Bar Chart */}
        <Card className="bg-card">
          <CardHeader>
            <CardTitle className="text-sm">Inferred Cipher Distributions</CardTitle>
            <CardDescription>Aggregate outputs from Model C vs. Proposals</CardDescription>
          </CardHeader>
          <CardContent className="h-[300px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.cipher_modes || []} margin={{ bottom: 20 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#27272a" vertical={false} />
                <XAxis dataKey="name" stroke="#a1a1aa" fontSize={12} tickLine={false} axisLine={false} />
                <YAxis stroke="#a1a1aa" fontSize={12} tickLine={false} axisLine={false} />
                <RechartsTooltip
                  contentStyle={{ backgroundColor: '#09090b', border: '1px solid #27272a', color: '#fafafa', borderRadius: '6px' }}
                  itemStyle={{ color: '#fafafa' }}
                  cursor={{ fill: '#27272a' }}
                />
                <Bar dataKey="value" fill="#ffffff" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
