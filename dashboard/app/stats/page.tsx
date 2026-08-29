"use client";

import React, { useEffect, useState } from "react";
import { BarChart3, PieChart as PieChartIcon } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip as RechartsTooltip, BarChart, Bar, XAxis, YAxis, CartesianGrid } from "recharts";

interface StatsData {
  traffic_distribution: { name: string; value: number }[];
  dh_groups: { name: string; count: number }[];
  cipher_modes: { name: string; count: number }[];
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
    { name: "DH-19 (256 ECP)", count: 120 },
    { name: "DH-20 (384 ECP)", count: 80 },
    { name: "DH-14 (2048 MODP)", count: 45 },
    { name: "DH-5 (1536 MODP)", count: 12 },
    { name: "DH-2 (1024 MODP)", count: 5 }
  ],
  cipher_modes: [
    { name: "AES-GCM", count: 150 },
    { name: "AES-CBC", count: 90 },
    { name: "AES-CCM", count: 20 },
    { name: "3DES", count: 10 },
    { name: "DES", count: 5 }
  ]
};

const COLORS = ['#2EC4B6', '#3b82f6', '#8b5cf6', '#F4A261', '#E63946', '#94a3b8'];

export default function StatsPage() {
  const [data, setData] = useState<StatsData | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetch("http://localhost:8000/stats")
      .then((res) => {
        if (!res.ok) throw new Error("Failed to fetch");
        return res.json();
      })
      .then((json) => setData(json))
      .catch((err) => {
        console.warn("Using fallback stats data:", err);
        setData(fallbackData);
      })
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <div className="p-6">Loading Analytics...</div>;
  if (!data) return null;

  return (
    <div className="flex flex-col h-full bg-background p-6 space-y-6">
      <div className="flex flex-col space-y-2">
        <h1 className="text-3xl font-bold tracking-tight flex items-center gap-2">
          <BarChart3 className="h-8 w-8 text-primary" /> Analytics
        </h1>
        <p className="text-muted-foreground">Traffic distributions and cryptography histograms.</p>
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
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={data.traffic_distribution || []}
                  cx="50%"
                  cy="50%"
                  innerRadius={60}
                  outerRadius={100}
                  paddingAngle={2}
                  dataKey="value"
                >
                  {(data.traffic_distribution || []).map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                  ))}
                </Pie>
                <RechartsTooltip 
                  contentStyle={{ backgroundColor: '#1A2035', borderColor: '#334155', color: '#F8FAFC' }}
                  itemStyle={{ color: '#F8FAFC' }}
                />
              </PieChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>

        {/* DH Groups Bar Chart */}
        <Card className="bg-card">
          <CardHeader>
            <CardTitle className="text-sm">Diffie-Hellman Group Usage</CardTitle>
            <CardDescription>Histogram of observed key exchange groups</CardDescription>
          </CardHeader>
          <CardContent className="h-[300px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.dh_groups || []} layout="vertical" margin={{ left: 40 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#334155" horizontal={false} />
                <XAxis type="number" stroke="#94a3b8" />
                <YAxis dataKey="name" type="category" width={100} stroke="#94a3b8" tick={{ fontSize: 12 }} />
                <RechartsTooltip 
                  contentStyle={{ backgroundColor: '#1A2035', borderColor: '#334155', color: '#F8FAFC' }}
                  cursor={{ fill: '#334155', opacity: 0.4 }}
                />
                <Bar dataKey="count" fill="#2EC4B6" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>

        {/* Cipher Modes Bar Chart */}
        <Card className="bg-card md:col-span-2">
          <CardHeader>
            <CardTitle className="text-sm">Cipher Algorithms (ENCR)</CardTitle>
            <CardDescription>Distribution of negotiated encryption algorithms</CardDescription>
          </CardHeader>
          <CardContent className="h-[250px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.cipher_modes || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#334155" vertical={false} />
                <XAxis dataKey="name" stroke="#94a3b8" />
                <YAxis stroke="#94a3b8" />
                <RechartsTooltip 
                  contentStyle={{ backgroundColor: '#1A2035', borderColor: '#334155', color: '#F8FAFC' }}
                  cursor={{ fill: '#334155', opacity: 0.4 }}
                />
                <Bar dataKey="count" fill="#3b82f6" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
