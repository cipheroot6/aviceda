"use client";

import React, { useEffect, useState, useMemo } from "react";
import { RiskGauge } from "@/components/RiskGauge";
import { SessionTable, Session } from "@/components/SessionTable";
import { Activity, Zap, ShieldAlert, AlertTriangle, PieChart as PieChartIcon, Network, ShieldCheck } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip as RechartsTooltip, Legend } from "recharts";

interface Alert {
  id: string;
  message: string;
  severity: "HIGH" | "CRITICAL";
  timestamp: string;
}

const COLORS = ['#ffffff', '#e5e5e5', '#cccccc', '#b3b3b3', '#999999', '#808080'];

export default function Home() {
  const [sessions, setSessions] = useState<Session[]>([]);
  const [alerts, setAlerts] = useState<Alert[]>([]);

  useEffect(() => {
    const handleWsMessage = (event: Event) => {
      const data = (event as CustomEvent).detail;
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
        
        if (data.top_alert && data.risk_score >= 0.7) {
          setAlerts((prev) => {
            const ts = data.timestamp || new Date().toISOString();
            // Prevent duplicate alerts with same message and timestamp
            if (prev.some((a) => a.message === data.top_alert && a.timestamp === ts)) {
              return prev;
            }
            return [
              {
                id: Math.random().toString(),
                message: data.top_alert,
                severity: "CRITICAL",
                timestamp: ts
              } as Alert,
              ...prev
            ].slice(0, 10);
          });
        }
      } else if (data.event === "flow_update") {
        setSessions((prev) => 
          prev.map((session) => {
            const isMatch = 
              (session.src_ip === data.src_ip && session.dst_ip === data.dst_ip) ||
              (session.src_ip === data.dst_ip && session.dst_ip === data.src_ip);
            
            if (isMatch) {
              const currentFlows = session.flows || [];
              const flowIndex = currentFlows.findIndex(f => f.flow_id === data.flow_id);
              let newFlows = [...currentFlows];
              
              if (flowIndex >= 0) {
                newFlows[flowIndex] = { ...newFlows[flowIndex], ...data };
              } else {
                newFlows.push(data);
              }
              
              return {
                ...session,
                traffic_type: data.traffic_type,
                traffic_confidence: data.confidence,
                flows: newFlows
              };
            }
            return session;
          })
        );
      }
    };

    window.addEventListener('ws-message', handleWsMessage);
    return () => window.removeEventListener('ws-message', handleWsMessage);
  }, []);

  const totalSessions = sessions.length;
  const criticalAlertsCount = alerts.filter(a => a.severity === 'CRITICAL').length;
  const avgRisk = totalSessions > 0 ? sessions.reduce((acc, s) => acc + s.risk_score, 0) / totalSessions : 0;
  const highRiskFlows = sessions.filter(s => s.risk_score >= 0.7).length;

  const trafficData = useMemo(() => {
    const counts = sessions.reduce((acc: Record<string, number>, s) => {
      const type = s.traffic_type || "Unknown";
      acc[type] = (acc[type] || 0) + 1;
      return acc;
    }, {});
    return Object.entries(counts).map(([name, value]) => ({ name, value }));
  }, [sessions]);

  return (
    <div className="flex flex-col bg-background p-6 space-y-6">
      <div className="flex flex-col space-y-2">
        <h1 className="text-3xl font-bold tracking-tight">Live Capture Feed</h1>
        <p className="text-muted-foreground">Real-time analysis of IPsec handshakes and ESP flows.</p>
      </div>

      {/* KPI Metrics Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <Card className="bg-card">
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium">Active Sessions</CardTitle>
            <Network className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{totalSessions}</div>
            <p className="text-xs text-muted-foreground">Currently monitored</p>
          </CardContent>
        </Card>

        <Card className="bg-card">
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium">Critical Alerts</CardTitle>
            <ShieldAlert className="h-4 w-4 text-destructive" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold text-destructive">{criticalAlertsCount}</div>
            <p className="text-xs text-muted-foreground">Recent critical events</p>
          </CardContent>
        </Card>

        <Card className="bg-card">
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium">Average Risk</CardTitle>
            <Activity className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{(avgRisk * 100).toFixed(1)}%</div>
            <p className="text-xs text-muted-foreground">Aggregate risk score</p>
          </CardContent>
        </Card>

        <Card className="bg-card">
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium">High Risk Flows</CardTitle>
            <AlertTriangle className="h-4 w-4 text-warn" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{highRiskFlows}</div>
            <p className="text-xs text-muted-foreground">Sessions &ge; 0.7 risk</p>
          </CardContent>
        </Card>
      </div>

      {/* Middle Dashboard Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <Card className="col-span-1 bg-card flex flex-col">
          <CardHeader>
            <CardTitle className="text-sm font-medium flex items-center gap-2">
              <Activity className="h-4 w-4 text-primary" /> Current Risk Level
            </CardTitle>
            <CardDescription>Overall live capture risk</CardDescription>
          </CardHeader>
          <CardContent className="flex-1 flex justify-center items-center py-6">
            <RiskGauge score={avgRisk} size={220} />
          </CardContent>
        </Card>

        <Card className="col-span-1 bg-card flex flex-col">
          <CardHeader>
            <CardTitle className="text-sm font-medium flex items-center gap-2">
              <PieChartIcon className="h-4 w-4 text-primary" /> Traffic Distribution
            </CardTitle>
            <CardDescription>Live traffic profiles</CardDescription>
          </CardHeader>
          <CardContent className="flex-1 min-h-[220px]">
            {trafficData.length > 0 ? (
              <div className="w-full h-full min-h-[220px]">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={trafficData}
                      innerRadius={60}
                      outerRadius={80}
                      paddingAngle={5}
                      dataKey="value"
                      stroke="none"
                    >
                      {trafficData.map((entry, index) => (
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
              </div>
            ) : (
              <div className="w-full h-full flex items-center justify-center text-sm text-muted-foreground">
                Waiting for traffic data...
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="col-span-1 bg-card flex flex-col">
          <CardHeader>
            <CardTitle className="text-sm font-medium flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-primary" /> Latest Alerts
            </CardTitle>
            <CardDescription>Recent security events</CardDescription>
          </CardHeader>
          <CardContent className="flex-1 overflow-y-auto max-h-[260px] pr-2 space-y-4">
            {alerts.length === 0 ? (
              <div className="flex h-full items-center justify-center text-sm text-muted-foreground">
                No alerts detected.
              </div>
            ) : (
              alerts.map(alert => (
                <div key={alert.id} className="flex flex-col space-y-1 border-b border-border/50 pb-3 last:border-0">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-destructive">{alert.severity}</span>
                    <span className="text-[10px] text-muted-foreground font-mono">
                      {new Date(alert.timestamp).toLocaleTimeString()}
                    </span>
                  </div>
                  <p className="text-sm text-card-foreground">{alert.message}</p>
                </div>
              ))
            )}
          </CardContent>
        </Card>
      </div>

      {/* Bottom Row - Sessions Table */}
      <Card className="bg-card">
        <CardHeader>
          <CardTitle className="text-sm font-medium flex items-center gap-2">
            <Zap className="h-4 w-4 text-primary" /> Live Sessions
          </CardTitle>
          <CardDescription>Real-time monitored IPsec handshakes and ESP flows.</CardDescription>
        </CardHeader>
        <CardContent>
          <SessionTable sessions={sessions} />
        </CardContent>
      </Card>
    </div>
  );
}
