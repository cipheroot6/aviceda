"use client";

import React, { useEffect, useState, useMemo } from "react";
import { RiskGauge } from "@/components/RiskGauge";
import { SessionTable, Session } from "@/components/SessionTable";
import { Activity, Zap, ShieldAlert, AlertTriangle, PieChart as PieChartIcon, Network, Play, Pause, Trash2 } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip as RechartsTooltip, AreaChart, Area, XAxis, YAxis } from "recharts";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";
import { API_BASE } from "@/lib/api";
import { liveSessionsStore, liveAlertsStore, clearStore } from "@/lib/liveStore";

interface Alert {
  id: string;
  message: string;
  severity: "HIGH" | "CRITICAL";
  timestamp: string;
}

export default function Home() {
  const [liveSessions, setLiveSessions] = useState<Session[]>(() => [...liveSessionsStore] as unknown as Session[]);
  const [liveAlerts, setLiveAlerts] = useState<Alert[]>(() => [...liveAlertsStore] as unknown as Alert[]);
  
  const [snapshotSessions, setSnapshotSessions] = useState<Session[]>([]);
  const [snapshotAlerts, setSnapshotAlerts] = useState<Alert[]>([]);
  const [isPaused, setIsPaused] = useState(false);

  useEffect(() => {
    // When returning to this page from another route, we automatically have the 
    // latest sessions from the in-memory liveStore via the initial state above!
    // No need to fetch historicals from the database.

    const handleWsMessage = (event: Event) => {
      const data = (event as CustomEvent).detail;
      
      if (data.event === "session_update") {
        setLiveSessions((prev) => {
          const idx = prev.findIndex((s) => s.session_id === data.session_id);
          if (idx >= 0) {
            const newSessions = [...prev];
            newSessions[idx] = { ...newSessions[idx], ...data };
            return newSessions;
          }
          // Keep up to 5000 sessions in the live feed to prevent unbounded memory growth
          // but allow enough to capture full attack storms
          return [data, ...prev].slice(0, 5000);
        });
        
        if (data.top_alert && data.risk_score >= 0.7) {
          setLiveAlerts((prev) => {
            const ts = data.timestamp || new Date().toISOString();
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
            ].slice(0, 20);
          });
        }
      } else if (data.event === "flow_update") {
        setLiveSessions((prev) => 
          prev.map((session) => {
            const isMatch = 
              (session.src_ip === data.src_ip && session.dst_ip === data.dst_ip) ||
              (session.src_ip === data.dst_ip && session.dst_ip === data.src_ip);
            
            if (isMatch) {
              const currentFlows = session.flows || [];
              const flowIndex = currentFlows.findIndex(f => f.flow_id === data.flow_id);
              const newFlows = [...currentFlows];
              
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

  const togglePause = () => {
    if (!isPaused) {
      setSnapshotSessions(liveSessions);
      setSnapshotAlerts(liveAlerts);
    }
    setIsPaused(!isPaused);
  };

  const clearFeed = () => {
    setLiveSessions([]);
    setLiveAlerts([]);
    setSnapshotSessions([]);
    setSnapshotAlerts([]);
  };

  const displaySessions = isPaused ? snapshotSessions : liveSessions;
  const displayAlerts = isPaused ? snapshotAlerts : liveAlerts;

  const totalSessions = displaySessions.length;
  const criticalAlertsCount = displayAlerts.filter(a => a.severity === 'CRITICAL').length;
  const avgRisk = totalSessions > 0 ? displaySessions.reduce((acc, s) => acc + s.risk_score, 0) / totalSessions : 0;
  const elevatedRiskSessions = displaySessions.filter(s => s.risk_score >= 0.35).length;

  const riskTimeline = useMemo(() => {
    return [...displaySessions]
      .sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime())
      .map((s, i) => ({
        id: i,
        time: new Date(s.timestamp).toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' }),
        risk: Math.round(s.risk_score * 100)
      }));
  }, [displaySessions]);

  const protocolData = useMemo(() => {
    let v1 = 0, v2 = 0;
    displaySessions.forEach(s => s.ike_version === 1 ? v1++ : v2++);
    return [
      { name: "IKEv1", value: v1, fill: "#ef4444" },
      { name: "IKEv2", value: v2, fill: "#10b981" }
    ].filter(d => d.value > 0);
  }, [displaySessions]);

  return (
    <div className="flex flex-col bg-background p-6 lg:p-8 space-y-3">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-2 space-y-1">
        <div>
          <h1 className="text-xl font-bold tracking-tight">Live Capture Feed</h1>
          <p className="text-xs text-muted-foreground">Real-time analysis of IPsec handshakes and ESP flows.</p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" onClick={togglePause} className="h-8 text-xs">
            {isPaused ? <Play className="h-3 w-3 mr-1" /> : <Pause className="h-3 w-3 mr-1" />}
            {isPaused ? 'Resume Feed' : 'Pause Feed'}
          </Button>
          <Button variant="destructive" size="sm" onClick={clearFeed} className="h-8 text-xs bg-red-950 text-red-400 hover:bg-red-900 border-0">
            <Trash2 className="h-3 w-3 mr-1" /> Clear
          </Button>
        </div>
      </div>

      {/* Top Row - KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
        <Card className="bg-card">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 p-3 pb-1">
            <CardTitle className="text-xs font-medium">Active Sessions</CardTitle>
            <Network className="h-3 w-3 text-muted-foreground" />
          </CardHeader>
          <CardContent className="p-3 pt-0">
            <div className="text-xl font-bold">{totalSessions}</div>
            <p className="text-[10px] text-muted-foreground mt-1">Currently monitored</p>
          </CardContent>
        </Card>
        <Card className="bg-card">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 p-3 pb-1">
            <CardTitle className="text-xs font-medium">Critical Alerts</CardTitle>
            <ShieldAlert className="h-3 w-3 text-red-500" />
          </CardHeader>
          <CardContent className="p-3 pt-0">
            <div className="text-xl font-bold text-red-500">{criticalAlertsCount}</div>
            <p className="text-[10px] text-muted-foreground mt-1">Recent critical events</p>
          </CardContent>
        </Card>
        <Card className="bg-card">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 p-3 pb-1">
            <CardTitle className="text-xs font-medium">Average Risk</CardTitle>
            <Activity className="h-3 w-3 text-muted-foreground" />
          </CardHeader>
          <CardContent className="p-3 pt-0">
            <div className="text-xl font-bold">{(avgRisk * 100).toFixed(1)}%</div>
            <p className="text-[10px] text-muted-foreground mt-1">Aggregate risk score</p>
          </CardContent>
        </Card>
        <Card className="bg-card">
          <CardHeader className="flex flex-row items-center justify-between space-y-0 p-3 pb-1">
            <CardTitle className="text-xs font-medium">Elevated Risk</CardTitle>
            <AlertTriangle className="h-3 w-3 text-amber-500" />
          </CardHeader>
          <CardContent className="p-3 pt-0">
            <div className="text-xl font-bold">{elevatedRiskSessions}</div>
            <p className="text-[10px] text-muted-foreground mt-1">Sessions &ge; 0.35 risk</p>
          </CardContent>
        </Card>
      </div>

      {/* Middle Row - Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-4 gap-3">
        {/* Risk Gauge */}
        <Card className="col-span-1 bg-card flex flex-col">
          <CardHeader className="p-3 pb-0">
            <CardTitle className="text-xs font-medium flex items-center gap-2">
              <Activity className="h-3 w-3 text-muted-foreground" /> Current Risk Level
            </CardTitle>
          </CardHeader>
          <CardContent className="flex-1 flex items-center justify-center p-3">
            <RiskGauge score={avgRisk} />
          </CardContent>
        </Card>

        {/* Live Risk Velocity */}
        <Card className="col-span-1 lg:col-span-2 bg-card flex flex-col">
          <CardHeader className="p-3 pb-0">
            <CardTitle className="text-xs font-medium flex items-center gap-2">
              <Zap className="h-3 w-3 text-muted-foreground" /> Live Risk Velocity
            </CardTitle>
          </CardHeader>
          <CardContent className="flex-1 min-h-[140px] p-3 pt-6">
            {riskTimeline.length > 0 ? (
              <div className="w-full h-full min-h-[140px]">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={riskTimeline} margin={{ top: 5, right: 20, left: -20, bottom: 0 }}>
                    <defs>
                      <linearGradient id="colorRisk" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#ef4444" stopOpacity={0.3}/>
                        <stop offset="95%" stopColor="#ef4444" stopOpacity={0}/>
                      </linearGradient>
                    </defs>
                    <XAxis dataKey="time" tick={{ fill: '#a1a1aa', fontSize: 10 }} axisLine={false} tickLine={false} tickMargin={10} minTickGap={30} />
                    <YAxis domain={[0, 100]} tick={{ fill: '#a1a1aa', fontSize: 10 }} axisLine={false} tickLine={false} tickMargin={10} />
                    <RechartsTooltip 
                      labelFormatter={(label, payloads) => {
                        if (payloads && payloads.length > 0) {
                          return payloads[0].payload.time;
                        }
                        return label;
                      }}
                      contentStyle={{ backgroundColor: '#09090b', border: '1px solid #27272a', color: '#fafafa', borderRadius: '4px', fontSize: '10px', padding: '4px' }} 
                      itemStyle={{ color: '#ef4444' }} 
                      labelStyle={{ color: '#a1a1aa' }}
                    />
                    <Area type="monotone" dataKey="risk" stroke="#ef4444" fillOpacity={1} fill="url(#colorRisk)" strokeWidth={2} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            ) : (
              <div className="w-full h-full flex items-center justify-center text-xs text-muted-foreground">Waiting for data...</div>
            )}
          </CardContent>
        </Card>

        {/* Protocol Distribution Redesign */}
        <Card className="col-span-1 bg-card flex flex-col relative overflow-hidden">
          <CardHeader className="p-3 pb-0">
            <CardTitle className="text-xs font-medium flex items-center gap-2 text-muted-foreground uppercase tracking-wider">
              <Network className="h-3 w-3 text-primary" /> Protocol Split
            </CardTitle>
          </CardHeader>
          <CardContent className="flex-1 p-3 flex flex-col justify-between">
            {protocolData.length > 0 ? (
              <>
                <div className="relative w-full h-[120px] mb-2 mt-2">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie 
                        data={protocolData} 
                        cx="50%" 
                        cy="50%" 
                        innerRadius={42} 
                        outerRadius={56} 
                        paddingAngle={3} 
                        dataKey="value" 
                        stroke="none"
                        cornerRadius={2}
                      >
                        {protocolData.map((entry, index) => <Cell key={`cell-${index}`} fill={entry.fill} />)}
                      </Pie>
                      <RechartsTooltip 
                        contentStyle={{ backgroundColor: '#09090b', border: '1px solid #27272a', color: '#fafafa', borderRadius: '6px', fontSize: '11px', padding: '6px 10px', boxShadow: '0 4px 6px -1px rgb(0 0 0 / 0.1)' }} 
                        itemStyle={{ color: '#fafafa' }} 
                        cursor={false}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                  <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
                    <span className="text-2xl font-bold text-foreground">{totalSessions}</span>
                    <span className="text-[9px] text-muted-foreground uppercase tracking-widest">Total</span>
                  </div>
                </div>
                
                <div className="flex flex-col gap-2 mt-auto pb-1">
                  {protocolData.map((entry, i) => (
                    <div key={i} className="flex items-center justify-between text-xs">
                      <div className="flex items-center gap-2">
                        <div className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: entry.fill }} />
                        <span className="text-muted-foreground font-medium">{entry.name}</span>
                      </div>
                      <div className="flex items-center gap-2 font-medium">
                        <span>{entry.value}</span>
                        <span className="text-muted-foreground w-8 text-right opacity-60">
                          {Math.round((entry.value / totalSessions) * 100)}%
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              </>
            ) : (
              <div className="w-full h-full flex flex-col items-center justify-center text-xs text-muted-foreground">
                <PieChartIcon className="h-8 w-8 mb-2 opacity-20" />
                No session data
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Bottom Row - Sessions Table */}
      <Card className="bg-card">
        <CardHeader className="p-3 pb-1 flex flex-row items-center justify-between">
          <div className="flex items-center gap-2">
            <Zap className={cn("h-3 w-3", isPaused ? "text-muted-foreground" : "text-primary")} /> 
            <CardTitle className="text-xs font-medium">Live Sessions</CardTitle>
            {isPaused && <Badge variant="secondary" className="font-mono text-[9px] px-1 py-0 h-4">PAUSED</Badge>}
          </div>
        </CardHeader>
        <CardContent className="p-0 border-t border-border/50">
          <SessionTable sessions={displaySessions} />
        </CardContent>
      </Card>
    </div>
  );
}
