"use client";

import React, { useEffect, useState, useMemo } from "react";
import { RiskGauge } from "@/components/RiskGauge";
import { SessionTable, Session } from "@/components/SessionTable";
import { Activity, Zap, ShieldAlert, AlertTriangle, PieChart as PieChartIcon, Network, ShieldCheck, Play, Pause, Trash2 } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip as RechartsTooltip, Legend, AreaChart, Area, XAxis, YAxis } from "recharts";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

interface Alert {
  id: string;
  message: string;
  severity: "HIGH" | "CRITICAL";
  timestamp: string;
}

export default function Home() {
  const [liveSessions, setLiveSessions] = useState<Session[]>([]);
  const [liveAlerts, setLiveAlerts] = useState<Alert[]>([]);
  
  const [snapshotSessions, setSnapshotSessions] = useState<Session[]>([]);
  const [snapshotAlerts, setSnapshotAlerts] = useState<Alert[]>([]);
  const [isPaused, setIsPaused] = useState(false);

  useEffect(() => {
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
          return [data, ...prev].slice(0, 50);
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
  const highRiskFlows = displaySessions.filter(s => s.risk_score >= 0.7).length;

  const riskTimeline = useMemo(() => {
    return [...displaySessions]
      .sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime())
      .map(s => ({
        time: new Date(s.timestamp).toLocaleTimeString([], { hour12: false, minute: '2-digit', second: '2-digit' }),
        risk: Math.round(s.risk_score * 100)
      }));
  }, [displaySessions]);

  const protocolData = useMemo(() => {
    let v1 = 0, v2 = 0;
    displaySessions.forEach(s => s.ike_version === 1 ? v1++ : v2++);
    return [
      { name: "IKEv1 (Legacy/Risk)", value: v1, fill: "#ef4444" },
      { name: "IKEv2 (Secure)", value: v2, fill: "#22c55e" }
    ].filter(d => d.value > 0);
  }, [displaySessions]);

  return (
    <div className="flex flex-col bg-background p-4 space-y-3">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-2 space-y-1">
        <div>
          <h1 className="text-lg font-bold tracking-tight">Live Capture Feed</h1>
          <p className="text-xs text-muted-foreground">Real-time analysis of IPsec handshakes and ESP flows.</p>
        </div>
        <div className="flex items-center gap-2">
          <Button 
            size="sm"
            variant={isPaused ? "default" : "secondary"} 
            onClick={togglePause}
            className={cn("flex items-center gap-2 h-8 text-xs transition-all", isPaused && "bg-primary text-primary-foreground")}
          >
            {isPaused ? <Play className="h-3 w-3" /> : <Pause className="h-3 w-3" />}
            {isPaused ? "Resume Feed" : "Pause Feed"}
          </Button>
          <Button 
            size="sm"
            variant="outline" 
            onClick={clearFeed}
            className="flex items-center gap-2 h-8 text-xs border-destructive/30 text-destructive hover:bg-destructive/10 hover:text-destructive"
          >
            <Trash2 className="h-3 w-3" />
            Clear
          </Button>
        </div>
      </div>

      {/* KPI Metrics Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
        <Card className="bg-card">
          <CardHeader className="flex flex-row items-center justify-between p-3 pb-1">
            <CardTitle className="text-xs font-medium">Active Sessions</CardTitle>
            <Network className="h-3 w-3 text-muted-foreground" />
          </CardHeader>
          <CardContent className="p-3 pt-0">
            <div className="text-lg font-bold">{totalSessions}</div>
            <p className="text-[10px] text-muted-foreground">Currently monitored</p>
          </CardContent>
        </Card>

        <Card className="bg-card">
          <CardHeader className="flex flex-row items-center justify-between p-3 pb-1">
            <CardTitle className="text-xs font-medium">Critical Alerts</CardTitle>
            <ShieldAlert className="h-3 w-3 text-destructive" />
          </CardHeader>
          <CardContent className="p-3 pt-0">
            <div className="text-lg font-bold text-destructive">{criticalAlertsCount}</div>
            <p className="text-[10px] text-muted-foreground">Recent critical events</p>
          </CardContent>
        </Card>

        <Card className="bg-card">
          <CardHeader className="flex flex-row items-center justify-between p-3 pb-1">
            <CardTitle className="text-xs font-medium">Average Risk</CardTitle>
            <Activity className="h-3 w-3 text-muted-foreground" />
          </CardHeader>
          <CardContent className="p-3 pt-0">
            <div className="text-lg font-bold">{(avgRisk * 100).toFixed(1)}%</div>
            <p className="text-[10px] text-muted-foreground">Aggregate risk score</p>
          </CardContent>
        </Card>

        <Card className="bg-card">
          <CardHeader className="flex flex-row items-center justify-between p-3 pb-1">
            <CardTitle className="text-xs font-medium">High Risk Flows</CardTitle>
            <AlertTriangle className="h-3 w-3 text-warn" />
          </CardHeader>
          <CardContent className="p-3 pt-0">
            <div className="text-lg font-bold">{highRiskFlows}</div>
            <p className="text-[10px] text-muted-foreground">Sessions &ge; 0.7 risk</p>
          </CardContent>
        </Card>
      </div>

      {/* Analytics Dashboard Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-4 gap-3">
        {/* Risk Gauge */}
        <Card className="col-span-1 bg-card flex flex-col">
          <CardHeader className="p-3 pb-1">
            <CardTitle className="text-xs font-medium flex items-center gap-2">
              <Activity className="h-3 w-3 text-primary" /> Current Risk Level
            </CardTitle>
          </CardHeader>
          <CardContent className="flex-1 flex justify-center items-center p-3">
            <RiskGauge score={avgRisk} size={140} />
          </CardContent>
        </Card>

        {/* Live Risk Velocity */}
        <Card className="col-span-1 lg:col-span-2 bg-card flex flex-col">
          <CardHeader className="p-3 pb-1">
            <CardTitle className="text-xs font-medium flex items-center gap-2">
              <Activity className="h-3 w-3 text-primary" /> Live Risk Velocity
            </CardTitle>
          </CardHeader>
          <CardContent className="flex-1 min-h-[140px] p-3">
            {riskTimeline.length > 0 ? (
              <div className="w-full h-full min-h-[140px]">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={riskTimeline} margin={{ top: 5, right: 0, left: 0, bottom: 0 }}>
                    <defs>
                      <linearGradient id="colorRisk" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#ef4444" stopOpacity={0.4}/>
                        <stop offset="95%" stopColor="#ef4444" stopOpacity={0}/>
                      </linearGradient>
                    </defs>
                    <XAxis dataKey="time" hide />
                    <YAxis domain={[0, 100]} hide />
                    <RechartsTooltip 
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

        {/* Protocol Distribution */}
        <Card className="col-span-1 bg-card flex flex-col">
          <CardHeader className="p-3 pb-1">
            <CardTitle className="text-xs font-medium flex items-center gap-2">
              <Network className="h-3 w-3 text-primary" /> Protocol Split
            </CardTitle>
          </CardHeader>
          <CardContent className="flex-1 min-h-[140px] p-3">
            {protocolData.length > 0 ? (
              <div className="w-full h-full min-h-[140px]">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie data={protocolData} cx="50%" cy="45%" innerRadius={35} outerRadius={50} paddingAngle={2} dataKey="value" stroke="none">
                      {protocolData.map((entry, index) => <Cell key={`cell-${index}`} fill={entry.fill} />)}
                    </Pie>
                    <RechartsTooltip contentStyle={{ backgroundColor: '#09090b', border: '1px solid #27272a', color: '#fafafa', borderRadius: '4px', fontSize: '10px', padding: '4px' }} itemStyle={{ color: '#fafafa' }} />
                    <Legend verticalAlign="bottom" align="center" layout="horizontal" iconType="circle" wrapperStyle={{ color: '#fafafa', fontSize: '10px' }} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            ) : (
              <div className="w-full h-full flex items-center justify-center text-xs text-muted-foreground">No sessions</div>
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
