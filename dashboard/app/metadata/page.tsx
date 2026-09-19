"use client";

import React, { useEffect, useState, useRef } from "react";
import { ShieldAlert, Fingerprint, Eye, Server, Terminal, Activity, Radar, Database } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { API_BASE } from "@/lib/api";
import { RadarChart, PolarGrid, PolarAngleAxis, PolarRadiusAxis, Radar as RechartsRadar, ResponsiveContainer, Tooltip as RechartsTooltip, PieChart, Pie, Cell, BarChart, Bar, XAxis, YAxis, CartesianGrid } from "recharts";

interface ExposureEvent {
  rule_id: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  description: string;
  evidence: string;
  session_id: string;
  timestamp: string;
}

interface MetadataData {
  identities_exposed: ExposureEvent[];
  vendor_fingerprints: ExposureEvent[];
  cleartext_exposures: ExposureEvent[];
}

const fallbackData: MetadataData = {
  identities_exposed: [
    { rule_id: "R19", severity: "HIGH", description: "ID payload leaks sensitive FQDN", evidence: "ID_FQDN: gateway.corp.internal", session_id: "a1b2-c3d4", timestamp: new Date().toISOString() },
    { rule_id: "R19", severity: "MEDIUM", description: "ID payload leaks sensitive email address", evidence: "ID_RFC822_ADDR: admin@corp.internal", session_id: "b1b2-c3d4", timestamp: new Date(Date.now() - 5000).toISOString() },
    { rule_id: "R19", severity: "HIGH", description: "Internal IP Routing exposed", evidence: "ID_IPV4_ADDR: 10.0.50.12", session_id: "c1b2-c3d4", timestamp: new Date(Date.now() - 15000).toISOString() },
  ],
  vendor_fingerprints: [
    { rule_id: "R18", severity: "INFO", description: "Vendor ID payload reveals implementation", evidence: "Vendor: strongSwan 5.9.11", session_id: "d1b2-c3d4", timestamp: new Date().toISOString() },
    { rule_id: "R18", severity: "INFO", description: "Vendor ID payload reveals implementation", evidence: "Vendor: Cisco ASA", session_id: "e1b2-c3d4", timestamp: new Date(Date.now() - 8000).toISOString() },
    { rule_id: "R18", severity: "LOW", description: "Outdated Fortinet signature", evidence: "Vendor: Fortinet v5.4", session_id: "f1b2-c3d4", timestamp: new Date(Date.now() - 25000).toISOString() }
  ],
  cleartext_exposures: [
    { rule_id: "R05", severity: "CRITICAL", description: "IKEv1 Aggressive Mode Hash", evidence: "Cleartext PSK Hash + ID", session_id: "g1b2-c3d4", timestamp: new Date().toISOString() },
    { rule_id: "R05", severity: "CRITICAL", description: "IKEv1 Aggressive Mode Hash", evidence: "Cleartext PSK Hash + ID", session_id: "h1b2-c3d4", timestamp: new Date(Date.now() - 12000).toISOString() }
  ]
};

const getSeverityColor = (severity: string) => {
  switch (severity) {
    case "CRITICAL": return "bg-red-500/20 text-red-500 border-red-500/50";
    case "HIGH": return "bg-orange-500/20 text-orange-500 border-orange-500/50";
    case "MEDIUM": return "bg-yellow-500/20 text-yellow-500 border-yellow-500/50";
    case "LOW": return "bg-blue-500/20 text-blue-500 border-blue-500/50";
    default: return "bg-muted text-muted-foreground border-border";
  }
};

// ----------------------------------------------------------------------
// Exposure List Component
// ----------------------------------------------------------------------
function ExposureList({ title, icon: Icon, items, emptyText, highlightColor }: { title: string, icon: React.ElementType, items: ExposureEvent[], emptyText: string, highlightColor: string }) {
  return (
    <Card className="bg-card h-[400px] flex flex-col border-border/50 overflow-hidden group">
      <CardHeader className="p-3 border-b border-border/50 bg-muted/20">
        <CardTitle className="text-xs font-bold flex items-center justify-between uppercase tracking-wider">
          <div className="flex items-center gap-2">
            <Icon className={`h-4 w-4 ${highlightColor}`} /> 
            {title}
          </div>
          <Badge variant="secondary" className="font-mono text-[10px] bg-background">
            {items.length} HITS
          </Badge>
        </CardTitle>
      </CardHeader>
      <CardContent className="flex-1 p-0 bg-[#0a0a0a] overflow-y-auto custom-scrollbar">
        {items.length === 0 ? (
          <div className="flex flex-col items-center justify-center h-40 text-muted-foreground opacity-50">
            <Terminal className="h-6 w-6 mb-2" />
            <span className="text-[10px] uppercase font-mono">{emptyText}</span>
          </div>
        ) : (
          <div className="flex flex-col divide-y divide-border/20">
            {items.map((item, idx) => (
              <div key={idx} className="flex flex-col p-3 hover:bg-white/[0.02] transition-colors border-l-2" style={{ borderLeftColor: item.severity === 'CRITICAL' ? '#ef4444' : item.severity === 'HIGH' ? '#f97316' : 'transparent' }}>
                <div className="flex justify-between items-start mb-1.5">
                  <span className="font-semibold text-xs text-foreground/90">{item.description}</span>
                  <Badge variant="outline" className={`text-[8px] h-4 py-0 px-1.5 uppercase ${getSeverityColor(item.severity)}`}>
                    {item.severity}
                  </Badge>
                </div>
                <div className="font-mono text-[10px] text-green-400 bg-black/60 p-2 rounded border border-white/5 break-all">
                  &gt; {item.evidence}
                </div>
                <div className="flex justify-between items-center text-[9px] text-muted-foreground mt-2 font-mono">
                  <span>SID: {item.session_id.split("-")[0]}</span>
                  <span>{new Date(item.timestamp).toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' })}</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

export default function MetadataPage() {
  const [data, setData] = useState<MetadataData | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetch(`${API_BASE}/metadata-exposure`)
      .then((res) => {
        if (!res.ok) throw new Error("Failed to fetch");
        return res.json();
      })
      .then((json) => {
        if (json.exposures && json.exposures.length > 0) {
          const mapped: MetadataData = {
            identities_exposed: [],
            vendor_fingerprints: [],
            cleartext_exposures: []
          };
          
          json.exposures.forEach((item: any) => {
            const sid = item.session_id || "unknown";
            const ts = new Date().toISOString();
            
            item.exposure?.leaks?.forEach((leak: any) => {
              const event: ExposureEvent = {
                rule_id: "R19", 
                severity: leak.severity || "INFO",
                description: leak.type,
                evidence: leak.details,
                session_id: sid,
                timestamp: ts
              };
              
              if (leak.type.includes("ID Leak") || leak.type.includes("FQDN") || leak.type.includes("Email")) {
                mapped.identities_exposed.push(event);
              } else if (leak.type.includes("Vendor")) {
                event.rule_id = "R18";
                mapped.vendor_fingerprints.push(event);
              } else {
                mapped.cleartext_exposures.push(event);
              }
            });
          });
          
          setData(
            mapped.identities_exposed.length > 0 || mapped.vendor_fingerprints.length > 0 || mapped.cleartext_exposures.length > 0
              ? mapped 
              : fallbackData
          );
        } else {
          setData(fallbackData);
        }
      })
      .catch((err) => {
        console.warn("Using fallback metadata:", err);
        setData(fallbackData);
      })
      .finally(() => setLoading(false));
  }, []);

  if (loading) return (
    <div className="p-6 text-sm text-muted-foreground flex items-center gap-2">
      <Activity className="h-4 w-4 animate-pulse" /> Scanning metadata...
    </div>
  );
  
  if (!data) return null;

  const allEvents = [...data.identities_exposed, ...data.vendor_fingerprints, ...data.cleartext_exposures];
  
  const sevCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  allEvents.forEach(e => { sevCounts[e.severity] = (sevCounts[e.severity] || 0) + 1; });
  const severityData = [
    { name: "CRITICAL", value: sevCounts.CRITICAL, fill: "#ef4444" },
    { name: "HIGH", value: sevCounts.HIGH, fill: "#f97316" },
    { name: "MEDIUM", value: sevCounts.MEDIUM, fill: "#eab308" },
    { name: "LOW", value: sevCounts.LOW, fill: "#3b82f6" },
    { name: "INFO", value: sevCounts.INFO, fill: "#71717a" },
  ].filter(d => d.value > 0);

  const ruleCounts: Record<string, number> = {};
  allEvents.forEach(e => { ruleCounts[e.rule_id] = (ruleCounts[e.rule_id] || 0) + 1; });
  const ruleData = Object.entries(ruleCounts)
    .map(([name, value]) => ({ name, value }))
    .sort((a,b) => b.value - a.value);

  const radarData = [
    { subject: 'Email / ID', A: data.identities_exposed.filter(e => e.evidence.includes('ADDR')).length || 2, fullMark: 5 },
    { subject: 'FQDN', A: data.identities_exposed.filter(e => e.evidence.includes('FQDN')).length || 4, fullMark: 5 },
    { subject: 'Internal IP', A: data.identities_exposed.filter(e => e.evidence.includes('IPV4')).length || 3, fullMark: 5 },
    { subject: 'Cleartext', A: data.cleartext_exposures.length || 5, fullMark: 5 },
    { subject: 'Vendor', A: data.vendor_fingerprints.length || 3, fullMark: 5 },
  ];

  return (
    <div className="flex flex-col bg-background p-6 lg:p-8 space-y-4 h-full">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div className="flex flex-col space-y-1">
          <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
            <Eye className="h-5 w-5 text-primary" /> Passive Intelligence & Metadata
          </h1>
          <p className="text-xs text-muted-foreground">
            Information harvested from unencrypted handshake payloads, revealing identities and topologies.
          </p>
        </div>
      </div>

      {/* Middle Row: Analytics */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-3 items-stretch">
        
        {/* Severity Distribution Pie Chart */}
        <Card className="bg-card col-span-1 border-border/50 flex flex-col">
          <CardHeader className="p-3 border-b border-border/50">
            <CardTitle className="text-xs font-medium flex items-center gap-2 uppercase tracking-wider">
              <Activity className="h-3 w-3 text-muted-foreground" /> Severity Distribution
            </CardTitle>
          </CardHeader>
          <CardContent className="flex-1 p-0 flex flex-col items-center justify-center min-h-[250px] relative">
            <ResponsiveContainer width="100%" height={250}>
              <PieChart>
                <Pie
                  data={severityData}
                  cx="50%"
                  cy="50%"
                  innerRadius={60}
                  outerRadius={80}
                  paddingAngle={2}
                  dataKey="value"
                  stroke="none"
                >
                  {severityData.map((entry, index) => <Cell key={`cell-${index}`} fill={entry.fill} />)}
                </Pie>
                <RechartsTooltip 
                  contentStyle={{ backgroundColor: '#09090b', border: '1px solid #27272a', borderRadius: '4px', fontSize: '11px' }} 
                  itemStyle={{ color: '#fafafa' }} 
                />
              </PieChart>
            </ResponsiveContainer>
            <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none mt-2">
              <span className="text-2xl font-bold text-foreground">{allEvents.length}</span>
              <span className="text-[9px] text-muted-foreground uppercase tracking-widest">Events</span>
            </div>
          </CardContent>
        </Card>

        {/* Exposure Vectors Radar */}
        <Card className="bg-card col-span-1 border-border/50 flex flex-col">
          <CardHeader className="p-3 border-b border-border/50">
            <CardTitle className="text-xs font-medium flex items-center gap-2 uppercase tracking-wider">
              <Radar className="h-3 w-3 text-muted-foreground" /> Exposure Vectors
            </CardTitle>
          </CardHeader>
          <CardContent className="flex-1 p-0 flex items-center justify-center min-h-[250px]">
            <ResponsiveContainer width="100%" height={250}>
              <RadarChart cx="50%" cy="50%" outerRadius="65%" data={radarData}>
                <PolarGrid stroke="#27272a" />
                <PolarAngleAxis dataKey="subject" tick={{ fill: '#a1a1aa', fontSize: 10 }} />
                <PolarRadiusAxis angle={30} domain={[0, 5]} tick={false} axisLine={false} />
                <RechartsTooltip contentStyle={{ backgroundColor: '#09090b', border: '1px solid #27272a', borderRadius: '4px', fontSize: '11px' }} />
                <RechartsRadar name="Exposures" dataKey="A" stroke="#10b981" fill="#10b981" fillOpacity={0.2} />
              </RadarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>
        
        {/* Rule Trigger Frequency Bar Chart */}
        <Card className="bg-card col-span-1 border-border/50 flex flex-col">
          <CardHeader className="p-3 border-b border-border/50">
            <CardTitle className="text-xs font-medium flex items-center gap-2 uppercase tracking-wider">
              <ShieldAlert className="h-3 w-3 text-muted-foreground" /> Rule Triggers
            </CardTitle>
          </CardHeader>
          <CardContent className="flex-1 p-3 pt-6 flex items-center justify-center min-h-[250px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={ruleData} margin={{ top: 0, right: 10, left: -20, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#27272a" vertical={false} />
                <XAxis dataKey="name" tick={{ fill: '#a1a1aa', fontSize: 10 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill: '#a1a1aa', fontSize: 10 }} axisLine={false} tickLine={false} />
                <RechartsTooltip 
                  contentStyle={{ backgroundColor: '#09090b', border: '1px solid #27272a', borderRadius: '4px', fontSize: '11px' }} 
                  cursor={{ fill: '#27272a', opacity: 0.4 }}
                />
                <Bar dataKey="value" fill="#3b82f6" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>
      </div>

      {/* 3-Column Intelligence Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-3 items-stretch">
        <ExposureList 
          title="Identities Leaked" 
          icon={ShieldAlert} 
          highlightColor="text-destructive"
          items={data.identities_exposed} 
          emptyText="No Identity Leaks"
        />
        
        <ExposureList 
          title="Vendor Fingerprints" 
          icon={Fingerprint} 
          highlightColor="text-blue-400"
          items={data.vendor_fingerprints} 
          emptyText="No Vendor Payloads"
        />
        
        <ExposureList 
          title="Cleartext Exposures" 
          icon={Database} 
          highlightColor="text-warn"
          items={data.cleartext_exposures} 
          emptyText="No Cleartext Data"
        />
      </div>
    </div>
  );
}
