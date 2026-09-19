"use client";

import React, { useEffect, useState } from "react";
import { useParams, useRouter } from "next/navigation";
import { ArrowLeft, ShieldAlert, FileJson, Layers, Calculator, Network, Activity } from "lucide-react";
import Link from "next/link";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { API_BASE } from "@/lib/api";

interface Transform {
  type: string;
  name: string;
}

interface Proposal {
  transforms: Transform[];
}

interface RuleHit {
  rule_id: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  description: string;
  evidence: string;
  remediation?: string;
}

interface FlowData {
  flow_id: string;
  spi: string;
  src_ip: string;
  dst_ip: string;
  pkt_count: number;
  byte_count: number;
  traffic_type?: string;
  cipher_mode?: string;
}

interface SessionData {
  session_id: string;
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  ike_version: number;
  exchange_type_name: string;
  risk_score: number;
  rule_score: number;
  ike_anomaly: number;
  esp_penalty: number;
  rule_hits: RuleHit[];
  proposals: Proposal[];
  model_a_score?: number;
  flows?: FlowData[]; // We'll populate this manually
}

export default function SessionDetailPage() {
  const params = useParams();
  const id = params.id as string;
  const router = useRouter();
  
  const [session, setSession] = useState<SessionData | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;

    const fetchAll = async () => {
      try {
        const res = await fetch(`${API_BASE}/sessions/${id}`);
        if (!res.ok) throw new Error("Not found");
        const data = await res.json();
        
        if (data.ike_anomaly !== undefined) {
          data.model_a_score = data.ike_anomaly;
        }

        // Fetch flows to associate them
        const flowsRes = await fetch(`${API_BASE}/flows?limit=1000`);
        if (flowsRes.ok) {
          const flowsData = await flowsRes.json();
          data.flows = (flowsData.items || []).filter((f: any) => 
            (f.src_ip === data.src_ip && f.dst_ip === data.dst_ip) ||
            (f.src_ip === data.dst_ip && f.dst_ip === data.src_ip)
          );
        } else {
          data.flows = [];
        }

        if (active) setSession(data);
      } catch (err) {
        console.error(err);
        // Fallback for demo
        if (active) {
          setSession({
            session_id: id,
            timestamp: new Date().toISOString(),
            src_ip: "10.0.0.1",
            dst_ip: "10.0.0.2",
            ike_version: 1,
            exchange_type_name: "Aggressive Mode",
            risk_score: 0.95,
            rule_score: 1.0,
            ike_anomaly: 0.88,
            esp_penalty: 0.92,
            rule_hits: [
              {
                rule_id: "R05",
                severity: "CRITICAL",
                description: "IKEv1 Aggressive Mode detected",
                evidence: "exchange_type=4, ike_version=1",
                remediation: "Disable aggressive mode; migrate to IKEv2 IKE_SA_INIT"
              }
            ],
            proposals: [
              {
                transforms: [
                  { type: "ENCR", name: "DES" },
                  { type: "INTEG", name: "MD5" }
                ]
              }
            ],
            model_a_score: 0.88,
            flows: []
          });
        }
      } finally {
        if (active) setLoading(false);
      }
    };

    fetchAll();
    return () => { active = false; };
  }, [id]);

  if (loading) return <div className="p-6">Loading Session Details...</div>;
  if (!session) return <div className="p-6">Session not found.</div>;

  const rScore = session.rule_score || 0;
  const aScore = session.ike_anomaly || 0;
  const eScore = session.esp_penalty || 0;
  const finalRisk = (rScore * 0.55) + (aScore * 0.35) + (eScore * 0.10);

  return (
    <div className="flex flex-col bg-background p-6 space-y-6">
      <div className="flex items-center gap-4">
        <button onClick={() => router.back()} className="p-2 hover:bg-muted rounded-full transition-colors cursor-pointer text-muted-foreground hover:text-foreground">
          <ArrowLeft className="h-5 w-5" />
        </button>
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Session Detail</h1>
          <p className="text-sm font-mono text-muted-foreground">{session.session_id}</p>
        </div>
        <div className="ml-auto">
          <Badge variant={session.risk_score >= 0.7 ? "critical" : session.risk_score >= 0.35 ? "warn" : "safe"}>
            Risk Score: {(session.risk_score * 100).toFixed(0)}
          </Badge>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <Card className="bg-card">
          <CardHeader>
            <CardTitle className="text-sm flex items-center gap-2">
              <FileJson className="h-4 w-4 text-primary" /> Trace Metadata
            </CardTitle>
          </CardHeader>
          <CardContent className="grid grid-cols-2 gap-y-4 text-sm">
            <div>
              <p className="text-muted-foreground text-xs">Timestamp</p>
              <p className="font-mono">{new Date(session.timestamp).toLocaleString()}</p>
            </div>
            <div>
              <p className="text-muted-foreground text-xs">Protocol</p>
              <p className="font-semibold">IKEv{session.ike_version} — {session.exchange_type_name}</p>
            </div>
            <div>
              <p className="text-muted-foreground text-xs">Source IP</p>
              <p className="font-mono">{session.src_ip}</p>
            </div>
            <div>
              <p className="text-muted-foreground text-xs">Destination IP</p>
              <p className="font-mono">{session.dst_ip}</p>
            </div>
          </CardContent>
        </Card>

        {/* Risk Fusion Breakdown Component */}
        <Card className="bg-card border-l-4 border-l-primary">
          <CardHeader>
            <CardTitle className="text-sm flex items-center gap-2">
              <Calculator className="h-4 w-4 text-primary" /> Risk Fusion Breakdown
            </CardTitle>
            <CardDescription className="text-xs">Final Verdict Formula</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="space-y-4">
              <div className="flex justify-between items-center text-xs">
                <span className="text-muted-foreground">Deterministic Rules (55%)</span>
                <span className="font-mono">{(rScore * 0.55).toFixed(3)}</span>
              </div>
              <div className="flex justify-between items-center text-xs">
                <span className="text-muted-foreground">Model A: IKE Anomaly (35%)</span>
                <span className="font-mono">{(aScore * 0.35).toFixed(3)}</span>
              </div>
              <div className="flex justify-between items-center text-xs">
                <span className="text-muted-foreground">Model B: ESP Penalty (10%)</span>
                <span className="font-mono">{(eScore * 0.10).toFixed(3)}</span>
              </div>
              <div className="border-t border-border/50 pt-2 flex justify-between items-center font-bold text-sm">
                <span>Final Risk Score</span>
                <span className="font-mono text-primary">{finalRisk.toFixed(3)}</span>
              </div>
              
              <div className="w-full h-3 bg-muted rounded-full overflow-hidden flex">
                <div style={{ width: '55%' }} className="h-full bg-blue-500/80 border-r border-background flex items-center justify-center">
                  <span className="text-[8px] text-white/80">55%</span>
                </div>
                <div style={{ width: '35%' }} className="h-full bg-orange-500/80 border-r border-background flex items-center justify-center">
                  <span className="text-[8px] text-white/80">35%</span>
                </div>
                <div style={{ width: '10%' }} className="h-full bg-red-500/80 flex items-center justify-center">
                  <span className="text-[8px] text-white/80">10%</span>
                </div>
              </div>
            </div>
          </CardContent>
        </Card>

        {/* Child Flows */}
        <Card className="bg-card md:col-span-2">
          <CardHeader>
            <CardTitle className="text-sm flex items-center gap-2">
              <Network className="h-4 w-4 text-primary" /> Associated ESP Flows
            </CardTitle>
            <CardDescription>Child security associations tracking this handshake</CardDescription>
          </CardHeader>
          <CardContent>
            {session.flows && session.flows.length > 0 ? (
              <div className="space-y-2">
                {session.flows.map(flow => (
                  <div key={flow.flow_id} className="grid grid-cols-4 items-center bg-muted/20 border border-border/50 rounded-md p-3 text-sm">
                    <div className="font-mono text-xs text-primary">SPI: {flow.spi}</div>
                    <div className="text-xs font-mono opacity-80 col-span-2">
                      {flow.pkt_count.toLocaleString()} pkts / {(flow.byte_count / 1024).toFixed(1)} KB
                    </div>
                    <div className="text-right flex items-center justify-end gap-2">
                      {flow.cipher_mode && (
                        <Badge variant="outline" className="text-[10px] text-muted-foreground border-border/50">
                          {flow.cipher_mode}
                        </Badge>
                      )}
                      {flow.traffic_type && (
                        <Badge variant="outline" className="text-xs border-primary/30">
                          <Activity className="h-3 w-3 mr-1 inline" />
                          {flow.traffic_type}
                        </Badge>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-xs text-muted-foreground italic">No associated ESP flows captured.</p>
            )}
          </CardContent>
        </Card>

        <Card className="bg-card md:col-span-2 border-critical/30">
          <CardHeader className="bg-critical/5">
            <CardTitle className="text-sm flex items-center gap-2 text-critical">
              <ShieldAlert className="h-4 w-4" /> Rule Hits
            </CardTitle>
            <CardDescription>Security policy violations detected statically</CardDescription>
          </CardHeader>
          <CardContent className="p-0">
            {session.rule_hits?.length > 0 ? (
              <div className="divide-y divide-border/50">
                {session.rule_hits.map((hit: RuleHit, idx: number) => (
                  <div key={idx} className="p-4 hover:bg-muted/10 transition-colors">
                    <div className="flex items-center gap-2 mb-2">
                      <Badge variant={hit.severity === 'CRITICAL' ? 'critical' : hit.severity === 'HIGH' ? 'warn' : 'secondary'} className="px-1.5 py-0">
                        {hit.rule_id}
                      </Badge>
                      <span className="font-semibold text-sm">{hit.description}</span>
                    </div>
                    <p className="text-xs font-mono text-muted-foreground mt-1 mb-2">Evidence: {hit.evidence}</p>
                    {hit.remediation && (
                      <div className="text-xs bg-safe/10 text-safe p-2 rounded border border-safe/20">
                        <span className="font-semibold mr-1">Remediation:</span>
                        {hit.remediation}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            ) : (
              <div className="p-6 text-center text-sm text-safe flex items-center justify-center gap-2">
                <ShieldAlert className="h-4 w-4 opacity-50" /> No rule violations detected.
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="bg-card md:col-span-2">
          <CardHeader>
            <CardTitle className="text-sm flex items-center gap-2">
              <Layers className="h-4 w-4 text-primary" /> Proposals & Transforms
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="flex flex-col gap-3">
              {session.proposals?.length ? session.proposals.map((prop: Proposal, idx: number) => (
                <div key={idx} className="p-3 bg-muted/20 border border-border/50 rounded-md flex flex-wrap gap-2">
                  <p className="text-xs font-semibold mr-2 self-center">Proposal #{idx + 1}</p>
                  {prop.transforms?.map((t: Transform, i: number) => (
                    <Badge key={i} variant="outline" className="font-mono text-[10px]">
                      {t.type}: {t.name}
                    </Badge>
                  ))}
                </div>
              )) : (
                <p className="text-xs text-muted-foreground italic">No proposals found.</p>
              )}
            </div>
          </CardContent>
        </Card>

      </div>
    </div>
  );
}
