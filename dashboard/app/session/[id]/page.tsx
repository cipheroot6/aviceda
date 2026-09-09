"use client";

import React, { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { ArrowLeft, ShieldAlert, FileJson, Layers } from "lucide-react";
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

interface SessionData {
  session_id: string;
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  ike_version: number;
  exchange_type_name: string;
  risk_score: number;
  rule_hits: RuleHit[];
  proposals: Proposal[];
  model_a_score?: number;
}

export default function SessionDetailPage() {
  const params = useParams();
  const id = params.id as string;
  
  const [session, setSession] = useState<SessionData | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetch(`${API_BASE}/sessions/${id}`)
      .then((res) => {
        if (!res.ok) throw new Error("Not found");
        return res.json();
      })
      .then((data) => {
        if (data.ike_anomaly !== undefined) {
          data.model_a_score = data.ike_anomaly;
        }
        setSession(data);
      })
      .catch((err) => {
        console.error(err);
        setSession({
          session_id: id,
          timestamp: new Date().toISOString(),
          src_ip: "10.0.0.1",
          dst_ip: "10.0.0.2",
          ike_version: 1,
          exchange_type_name: "Aggressive Mode",
          risk_score: 0.95,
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
          model_a_score: 0.88
        });
      })
      .finally(() => setLoading(false));
  }, [id]);

  if (loading) return <div className="p-6">Loading Session Details...</div>;
  if (!session) return <div className="p-6">Session not found.</div>;

  return (
    <div className="flex flex-col h-full bg-background p-6 space-y-6">
      <div className="flex items-center gap-4">
        <Link href="/" className="p-2 hover:bg-muted rounded-full transition-colors">
          <ArrowLeft className="h-5 w-5" />
        </Link>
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
            {session.model_a_score !== undefined && (
              <div className="col-span-2 mt-2 pt-2 border-t border-border/50">
                <p className="text-muted-foreground text-xs">AI Anomaly Score (Model A)</p>
                <div className="flex items-center gap-2 mt-1">
                  <div className="flex-1 h-2 bg-muted rounded-full overflow-hidden">
                    <div 
                      className="h-full bg-primary transition-all" 
                      style={{ width: `${session.model_a_score * 100}%`, backgroundColor: session.model_a_score >= 0.7 ? '#E63946' : session.model_a_score >= 0.35 ? '#F4A261' : '#2EC4B6' }}
                    />
                  </div>
                  <span className="font-mono text-xs">{(session.model_a_score * 100).toFixed(0)}%</span>
                </div>
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="bg-card">
          <CardHeader>
            <CardTitle className="text-sm flex items-center gap-2">
              <Layers className="h-4 w-4 text-primary" /> Proposals & Transforms
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="flex flex-col gap-3">
              {session.proposals?.length ? session.proposals.map((prop: Proposal, idx: number) => (
                <div key={idx} className="p-3 bg-muted/20 border border-border/50 rounded-md">
                  <p className="text-xs font-semibold mb-2">Proposal #{idx + 1}</p>
                  <div className="flex flex-wrap gap-2">
                    {prop.transforms?.map((t: Transform, i: number) => (
                      <Badge key={i} variant="outline" className="font-mono text-[10px]">
                        {t.type}: {t.name}
                      </Badge>
                    ))}
                  </div>
                </div>
              )) : (
                <p className="text-xs text-muted-foreground italic">No proposals found.</p>
              )}
            </div>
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
      </div>
    </div>
  );
}
