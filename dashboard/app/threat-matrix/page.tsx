"use client";

import React, { useEffect, useState } from "react";
import { ShieldAlert, Crosshair, HelpCircle } from "lucide-react";
import { API_BASE } from "@/lib/api";

interface ThreatRule {
  rule_id: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  description: string;
}

interface ThreatMatrixData {
  [tactic: string]: ThreatRule[];
}

const MASTER_MATRIX: Record<string, { id: string; name: string }[]> = {
  "Credential Access": [
    { id: "R05", name: "IKEv1 Aggressive Mode" },
    { id: "R10", name: "PSK auth without PFS" },
    { id: "R17", name: "IKEv1 AM + PSK exposes ID" }
  ],
  "Cryptographic Attack": [
    { id: "R02", name: "DES/3DES encryption" },
    { id: "R03", name: "MD5 integrity algorithm" },
    { id: "R04", name: "DH Group 1 or 2" },
    { id: "R06", name: "NULL encryption" },
    { id: "R07", name: "SHA-1 integrity" },
    { id: "R08", name: "DH Group 5 (1536-bit)" }
  ],
  "Downgrade Attack": [
    { id: "R01", name: "IKEv1 in use" },
    { id: "R11", name: "Weak proposal present" }
  ],
  "Replay Attack": [
    { id: "R12", name: "Retransmit flood >5 in 2s" },
    { id: "R15", name: "ESP anti-replay disabled" }
  ],
  "Reconnaissance": [
    { id: "R18", name: "Vendor ID reveals fingerprint" },
    { id: "R19", name: "ID payload leaks metadata" }
  ],
  "Denial of Service": [
    { id: "R12", name: "Retransmit flood >5 in 2s" }
  ],
  "Persistent Access": [
    { id: "R13", name: "IKE SA lifetime > 86400s" },
    { id: "R14", name: "Child SA lifetime > 3600s" },
    { id: "R20", name: "IKE SA lifetime missing" }
  ],
  "Evasion": [
    { id: "R21", name: "IPv6 IPsec missing RFC4301" },
    { id: "R22", name: "IKEv2 frag. missing" }
  ]
};

const severityColors: Record<string, string> = {
  CRITICAL: "bg-destructive text-destructive-foreground border-destructive/80 shadow-[0_0_10px_rgba(220,38,38,0.3)]",
  HIGH: "bg-warn/90 text-white border-warn shadow-[0_0_8px_rgba(234,88,12,0.2)]",
  MEDIUM: "bg-warn/30 text-white border-warn/40",
  LOW: "bg-safe/80 text-black border-safe",
  INFO: "bg-muted text-muted-foreground border-border"
};

const badgeColors: Record<string, string> = {
  CRITICAL: "bg-black/30 text-white",
  HIGH: "bg-black/20 text-white",
  MEDIUM: "bg-black/20 text-white",
  LOW: "bg-black/10 text-black",
  INFO: "bg-background/50 text-muted-foreground"
};

export default function ThreatMatrixPage() {
  const [matrixData, setMatrixData] = useState<ThreatMatrixData | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetch(`${API_BASE}/threat-matrix`)
      .then((res) => {
        if (!res.ok) throw new Error("Failed to fetch");
        return res.json();
      })
      .then((data) => {
        if (data && Array.isArray(data.matrix)) {
          const mapped: ThreatMatrixData = {};
          data.matrix.forEach((item: { tactic: string; hits: ThreatRule[] }) => {
            const uniqueHits: ThreatRule[] = [];
            const seen = new Set<string>();
            (item.hits || []).forEach((hit: ThreatRule) => {
              if (hit.rule_id && !seen.has(hit.rule_id)) {
                seen.add(hit.rule_id);
                uniqueHits.push(hit);
              }
            });
            mapped[item.tactic] = uniqueHits;
          });
          setMatrixData(mapped);
        } else {
          setMatrixData({});
        }
      })
      .catch((err) => {
        console.warn("Using empty threat matrix data due to error:", err);
        setMatrixData({});
      })
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return <div className="p-6 text-sm text-muted-foreground flex items-center gap-2"><Crosshair className="h-4 w-4 animate-pulse" /> Loading ATT&CK Matrix...</div>;
  }

  return (
    <div className="flex flex-col bg-background p-6 space-y-6 h-full">
      <div className="flex flex-col md:flex-row justify-between items-start md:items-end gap-4">
        <div className="flex flex-col space-y-2">
          <h1 className="text-2xl font-bold tracking-tight flex items-center gap-2">
            <ShieldAlert className="h-6 w-6 text-primary" /> Active Threat Matrix
          </h1>
          <p className="text-sm text-muted-foreground">MITRE ATT&CK style visualization of triggered IPsec vulnerabilities and attack techniques.</p>
        </div>
        
        <div className="flex items-center gap-3 text-xs bg-muted/40 p-2 px-3 rounded-md border border-border/50">
          <span className="font-semibold text-muted-foreground uppercase tracking-wider text-[10px] mr-2">Severity Legend:</span>
          <div className="flex items-center gap-1.5"><div className="w-3 h-3 bg-destructive rounded-sm" /> Critical</div>
          <div className="flex items-center gap-1.5"><div className="w-3 h-3 bg-warn/90 rounded-sm" /> High</div>
          <div className="flex items-center gap-1.5"><div className="w-3 h-3 bg-warn/30 border border-warn/40 rounded-sm" /> Medium</div>
          <div className="flex items-center gap-1.5"><div className="w-3 h-3 bg-muted border border-border rounded-sm" /> Untriggered</div>
        </div>
      </div>

      <div className="w-full overflow-x-auto pb-6 border border-border/50 rounded-lg bg-card/20 custom-scrollbar">
        <div className="flex min-w-max p-4 gap-3">
          {Object.entries(MASTER_MATRIX).map(([tactic, techniques]) => {
            // Count active techniques in this tactic
            const activeCount = techniques.filter(tech => matrixData?.[tactic]?.some(h => h.rule_id === tech.id)).length;
            
            return (
              <div key={tactic} className="w-[200px] shrink-0 flex flex-col gap-2">
                {/* Tactic Header */}
                <div className="bg-muted p-3 rounded-md border-t-2 border-primary shadow-sm flex flex-col gap-1 relative overflow-hidden group">
                  <div className="absolute top-0 right-0 p-1 opacity-20 group-hover:opacity-100 transition-opacity">
                    <Crosshair className="h-10 w-10 -mt-2 -mr-2" />
                  </div>
                  <span className="font-bold text-xs uppercase tracking-wider z-10">{tactic}</span>
                  <span className="text-[10px] text-muted-foreground z-10 font-mono">
                    {activeCount} / {techniques.length} Techniques
                  </span>
                </div>
                
                {/* Technique Cells */}
                {techniques.map(tech => {
                  const hit = matrixData?.[tactic]?.find(h => h.rule_id === tech.id);
                  const isHit = !!hit;
                  
                  return (
                    <div key={tech.id} className="relative group/tech">
                      <div 
                        className={`p-3 border rounded-md flex flex-col gap-1.5 transition-all cursor-default ${
                          isHit 
                            ? severityColors[hit.severity] 
                            : "bg-card border-border/50 opacity-60 hover:opacity-100 hover:border-primary/40 grayscale hover:grayscale-0"
                        }`}
                      >
                        <div className="flex justify-between items-start">
                          <span className="font-mono text-[10px] font-bold">{tech.id}</span>
                          {isHit && (
                            <span className={`text-[8px] font-bold uppercase px-1.5 py-0.5 rounded-sm ${badgeColors[hit.severity]}`}>
                              {hit.severity}
                            </span>
                          )}
                        </div>
                        <span className="text-xs leading-tight font-medium">{tech.name}</span>
                      </div>
                      
                      {/* Custom CSS Hover Tooltip */}
                      <div className="absolute left-full ml-2 top-0 z-50 hidden group-hover/tech:block bg-popover text-popover-foreground border border-border shadow-lg rounded-md w-[250px] p-3 space-y-2 pointer-events-none">
                        <div className="flex items-center gap-2 border-b border-border/50 pb-2">
                          <span className="font-mono text-xs font-bold text-primary">{tech.id}</span>
                          <span className="text-xs font-semibold">{tech.name}</span>
                        </div>
                        <p className="text-xs text-muted-foreground whitespace-normal">
                          {hit ? hit.description : "This rule has not been triggered in the analyzed traffic."}
                        </p>
                        {isHit && (
                          <p className="text-[10px] font-mono text-primary pt-1">
                            Status: Triggered ({hit.severity})
                          </p>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
