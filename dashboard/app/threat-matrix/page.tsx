"use client";

import React, { useEffect, useState } from "react";
import { ShieldAlert, Info } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { API_BASE } from "@/lib/api";

interface ThreatRule {
  rule_id: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  description: string;
}

interface ThreatMatrixData {
  [tactic: string]: ThreatRule[];
}

// Fallback data if backend is unreachable
const fallbackData: ThreatMatrixData = {
  "Credential Access": [
    { rule_id: "R05", severity: "CRITICAL", description: "IKEv1 Aggressive Mode" },
    { rule_id: "R10", severity: "HIGH", description: "PSK authentication without PFS" }
  ],
  "Cryptographic Attack": [
    { rule_id: "R02", severity: "CRITICAL", description: "DES or 3DES encryption" },
    { rule_id: "R06", severity: "CRITICAL", description: "NULL encryption" }
  ],
  "Downgrade Attack": [
    { rule_id: "R11", severity: "HIGH", description: "Weak proposal present" },
    { rule_id: "R01", severity: "HIGH", description: "IKEv1 in use" }
  ],
  "Replay Attack": [
    { rule_id: "R15", severity: "HIGH", description: "ESP anti-replay disabled" },
    { rule_id: "R12", severity: "HIGH", description: "Retransmit flood >5 in 2s" }
  ],
  "Reconnaissance": [
    { rule_id: "R18", severity: "INFO", description: "Vendor ID payload reveals fingerprint" },
    { rule_id: "R19", severity: "MEDIUM", description: "ID payload leaks sensitive metadata" }
  ],
  "Denial of Service": [
    { rule_id: "R12", severity: "HIGH", description: "Retransmit flood >5 in 2s" }
  ],
  "Persistent Access": [
    { rule_id: "R13", severity: "MEDIUM", description: "IKE SA lifetime > 86400s" },
    { rule_id: "R14", severity: "MEDIUM", description: "Child SA lifetime > 3600s" },
    { rule_id: "R20", severity: "HIGH", description: "IKE SA lifetime missing" }
  ]
};

const severityColors = {
  CRITICAL: "bg-critical text-white border-critical",
  HIGH: "bg-warn/80 text-white border-warn",
  MEDIUM: "bg-warn/40 text-white border-warn/50",
  LOW: "bg-safe/80 text-black border-safe",
  INFO: "bg-muted text-muted-foreground border-border"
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
          // Map backend format [{"tactic": "...", "hits": [...]}] to { tactic: hits }
          const mapped: ThreatMatrixData = {};
          data.matrix.forEach((item: { tactic: string; hits: ThreatRule[]; severity: string }) => {
            // Deduplicate hits by rule_id on the frontend to guarantee unique React keys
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
          setMatrixData(Object.keys(mapped).length > 0 ? mapped : structuredClone(fallbackData));
        } else {
          setMatrixData(structuredClone(fallbackData));
        }
      })
      .catch((err) => {
        console.warn("Using fallback threat matrix data:", err);
        setMatrixData(structuredClone(fallbackData));
      })
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return <div className="p-6">Loading Threat Matrix...</div>;
  }

  return (
    <div className="flex flex-col h-full bg-background p-6 space-y-6">
      <div className="flex flex-col space-y-2">
        <h1 className="text-3xl font-bold tracking-tight flex items-center gap-2">
          <ShieldAlert className="h-8 w-8 text-primary" /> Threat Matrix
        </h1>
        <p className="text-muted-foreground">MITRE ATT&CK style mapping of IPsec vulnerabilities.</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-4 mt-6">
        {matrixData && Object.entries(matrixData).map(([tactic, rules]) => (
          <Card key={tactic} className="bg-card flex flex-col">
            <CardHeader className="pb-3 border-b border-border/50">
              <CardTitle className="text-sm font-semibold uppercase tracking-wider">{tactic}</CardTitle>
            </CardHeader>
            <CardContent className="pt-4 flex-1 flex flex-col gap-3">
              {rules.length === 0 ? (
                <span className="text-xs text-muted-foreground italic">No mappings.</span>
              ) : (
                rules.map((rule) => (
                  <div 
                    key={rule.rule_id} 
                    className={`flex flex-col p-3 rounded-md border ${severityColors[rule.severity] || severityColors.INFO} bg-opacity-10 backdrop-blur-sm`}
                  >
                    <div className="flex justify-between items-center mb-1">
                      <span className="font-mono text-xs font-bold">{rule.rule_id}</span>
                      <span className="text-[10px] font-bold uppercase px-1.5 py-0.5 rounded-sm bg-black/20">
                        {rule.severity}
                      </span>
                    </div>
                    <span className="text-xs opacity-90 leading-tight">{rule.description}</span>
                  </div>
                ))
              )}
            </CardContent>
          </Card>
        ))}
      </div>


    </div>
  );
}
