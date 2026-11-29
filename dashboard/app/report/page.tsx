"use client";

import React, { useEffect, useState } from "react";
import { FileText, Download, FileCode, FileImage, FileBarChart, Loader2, ShieldCheck, Activity, Database } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { API_BASE } from "@/lib/api";
import { useToast } from "@/components/ui/toast-context";

interface ReportSession {
  session_id: string;
  src_ip: string;
  dst_ip: string;
  timestamp: string;
  risk_score: number;
}

export default function ReportsPage() {
  const [sessions, setSessions] = useState<ReportSession[]>([]);
  const [loading, setLoading] = useState(true);
  const [batchLoading, setBatchLoading] = useState(false);
  const { toast } = useToast();

  useEffect(() => {
    const fetchSessions = async () => {
      try {
        const res = await fetch(`${API_BASE}/sessions?limit=15`);
        const data = await res.json();
        if (data.items) {
          setSessions(data.items);
        }
      } catch (err) {
        console.error("Failed to fetch sessions for reports", err);
      } finally {
        setLoading(false);
      }
    };
    fetchSessions();
  }, []);

  const downloadReport = async (url: string, filename: string, isBatch = false) => {
    if (isBatch) setBatchLoading(true);
    try {
      const res = await fetch(url);
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        toast({
          title: "Generation Failed",
          description: err.detail || res.statusText,
          type: "destructive"
        });
        return;
      }
      
      const blob = await res.blob();
      const blobUrl = window.URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = blobUrl;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(blobUrl);
      document.body.removeChild(a);
      
      toast({
        title: "Success",
        description: `${filename} downloaded successfully.`,
        type: "success"
      });
    } catch (err) {
      toast({
        title: "Network Error",
        description: "Could not reach the backend server to generate the report.",
        type: "destructive"
      });
    } finally {
      if (isBatch) setBatchLoading(false);
    }
  };

  return (
    <div className="flex flex-col bg-background p-6 lg:p-8 space-y-4 h-full">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div className="flex flex-col space-y-1">
          <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
            <FileBarChart className="h-6 w-6 text-primary" /> Assessment Reports
          </h1>
          <p className="text-xs text-muted-foreground">
            Generate Executive, Technical, and HTML compliance summaries for analyzed VPN sessions.
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        {/* Executive Summary */}
        <Card className="bg-card border-l-4 border-l-blue-500/80 hover:bg-card/80 transition-colors">
          <CardHeader className="p-4 pb-2 border-b border-border/50">
            <CardTitle className="text-sm font-bold flex items-center justify-between">
              <div className="flex items-center gap-2">
                <FileImage className="h-4 w-4 text-blue-500" /> Executive PDF
              </div>
              <Badge variant="outline" className="text-[10px] font-mono bg-blue-500/10 text-blue-500 border-blue-500/30">C-LEVEL</Badge>
            </CardTitle>
          </CardHeader>
          <CardContent className="p-4">
            <p className="text-xs text-muted-foreground mb-4">
              High-level risk scoring, verdict summaries, and MITRE ATT&CK tactic mappings. Ideal for management and compliance auditors.
            </p>
            <div className="flex items-center gap-2 text-[10px] font-mono text-muted-foreground">
              <ShieldCheck className="h-3 w-3" /> NIST SP 800-77 rev1 Aligned
            </div>
          </CardContent>
        </Card>

        {/* Technical Summary */}
        <Card className="bg-card border-l-4 border-l-orange-500/80 hover:bg-card/80 transition-colors">
          <CardHeader className="p-4 pb-2 border-b border-border/50">
            <CardTitle className="text-sm font-bold flex items-center justify-between">
              <div className="flex items-center gap-2">
                <FileText className="h-4 w-4 text-orange-500" /> Technical PDF
              </div>
              <Badge variant="outline" className="text-[10px] font-mono bg-orange-500/10 text-orange-500 border-orange-500/30">ANALYST</Badge>
            </CardTitle>
          </CardHeader>
          <CardContent className="p-4">
            <p className="text-xs text-muted-foreground mb-4">
              Deep dive into cryptographic proposals, ESP flow heuristics, raw anomaly vectors, and deterministic rule hits.
            </p>
            <div className="flex items-center gap-2 text-[10px] font-mono text-muted-foreground">
              <Activity className="h-3 w-3" /> 1D-CNN & XGBoost Metrics
            </div>
          </CardContent>
        </Card>

        {/* Batch Export */}
        <Card className="bg-card border-l-4 border-l-primary/80 flex flex-col justify-between hover:bg-card/80 transition-colors">
          <CardHeader className="p-4 pb-2 border-b border-border/50">
            <CardTitle className="text-sm font-bold flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Database className="h-4 w-4 text-primary" /> Global Batch Export
              </div>
              <Badge variant="outline" className="text-[10px] font-mono bg-primary/10 text-primary border-primary/30">ALL DATA</Badge>
            </CardTitle>
          </CardHeader>
          <CardContent className="p-4 flex flex-col justify-between flex-1 gap-2">
            <p className="text-xs text-muted-foreground">
              Generate a combined technical assessment encompassing all recently analyzed IPsec traffic.
            </p>
            <Button 
              size="sm"
              onClick={() => downloadReport(`${API_BASE}/report/batch/pdf`, "batch_assessment.pdf", true)}
              disabled={batchLoading}
              className="w-full h-8 text-xs font-semibold mt-2"
            >
              {batchLoading ? <Loader2 className="h-3 w-3 animate-spin mr-2" /> : <Download className="h-3 w-3 mr-2" />}
              Export Global PDF
            </Button>
          </CardContent>
        </Card>
      </div>

      {/* Target Sessions Table */}
      <Card className="bg-card flex-1 flex flex-col overflow-hidden">
        <CardHeader className="p-4 pb-2 border-b border-border/50 flex flex-row items-center justify-between">
          <div>
            <CardTitle className="text-sm font-bold">Recent Assessments</CardTitle>
            <CardDescription className="text-[10px]">Select a target session to generate individualized reports</CardDescription>
          </div>
        </CardHeader>
        <CardContent className="p-0 overflow-y-auto flex-1 custom-scrollbar">
          {loading ? (
            <div className="flex justify-center items-center h-40 text-xs text-muted-foreground">
              <Loader2 className="h-4 w-4 animate-spin mr-2" /> Fetching assessments...
            </div>
          ) : sessions.length === 0 ? (
            <div className="flex justify-center items-center h-40 text-xs text-muted-foreground">
              No sessions analyzed yet.
            </div>
          ) : (
            <div className="w-full min-w-[800px]">
              <div className="grid grid-cols-12 gap-2 p-3 border-b border-border/30 bg-muted/20 text-[10px] font-bold text-muted-foreground uppercase tracking-wider">
                <div className="col-span-2">Session ID</div>
                <div className="col-span-3">Target Endpoints</div>
                <div className="col-span-2">Time</div>
                <div className="col-span-1 text-center">Risk</div>
                <div className="col-span-4 text-right pr-2">Generate Report</div>
              </div>
              
              <div className="divide-y divide-border/20">
                {sessions.map((s, idx) => (
                  <div key={idx} className="grid grid-cols-12 gap-2 p-3 items-center hover:bg-white/[0.02] transition-colors text-xs group">
                    <div className="col-span-2 font-mono text-[10px] text-muted-foreground truncate" title={s.session_id}>
                      {s.session_id.split("-")[0]}
                    </div>
                    <div className="col-span-3 flex flex-col font-mono text-[10px]">
                      <span className="text-blue-400">{s.src_ip}</span>
                      <span className="text-muted-foreground opacity-50">↓</span>
                      <span className="text-green-400">{s.dst_ip}</span>
                    </div>
                    <div className="col-span-2 font-mono text-[10px] text-muted-foreground">
                      {new Date(s.timestamp).toLocaleString([], { hour12: false, month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })}
                    </div>
                    <div className="col-span-1 flex justify-center">
                      <Badge 
                        variant={s.risk_score >= 0.7 ? "critical" : s.risk_score >= 0.35 ? "warn" : "safe"} 
                        className="text-[9px] h-5 px-2"
                      >
                        {(s.risk_score * 100).toFixed(0)}
                      </Badge>
                    </div>
                    <div className="col-span-4 flex justify-end gap-2 opacity-50 group-hover:opacity-100 transition-opacity">
                      <Button 
                        size="sm" 
                        variant="secondary" 
                        className="h-6 text-[9px] px-2 bg-blue-500/10 text-blue-500 hover:bg-blue-500/20 border-transparent"
                        onClick={() => downloadReport(`${API_BASE}/report/${s.session_id}/pdf`, `exec_${s.session_id.split("-")[0]}.pdf`)}
                        title="Download Executive PDF"
                      >
                        <FileImage className="h-3 w-3 mr-1" /> Exec
                      </Button>
                      <Button 
                        size="sm" 
                        variant="secondary" 
                        className="h-6 text-[9px] px-2 bg-orange-500/10 text-orange-500 hover:bg-orange-500/20 border-transparent"
                        onClick={() => downloadReport(`${API_BASE}/report/${s.session_id}/technical/pdf`, `tech_${s.session_id.split("-")[0]}.pdf`)}
                        title="Download Technical PDF"
                      >
                        <FileText className="h-3 w-3 mr-1" /> Tech
                      </Button>
                      <Button 
                        size="sm" 
                        variant="secondary" 
                        className="h-6 text-[9px] px-2 bg-primary/10 text-primary hover:bg-primary/20 border-transparent"
                        onClick={() => downloadReport(`${API_BASE}/report/${s.session_id}/html`, `report_${s.session_id.split("-")[0]}.html`)}
                        title="Download HTML Report"
                      >
                        <FileCode className="h-3 w-3 mr-1" /> HTML
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
