"use client";

import React, { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { FileText, Download, Loader2 } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { SessionTable, Session } from "@/components/SessionTable";
import { API_BASE } from "@/lib/api";

import { useToast } from "@/components/ui/toast-context";

export default function ReportsPage() {
  const router = useRouter();
  const [sessions, setSessions] = useState<Session[]>([]);
  const [loading, setLoading] = useState(true);
  const { toast } = useToast();

  useEffect(() => {
    const fetchSessions = async () => {
      try {
        const res = await fetch(`${API_BASE}/sessions?limit=50`);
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

  const downloadBatchReport = async () => {
    try {
      const res = await fetch(`${API_BASE}/report/batch/pdf`);
      if (!res.ok) {
        const err = await res.json();
        toast({
          title: "Download Failed",
          description: err.detail || res.statusText,
          type: "destructive"
        });
        return;
      }
      const blob = await res.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "batch_report.pdf";
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);
      
      toast({
        title: "Success",
        description: "Batch report downloaded successfully.",
        type: "success"
      });
    } catch (err) {
      toast({
        title: "Network Error",
        description: "Could not reach the backend server.",
        type: "destructive"
      });
    }
  };

  return (
    <div className="flex flex-col h-full bg-background p-6 space-y-6 max-w-7xl mx-auto w-full">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div className="flex flex-col space-y-2">
          <h1 className="text-3xl font-bold tracking-tight flex items-center gap-2">
            <FileText className="h-8 w-8 text-primary" /> Reports
          </h1>
          <p className="text-muted-foreground">
            Generate and view security assessment reports for VPN sessions.
          </p>
        </div>
        
        <div className="flex gap-2">
          <Button 
            onClick={downloadBatchReport}
            className="flex items-center gap-2"
          >
            <Download className="h-4 w-4" />
            Generate Batch Report
          </Button>
        </div>
      </div>

      <Card className="bg-card flex-1 min-h-[500px] flex flex-col">
        <CardHeader>
          <CardTitle className="text-lg">Recent Sessions</CardTitle>
          <CardDescription>Select a session below to view its detailed report.</CardDescription>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="flex justify-center items-center py-20 text-muted-foreground">
              <Loader2 className="h-8 w-8 animate-spin" />
            </div>
          ) : (
            <SessionTable sessions={sessions} />
          )}
        </CardContent>
      </Card>
    </div>
  );
}
