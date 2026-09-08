"use client";

import React from "react";
import { useRouter } from "next/navigation";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Badge } from "@/components/ui/badge";
import { Shield, ShieldAlert, ShieldCheck } from "lucide-react";
import { cn } from "@/lib/utils";

export interface Session {
  session_id: string;
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  ike_version: number;
  exchange_type_name: string;
  risk_score: number;
  traffic_type?: string;
  traffic_confidence?: number;
}

interface SessionTableProps {
  sessions: Session[];
  className?: string;
}

function getRiskDetails(score: number) {
  if (score >= 0.7) return { label: "CRITICAL", variant: "critical" as const, Icon: ShieldAlert };
  if (score >= 0.35) return { label: "WARN", variant: "warn" as const, Icon: Shield };
  return { label: "SAFE", variant: "safe" as const, Icon: ShieldCheck };
}

export function SessionTable({ sessions, className }: SessionTableProps) {
  const router = useRouter();
  return (
    <div className={cn("rounded-md border border-border/50 bg-card overflow-hidden", className)}>
      <Table>
        <TableHeader className="bg-muted/50">
          <TableRow>
            <TableHead className="w-[100px]">Risk</TableHead>
            <TableHead>Timestamp</TableHead>
            <TableHead>Source IP</TableHead>
            <TableHead>Dest IP</TableHead>
            <TableHead>Protocol</TableHead>
            <TableHead>Traffic Profile</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {sessions.length === 0 ? (
            <TableRow>
              <TableCell colSpan={6} className="h-24 text-center text-muted-foreground">
                No sessions captured yet.
              </TableCell>
            </TableRow>
          ) : (
            sessions.map((session) => {
              const { label, variant, Icon } = getRiskDetails(session.risk_score);
              return (
                <TableRow 
                  key={session.session_id} 
                  className="cursor-pointer hover:bg-muted/30 group"
                  onClick={() => router.push(`/report/${session.session_id}`)}
                >
                  <TableCell>
                    <div className="flex items-center gap-2">
                      <Icon className={cn("h-4 w-4", {
                        "text-critical": variant === "critical",
                        "text-warn": variant === "warn",
                        "text-safe": variant === "safe",
                      })} />
                      <Badge variant={variant} className="font-mono text-[10px]">
                        {label}
                      </Badge>
                    </div>
                  </TableCell>
                  <TableCell className="font-mono text-xs opacity-70">
                    {new Date(session.timestamp).toLocaleTimeString()}
                  </TableCell>
                  <TableCell className="font-mono text-sm">{session.src_ip}</TableCell>
                  <TableCell className="font-mono text-sm">{session.dst_ip}</TableCell>
                  <TableCell>
                    <div className="flex flex-col">
                      <span className="font-semibold text-sm">IKEv{session.ike_version}</span>
                      <span className="text-xs text-muted-foreground">{session.exchange_type_name}</span>
                    </div>
                  </TableCell>
                  <TableCell>
                    {session.traffic_type ? (
                      <Badge variant="outline" className="border-primary/30 bg-primary/5 text-primary">
                        {session.traffic_type}
                        {session.traffic_confidence && (
                          <span className="ml-1 opacity-50 text-[10px]">
                            {(session.traffic_confidence * 100).toFixed(0)}%
                          </span>
                        )}
                      </Badge>
                    ) : (
                      <span className="text-xs text-muted-foreground italic">Analyzing...</span>
                    )}
                  </TableCell>
                </TableRow>
              );
            })
          )}
        </TableBody>
      </Table>
    </div>
  );
}
