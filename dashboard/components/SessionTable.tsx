"use client";

import React, { useState } from "react";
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
import { Shield, ShieldAlert, ShieldCheck, ChevronDown, ChevronRight, Activity, Network } from "lucide-react";
import { cn } from "@/lib/utils";

export interface Flow {
  flow_id: string;
  spi: string;
  src_ip: string;
  dst_ip: string;
  pkt_count: number;
  byte_count: number;
  duration_s?: number;
  traffic_type?: string;
  confidence?: number;
  cipher_mode?: string;
  cipher_confidence?: number;
}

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
  flows?: Flow[]; // Allow optionally attaching flows for expansion
}

interface SessionTableProps {
  sessions: Session[];
  className?: string;
  flows?: Flow[];
}

function getRiskDetails(score: number) {
  if (score >= 0.7) return { label: "CRITICAL", variant: "critical" as const, Icon: ShieldAlert };
  if (score >= 0.35) return { label: "WARN", variant: "warn" as const, Icon: Shield };
  return { label: "SAFE", variant: "safe" as const, Icon: ShieldCheck };
}

export function SessionTable({ sessions, className, flows = [] }: SessionTableProps) {
  const router = useRouter();
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});

  const toggleExpand = (e: React.MouseEvent, sessionId: string) => {
    e.stopPropagation();
    setExpanded(prev => ({ ...prev, [sessionId]: !prev[sessionId] }));
  };

  // Helper to match flows to sessions (if not already nested)
  const getChildFlows = (session: Session) => {
    if (session.flows && session.flows.length > 0) return session.flows;
    return flows.filter(
      f => (f.src_ip === session.src_ip && f.dst_ip === session.dst_ip) ||
           (f.src_ip === session.dst_ip && f.dst_ip === session.src_ip)
    );
  };

  return (
    <div className={cn("rounded-md border border-border/50 bg-card overflow-hidden", className)}>
      <Table>
        <TableHeader className="bg-muted/50">
          <TableRow>
            <TableHead className="w-[40px]"></TableHead>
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
              <TableCell colSpan={7} className="h-24 text-center text-muted-foreground">
                No sessions captured yet.
              </TableCell>
            </TableRow>
          ) : (
            sessions.map((session) => {
              const { label, variant, Icon } = getRiskDetails(session.risk_score);
              const isExpanded = !!expanded[session.session_id];
              const childFlows = getChildFlows(session);
              const hasFlows = childFlows.length > 0;

              return (
                <React.Fragment key={session.session_id}>
                  <TableRow 
                    className="cursor-pointer hover:bg-muted/30 group"
                    onClick={() => router.push(`/session/${session.session_id}`)}
                  >
                    <TableCell>
                      {hasFlows ? (
                        <div 
                          className="p-1 rounded hover:bg-muted/50 transition-colors inline-flex cursor-pointer"
                          onClick={(e) => toggleExpand(e, session.session_id)}
                        >
                          {isExpanded ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                        </div>
                      ) : (
                        <div className="w-4 h-4" />
                      )}
                    </TableCell>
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
                        <span className="text-xs text-muted-foreground italic">No ESP Data</span>
                      )}
                    </TableCell>
                  </TableRow>
                  
                  {isExpanded && hasFlows && (
                    <TableRow className="bg-muted/10 border-b border-border/50">
                      <TableCell colSpan={7} className="p-0">
                        <div className="py-2 pl-12 pr-4 space-y-2">
                          <p className="text-xs font-semibold text-muted-foreground flex items-center gap-2 mb-2">
                            <Network className="h-3 w-3" /> Associated ESP Flows
                          </p>
                          <div className="grid gap-2">
                            {childFlows.map(flow => (
                              <div key={flow.flow_id} className="grid grid-cols-5 items-center bg-card border border-border/50 rounded p-2 text-sm">
                                <div className="font-mono text-xs text-primary">SPI: {flow.spi}</div>
                                <div className="col-span-2 text-xs font-mono opacity-80">
                                  {flow.src_ip} &rarr; {flow.dst_ip}
                                </div>
                                <div className="text-xs opacity-70 text-right">
                                  {flow.pkt_count.toLocaleString()} pkts / {(flow.byte_count / 1024).toFixed(1)} KB
                                </div>
                                <div className="text-right flex items-center justify-end gap-2">
                                  {flow.cipher_mode && (
                                    <Badge variant="outline" className="text-[10px] text-muted-foreground border-border/50">
                                      {flow.cipher_mode}
                                    </Badge>
                                  )}
                                  {flow.traffic_type && (
                                    <Badge variant="secondary" className="text-[10px]">
                                      <Activity className="h-3 w-3 mr-1 inline" />
                                      {flow.traffic_type}
                                    </Badge>
                                  )}
                                </div>
                              </div>
                            ))}
                          </div>
                        </div>
                      </TableCell>
                    </TableRow>
                  )}
                </React.Fragment>
              );
            })
          )}
        </TableBody>
      </Table>
    </div>
  );
}
