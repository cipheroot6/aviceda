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
          <TableRow className="h-8">
            <TableHead className="w-[40px] py-1 px-3"></TableHead>
            <TableHead className="w-[100px] py-1 px-3 text-xs h-8">Risk</TableHead>
            <TableHead className="py-1 px-3 text-xs h-8">Timestamp</TableHead>
            <TableHead className="py-1 px-3 text-xs h-8">Source IP</TableHead>
            <TableHead className="py-1 px-3 text-xs h-8">Dest IP</TableHead>
            <TableHead className="py-1 px-3 text-xs h-8">Protocol</TableHead>
            <TableHead className="py-1 px-3 text-xs h-8">Traffic Profile</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {sessions.length === 0 ? (
            <TableRow>
              <TableCell colSpan={7} className="h-24 text-center text-xs text-muted-foreground">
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
                    className="cursor-pointer hover:bg-muted/30 group h-10"
                    onClick={() => router.push(`/session/${session.session_id}`)}
                  >
                    <TableCell className="py-1.5 px-3">
                      {hasFlows ? (
                        <div 
                          className="p-0.5 rounded hover:bg-muted/50 transition-colors inline-flex cursor-pointer"
                          onClick={(e) => toggleExpand(e, session.session_id)}
                        >
                          {isExpanded ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                        </div>
                      ) : (
                        <div className="w-3.5 h-3.5" />
                      )}
                    </TableCell>
                    <TableCell className="py-1.5 px-3">
                      <div className="flex items-center gap-1.5">
                        <Icon className={cn("h-3.5 w-3.5", {
                          "text-critical": variant === "critical",
                          "text-warn": variant === "warn",
                          "text-safe": variant === "safe",
                        })} />
                        <Badge variant={variant} className="font-mono h-4 py-0 px-1.5 text-[9px]">
                          {label}
                        </Badge>
                      </div>
                    </TableCell>
                    <TableCell className="py-1.5 px-3 font-mono text-[11px] opacity-80">
                      {new Date(session.timestamp).toLocaleTimeString()}
                    </TableCell>
                    <TableCell className="py-1.5 px-3 font-mono text-xs">{session.src_ip}</TableCell>
                    <TableCell className="py-1.5 px-3 font-mono text-xs">{session.dst_ip}</TableCell>
                    <TableCell className="py-1.5 px-3">
                      <div className="flex flex-col">
                        <span className="font-semibold text-xs leading-none">IKEv{session.ike_version}</span>
                        <span className="text-[10px] text-muted-foreground leading-tight mt-0.5">{session.exchange_type_name}</span>
                      </div>
                    </TableCell>
                    <TableCell className="py-1.5 px-3">
                      {session.traffic_type ? (
                        <Badge variant="outline" className="h-4 py-0 px-1.5 border-primary/30 bg-primary/5 text-primary text-[9px]">
                          {session.traffic_type}
                          {session.traffic_confidence && (
                            <span className="ml-1 opacity-50">
                              {(session.traffic_confidence * 100).toFixed(0)}%
                            </span>
                          )}
                        </Badge>
                      ) : (
                        <span className="text-[10px] text-muted-foreground italic">No ESP Data</span>
                      )}
                    </TableCell>
                  </TableRow>
                  
                  {isExpanded && hasFlows && (
                    <TableRow className="bg-muted/10 border-b border-border/50">
                      <TableCell colSpan={7} className="p-0">
                        <div className="py-1.5 pl-10 pr-3 space-y-1">
                          <p className="text-[10px] font-semibold text-muted-foreground flex items-center gap-1.5 mb-1.5 uppercase tracking-wider">
                            <Network className="h-3 w-3" /> Associated ESP Flows
                          </p>
                          <div className="grid gap-1">
                            {childFlows.map(flow => (
                              <div key={flow.flow_id} className="grid grid-cols-5 items-center bg-card border border-border/50 rounded p-1.5 text-xs">
                                <div className="font-mono text-[11px] text-primary">SPI: {flow.spi}</div>
                                <div className="col-span-2 text-[11px] font-mono opacity-80">
                                  {flow.src_ip} &rarr; {flow.dst_ip}
                                </div>
                                <div className="text-[10px] opacity-70 text-right">
                                  {flow.pkt_count.toLocaleString()} pkts / {(flow.byte_count / 1024).toFixed(1)} KB
                                </div>
                                <div className="text-right flex items-center justify-end gap-1.5">
                                  {flow.cipher_mode && (
                                    <Badge variant="outline" className="h-4 py-0 px-1 text-[9px] text-muted-foreground border-border/50">
                                      {flow.cipher_mode}
                                    </Badge>
                                  )}
                                  {flow.traffic_type && (
                                    <Badge variant="secondary" className="h-4 py-0 px-1 text-[9px]">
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
