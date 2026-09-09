"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { 
  ShieldAlert, 
  Upload, 
  BarChart3, 
  Radio,
  FileText
} from "lucide-react";

const navigation = [
  { name: "Live Feed", href: "/", icon: Radio },
  { name: "Stats", href: "/stats", icon: BarChart3 },
  { name: "Threat Matrix", href: "/threat-matrix", icon: ShieldAlert },
  { name: "Reports", href: "/report", icon: FileText },
  { name: "Upload PCAP", href: "/upload", icon: Upload },
];

export function Sidebar() {
  const pathname = usePathname();
  const [wsStatus, setWsStatus] = useState("connecting");

  useEffect(() => {
    const handler = (e: Event) => setWsStatus((e as CustomEvent).detail);
    window.addEventListener('ws-status', handler);
    return () => window.removeEventListener('ws-status', handler);
  }, []);

  return (
    <div className="flex h-full w-56 shrink-0 flex-col border-r border-sidebar-border bg-sidebar px-4 py-6">
      <div className="flex items-center gap-3 px-2 mb-8">
        <ShieldAlert className="h-8 w-8 text-primary" />
        <span className="text-xl font-bold tracking-tight text-sidebar-foreground">
          VPN Analyzer
        </span>
      </div>
      
      <nav className="flex flex-1 flex-col gap-1">
        {navigation.map((item) => {
          const isActive = pathname === item.href || (item.href !== "/" && pathname?.startsWith(item.href));
          
          return (
            <Link
              key={item.name}
              href={item.href}
              className={`flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors ${
                isActive
                  ? "bg-sidebar-accent text-sidebar-accent-foreground"
                  : "text-sidebar-foreground hover:bg-sidebar-accent/50 hover:text-sidebar-accent-foreground"
              }`}
            >
              <item.icon className={`h-5 w-5 ${isActive ? "text-primary" : "text-muted-foreground"}`} />
              {item.name}
            </Link>
          );
        })}
      </nav>
      
      <div className="mt-auto border-t border-sidebar-border pt-4">
        <div className="flex items-center gap-2 px-2">
          <div className={`h-2 w-2 rounded-full ${wsStatus === 'connected' ? 'bg-safe animate-pulse' : 'bg-critical'}`} />
          <span className="text-xs text-muted-foreground">Capture Sensor: {wsStatus === 'connected' ? 'Connected' : 'Disconnected'}</span>
        </div>
      </div>
    </div>
  );
}
