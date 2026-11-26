"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import Image from "next/image";
import { usePathname } from "next/navigation";
import { 
  ShieldAlert, 
  Upload, 
  BarChart3, 
  Radio,
  FileText,
  Settings
} from "lucide-react";

type NavItem = { name: string; href: string; icon: React.ElementType };
type NavGroup = { label: string; items: NavItem[] };

const navigationGroups: NavGroup[] = [
  {
    label: "OVERVIEW",
    items: [
      { name: "Dashboard", href: "/", icon: FileText },
    ]
  },
  {
    label: "SECURITY POSTURE",
    items: [
      { name: "Threat Matrix", href: "/threat-matrix", icon: ShieldAlert },
      { name: "Live Feed", href: "/live", icon: Radio },
    ]
  },
  {
    label: "AI ENGINES",
    items: [
      { name: "ML Insights", href: "/ai", icon: BarChart3 },
    ]
  },
  {
    label: "FORENSICS",
    items: [
      { name: "Historical Connections", href: "/connections", icon: Radio },
    ]
  },
  {
    label: "AUTOMATION",
    items: [
      { name: "Reports", href: "/report", icon: FileText },
      { name: "Upload PCAP", href: "/upload", icon: Upload },
    ]
  },
  {
    label: "SYSTEM",
    items: [
      { name: "Settings", href: "/settings", icon: Settings },
    ]
  }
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
    <div className="flex h-full w-64 shrink-0 flex-col border-r border-sidebar-border bg-sidebar px-4 py-6 overflow-y-auto">
      <div className="flex items-center gap-3 px-2 mb-8">
        <Image 
          src="/logo-square.png" 
          alt="Aviceda Logo" 
          width={32} 
          height={32} 
          className="h-8 w-8 object-contain"
          priority
        />
        <span className="text-xl font-bold tracking-tight text-sidebar-foreground">
          Aviceda
        </span>
      </div>
      
      <nav className="flex flex-1 flex-col gap-6">
        {navigationGroups.map((group) => (
          <div key={group.label} className="flex flex-col gap-1">
            <h4 className="px-3 text-xs font-semibold text-muted-foreground tracking-wider mb-1">
              {group.label}
            </h4>
            {group.items.map((item) => {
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
          </div>
        ))}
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
