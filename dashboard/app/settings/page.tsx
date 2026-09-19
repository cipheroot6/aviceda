"use client";

import React, { useState, useEffect } from "react";
import { Settings as SettingsIcon, Save, Bell, Shield, Monitor } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { useTheme } from "next-themes";

export default function SettingsPage() {
  const [mounted, setMounted] = useState(false);
  const { setTheme, resolvedTheme } = useTheme();
  const [saveLoading, setSaveLoading] = useState(false);
  const [config, setConfig] = useState({
    autoScrollLiveFeed: true,
    enableNotifications: false,
    strictMLThreshold: false,
  });

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setMounted(true);
  }, []);

  const handleSave = () => {
    setSaveLoading(true);
    setTimeout(() => setSaveLoading(false), 800);
  };

  const toggleConfig = (key: keyof typeof config) => {
    setConfig(prev => ({ ...prev, [key]: !prev[key] }));
  };

  return (
    <div className="flex flex-col bg-background p-6 lg:p-8 space-y-4 h-full">
      <div className="flex flex-col space-y-1">
        <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
          <SettingsIcon className="h-5 w-5 text-primary" /> Settings
        </h1>
        <p className="text-xs text-muted-foreground">
          Configure application preferences, analysis engines, and display options.
        </p>
      </div>

      <div className="grid gap-4 max-w-4xl">
        <Card className="bg-card border-border/50">
          <CardHeader>
            <CardTitle className="text-sm font-semibold flex items-center gap-2">
              <Monitor className="h-4 w-4" /> User Interface
            </CardTitle>
            <CardDescription className="text-xs">Manage how the dashboard behaves and displays data.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex items-center justify-between">
              <div className="space-y-0.5">
                <div className="text-sm font-medium">Dark Mode</div>
                <p className="text-xs text-muted-foreground">Toggle between light and dark themes.</p>
              </div>
              <label className="relative inline-flex items-center cursor-pointer">
                <input 
                  type="checkbox" 
                  className="sr-only peer" 
                  checked={mounted && resolvedTheme === 'dark'}
                  onChange={(e) => setTheme(e.target.checked ? 'dark' : 'light')}
                />
                <div className="w-9 h-5 bg-muted peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-blue-600"></div>
              </label>
            </div>

            <div className="flex items-center justify-between border-t border-border/50 pt-4">
              <div className="space-y-0.5">
                <div className="text-sm font-medium">Auto-scroll Live Feed</div>
                <p className="text-xs text-muted-foreground">Automatically scroll to new sessions as they arrive.</p>
              </div>
              <label className="relative inline-flex items-center cursor-pointer">
                <input 
                  type="checkbox" 
                  className="sr-only peer" 
                  checked={config.autoScrollLiveFeed}
                  onChange={() => toggleConfig("autoScrollLiveFeed")}
                />
                <div className="w-9 h-5 bg-muted peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-blue-600"></div>
              </label>
            </div>
            
            <div className="flex items-center justify-between border-t border-border/50 pt-4">
              <div className="space-y-0.5">
                <div className="text-sm font-medium flex items-center gap-2">
                  <Bell className="h-3.5 w-3.5" /> Desktop Notifications
                </div>
                <p className="text-xs text-muted-foreground">Receive browser notifications for CRITICAL alerts.</p>
              </div>
              <label className="relative inline-flex items-center cursor-pointer">
                <input 
                  type="checkbox" 
                  className="sr-only peer" 
                  checked={config.enableNotifications}
                  onChange={() => toggleConfig("enableNotifications")}
                />
                <div className="w-9 h-5 bg-muted peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-blue-600"></div>
              </label>
            </div>
          </CardContent>
        </Card>

        <Card className="bg-card border-border/50">
          <CardHeader>
            <CardTitle className="text-sm font-semibold flex items-center gap-2">
              <Shield className="h-4 w-4" /> Analysis Engine
            </CardTitle>
            <CardDescription className="text-xs">Tweak detection thresholds and engine behavior.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex items-center justify-between">
              <div className="space-y-0.5">
                <div className="text-sm font-medium">Strict ML Thresholds</div>
                <p className="text-xs text-muted-foreground">Lower the confidence threshold required to flag anomalies.</p>
              </div>
              <label className="relative inline-flex items-center cursor-pointer">
                <input 
                  type="checkbox" 
                  className="sr-only peer" 
                  checked={config.strictMLThreshold}
                  onChange={() => toggleConfig("strictMLThreshold")}
                />
                <div className="w-9 h-5 bg-muted peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-primary"></div>
              </label>
            </div>
          </CardContent>
        </Card>
        
        <div className="flex justify-end pt-2">
          <Button size="sm" onClick={handleSave} disabled={saveLoading}>
            <Save className="h-4 w-4 mr-2" /> {saveLoading ? "Saving..." : "Save Changes"}
          </Button>
        </div>
      </div>
    </div>
  );
}
