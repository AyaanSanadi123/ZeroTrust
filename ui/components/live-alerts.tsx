"use client";

import { useEffect, useState } from "react";
import { ScrollArea } from "@/components/ui/scroll-area";
import { ShieldAlert, Wifi, Activity, Globe } from "lucide-react";

interface AlertEvent {
  type: string;
  mac?: string;
  reasons?: string[];
  ts: number;
}

export function LiveAlertsFeed() {
  const [alerts, setAlerts] = useState<AlertEvent[]>([]);
  const [status, setStatus] = useState("Connecting...");

  useEffect(() => {
    // 1. Connect to Python Backend Stream
    const eventSource = new EventSource("http://localhost:8000/api/events");

    eventSource.onopen = () => {
      setStatus("Live");
    };

    eventSource.onmessage = (event) => {
      // 2. Parse the incoming JSON
      const data = JSON.parse(event.data);

      if (data.type === "hello") return; // Ignore heartbeat

      // 3. Add new alert to the TOP of the list
      setAlerts((prev) => [data, ...prev].slice(0, 50)); // Keep last 50
    };

    eventSource.onerror = () => {
      setStatus("Reconnecting...");
      eventSource.close();
    };

    return () => {
      eventSource.close();
    };
  }, []);

  return (
    <div className="h-full flex flex-col">
      <div className="mb-4 flex items-center justify-between">
        <h3 className="font-semibold text-white">Live Feed</h3>
        <div className="flex items-center gap-2">
           <span className="text-xs text-slate-500">{status}</span>
           <span className={`flex h-2 w-2 rounded-full ${status === 'Live' ? 'bg-emerald-500 animate-pulse' : 'bg-red-500'}`} />
        </div>
      </div>
      
      <ScrollArea className="h-[400px] w-full pr-4">
        <div className="space-y-4">
          {alerts.length === 0 && (
            <div className="text-slate-600 text-sm text-center py-10">
                Waiting for traffic events...
            </div>
          )}
          
          {alerts.map((alert, i) => (
            <div key={i} className="flex gap-3 items-start p-3 rounded-lg bg-gray-900/50 border border-gray-800 animate-in fade-in slide-in-from-right-5 duration-300">
              
              {/* Icon Logic */}
              <div className={`mt-1 p-1.5 rounded-full ${
                  alert.type === 'blocked' ? 'bg-red-900/30 text-red-500' :
                  alert.type === 'unblocked' ? 'bg-emerald-900/30 text-emerald-500' :
                  'bg-blue-900/30 text-blue-500'
              }`}>
                {alert.type === 'blocked' ? <ShieldAlert className="w-4 h-4" /> : <Wifi className="w-4 h-4" />}
              </div>

              <div className="flex-1 space-y-1">
                <p className="text-sm text-slate-300 leading-none">
                  {alert.type === 'blocked' ? `BLOCKED: ${alert.mac}` : `Unblocked: ${alert.mac}`}
                </p>
                
                {/* Show Reasons if available */}
                {alert.reasons && (
                    <div className="text-xs text-red-400 mt-1 flex flex-col gap-1">
                        {alert.reasons.map((r, idx) => (
                            <span key={idx} className="block">• {r}</span>
                        ))}
                    </div>
                )}
                
                <p className="text-xs text-slate-600 mt-2 font-mono">
                  {new Date(alert.ts * 1000).toLocaleTimeString()}
                </p>
              </div>
            </div>
          ))}
        </div>
      </ScrollArea>
    </div>
  );
}