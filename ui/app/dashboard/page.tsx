"use client";

import { useEffect, useState } from "react";
import Link from "next/link"; 
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Activity, AlertTriangle, ShieldCheck, Wifi, Ban, CheckCircle, ShieldBan, ArrowRight } from "lucide-react";
// Make sure this path exists and has API_BASE = "http://localhost:8000/api"
import { REFRESH_RATE, API_BASE } from "@/lib/config";

interface Device {
  mac: string;
  ip: string;
  status: string;
  score: number;
  reason: string;
  last_seen: number;
}

interface Stats {
  active: number;
  suspicious: number;
  blocked: number;
}

export default function DashboardPage() {
  const [devices, setDevices] = useState<Device[]>([]);
  const [stats, setStats] = useState<Stats>({ active: 0, suspicious: 0, blocked: 0 });
  const [loading, setLoading] = useState(true);

  // --- 1. DATA FETCHING ---
  const fetchDashboardData = async () => {
    try {
      // Fetch Active Devices List
      const devRes = await fetch(`${API_BASE}/devices`);
      if (devRes.ok) {
        const devData = await devRes.json();
        // Sort: Suspicious first, then by score
        const sorted = devData.sort((a: Device, b: Device) => a.score - b.score);
        setDevices(sorted);
      }

      // Fetch Stats Counters
      const statRes = await fetch(`${API_BASE}/stats`);
      if (statRes.ok) setStats(await statRes.json());

    } catch (e) {
      console.error("Dashboard Sync Error:", e);
    } finally {
      setLoading(false);
    }
  };

  // --- 2. LIVE LOOP ---
  useEffect(() => {
    fetchDashboardData();
    const interval = setInterval(fetchDashboardData, REFRESH_RATE);
    return () => clearInterval(interval);
  }, []);

  // --- 3. BLOCK ACTION ---
  const handleBlock = async (mac: string, ip: string) => {
    // A. Optimistic Update (Remove from UI instantly)
    setDevices(prev => prev.filter(d => d.mac !== mac));
    
    // B. Send Command to Backend
    try {
        await fetch(`${API_BASE}/block`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                mac: mac,
                ip: ip,
                reason: "Manual Admin Block",
                blocked_by: "Admin_Dashboard"
            })
        });
        // Force a stats refresh to update the "Blocked" counter
        const statRes = await fetch(`${API_BASE}/stats`);
        if (statRes.ok) setStats(await statRes.json());
        
    } catch (e) {
        console.error("Block failed", e);
        // Optional: Re-fetch data if failed
    }
  };

  return (
    <div className="p-8 bg-black min-h-screen text-slate-200 font-mono selection:bg-emerald-900/30">
      <div className="max-w-7xl mx-auto space-y-6">
        
        {/* Header */}
        <div className="flex justify-between items-center mb-8">
          <div>
            <h1 className="text-3xl font-bold text-emerald-400 tracking-tight flex items-center gap-3">
              <ShieldCheck className="h-8 w-8" />
              ZeroTrust AI Defense
            </h1>
            <p className="text-slate-500 mt-2">Real-time Anomaly Detection & Response System</p>
          </div>
          <div className="flex gap-2">
            <Badge variant="outline" className="border-emerald-900/50 text-emerald-500 bg-emerald-950/10 px-4 py-1">
              <Activity className="w-3 h-3 mr-2 animate-pulse" />
              Live Monitoring
            </Badge>
          </div>
        </div>

        {/* Stats Grid */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          <Card className="bg-slate-900/50 border-slate-800 shadow-xl">
            <CardHeader className="pb-2">
              <CardDescription>Active Devices</CardDescription>
              <CardTitle className="text-4xl text-slate-100 flex items-center gap-2">
                <Wifi className="h-6 w-6 text-blue-500" />
                {stats.active}
              </CardTitle>
            </CardHeader>
          </Card>
          
          <Card className="bg-slate-900/50 border-slate-800 shadow-xl">
            <CardHeader className="pb-2">
              <CardDescription>Suspicious Activity</CardDescription>
              <CardTitle className="text-4xl text-orange-400 flex items-center gap-2">
                <AlertTriangle className="h-6 w-6 text-orange-500" />
                {stats.suspicious}
              </CardTitle>
            </CardHeader>
          </Card>

          <Card className="bg-slate-900/50 border-slate-800 shadow-xl">
            <CardHeader className="pb-2">
              <CardDescription>Threats Blocked</CardDescription>
              <CardTitle className="text-4xl text-red-400 flex items-center gap-2">
                <ShieldBan className="h-6 w-6 text-red-500" />
                {stats.blocked}
              </CardTitle>
            </CardHeader>
          </Card>
        </div>

        {/* Main Content Area */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          
          {/* Live Device Table (Takes up 2 columns) */}
          <div className="lg:col-span-3">
            <Card className="bg-slate-900/50 border-slate-800 h-full">
              <CardHeader className="border-b border-slate-800/50">
                <div className="flex justify-between items-center">
                    <CardTitle>Network Traffic Analysis</CardTitle>
                    <Link href="/blocked">
                        <Button variant="ghost" size="sm" className="text-slate-400 hover:text-slate-100">
                            View Blocked List <ArrowRight className="ml-2 h-4 w-4" />
                        </Button>
                    </Link>
                </div>
              </CardHeader>
              <CardContent className="p-0">
                <Table>
                  <TableHeader className="bg-slate-950/30">
                    <TableRow className="hover:bg-transparent border-slate-800">
                      <TableHead className="text-slate-400">Device Identity</TableHead>
                      <TableHead className="text-slate-400">Status</TableHead>
                      <TableHead className="text-slate-400">Threat Score</TableHead>
                      <TableHead className="text-right text-slate-400">Actions</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {devices.length === 0 ? (
                        <TableRow>
                            <TableCell colSpan={4} className="h-32 text-center text-slate-600 italic">
                                Waiting for traffic analysis...
                            </TableCell>
                        </TableRow>
                    ) : (
                        devices.map((device) => (
                        <TableRow key={device.mac} className="border-slate-800/50 hover:bg-slate-800/30 group">
                          {/* Identity */}
                          <TableCell>
                            <div className="font-mono text-slate-200">{device.ip}</div>
                            <div className="text-xs text-slate-500 font-mono">{device.mac}</div>
                          </TableCell>

                          {/* Status Badge */}
                          <TableCell>
                            <Badge variant="outline" className={`
                                ${device.status === 'Suspicious' ? 'bg-orange-950/30 text-orange-400 border-orange-900' : 
                                  device.status === 'Blocked' ? 'bg-red-950/30 text-red-400 border-red-900' : 
                                  'bg-emerald-950/30 text-emerald-400 border-emerald-900'}
                            `}>
                                {device.reason || device.status}
                            </Badge>
                          </TableCell>

                          {/* AI Score Bar */}
                          <TableCell>
                            <div className="flex items-center gap-3">
                                <div className="h-1.5 w-24 bg-slate-800 rounded-full overflow-hidden">
                                    <div 
                                        className={`h-full rounded-full transition-all duration-500 ${device.score < 0 ? "bg-orange-500" : "bg-emerald-500"}`}
                                        style={{ width: `${Math.min(Math.abs(device.score || 0) * 100, 100)}%` }}
                                    />
                                </div>
                                <span className={`font-mono text-xs font-bold ${device.score < 0 ? "text-orange-400" : "text-emerald-400"}`}>
                                    {(device.score || 0).toFixed(3)}
                                </span>
                            </div>
                          </TableCell>

                          {/* Actions */}
                          <TableCell className="text-right">
                            <Button 
                                size="sm" 
                                variant="destructive" 
                                className="h-8 text-xs bg-red-950 hover:bg-red-900 text-red-400 border border-red-900 opacity-0 group-hover:opacity-100 transition-opacity"
                                onClick={() => handleBlock(device.mac, device.ip)}
                            >
                                <Ban className="w-3 h-3 mr-2" /> Block
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))
                    )}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          </div>

        </div>
      </div>
    </div>
  );
}