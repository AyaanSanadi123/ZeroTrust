"use client";

import { useEffect, useState } from "react";
import Link from "next/link"; // <--- Navigation
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Activity, AlertTriangle, ShieldCheck, Wifi, Ban, CheckCircle, ShieldBan, ArrowRight } from "lucide-react";
import { LiveAlertsFeed } from "@/components/live-alerts";

interface Device {
  mac: string;
  ip: string;
  status: string;
  score: number;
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

  // --- ACTIONS ---
  const handleBlock = async (mac: string, ip: string) => {
    // 1. Optimistic Update: Remove from UI immediately
    setDevices(prev => prev.filter(d => d.mac !== mac));
    
    try {
      await fetch("http://localhost:8000/api/block", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mac: mac,
          ip: ip,
          reasons: ["Manual Admin Block"],
          score: 1.0 
        }),
      });
      // Background refresh to sync stats
      fetchData();
    } catch (e) { console.error("Block failed", e); }
  };

  // --- DATA FETCHING ---
  const fetchData = async () => {
      try {
        const devRes = await fetch("http://localhost:8000/api/devices");
        const devData = await devRes.json();
        setDevices(devData);

        const statRes = await fetch("http://localhost:8000/api/stats");
        const statData = await statRes.json();
        setStats(statData);
        setLoading(false);
      } catch (e) { console.error("API Error", e); }
  };

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 2000);
    return () => clearInterval(interval);
  }, []);

  const renderStatusBadge = (status: string) => {
    if (status === 'Suspicious') {
        return (
            <Badge variant="outline" className="text-yellow-500 border-yellow-900 bg-yellow-950/30 flex w-fit gap-1 items-center px-2 py-1 animate-pulse">
                <AlertTriangle className="w-3 h-3" /> Suspicious
            </Badge>
        );
    }
    return (
        <Badge variant="outline" className="text-emerald-500 border-emerald-900 bg-emerald-950/30 flex w-fit gap-1 items-center px-2 py-1">
            <CheckCircle className="w-3 h-3" /> Secure
        </Badge>
    );
  };

  // FILTER: Only show active (non-blocked) devices
  // This logic ensures that if the API reports a device as "Blocked", it won't show up here
  const visibleDevices = devices.filter(d => d.status !== 'Blocked');

  return (
    <div className="p-8 bg-black min-h-screen text-slate-200">
      <div className="flex items-center justify-between mb-8">
        <div>
            <h2 className="text-3xl font-bold text-white tracking-tight">Security Overview</h2>
            <p className="text-slate-500 text-sm mt-1">Zero Trust Network Controller</p>
        </div>
        <div className="flex items-center gap-4">
            <Badge variant="outline" className="text-emerald-400 border-emerald-400 bg-emerald-950/10 animate-pulse pl-1 pr-2 py-1">
                <span className="relative flex h-2 w-2 mr-2">
                  <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
                  <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-500"></span>
                </span>
                Live
            </Badge>
            
            {/* NAVIGATION BUTTON TO BLOCKED PAGE */}
            <Link href="/blocked">
                <Button variant="outline" className="border-gray-700 text-slate-300 hover:text-white hover:bg-gray-800">
                    View Quarantine <ArrowRight className="ml-2 h-4 w-4" />
                </Button>
            </Link>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-8">
         <Card className="bg-gray-900/50 border-gray-800 backdrop-blur">
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <CardTitle className="text-sm font-medium text-slate-400">Active Devices</CardTitle>
              <Activity className="h-4 w-4 text-emerald-500" />
            </CardHeader>
            <CardContent><div className="text-3xl font-bold text-white">{stats.active}</div></CardContent>
         </Card>
         <Card className="bg-gray-900/50 border-gray-800 backdrop-blur">
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <CardTitle className="text-sm font-medium text-slate-400">High Risk</CardTitle>
              <AlertTriangle className="h-4 w-4 text-yellow-500" />
            </CardHeader>
            <CardContent><div className="text-3xl font-bold text-white">{stats.suspicious}</div></CardContent>
         </Card>
         <Card className="bg-gray-900/50 border-gray-800 backdrop-blur">
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <CardTitle className="text-sm font-medium text-slate-400">Quarantined</CardTitle>
              <ShieldCheck className="h-4 w-4 text-red-500" />
            </CardHeader>
            <CardContent><div className="text-3xl font-bold text-white">{stats.blocked}</div></CardContent>
         </Card>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
        <div className="lg:col-span-2">
          <Card className="bg-gray-900 border-gray-800 h-full">
            <CardHeader>
                <CardTitle className="text-white flex items-center gap-2">
                    <Wifi className="w-5 h-5 text-blue-500" /> Network Activity
                </CardTitle>
                <CardDescription>Real-time device monitoring.</CardDescription>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow className="border-gray-800 hover:bg-transparent">
                    <TableHead className="text-slate-400">Device Identity</TableHead>
                    <TableHead className="text-slate-400">Status</TableHead>
                    <TableHead className="text-slate-400">Risk Score</TableHead>
                    <TableHead className="text-right text-slate-400">Control</TableHead> 
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {visibleDevices.length === 0 && !loading && (
                       <TableRow><TableCell colSpan={4} className="text-center text-slate-500 py-8">No active traffic detected.</TableCell></TableRow>
                  )}

                  {visibleDevices.map((device) => (
                    <TableRow key={device.mac} className="border-gray-800 hover:bg-gray-800/50 transition group">
                      <TableCell className="py-4">
                        <div className="flex flex-col">
                            <span className="font-mono text-slate-200 font-medium">{device.mac}</span>
                            <span className="text-xs text-slate-500 font-mono mt-0.5">{device.ip}</span>
                        </div>
                      </TableCell>
                      <TableCell>{renderStatusBadge(device.status)}</TableCell>
                      <TableCell>
                        <div className="flex items-center gap-2">
                            <div className="h-1.5 w-16 bg-gray-800 rounded-full overflow-hidden">
                                <div 
                                    className={`h-full rounded-full ${device.score < 0 ? 'bg-yellow-500' : 'bg-emerald-500'}`} 
                                    style={{ width: `${Math.min(Math.abs(device.score) * 100, 100)}%` }}
                                />
                            </div>
                            <span className={`font-mono text-xs font-bold ${device.score < 0 ? "text-yellow-500" : "text-emerald-400"}`}>
                                {device.score.toFixed(2)}
                            </span>
                        </div>
                      </TableCell>
                      <TableCell className="text-right">
                        <Button 
                            size="sm" 
                            variant="destructive" 
                            className="h-8 text-xs bg-red-950 hover:bg-red-900 text-red-400 border border-red-900 shadow-[0_0_10px_rgba(239,68,68,0.1)] transition-all hover:shadow-[0_0_15px_rgba(239,68,68,0.3)] opacity-0 group-hover:opacity-100"
                            onClick={() => handleBlock(device.mac, device.ip)}
                        >
                            <Ban className="w-3 h-3 mr-2" /> Block
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </div>

        <div className="lg:col-span-1">
            <Card className="bg-gray-900 border-gray-800 h-full">
                <CardContent className="pt-6 h-full"><LiveAlertsFeed /></CardContent>
            </Card>
        </div>
      </div>
    </div>
  );
}