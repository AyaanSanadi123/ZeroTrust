"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { AlertTriangle, CheckCircle, Ban, ArrowLeft, RefreshCw } from "lucide-react";
import { REFRESH_RATE, API_BASE } from "@/lib/config";

interface SuspiciousDevice {
  mac: string;
  ip: string;
  reason: string;
  score: number;
  last_seen: number;
}

export default function SuspiciousPage() {
  const [devices, setDevices] = useState<SuspiciousDevice[]>([]);
  const [loading, setLoading] = useState(true);

  // 1. Fetch Data from FastAPI
  const fetchData = async () => {
    try {
      const res = await fetch("http://localhost:8000/api/suspicious");
      if (!res.ok) throw new Error("Failed to fetch");
      const data = await res.json();
      setDevices(data);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
    // Auto-refresh every 3 seconds to catch new alerts live
    const interval = setInterval(fetchData, REFRESH_RATE);
    return () => clearInterval(interval);
  }, []);

  // 2. Handle "Block" Action
  const handleBlock = async (device: SuspiciousDevice) => {
    try {
        await fetch("http://localhost:8000/api/block", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                mac: device.mac,
                ip: device.ip,
                reason: device.reason,
                blocked_by: "Admin (Manual)"
            })
        });
        // Remove from list immediately (UI optimisim)
        setDevices(prev => prev.filter(d => d.mac !== device.mac));
    } catch (e) {
        console.error("Block failed", e);
    }
  };

  // 3. Handle "Allow" Action
  const handleAllow = async (mac: string) => {
    try {
        await fetch("http://localhost:8000/api/allow", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ mac })
        });
        setDevices(prev => prev.filter(d => d.mac !== mac));
    } catch (e) {
        console.error("Allow failed", e);
    }
  };

  return (
    <div className="p-8 bg-black min-h-screen text-slate-200 font-mono selection:bg-orange-900/30">
      <div className="max-w-6xl mx-auto space-y-6">
        
        {/* Header */}
        <div className="flex items-center justify-between">
          <div>
            <h1 className="text-3xl font-bold text-orange-500 tracking-tight flex items-center gap-3">
              <AlertTriangle className="h-8 w-8" />
              Suspicious Activity
            </h1>
            <p className="text-slate-500 mt-2">
              AI-detected anomalies requiring review.
            </p>
          </div>
          <div className="flex gap-3">
            <Button variant="outline" size="sm" onClick={fetchData} className="border-orange-900/50 text-orange-400 hover:bg-orange-900/20">
                <RefreshCw className="h-4 w-4 mr-2" /> Refresh
            </Button>
            <Link href="/dashboard">
                <Button variant="outline" size="sm" className="border-slate-800 text-slate-400 hover:bg-slate-800/50">
                    <ArrowLeft className="h-4 w-4 mr-2" /> Dashboard
                </Button>
            </Link>
          </div>
        </div>

        {/* Table Card */}
        <Card className="bg-slate-900/50 border-orange-900/30 shadow-2xl backdrop-blur-sm">
          <CardContent className="p-0">
            <Table>
              <TableHeader className="bg-orange-950/20">
                <TableRow className="border-orange-900/20 hover:bg-transparent">
                  <TableHead className="text-orange-300 font-bold">Device Info</TableHead>
                  <TableHead className="text-orange-300 font-bold">Threat Analysis</TableHead>
                  <TableHead className="text-orange-300 font-bold">Anomaly Score</TableHead>
                  <TableHead className="text-right text-orange-300 font-bold pr-6">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {devices.length === 0 ? (
                    <TableRow>
                        <TableCell colSpan={4} className="h-32 text-center text-slate-500 italic">
                            No suspicious activity detected. Network is clean.
                        </TableCell>
                    </TableRow>
                ) : (
                    devices.map((device) => (
                    <TableRow key={device.mac} className="border-orange-900/10 hover:bg-orange-950/10 transition-colors group">
                      {/* Device Info */}
                      <TableCell>
                        <div className="font-medium text-slate-200 font-mono">{device.ip}</div>
                        <div className="text-xs text-slate-500 font-mono">{device.mac}</div>
                      </TableCell>
                      
                      {/* Reason */}
                      <TableCell>
                        <Badge variant="outline" className="bg-orange-950/40 text-orange-400 border-orange-900/50">
                            {device.reason}
                        </Badge>
                      </TableCell>
                      
                      {/* Score (Lower is worse) */}
                      <TableCell>
                        <span className={`font-bold ${device.score < -0.1 ? "text-red-500" : "text-orange-400"}`}>
                            {device.score.toFixed(4)}
                        </span>
                      </TableCell>
                      
                      {/* Actions */}
                      <TableCell className="text-right space-x-2">
                        <Button 
                            size="sm" 
                            variant="outline" 
                            className="border-emerald-900/50 text-emerald-500 hover:bg-emerald-900/20 hover:text-emerald-400"
                            onClick={() => handleAllow(device.mac)}
                        >
                            <CheckCircle className="h-4 w-4 mr-1" /> Allow
                        </Button>
                        
                        <Button 
                            size="sm" 
                            variant="destructive" 
                            className="bg-red-900/50 hover:bg-red-900 border border-red-900 text-red-200"
                            onClick={() => handleBlock(device)}
                        >
                            <Ban className="h-4 w-4 mr-1" /> Block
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
  );
}