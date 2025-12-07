"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { Card, CardContent } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Eye, AlertTriangle, ArrowLeft, Timer, Activity,CheckCircle } from "lucide-react";
import { api } from "@/lib/api";
import { REFRESH_RATE } from "@/lib/config";
import type { Device } from "@/lib/types";

export default function ObservationPage() {
  const [devices, setDevices] = useState<Device[]>([]);
  const [loading, setLoading] = useState(true);

  const fetchData = async () => {
    const data = await api.getObservationDevices();
    if (data) setDevices(data);
    setLoading(false);
  };

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, REFRESH_RATE);
    return () => clearInterval(interval);
  }, []);

  // Helper to calculate "Time in Zone"
  const getTimeInZone = (dateString: string) => {
    if (!dateString) return "Just now";
    const start = new Date(dateString).getTime();
    const now = new Date().getTime();
    const diffMins = Math.floor((now - start) / 60000);
    return `${diffMins} mins`;
  };

  return (
    <div className="p-8 bg-black min-h-screen text-slate-200 font-mono selection:bg-yellow-900/30">
      <div className="max-w-6xl mx-auto space-y-6">
        
        {/* Header */}
        <div className="flex items-center justify-between mb-8">
          <div>
            <h1 className="text-3xl font-bold text-yellow-500 tracking-tight flex items-center gap-3">
              <AlertTriangle className="h-8 w-8" />
              Observation Zone
            </h1>
            <p className="text-slate-500 mt-2">
              Devices under active forensic monitoring. Verdict pending.
            </p>
          </div>
          <Link href="/dashboard">
            <Button variant="outline" className="border-slate-800 text-slate-400 hover:bg-slate-800">
                <ArrowLeft className="h-4 w-4 mr-2" /> Back to Dashboard
            </Button>
          </Link>
        </div>

        {/* Table Card */}
        <Card className="bg-slate-900/50 border-yellow-900/30 shadow-2xl backdrop-blur-sm">
          <CardContent className="p-0">
            <Table>
              <TableHeader className="bg-yellow-950/10">
                <TableRow className="border-yellow-900/20 hover:bg-transparent">
                  <TableHead className="text-yellow-200/70">Suspect Device</TableHead>
                  <TableHead className="text-yellow-200/70">Trust Score</TableHead>
                  <TableHead className="text-yellow-200/70">Time in Zone</TableHead>
                  <TableHead className="text-yellow-200/70">Violations</TableHead>
                  <TableHead className="text-right text-yellow-200/70 pr-6">Investigate</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {devices.length === 0 ? (
                    <TableRow>
                        <TableCell colSpan={5} className="h-48 text-center text-slate-600 italic">
                            <div className="flex flex-col items-center gap-2">
                                <CheckCircle className="h-8 w-8 text-slate-700" />
                                No devices currently under observation.
                            </div>
                        </TableCell>
                    </TableRow>
                ) : (
                    devices.map((device) => (
                    <TableRow key={device.mac} className="border-yellow-900/10 hover:bg-yellow-950/10 group transition-colors">
                      
                      {/* Identity */}
                      <TableCell>
                        <div className="font-mono text-slate-200">{device.ip}</div>
                        <div className="text-xs text-slate-500 font-mono">{device.mac}</div>
                        {device.nickname !== "Unknown Device" && (
                             <span className="text-[10px] text-yellow-600">{device.nickname}</span>
                        )}
                      </TableCell>
                      
                      {/* Score Bar */}
                      <TableCell>
                        <div className="w-32">
                            <div className="flex justify-between text-xs mb-1">
                                <span className="text-yellow-500 font-bold">{device.safety_score.toFixed(1)}</span>
                                <span className="text-slate-600">100</span>
                            </div>
                            <div className="h-1.5 w-full bg-slate-800 rounded-full overflow-hidden">
                                <div 
                                    className="h-full bg-yellow-500 transition-all duration-500"
                                    style={{ width: `${device.safety_score}%` }}
                                />
                            </div>
                        </div>
                      </TableCell>
                      
                      {/* Timer */}
                      <TableCell>
                        <Badge variant="outline" className="bg-slate-950 text-slate-400 border-slate-800 font-mono">
                            <Timer className="w-3 h-3 mr-2 text-yellow-600" />
                            {getTimeInZone(device.observation_start!)}
                        </Badge>
                      </TableCell>
                      
                      {/* Violations */}
                      <TableCell>
                        <div className="flex items-center gap-2 text-slate-300">
                            <Activity className="w-4 h-4 text-red-900" />
                            {device.total_violations}
                        </div>
                      </TableCell>
                      
                      {/* Actions */}
                      <TableCell className="text-right pr-6">
                        <Link href={`/device/${device.mac}`}>
                            <Button size="sm" className="bg-yellow-900/20 text-yellow-500 hover:bg-yellow-900/40 border border-yellow-900/50">
                                <Eye className="h-4 w-4 mr-2" /> Review Dossier
                            </Button>
                        </Link>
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