"use client";

import { useEffect, useState } from "react";
import { api } from "@/lib/api"; // Your new API client
import { DeviceDossier } from "@/lib/types";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { LineChart, Line, XAxis, YAxis, Tooltip, ResponsiveContainer, ReferenceLine } from 'recharts';
import { Shield, Activity, AlertOctagon, CheckCircle, Ban, ArrowLeft, Clock } from "lucide-react";
import Link from "next/link";
import { useParams } from "next/navigation";

export default function DeviceDossierPage() {
  // 1. Get MAC from URL (e.g., /device/aa%3Abb...)
  const params = useParams();
  const mac = decodeURIComponent(params.mac as string);

  const [data, setData] = useState<DeviceDossier | null>(null);
  const [loading, setLoading] = useState(true);

  // 2. Fetch Data
  const refresh = async () => {
    const result = await api.getDeviceDetails(mac);
    if (result) setData(result);
    setLoading(false);
  };

  useEffect(() => {
    refresh();
  }, [mac]);

  // 3. Actions
  const handleBlock = async () => {
    if (!data) return;
    await api.blockDevice(mac, data.device.ip, "Manual Block via Dossier");
    refresh(); // Reload to show "Blocked" status
  };

  const handleUnblock = async () => {
    await api.unblockDevice(mac);
    refresh();
  };

  if (loading) return <div className="p-10 text-slate-500">Loading Forensic Data...</div>;
  if (!data) return <div className="p-10 text-red-500">Device Not Found in Database.</div>;

  const { device, incidents } = data;

  // Prepare Graph Data (Reverse incidents to show oldest -> newest)
  const chartData = [...incidents].reverse().map(inc => ({
    time: new Date(inc.timestamp).toLocaleTimeString(),
    score: inc.severity_score,
    type: inc.type
  }));

  return (
    <div className="min-h-screen bg-black text-slate-200 font-mono p-8 selection:bg-blue-900/30">
      <div className="max-w-6xl mx-auto space-y-8">
        
        {/* --- HEADER --- */}
        <div className="flex items-start justify-between">
            <div>
                <div className="flex items-center gap-3 mb-2">
                    <Link href="/dashboard">
                        <Button variant="ghost" size="icon" className="text-slate-500 hover:text-white">
                            <ArrowLeft className="h-5 w-5" />
                        </Button>
                    </Link>
                    <h1 className="text-3xl font-bold text-white tracking-tight">{device.ip}</h1>
                    <Badge variant="outline" className={`text-lg px-3 py-1 ${
                        device.status === 'Blocked' ? 'border-red-800 text-red-400 bg-red-950/30' : 
                        device.status === 'Observation' ? 'border-yellow-800 text-yellow-400 bg-yellow-950/30' :
                        'border-emerald-800 text-emerald-400 bg-emerald-950/30'
                    }`}>
                        {device.status}
                    </Badge>
                </div>
                <p className="text-slate-500 ml-12 font-mono text-sm">MAC ID: {device.mac}</p>
            </div>

            <div className="flex gap-3">
                {device.status === 'Blocked' ? (
                    <Button onClick={handleUnblock} className="bg-emerald-900 hover:bg-emerald-800 text-emerald-100 border border-emerald-700">
                        <CheckCircle className="w-4 h-4 mr-2" /> Restore Trust
                    </Button>
                ) : (
                    <Button onClick={handleBlock} variant="destructive" className="bg-red-900 hover:bg-red-800 border border-red-700">
                        <Ban className="w-4 h-4 mr-2" /> Ban Device
                    </Button>
                )}
            </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
            
            {/* --- LEFT COLUMN: SCORES --- */}
            <div className="space-y-6">
                {/* Trust Score Card */}
                <Card className="bg-slate-900/50 border-slate-800">
                    <CardHeader>
                        <CardTitle className="text-slate-400 text-sm uppercase tracking-wider">Reputation Score</CardTitle>
                    </CardHeader>
                    <CardContent>
                        <div className="flex items-baseline gap-2">
                            <span className={`text-6xl font-bold ${
                                device.safety_score < 40 ? "text-red-500" :
                                device.safety_score < 80 ? "text-yellow-500" : "text-emerald-500"
                            }`}>
                                {device.safety_score.toFixed(0)}
                            </span>
                            <span className="text-slate-600">/ 100</span>
                        </div>
                        <div className="mt-4 h-2 w-full bg-slate-800 rounded-full overflow-hidden">
                            <div 
                                className={`h-full transition-all duration-1000 ${
                                    device.safety_score < 40 ? "bg-red-600" : "bg-emerald-600"
                                }`} 
                                style={{ width: `${device.safety_score}%` }}
                            />
                        </div>
                        <p className="text-xs text-slate-500 mt-4 flex items-center gap-2">
                            <Activity className="w-3 h-3" />
                            Based on {device.total_violations} violations
                        </p>
                    </CardContent>
                </Card>

                {/* Timeline Details */}
                <Card className="bg-slate-900/50 border-slate-800">
                    <CardContent className="pt-6 space-y-4">
                        <div className="flex justify-between text-sm">
                            <span className="text-slate-500">First Seen</span>
                            <span className="text-slate-300">{new Date(device.first_seen).toLocaleString()}</span>
                        </div>
                        <div className="flex justify-between text-sm">
                            <span className="text-slate-500">Last Active</span>
                            <span className="text-slate-300">{new Date(device.last_seen).toLocaleString()}</span>
                        </div>
                        <div className="flex justify-between text-sm">
                            <span className="text-slate-500">Risk Level</span>
                            <span className="text-slate-300">{device.safety_score < 50 ? "CRITICAL" : "LOW"}</span>
                        </div>
                    </CardContent>
                </Card>
            </div>

            {/* --- RIGHT COLUMN: FORENSICS --- */}
            <div className="lg:col-span-2 space-y-6">
                
                {/* Attack Timeline Graph */}
                <Card className="bg-slate-900/50 border-slate-800 h-[300px]">
                    <CardHeader>
                        <CardTitle className="text-slate-400 text-sm uppercase tracking-wider">Anomaly Detection Timeline</CardTitle>
                    </CardHeader>
                    <CardContent className="h-[220px]">
                        <ResponsiveContainer width="100%" height="100%">
                            <LineChart data={chartData}>
                                <XAxis dataKey="time" stroke="#475569" fontSize={12} tickMargin={10} />
                                <YAxis stroke="#475569" fontSize={12} />
                                <Tooltip 
                                    contentStyle={{ backgroundColor: '#0f172a', borderColor: '#1e293b', color: '#e2e8f0' }}
                                    itemStyle={{ color: '#f87171' }}
                                />
                                <ReferenceLine y={0} stroke="#334155" strokeDasharray="3 3" />
                                <Line 
                                    type="monotone" 
                                    dataKey="score" 
                                    stroke="#f87171" 
                                    strokeWidth={2} 
                                    dot={{ r: 4, fill: '#f87171' }}
                                    activeDot={{ r: 6 }} 
                                />
                            </LineChart>
                        </ResponsiveContainer>
                    </CardContent>
                </Card>

                {/* Evidence Log */}
                <Card className="bg-slate-900/50 border-slate-800">
                    <CardHeader>
                        <CardTitle className="text-slate-400 text-sm uppercase tracking-wider flex items-center gap-2">
                            <AlertOctagon className="w-4 h-4" />
                            Incident Log (Evidence)
                        </CardTitle>
                    </CardHeader>
                    <CardContent className="p-0">
                        <Table>
                            <TableHeader className="bg-slate-950/50">
                                <TableRow className="hover:bg-transparent border-slate-800">
                                    <TableHead className="text-slate-400">Time</TableHead>
                                    <TableHead className="text-slate-400">Alert Type</TableHead>
                                    <TableHead className="text-slate-400">Details</TableHead>
                                    <TableHead className="text-right text-slate-400">Severity</TableHead>
                                </TableRow>
                            </TableHeader>
                            <TableBody>
                                {incidents.length === 0 ? (
                                    <TableRow>
                                        <TableCell colSpan={4} className="text-center text-slate-600 h-24 italic">
                                            No incidents recorded. This device is clean.
                                        </TableCell>
                                    </TableRow>
                                ) : (
                                    incidents.map((inc) => (
                                        <TableRow key={inc.id} className="border-slate-800 hover:bg-slate-800/20">
                                            <TableCell className="text-slate-400 font-mono text-xs">
                                                {new Date(inc.timestamp).toLocaleTimeString()}
                                            </TableCell>
                                            <TableCell>
                                                <Badge variant="outline" className="bg-red-950/20 text-red-400 border-red-900/50">
                                                    {inc.type}
                                                </Badge>
                                            </TableCell>
                                            <TableCell className="text-slate-300 text-sm font-mono">
                                                {inc.details}
                                            </TableCell>
                                            <TableCell className="text-right text-red-400 font-bold font-mono">
                                                {(inc.severity_score || 0).toFixed(3)}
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