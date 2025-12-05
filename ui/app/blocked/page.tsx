"use client";

import { useEffect, useState } from "react";
import Link from "next/link"; // <--- For Navigation
import { Card, CardContent } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { ShieldAlert, Unlock, ShieldCheck, ArrowLeft } from "lucide-react";

interface BlockedEntry {
  mac: string;
  ip: string;
  reasons: string[];
  ts: number;
}

export default function BlockedPage() {
  const [blocked, setBlocked] = useState<BlockedEntry[]>([]);
  const [loading, setLoading] = useState(true);

  const fetchBlocked = async () => {
    try {
        const res = await fetch("http://localhost:8000/api/blocked");
        if (!res.ok) throw new Error("Failed to fetch");
        const data = await res.json();
        setBlocked(data);
    } catch(e) { 
        console.error("API Error", e); 
    } finally {
        setLoading(false);
    }
  };

  useEffect(() => {
    fetchBlocked();
  }, []);

  const handleUnblock = async (mac: string) => {
      // Optimistic UI Update: Remove immediately
      setBlocked(prev => prev.filter(device => device.mac !== mac));
      
      try {
          await fetch("http://localhost:8000/api/unblock", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ mac: mac })
          });
      } catch (e) {
          console.error("Unblock failed", e);
      }
  };

  return (
    <div className="p-8 bg-black min-h-screen text-slate-200">
      <div className="flex justify-between items-center mb-8">
        <div>
            <div className="flex items-center gap-4 mb-2">
                {/* BACK NAVIGATION */}
                <Link href="/dashboard">
                    <Button variant="ghost" size="sm" className="text-slate-400 hover:text-white p-0 hover:bg-transparent">
                        <ArrowLeft className="w-4 h-4 mr-2" /> Back
                    </Button>
                </Link>
            </div>
            <h2 className="text-3xl font-bold text-white flex items-center gap-2">
                <ShieldAlert className="text-red-500 w-8 h-8" /> Quarantine Zone
            </h2>
            <p className="text-slate-400 mt-1">Devices blocked from network access.</p>
        </div>
        <div className="bg-red-900/20 px-4 py-2 rounded border border-red-900 text-red-400 text-sm font-mono">
            Active Bans: {blocked.length}
        </div>
      </div>

      <Card className="bg-gray-900 border-gray-800 border-t-4 border-t-red-900">
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow className="border-gray-800 hover:bg-transparent">
                <TableHead className="text-slate-400 pl-6">Target Device</TableHead>
                <TableHead className="text-slate-400">Violation / Reason</TableHead>
                <TableHead className="text-slate-400">Time Blocked</TableHead>
                <TableHead className="text-right text-slate-400 pr-6">Action</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              
              {!loading && blocked.length === 0 && (
                  <TableRow>
                      <TableCell colSpan={4} className="text-center text-slate-500 py-12 h-32">
                        <div className="flex flex-col items-center gap-2">
                            <ShieldCheck className="w-8 h-8 text-emerald-500/50" />
                            <p>No devices currently blocked.</p>
                        </div>
                      </TableCell>
                  </TableRow>
              )}

              {blocked.map((device) => (
                <TableRow key={device.mac} className="border-gray-800 hover:bg-gray-800/50 transition">
                  <TableCell className="pl-6">
                    <div className="flex flex-col">
                        <span className="font-mono text-red-400 font-bold">{device.mac}</span>
                        <span className="text-xs text-slate-500 font-mono">{device.ip || "Unknown IP"}</span>
                    </div>
                  </TableCell>
                  
                  <TableCell>
                    <div className="flex flex-col gap-1.5 py-1">
                        {device.reasons && device.reasons.length > 0 ? (
                            device.reasons.map((r, i) => (
                                <Badge key={i} variant="outline" className="w-fit bg-red-950/30 text-red-400 border-red-900/50 text-[10px] font-normal">
                                    {r}
                                </Badge>
                            ))
                        ) : (
                            <span className="text-slate-600 text-xs italic">Manual Administrative Block</span>
                        )}
                    </div>
                  </TableCell>
                  
                  <TableCell className="text-slate-400 text-sm">
                    {new Date(device.ts * 1000).toLocaleString()}
                  </TableCell>
                  
                  <TableCell className="text-right pr-6">
                    <Button 
                        size="sm" 
                        variant="outline" 
                        className="border-emerald-900 text-emerald-500 hover:bg-emerald-900/20 hover:text-emerald-400 transition-colors"
                        onClick={() => handleUnblock(device.mac)}
                    >
                        <Unlock className="h-3 w-3 mr-2" /> Unblock
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}