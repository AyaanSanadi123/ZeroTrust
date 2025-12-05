"use client";

import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { AlertTriangle, CheckCircle, Ban, Eye } from "lucide-react";
import Link from "next/link";

// Mock Data - In real app, fetch from /api/devices/suspicious
const suspiciousDevices = [
  { mac: "84:AA:BB:11:22", ip: "192.168.1.105", reason: "TTL Variance & Port Scan", risk: 0.62, seen: "2 mins ago" },
  { mac: "11:22:33:44:55", ip: "192.168.1.112", reason: "High Entropy DNS", risk: 0.58, seen: "5 mins ago" },
  { mac: "AA:BB:CC:DD:EE", ip: "192.168.1.200", reason: "Unusual Data Upload", risk: 0.71, seen: "12 mins ago" },
];

export default function SuspiciousPage() {
  return (
    <div className="p-8 bg-black min-h-screen text-slate-200">
      <div className="flex justify-between items-center mb-6">
        <div>
            <h2 className="text-3xl font-bold text-white flex items-center gap-2">
                <AlertTriangle className="text-yellow-500" /> Suspicious Activity
            </h2>
            <p className="text-slate-400 mt-1">Review ML-flagged devices. Approve to whitelist or Block to quarantine.</p>
        </div>
      </div>

      <Card className="bg-gray-900 border-gray-800">
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow className="border-gray-800 hover:bg-transparent">
                <TableHead className="text-slate-400">Device MAC / IP</TableHead>
                <TableHead className="text-slate-400">Anomaly Reason</TableHead>
                <TableHead className="text-slate-400">Risk Score</TableHead>
                <TableHead className="text-slate-400">Last Seen</TableHead>
                <TableHead className="text-right text-slate-400">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {suspiciousDevices.map((device) => (
                <TableRow key={device.mac} className="border-gray-800 hover:bg-gray-800/50">
                  <TableCell className="font-mono">
                    <div className="text-white">{device.mac}</div>
                    <div className="text-xs text-slate-500">{device.ip}</div>
                  </TableCell>
                  <TableCell>
                    <Badge variant="outline" className="text-yellow-500 border-yellow-900 bg-yellow-900/10">
                        {device.reason}
                    </Badge>
                  </TableCell>
                  <TableCell>
                    <span className="font-bold text-orange-400">{device.risk}</span>
                  </TableCell>
                  <TableCell className="text-slate-400">{device.seen}</TableCell>
                  <TableCell className="text-right space-x-2">
                    {/* View Details Link */}
                    <Link href={`/device/${device.mac}`}>
                        <Button variant="ghost" size="sm" className="h-8 w-8 p-0">
                            <Eye className="h-4 w-4 text-slate-400" />
                        </Button>
                    </Link>
                    
                    {/* Approve Button */}
                    <Button size="sm" variant="outline" className="border-emerald-900 text-emerald-500 hover:bg-emerald-900/20 hover:text-emerald-400">
                        <CheckCircle className="h-4 w-4 mr-1" /> Allow
                    </Button>
                    
                    {/* Block Button */}
                    <Button size="sm" variant="destructive" className="bg-red-900/50 hover:bg-red-900 border border-red-900 text-red-200">
                        <Ban className="h-4 w-4 mr-1" /> Block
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