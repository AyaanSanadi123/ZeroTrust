"use client";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Slider } from "@/components/ui/slider";
import { Button } from "@/components/ui/button";
import { Save } from "lucide-react";

export default function SettingsPage() {
  return (
    <div className="p-8 bg-black min-h-screen text-slate-200">
      <h2 className="text-3xl font-bold text-white mb-6">System Configuration</h2>

      <div className="grid gap-6">
        {/* ML Configuration */}
        <Card className="bg-gray-900 border-gray-800">
          <CardHeader>
            <CardTitle className="text-white">Anomaly Detection Model</CardTitle>
            <CardDescription>Configure the Isolation Forest and heuristic rules.</CardDescription>
          </CardHeader>
          <CardContent className="space-y-6">
            <div className="space-y-2">
                <div className="flex justify-between">
                    <Label className="text-white">Isolation Forest Contamination (Aggressiveness)</Label>
                    <span className="text-sm text-emerald-400">0.05</span>
                </div>
                <Slider defaultValue={[5]} max={20} step={1} className="py-4" />
                <p className="text-xs text-slate-500">Higher values increase sensitivity but may cause more false positives.</p>
            </div>
            
            <div className="flex items-center justify-between space-x-2">
              <Label htmlFor="strict-mode" className="flex flex-col space-y-1 text-white">
                <span>Strict Rule Enforcement</span>
                <span className="font-normal text-xs text-slate-500">Instantly block devices violating hard rules (e.g., SYN flood).</span>
              </Label>
              <Switch id="strict-mode" defaultChecked />
            </div>

            <div className="flex items-center justify-between space-x-2">
              <Label htmlFor="auto-block" className="flex flex-col space-y-1 text-white">
                <span>Auto-Blocking (ML Based)</span>
                {/* FIXED LINE BELOW: Changed > to &gt; */}
                <span className="font-normal text-xs text-slate-500">Allow the ML model to quarantine devices with risk score &gt; 0.9.</span>
              </Label>
              <Switch id="auto-block" />
            </div>
          </CardContent>
        </Card>

        {/* General Settings */}
        <Card className="bg-gray-900 border-gray-800">
          <CardHeader>
            <CardTitle className="text-white">Network & Data</CardTitle>
          </CardHeader>
          <CardContent className="space-y-6">
             <div className="grid grid-cols-2 gap-4">
                 <div>
                    <Label className="text-white mb-2 block">Time Window (Seconds)</Label>
                    <input type="number" className="bg-black border border-gray-700 text-white rounded p-2 w-full" defaultValue={30} />
                 </div>
                 <div>
                    <Label className="text-white mb-2 block">Log Retention (Days)</Label>
                    <input type="number" className="bg-black border border-gray-700 text-white rounded p-2 w-full" defaultValue={7} />
                 </div>
             </div>
             
             <div className="pt-4 flex gap-4">
                 <Button variant="outline" className="border-red-900 text-red-500 hover:bg-red-900/20">Clear Model Cache</Button>
                 <Button variant="outline" className="border-gray-700 text-slate-300">Export Logs (CSV)</Button>
             </div>
          </CardContent>
        </Card>

        <div className="flex justify-end">
            <Button className="bg-emerald-600 hover:bg-emerald-700 text-white">
                <Save className="w-4 h-4 mr-2" /> Save Changes
            </Button>
        </div>
      </div>
    </div>
  );
}