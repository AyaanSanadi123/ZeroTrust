"use client";

import { useEffect, useState } from "react";
import { api, SystemConfig } from "@/lib/api";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Slider } from "@/components/ui/slider";
import { Button } from "@/components/ui/button";
import {
  Save,
  RefreshCw,
  Trash2,
  Download,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { API_BASE } from "@/lib/config";

export default function SettingsPage() {
  const [config, setConfig] = useState<SystemConfig>({
    ai_threshold: 0.15,
    enable_hard_rules: true,
  });
  const [loading, setLoading] = useState(false);

  // 1. Load Settings on Mount
  useEffect(() => {
    api.getConfig().then((data) => {
      if (data) setConfig(data);
    });
  }, []);

  // 2. Save Changes
  const handleSave = async () => {
    setLoading(true);
    const success = await api.updateConfig(config);
    setLoading(false);
    if (success) alert("Configuration Saved!"); // Replace with toast if available
  };

  // 3. System Reset
  const handleReset = async () => {
    if (confirm("Are you sure? This will wipe all Live Memory.")) {
      await api.resetSystem();
      alert("System Memory Cleared.");
    }
  };

  return (
    <div className="p-8 bg-black min-h-screen text-slate-200 font-mono selection:bg-purple-900/30">
      <div className="max-w-4xl mx-auto space-y-8">
        <div className="flex items-center justify-between mb-6">
          <h1 className="text-3xl font-bold text-purple-400 tracking-tight">
            System Configuration
          </h1>
          <Button
            onClick={handleSave}
            disabled={loading}
            className="bg-purple-600 hover:bg-purple-700 text-white"
          >
            <Save className="w-4 h-4 mr-2" />
            {loading ? "Saving..." : "Apply Changes"}
          </Button>
        </div>

        <div className="grid gap-6">
          {/* AI TUNING CARD */}
          <Card className="bg-slate-900/50 border-purple-900/30">
            <CardHeader>
              <div className="flex items-center gap-2">
                <ShieldAlert className="w-5 h-5 text-purple-500" />
                <CardTitle className="text-slate-100">
                  AI Model Sensitivity
                </CardTitle>
              </div>
              <CardDescription>
                Adjust how aggressive the Isolation Forest is.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-6">
              <div className="space-y-4">
                <div className="flex justify-between">
                  <Label className="text-slate-300">Anomaly Threshold</Label>
                  <span className="text-purple-400 font-bold font-mono">
                    {config.ai_threshold.toFixed(2)}
                  </span>
                </div>
                <Slider
                  value={[config.ai_threshold]}
                  min={0.01}
                  max={0.3}
                  step={0.01}
                  onValueChange={(val) =>
                    setConfig({ ...config, ai_threshold: val[0] })
                  }
                  className="py-2"
                />
                <div className="flex justify-between text-xs text-slate-500">
                  <span>Strict (Block All)</span>
                  <span>Balanced</span>
                  <span>Relaxed (Miss Attacks)</span>
                </div>
              </div>
            </CardContent>
          </Card>

          {/* RULES CARD */}
          <Card className="bg-slate-900/50 border-emerald-900/30">
            <CardHeader>
              <div className="flex items-center gap-2">
                <ShieldCheck className="w-5 h-5 text-emerald-500" />
                <CardTitle className="text-slate-100">
                  Hard Rules Engine
                </CardTitle>
              </div>
              <CardDescription>
                Deterministic signatures for known threats.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <div className="flex items-center justify-between">
                <div className="space-y-1">
                  <Label className="text-slate-300">Enable Hard Rules</Label>
                  <p className="text-xs text-slate-500">
                    Detects patterns like "Robot Jitter" and "SYN Floods"
                    instantly.
                  </p>
                </div>
                <Switch
                  checked={config.enable_hard_rules}
                  onCheckedChange={(val) =>
                    setConfig({ ...config, enable_hard_rules: val })
                  }
                />
              </div>
            </CardContent>
          </Card>

          {/* DANGER ZONE */}
          <Card className="bg-red-950/10 border-red-900/30">
            <CardHeader>
              <CardTitle className="text-red-400">System Operations</CardTitle>
            </CardHeader>
            <CardContent className="flex gap-4">
              <Button
                variant="outline"
                onClick={handleReset}
                className="border-red-900 text-red-500 hover:bg-red-900/20 hover:text-red-400"
              >
                <Trash2 className="w-4 h-4 mr-2" /> Clear System Memory
              </Button>
              <a href={`${API_BASE}/export_logs`} download="forensics.csv">
                <Button
                  variant="outline"
                  className="border-slate-700 text-slate-400 hover:bg-slate-800"
                >
                  <Download className="w-4 h-4 mr-2" /> Export Forensic Logs
                </Button>
              </a>
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}
