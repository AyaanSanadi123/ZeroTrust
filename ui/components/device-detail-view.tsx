"use client";

import { LineChart, Line, XAxis, YAxis, Tooltip, ResponsiveContainer } from 'recharts';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';

const data = [
  { time: '10:00', risk: 0.1 },
  { time: '10:05', risk: 0.12 },
  { time: '10:10', risk: 0.45 }, // Spike
  { time: '10:15', risk: 0.88 }, // Spike
  { time: '10:20', risk: 0.65 },
];

export function DeviceDetailView() {
  return (
    <div className="bg-gray-900 border border-gray-800 rounded-lg p-6 max-w-4xl mx-auto mt-10">
      <div className="flex justify-between items-start mb-6">
        <div>
            <h1 className="text-2xl font-bold text-white">D-Link Camera</h1>
            <p className="font-mono text-slate-500">84:9B:AA:BB:CC</p>
        </div>
        <div className="flex gap-3">
             <Button variant="destructive">Block Device</Button>
             <Button variant="outline">Mark Trusted</Button>
        </div>
      </div>

      <div className="grid grid-cols-3 gap-4 mb-6">
          <div className="bg-black/50 p-4 rounded border border-gray-800">
              <span className="text-xs text-slate-500 block">Vendor</span>
              <span className="text-white font-medium">D-Link Corp</span>
          </div>
          <div className="bg-black/50 p-4 rounded border border-gray-800">
              <span className="text-xs text-slate-500 block">Current Risk</span>
              <span className="text-red-500 font-bold text-xl">0.62</span>
          </div>
          <div className="bg-black/50 p-4 rounded border border-gray-800">
              <span className="text-xs text-slate-500 block">Anomalies</span>
              <div className="flex flex-wrap gap-2 mt-1">
                <Badge variant="secondary" className="bg-yellow-900/20 text-yellow-500 border-none">TTL Variance</Badge>
                <Badge variant="secondary" className="bg-yellow-900/20 text-yellow-500 border-none">Port Entropy</Badge>
              </div>
          </div>
      </div>

      <div className="h-[300px] w-full bg-black/30 rounded-lg p-4 border border-gray-800">
         <h3 className="text-sm font-medium text-slate-400 mb-4">Risk Score History</h3>
         <ResponsiveContainer width="100%" height="100%">
            <LineChart data={data}>
              <XAxis dataKey="time" stroke="#475569" />
              <YAxis stroke="#475569" />
              <Tooltip 
                contentStyle={{ backgroundColor: '#1e293b', borderColor: '#334155', color: '#fff' }} 
              />
              <Line type="monotone" dataKey="risk" stroke="#ef4444" strokeWidth={2} dot={{fill: '#ef4444'}} />
            </LineChart>
         </ResponsiveContainer>
      </div>
    </div>
  );
}