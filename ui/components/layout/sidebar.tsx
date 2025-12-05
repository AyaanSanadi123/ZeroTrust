"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { LayoutDashboard, ShieldAlert, Ban, Settings, FileText, Activity, Wifi } from "lucide-react";
import { cn } from "@/lib/utils";

const routes = [
  { label: "Dashboard", icon: LayoutDashboard, href: "/dashboard", color: "text-sky-500" },
  { label: "Suspicious", icon: ShieldAlert, href: "/suspicious", color: "text-yellow-500" },
  { label: "Blocked", icon: Ban, href: "/blocked", color: "text-red-500" },
  { label: "Settings", icon: Settings, href: "/settings", color: "text-gray-400" },
  { label: "Logs", icon: FileText, href: "/logs", color: "text-gray-400" },
];

export function Sidebar() {
  const pathname = usePathname();

  return (
    <div className="space-y-4 py-4 flex flex-col h-full bg-[#111827] text-white border-r border-gray-800">
      <div className="px-3 py-2 flex-1">
        <Link href="/dashboard" className="flex items-center pl-3 mb-14">
          <div className="relative w-8 h-8 mr-4">
            <Wifi className="w-8 h-8 text-emerald-500" />
          </div>
          <h1 className="text-xl font-bold font-mono">ZeroTrust<span className="text-emerald-500">WiFi</span></h1>
        </Link>
        <div className="space-y-1">
          {routes.map((route) => (
            <Link
              key={route.href}
              href={route.href}
              className={cn(
                "text-sm group flex p-3 w-full justify-start font-medium cursor-pointer hover:text-white hover:bg-white/10 rounded-lg transition",
                pathname === route.href ? "text-white bg-white/10" : "text-zinc-400"
              )}
            >
              <div className="flex items-center flex-1">
                <route.icon className={cn("h-5 w-5 mr-3", route.color)} />
                {route.label}
              </div>
            </Link>
          ))}
        </div>
      </div>
      <div className="px-3 py-2">
         <div className="bg-emerald-900/20 p-4 rounded-lg border border-emerald-900">
             <div className="flex items-center gap-2 mb-2">
                 <Activity className="h-4 w-4 text-emerald-500" />
                 <span className="text-xs font-bold text-emerald-500">SYSTEM STATUS</span>
             </div>
             <p className="text-xs text-zinc-400">Engine: Online</p>
             <p className="text-xs text-zinc-400">ML Model: Active</p>
         </div>
      </div>
    </div>
  );
}