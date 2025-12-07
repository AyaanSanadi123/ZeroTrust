import { API_BASE } from "./config";
import type { Device, DeviceDossier, SystemStats } from "./types";

// --- NEW TYPE ---
export interface SystemConfig {
  ai_threshold: number;
  enable_hard_rules: boolean;
}

// --- HELPER FUNCTIONS ---
async function get<T>(endpoint: string): Promise<T | null> {
  try {
    const res = await fetch(`${API_BASE}${endpoint}`, { cache: 'no-store' });
    if (!res.ok) return null;
    return await res.json();
  } catch (error) {
    console.error(`API Error fetching ${endpoint}:`, error);
    return null;
  }
}

async function post(endpoint: string, body: any): Promise<boolean> {
  try {
    const res = await fetch(`${API_BASE}${endpoint}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    return res.ok;
  } catch (error) {
    console.error(`API Error posting ${endpoint}:`, error);
    return false;
  }
}

// --- PUBLIC API EXPORTS ---
export const api = {
  // 1. Dashboard Data
  getStats: () => get<SystemStats>("/stats"),
  getActiveDevices: () => get<Device[]>("/devices"),
  getBlockedDevices: () => get<Device[]>("/blocked"),

  // 2. Observation & Forensics
  getObservationDevices: () => get<Device[]>("/observation"),
  getDeviceDetails: (mac: string) => get<DeviceDossier>(`/device/${mac}`),

  // 3. Actions (Block/Unblock/Allow)
  blockDevice: (mac: string, ip: string, reason: string) => 
    post("/block", { 
      mac, 
      ip, 
      reason, 
      blocked_by: "Admin_Dashboard" 
    }),

  unblockDevice: (mac: string) => 
    post("/unblock", { mac }),
    
  allowDevice: (mac: string) =>
    post("/allow", { mac }),

  // --- NEW: System Configuration ---
  getConfig: () => get<SystemConfig>("/config"),
  
  updateConfig: (config: SystemConfig) => 
    post("/config", config),

  // --- NEW: System Reset ---
  resetSystem: () => post("/reset", {}),
  
  // --- NEW: Export Helper ---
  // New Version (Forces Download)
  exportLogs: () => {
    window.location.href = `${API_BASE}/export_logs`;
  }
};