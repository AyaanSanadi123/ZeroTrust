export interface Incident {
  id: number;
  timestamp: string;
  type: string;
  details: string;
  severity_score: number;
}

export interface Device {
  mac: string;
  ip: string;
  nickname: string;
  vendor?: string;
  
  // --- REPUTATION ---
  safety_score: number;  // 0-100
  status: "Trusted" | "Observation" | "Blocked" | "New" | "Unknown";
  
  // --- FORENSICS ---
  total_violations: number;
  observation_start?: string; // <--- NEW FIELD (Optional because not all devices have it)
  
  last_seen: string;
  first_seen: string;
}

export interface DeviceDossier {
  device: Device;
  incidents: Incident[];
}
export interface SystemStats {
  active: number;
  suspicious: number;
  blocked: number;
}