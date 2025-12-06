# deploy/blocker_api.py
import os
import json
import time
import platform
import subprocess
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional, List

# --- PATHS & CONFIG ---
APP_DIR = os.path.dirname(os.path.abspath(__file__))
BLOCKED_PATH = os.path.join(APP_DIR, "blocked_devices.json")

# --- GLOBAL STORAGE ---
active_devices_db = {} 

# --- PERSISTENCE HELPERS ---
def load_blocked():
    if not os.path.exists(BLOCKED_PATH): return []
    try:
        with open(BLOCKED_PATH, "r") as f: return json.load(f)
    except: return []

def save_blocked(lst):
    with open(BLOCKED_PATH, "w") as f: json.dump(lst, f, indent=2)

# --- MODELS ---
class BlockRequest(BaseModel):
    mac: str
    ip: Optional[str] = "Unknown"
    reason: str = "Manual Block"
    blocked_by: str = "Admin"
    score: Optional[float] = None
    reasons: Optional[List[str]] = []

class UnblockRequest(BaseModel):
    mac: str

class HeartbeatRequest(BaseModel):
    mac: str
    ip: str = "Unknown"
    score: float = 0.0
    status: str = "OK" 
    reason: str = "Normal"

# --- BLOCKING LOGIC ---
class SoftBlocker:
    def block(self, mac, **kwargs):
        print(f"⚠️ [SoftBlock] Pretending to block {mac}")
        return self._update_db(mac, kwargs)

    def unblock(self, mac):
        print(f"⚠️ [SoftBlock] Pretending to unblock {mac}")
        return self._remove_from_db(mac)

    def _update_db(self, mac, data):
        lst = load_blocked()
        if any(x["mac"] == mac for x in lst): return False
        entry = { "mac": mac, "timestamp": time.time(), "active": True }
        entry.update(data)
        lst.append(entry)
        save_blocked(lst)
        return True

    def _remove_from_db(self, mac):
        lst = load_blocked()
        new_lst = [x for x in lst if x["mac"] != mac]
        save_blocked(new_lst)
        return len(lst) != len(new_lst)

class IptablesBlocker(SoftBlocker):
    def block(self, mac, **kwargs):
        super().block(mac, **kwargs)
        cmd = ["sudo", "iptables", "-I", "FORWARD", "-m", "mac", "--mac-source", mac, "-j", "DROP"]
        try:
            subprocess.check_call(cmd)
            return True
        except Exception as e:
            print(f"❌ IPTABLES FAILED: {e}")
            return False

    def unblock(self, mac):
        super().unblock(mac)
        cmd = ["sudo", "iptables", "-D", "FORWARD", "-m", "mac", "--mac-source", mac, "-j", "DROP"]
        try:
            subprocess.check_call(cmd)
            return True
        except Exception as e:
            print(f"❌ IPTABLES FAILED: {e}")
            return False

# --- INIT BLOCKER ---
if platform.system().lower() == "linux":
    blocker = IptablesBlocker()
else:
    blocker = SoftBlocker()

# --- API SETUP ---
app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"], 
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
def read_root():
    return {"status": "ZeroTrust Backend Operational"}

# ==========================
# 1. LIVE TRAFFIC ROUTES
# ==========================

@app.post("/api/heartbeat")
async def update_heartbeat(req: HeartbeatRequest):
    """Updates the live memory with latest device status."""
    active_devices_db[req.mac] = {
        "mac": req.mac,
        "ip": req.ip,
        "score": req.score,
        "status": req.status,
        "reason": req.reason,
        "last_seen": time.time()
    }
    return {"ok": True}

# --- FIX 1: Restore /api/devices for Frontend ---
@app.get("/api/devices")
def get_active_devices():
    """Returns list of devices seen in the last 2 minutes."""
    cutoff = time.time() - 120 
    current_list = []
    
    for mac, data in list(active_devices_db.items()):
        if data["last_seen"] > cutoff:
            current_list.append(data)
        else:
            del active_devices_db[mac] 
            
    return current_list

# --- FIX 2: Restore /api/stats for Frontend ---
@app.get("/api/stats")
def get_stats():
    """Returns count of Active, Suspicious, and Blocked devices."""
    active_count = len(active_devices_db)
    blocked_count = len(load_blocked())
    suspicious_count = sum(1 for d in active_devices_db.values() if d['status'] == 'Suspicious')
    
    return {
        "active": active_count,
        "suspicious": suspicious_count,
        "blocked": blocked_count
    }

# ==========================
# 2. BLOCKING ROUTES
# ==========================

@app.get("/api/blocked")
def get_blocked(): 
    return load_blocked()

@app.post("/api/block")
async def block_device(req: BlockRequest):
    mac = req.mac.strip().lower()
    print(f"🔒 [Backend] Blocking Request for: {mac}")
    
    # 1. Update Persistent Database
    blocked_list = load_blocked()
    
    # Check if already blocked
    already_blocked = any(x["mac"] == mac for x in blocked_list)
    
    if not already_blocked:
        # Only add to file if not already there
        blocker.block(mac, ip=req.ip, reason=req.reason, blocked_by=req.blocked_by)
    
    # 2. ALWAYS Update Live Status (The Fix)
    # Even if it was already in the DB, force the Live Map to show RED
    if mac in active_devices_db:
        active_devices_db[mac]["status"] = "Blocked"
        active_devices_db[mac]["reason"] = f"BANNED: {req.reason}"
    
    return {"ok": True, "status": "blocked"}

@app.post("/api/unblock")
async def unblock_device(req: UnblockRequest):
    mac = req.mac.strip().lower()
    print(f"🔓 [Backend] Unblocking Request for: {mac}")
    blocker.unblock(mac)
    
    if mac in active_devices_db:
        active_devices_db[mac]["status"] = "OK"
        active_devices_db[mac]["reason"] = "Unblocked by Admin"
        
    return {"ok": True}


# --- NEW: Suspicious Device Routes ---

@app.get("/api/suspicious")
def get_suspicious_devices():
    """Returns only devices flagged as Suspicious."""
    cutoff = time.time() - 120
    suspicious_list = []
    
    for mac, data in list(active_devices_db.items()):
        if data["last_seen"] > cutoff and data["status"] == "Suspicious":
            suspicious_list.append(data)
            
    return suspicious_list

class AllowRequest(BaseModel):
    mac: str

@app.post("/api/allow")
def allow_device(req: AllowRequest):
    """Resets a suspicious device back to OK."""
    if req.mac in active_devices_db:
        active_devices_db[req.mac]["status"] = "OK"
        active_devices_db[req.mac]["reason"] = "Manually Allowed"
    return {"ok": True}