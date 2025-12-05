# deploy/blocker_api.py
import os
import json
import time
import asyncio
import platform
import subprocess
from typing import Optional, List

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

# --- PATHS & CONFIG ---
APP_DIR = os.path.dirname(os.path.abspath(__file__))
BLOCKED_PATH = os.path.join(APP_DIR, "blocked_devices.json")

# --- GLOBAL STORAGE ---
# Tracks all devices seen in the last few minutes
active_devices_db = {} 

# --- PERSISTENCE HELPERS ---
def load_blocked():
    if not os.path.exists(BLOCKED_PATH): return []
    with open(BLOCKED_PATH, "r") as f: return json.load(f)

def save_blocked(lst):
    with open(BLOCKED_PATH, "w") as f: json.dump(lst, f, indent=2)

# --- MODELS ---
class BlockRequest(BaseModel):
    mac: str
    ip: Optional[str] = None
    score: Optional[float] = None
    reasons: Optional[List[str]] = []
    extras: Optional[dict] = {}
    mode: str = "auto"

class UnblockRequest(BaseModel):
    mac: str

class HeartbeatRequest(BaseModel):
    mac: str
    ip: str = "Unknown"
    score: float = 0.0
    status: str = "OK" # OK, Suspicious, Blocked

# --- BLOCKING STRATEGIES ---
class SoftBlocker:
    """Windows/Dev Mode: Just updates the UI/JSON."""
    def block(self, mac, **kwargs):
        print(f"⚠️ [SoftBlock] Pretending to block {mac} (Windows/Test Mode)")
        return self._update_db(mac, kwargs)

    def unblock(self, mac):
        print(f"⚠️ [SoftBlock] Pretending to unblock {mac}")
        return self._remove_from_db(mac)

    def _update_db(self, mac, data):
        lst = load_blocked()
        if any(x["mac"] == mac for x in lst): return False
        entry = { "mac": mac, **data, "ts": time.time(), "active": True }
        lst.append(entry)
        save_blocked(lst)
        return True

    def _remove_from_db(self, mac):
        lst = load_blocked()
        new_lst = [x for x in lst if x["mac"] != mac]
        save_blocked(new_lst)
        return len(lst) != len(new_lst)

class IptablesBlocker(SoftBlocker):
    """Raspberry Pi Mode: Actually drops packets."""
    def block(self, mac, **kwargs):
        super().block(mac, **kwargs)
        cmd = ["sudo", "iptables", "-I", "FORWARD", "-m", "mac", "--mac-source", mac, "-j", "DROP"]
        try:
            print(f"🔥 [HardBlock] Executing: {' '.join(cmd)}")
            subprocess.check_call(cmd)
            return True
        except Exception as e:
            print(f"❌ IPTABLES FAILED: {e}")
            return False

    def unblock(self, mac):
        super().unblock(mac)
        cmd = ["sudo", "iptables", "-D", "FORWARD", "-m", "mac", "--mac-source", mac, "-j", "DROP"]
        try:
            print(f"🧯 [HardUnblock] Executing: {' '.join(cmd)}")
            subprocess.check_call(cmd)
            return True
        except Exception as e:
            print(f"❌ IPTABLES FAILED: {e}")
            return False

# --- INTELLIGENT INITIALIZATION ---
CURRENT_OS = platform.system().lower()
if CURRENT_OS == "linux":
    print("🐧 Linux detected: Using Hard Blocker (iptables)")
    blocker = IptablesBlocker()
else:
    print("🪟 Windows/Mac detected: Using Soft Blocker (Simulation)")
    blocker = SoftBlocker()

# --- API SETUP ---
app = FastAPI()
_subscribers = set()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"], # Allow Next.js UI
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

def publish_event(event: dict):
    event["ts"] = time.time()
    for q in list(_subscribers):
        try: q.put_nowait(event)
        except: pass

# --- ROUTES ---

@app.get("/api/blocked")
def get_blocked(): return load_blocked()

@app.post("/api/block")
async def block_device(req: BlockRequest):
    mac = req.mac.strip().lower()
    blocker.block(mac, ip=req.ip, score=req.score, reasons=req.reasons)
    
    event = {"type": "blocked", "mac": mac, "reasons": req.reasons}
    publish_event(event)
    return {"ok": True}

@app.post("/api/unblock")
async def unblock_device(req: UnblockRequest):
    mac = req.mac.strip().lower()
    blocker.unblock(mac)
    
    event = {"type": "unblocked", "mac": mac}
    publish_event(event)
    return {"ok": True}

@app.post("/api/heartbeat")
async def update_heartbeat(req: HeartbeatRequest):
    """Called by the Engine to update device status."""
    active_devices_db[req.mac] = {
        "mac": req.mac,
        "ip": req.ip,
        "score": req.score,
        "status": req.status,
        "last_seen": time.time()
    }
    return {"ok": True}

@app.get("/api/devices")
def get_active_devices():
    """Returns list of devices seen in the last 5 minutes."""
    cutoff = time.time() - 300 # 5 minutes ago
    current_list = []
    
    # Filter stale devices
    for mac, data in list(active_devices_db.items()):
        if data["last_seen"] > cutoff:
            current_list.append(data)
        else:
            del active_devices_db[mac] # Prune old entries
            
    return current_list

@app.get("/api/stats")
def get_stats():
    """Returns counts for the Dashboard cards."""
    total = len(active_devices_db)
    blocked = len(load_blocked())
    # Count suspicious (Score < 0 but not blocked)
    suspicious = sum(1 for d in active_devices_db.values() if d['score'] < 0 and d['status'] != 'Blocked')
    
    return {
        "active": total,
        "suspicious": suspicious,
        "blocked": blocked
    }

@app.get("/api/events")
async def events():
    async def gen():
        q = asyncio.Queue()
        _subscribers.add(q)
        yield "data: " + json.dumps({"type": "hello"}) + "\n\n"
        try:
            while True:
                data = await q.get()
                yield "data: " + json.dumps(data) + "\n\n"
        finally: _subscribers.discard(q)
    return StreamingResponse(gen(), media_type="text/event-stream")