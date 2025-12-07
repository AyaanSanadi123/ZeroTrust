import os
import json
import time
import platform
import subprocess
from datetime import datetime, timedelta
from fastapi import FastAPI, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Optional, List
from sqlalchemy.orm import Session
from sqlalchemy import desc
import csv
import io
from fastapi.responses import StreamingResponse # <--- IMPORTANT


# --- FIX: Robust Import ---
try:
    from deploy.database import SessionLocal, init_db, Device, Incident
    # Import the config manager we just created
    from deploy.config_manager import get_config, update_config 
except ImportError:
    from database import SessionLocal, init_db, Device, Incident
    from config_manager import get_config, update_config

# --- INIT DB ---
init_db()

# --- DEPENDENCY ---
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# --- CONFIG ---
APP_DIR = os.path.dirname(os.path.abspath(__file__))
BLOCKED_JSON_PATH = os.path.join(APP_DIR, "blocked_devices.json")

# --- LEGACY JSON HELPERS ---
def load_blocked_json():
    if not os.path.exists(BLOCKED_JSON_PATH): return []
    try:
        with open(BLOCKED_JSON_PATH, "r") as f: return json.load(f)
    except: return []

def save_blocked_json(lst):
    with open(BLOCKED_JSON_PATH, "w") as f: json.dump(lst, f, indent=2)

# --- BLOCKER LOGIC ---
class SoftBlocker:
    def block(self, mac): print(f"⚠️ [SoftBlock] Blocked {mac}")
    def unblock(self, mac): print(f"⚠️ [SoftBlock] Unblocked {mac}")

class IptablesBlocker(SoftBlocker):
    def block(self, mac):
        cmd = ["sudo", "iptables", "-I", "FORWARD", "-m", "mac", "--mac-source", mac, "-j", "DROP"]
        try: subprocess.check_call(cmd)
        except: pass
    def unblock(self, mac):
        cmd = ["sudo", "iptables", "-D", "FORWARD", "-m", "mac", "--mac-source", mac, "-j", "DROP"]
        try: subprocess.check_call(cmd)
        except: pass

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

class HeartbeatRequest(BaseModel):
    mac: str
    ip: str = "Unknown"
    score: float = 0.0
    status: str = "OK" 
    reason: str = "Normal"

class BlockRequest(BaseModel):
    mac: str
    ip: Optional[str] = "Unknown"
    reason: str = "Manual Block"
    blocked_by: str = "Admin"

class UnblockRequest(BaseModel):
    mac: str

# ==========================
# 1. THE LOGIC ENGINE (Heartbeat)
# ==========================
@app.post("/api/heartbeat")
def update_heartbeat(req: HeartbeatRequest, db: Session = Depends(get_db)):
    device = db.query(Device).filter(Device.mac == req.mac).first()
    
    if not device:
        device = Device(mac=req.mac, ip=req.ip, status="New", safety_score=100.0)
        db.add(device)
        db.commit()
        db.refresh(device)

    device.last_seen = datetime.now()
    device.ip = req.ip

    if device.status == "Blocked":
        return {"status": "Blocked"}

    if req.status in ["Suspicious", "Blocked"] and device.status != "Observation":
        print(f"⚠️ {req.mac} entering OBSERVATION ZONE.")
        device.status = "Observation"
        device.observation_start = datetime.now()
        device.safety_score = max(0, device.safety_score - 20) 
        device.total_violations += 1
        
        db.add(Incident(
            device_mac=device.mac, type="Zone Entry", 
            details=req.reason, severity_score=req.score
        ))

    elif device.status == "Observation":
        if device.observation_start:
            time_in_zone = datetime.now() - device.observation_start
            if time_in_zone > timedelta(minutes=10):
                recent_crimes = db.query(Incident).filter(
                    Incident.device_mac == device.mac,
                    Incident.timestamp > device.observation_start
                ).count()

                if recent_crimes > 5: 
                    device.status = "Blocked"
                    blocker.block(device.mac)
                    db.add(Incident(device_mac=device.mac, type="Verdict", details="Auto-Blocked"))
                else: 
                    device.status = "Trusted"
                    device.safety_score = 80.0
                    db.add(Incident(device_mac=device.mac, type="Verdict", details="Probation Passed"))
        
        if req.status in ["Suspicious", "Blocked"]:
            device.safety_score = max(0, device.safety_score - 5)
            device.total_violations += 1
            db.add(Incident(
                device_mac=device.mac, type="Observation Evidence", 
                details=req.reason, severity_score=req.score
            ))

    elif req.status == "OK" and device.status in ["Trusted", "Probation", "New"]:
        if device.safety_score < 100:
            device.safety_score = min(100, device.safety_score + 0.5)

    db.commit()
    return {"status": device.status}

# ==========================
# 2. READ ROUTES
# ==========================
@app.get("/api/devices")
def get_devices(db: Session = Depends(get_db)):
    cutoff = datetime.now() - timedelta(minutes=2)
    return db.query(Device).filter(Device.last_seen > cutoff).all()

@app.get("/api/observation")
def get_observation_targets(db: Session = Depends(get_db)):
    return db.query(Device).filter(Device.status == "Observation").order_by(Device.safety_score.asc()).all()

@app.get("/api/device/{mac}")
def get_device_details(mac: str, db: Session = Depends(get_db)):
    device = db.query(Device).filter(Device.mac == mac).first()
    if not device: raise HTTPException(status_code=404, detail="Not found")
    
    incidents = db.query(Incident).filter(Incident.device_mac == mac).order_by(desc(Incident.timestamp)).all()
    return {"device": device, "incidents": incidents}

@app.get("/api/stats")
def get_stats(db: Session = Depends(get_db)):
    total = db.query(Device).count()
    blocked = db.query(Device).filter(Device.status == "Blocked").count()
    observation = db.query(Device).filter(Device.status == "Observation").count()
    return {"active": total, "suspicious": observation, "blocked": blocked}

# ==========================
# 3. ACTION ROUTES
# ==========================
@app.get("/api/blocked")
def get_blocked(db: Session = Depends(get_db)):
    return db.query(Device).filter(Device.status == "Blocked").all()

@app.post("/api/block")
def block_device(req: BlockRequest, db: Session = Depends(get_db)):
    print(f"🔒 Blocking {req.mac}")
    blocker.block(req.mac)
    
    device = db.query(Device).filter(Device.mac == req.mac).first()
    if device:
        device.status = "Blocked"
        device.safety_score = 0.0
        device.total_violations += 1
        
        db.add(Incident(
            device_mac=req.mac, type="Manual Block", 
            details=f"By {req.blocked_by}: {req.reason}", severity_score=-1.0
        ))
        db.commit()
    
    lst = load_blocked_json()
    if not any(x["mac"] == req.mac for x in lst):
        lst.append({"mac": req.mac, "ip": req.ip, "reason": req.reason, "ts": time.time()})
        save_blocked_json(lst)

    return {"ok": True}

@app.post("/api/unblock")
def unblock_device(req: UnblockRequest, db: Session = Depends(get_db)):
    print(f"🔓 Unblocking {req.mac}")
    blocker.unblock(req.mac)
    
    device = db.query(Device).filter(Device.mac == req.mac).first()
    if device:
        device.status = "Observation" 
        device.safety_score = 50.0 
        device.observation_start = datetime.now()
        
        # Log the unblock event
        db.add(Incident(
            device_mac=req.mac, type="Protocol Action", 
            details="Admin Unblock -> Observation Started", severity_score=50.0
        ))
        db.commit()

    lst = load_blocked_json()
    lst = [x for x in lst if x["mac"] != req.mac]
    save_blocked_json(lst)
        
    return {"ok": True}

# ==========================
# 4. SYSTEM CONTROL (SETTINGS)
# ==========================
@app.get("/api/config")
def read_settings():
    return get_config()

@app.post("/api/config")
def write_settings(settings: dict):
    new_conf = update_config(settings)
    print(f"⚙️ System Configuration Updated: {new_conf}")
    return {"ok": True, "config": new_conf}

@app.post("/api/reset")
def reset_system(db: Session = Depends(get_db)):
    """Wipes all data for a fresh demo."""
    print("🧹 SYSTEM RESET TRIGGERED")
    
    # 1. Wipe Database
    try:
        db.query(Incident).delete()
        db.query(Device).delete()
        db.commit()
    except Exception as e:
        print(f"Error wiping DB: {e}")
        db.rollback()

    # 2. Wipe Legacy JSON
    if os.path.exists(BLOCKED_JSON_PATH):
        with open(BLOCKED_JSON_PATH, "w") as f:
            json.dump([], f)
            
    return {"ok": True, "message": "System reset complete"}

# deploy/fastapi_server.py

# ... inside the file ...

@app.get("/api/export_logs")
def export_forensic_logs(db: Session = Depends(get_db)):
    """
    Generates a CSV file of all recorded incidents for download.
    """
    print("📂 Generating Forensic CSV Export...")
    
    # 1. Query all incidents from SQLite
    incidents = db.query(Incident).order_by(Incident.timestamp.desc()).all()
    
    # 2. Create an in-memory file buffer
    stream = io.StringIO()
    writer = csv.writer(stream)
    
    # 3. Write Header Row
    writer.writerow(["Timestamp", "Device MAC", "Alert Type", "Details", "Severity Score"])
    
    # 4. Write Data Rows
    for inc in incidents:
        writer.writerow([
            inc.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            inc.device_mac,
            inc.type,
            inc.details,
            inc.severity_score
        ])
    
    # 5. Prepare Response
    stream.seek(0)
    response = StreamingResponse(
        iter([stream.getvalue()]),
        media_type="text/csv"
    )
    
    # This header forces the browser to download the file named 'forensics.csv'
    response.headers["Content-Disposition"] = "attachment; filename=forensic_report.csv"
    
    return response