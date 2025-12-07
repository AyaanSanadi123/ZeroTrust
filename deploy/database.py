import os
from sqlalchemy import create_engine, Column, Integer, String, Float, DateTime, ForeignKey
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, relationship
from datetime import datetime

# --- 1. SETUP CONNECTION ---
# Creates 'security.db' in the same folder as this script
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_URL = f"sqlite:///{os.path.join(CURRENT_DIR, 'security.db')}"

# check_same_thread=False is required for SQLite to work with FastAPI's multi-threading
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})

# The "Notebook" session we use to read/write
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# The Base class for all models
Base = declarative_base()

# --- 2. DEFINE TABLES ---

class Device(Base):
    __tablename__ = "devices"

    mac = Column(String, primary_key=True, index=True)
    ip = Column(String)
    nickname = Column(String, default="Unknown Device")

    # --- REPUTATION SYSTEM ---
    # 0-100. Starts at 100. ONLY goes down automatically.
    # To raise it, an Admin must review the report and manually "Forgive".
    safety_score = Column(Float, default=100.0)
    
    # "Trusted", "Observation", "Probation", "Blocked"
    status = Column(String, default="New")
    
    # --- HISTORY FOR LIFE ---
    total_violations = Column(Integer, default=0) # Never resets
    highest_threat_level = Column(String, default="None") # Keeps track of worst crime
    
    # --- OBSERVATION TIMER ---
    # When did it enter the zone? (Used to calculate the 10 mins)
    observation_start = Column(DateTime, nullable=True)
    
    first_seen = Column(DateTime, default=datetime.now)
    last_seen = Column(DateTime, default=datetime.now)

    incidents = relationship("Incident", back_populates="device")

class Incident(Base):
    """
    The Rap Sheet: Logs behaviors.
    Only created when a device is in 'Observation' mode or triggers an alert.
    """
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    
    # Link to the Device (Foreign Key)
    device_mac = Column(String, ForeignKey("devices.mac"))
    
    # Event Details
    timestamp = Column(DateTime, default=datetime.now)
    type = Column(String)    # e.g. "AI Anomaly", "Hard Rule", "Manual Block"
    details = Column(String) # e.g. "Jitter 0.00, UDP Ratio 500"
    
    # Snapshot of the score drop
    severity_score = Column(Float) # e.g. -0.25
    
    # Relationship link back to Device
    device = relationship("Device", back_populates="incidents")

# --- 3. INIT FUNCTION ---
def init_db():
    """
    Creates the database file and tables if they don't exist.
    """
    print(f"[*] Initializing Database at: {DATABASE_URL}")
    Base.metadata.create_all(bind=engine)
    print("[+] Database tables created successfully.")

# Run this file directly to test creation: `python deploy/database.py`
if __name__ == "__main__":
    init_db()