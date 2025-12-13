🛡️ ZeroTrust AI: Context-Aware Network Anomaly Detection
A real-time, AI-driven Intrusion Detection System (IDS) that secures Wi-Fi networks using Unsupervised Learning and Behavioral Profiling.


📖 Overview

ZeroTrust AI is a localized network security platform developed to detect, analyze, and neutralize "Low and Slow" attacks that traditional firewalls miss. Unlike signature-based antivirus software, this system uses Unsupervised Machine Learning (Isolation Forest) to identify anomalies in packet timing, payload consistency, and flow behavior.

Built intensively over a 2-week engineering sprint, this project implements a "Guilty until Proven Innocent" (Zero Trust) architecture. Devices exhibiting suspicious behavior are quarantined in a virtual "Observation Zone" before a final verdict is rendered, minimizing false positives while maintaining maximum security.

✨ Key Features

🧠 Advanced AI Core

Unsupervised Learning: Uses an Isolation Forest model to detect unknown threats (Zero-Day attacks) without needing a labeled dataset.

Statistical Feature Engineering: extracts high-level metrics like Inter-Arrival Time (IAT) Variance and Payload Size Standard Deviation to distinguish between human users (random) and attack scripts (precise).

Context-Aware Thresholds: Dynamically adjusts sensitivity based on the device vendor (e.g., stricter rules for an Espressif smart bulb vs. relaxed rules for an Apple MacBook).

🛡️ Active Defense System

The "Observation Zone": A novel probation logic. Suspicious devices aren't just blocked; they are put on "Trial." If they violate rules 5 times within 10 minutes, they are auto-banned.

Automated Containment: Integrates with the OS network layer (iptables on Linux) to cut off traffic from malicious MAC addresses instantly.

Hard Rules Engine: Hybrid detection that combines AI with deterministic rules to catch known signatures like SYN Floods and ARP Spoofing.

📊 Forensic Dashboard

Real-Time Visualization: Live charts showing network Jitter, Packet Ratios, and Threat Scores.

Live Tuning: A "Mission Control" settings page to adjust AI sensitivity thresholds on the fly without restarting the server.

Forensic Export: One-click CSV export of incident logs for post-mortem analysis.

🏗️ Technical Architecture

The system is composed of three decoupled microservices:

The Sniffer (Python/Scapy): Runs at the kernel level, capturing raw packets and extracting 6 statistical features in real-time.

The Brain (FastAPI/Scikit-Learn): A REST API that processes feature vectors, runs the Isolation Forest inference, and manages the SQLite database.

The Command Center (Next.js/React): A modern, responsive UI built with Shadcn UI for monitoring and control.

🛠️ Tech Stack

Machine Learning: Python, Scikit-Learn (Isolation Forest), NumPy, Pandas.

Packet Analysis: Scapy (Sniffing), MacVendorLookup (Context).

Backend API: FastAPI, Uvicorn, SQLAlchemy (SQLite).

Frontend: Next.js 14, TypeScript, Tailwind CSS, Recharts, Lucide React.

UI Components: Shadcn UI.

🧠 The AI Model: How it Works

Traditional firewalls look for known bad signatures. ZeroTrust AI looks for behavioral deviations.

The model analyzes a sliding window of 50 packets and extracts a feature vector:

IAT Variance: (Inter-Arrival Time) - Detects robotic timing consistency.

Size StdDev: Detects fixed-size payload attacks (DDoS).

UDP/TCP Ratio: Detects protocol abuse.

Flow Entropy: Detects randomness vs. order.

If the Anomaly Score drops below -0.20 (adjustable), the device is flagged as "Suspicious" and moved to the Observation Zone.

🚀 Installation & Setup

Prerequisites

Python 3.9+

Node.js 18+

Npcap (Windows) or libpcap (Linux)
