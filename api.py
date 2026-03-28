from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import joblib
import numpy as np
import uvicorn
import requests
import csv
import os
from datetime import datetime

# --- CONFIGURATION ---
DISCORD_URL = "YOUR_WEBHOOK_URL_HERE"
LOG_FILE = "security_events.csv"

# Initialize CSV log if it doesn't exist
if not os.path.exists(LOG_FILE):
    with open(LOG_FILE, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(["Timestamp", "Source_IP", "Verdict", "Confidence", "Action"])

def log_security_event(status, confidence, action):
    """Saves the detection to a local CSV file for history."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    mock_ip = f"192.168.1.{np.random.randint(2, 254)}" # Simulates an attacking IP
    
    with open(LOG_FILE, 'a', newline='') as f:
        writer = csv.writer(f)
        writer.writerow([timestamp, mock_ip, status, confidence, action])

def send_alert(status, confidence, action):
    """Sends a real-time alert to Discord."""
    payload = {
        "embeds": [{
            "title": "🛡️ Project-XDR: Automated Response Triggered",
            "color": 15158332, 
            "fields": [
                {"name": "Security Verdict", "value": f"**{status}**", "inline": True},
                {"name": "AI Confidence", "value": confidence, "inline": True},
                {"name": "SOAR Action", "value": f"Executed `{action}`", "inline": False}
            ],
            "footer": {"text": f"AI Core: XGBoost Champion Model | Time: {datetime.now().strftime('%H:%M:%S')}"}
        }]
    }
    try:
        requests.post(DISCORD_URL, json=payload)
    except Exception as e:
        print(f"[!] Alert failed: {e}")

# --- API ENGINE ---
app = FastAPI(title="Project-XDR - AI Intrusion Detection Engine")

print("\n[*] Booting up AI Core...")
try:
    model = joblib.load('xgboost_ids_model.pkl')
    print("[+] XGBoost Champion Model loaded successfully!\n")
except Exception as e:
    print(f"[!] Failed to load model: {e}")

class NetworkFlow(BaseModel):
    features: list[float] 

@app.post("/api/v1/analyze")
def analyze_traffic(flow: NetworkFlow):
    if len(flow.features) != 41:
        raise HTTPException(status_code=400, detail="Invalid feature count.")

    # Model Prediction
    data = np.array(flow.features).reshape(1, -1)
    prediction = model.predict(data).tolist()
    raw_probs = model.predict_proba(data).tolist()
    
    # Restored correct threat_probability extraction from the previous stable code
    threat_probability = raw_probs[0][1] if len(raw_probs[0]) > 1 else raw_probs[0][0]
    
    # XDR Logic
    display_status = "THREAT DETECTED" if threat_probability > 0.15 else "SAFE"
    action = "DROP_IP" if threat_probability > 0.15 else "ALLOW"
    conf_pct = f"{threat_probability * 100:.2f}%"

    # Persistent Logging & Alerting
    log_security_event(display_status, conf_pct, action)
    
    if action == "DROP_IP":
        send_alert(display_status, conf_pct, action)

    return {
        "status": display_status,
        "confidence": conf_pct,
        "recommended_action": action
    }

@app.get("/")
def health_check():
    return {"status": "online"}

if __name__ == "__main__":
    uvicorn.run("api:app", host="0.0.0.0", port=8080)
