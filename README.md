🛡️ Project-XDR: AI-Driven Intrusion Detection & Response
Project-XDR is a real-time Extended Detection and Response (XDR) pipeline that leverages Machine Learning to identify and neutralize network threats. It moves beyond passive detection by implementing an automated SOAR (Security Orchestration, Automation, and Response) playbook.

🚀 Technical Architecture
The system is built on a modern security stack:

AI Core: XGBoost (Extreme Gradient Boosting) Champion Model trained on 41 network traffic features.

API Engine: FastAPI & Uvicorn for high-concurrency, low-latency packet analysis.

Automation: Discord Webhook integration for real-time SOC (Security Operations Center) alerting.

Forensics: Automated CSV logging for security auditing and incident post-mortems.

🛠️ Features
Real-time Analysis: Processes network flow data in under 100ms.

Automated Response: Executes DROP_IP actions automatically when threat confidence exceeds thresholds.

Instant Alerting: Pings a dedicated Discord channel with threat details, confidence scores, and actions taken.

Security Auditing: Maintains a persistent security_events.csv log for forensic investigation.

📂 Project Structure
Bash
Project-XDR/
├── api.py                  # The XDR Engine (FastAPI + AI Logic)
├── test_attack.py          # Network Traffic Simulator (The Trigger)
├── xgboost_ids_model.pkl   # The Trained AI "Brain"
└── security_events.csv     # Forensic Audit Log (Auto-generated)
🚦 How to Run
1. Start the XDR Engine
Bash
python api.py
2. Simulate Network Traffic
In a separate terminal, run the attack simulator to test the detection logic:

Bash
python test_attack.py
3. Check the Logs
Open security_events.csv to view the history of blocked IPs and detection timestamps.

📊 Future Scope
IP Shunning: Integration with actual Windows Firewall/IPtables to block IPs at the OS level.

Dashboard: A React-based frontend to visualize attack trends in real-time.

Cloud Deployment: Containerizing the engine using Docker for deployment in AWS/Azure environments.

Author: Hemanth Boddupally

Field: Computer Science & Engineering (Cybersecurity & AI)