import requests
import json
from rich.console import Console

console = Console()

# This is a classic SYN Flood (Neptune) signature
malicious_list = [
    0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 
    0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 
    0.0, 0.0, 511.0, 511.0, 1.0, 1.0, 0.0, 0.0, 1.0, 1.0, 
    0.0, 255.0, 255.0, 1.0, 0.05, 0.0, 0.0, 1.0, 1.0, 0.0, 
    0.0
]

payload = {
    "features": malicious_list
}

url = "http://127.0.0.1:8080/api/v1/analyze"

console.print("\n[bold red][*] Firing MALICIOUS attack at Project-XDR...[/bold red]")

try:
    response = requests.post(url, json=payload)
    if response.status_code == 200:
        console.print("[bold green][+] XDR Engine Verdict:[/bold green]")
        console.print(json.dumps(response.json(), indent=4))
    else:
        console.print(f"[bold red][!] API Error {response.status_code}:[/bold red]")
        console.print(response.json())
except Exception as e:
    console.print(f"[bold red][!] Connection failed: {e}[/bold red]")