import requests
import random
import time
from rich.console import Console

console = Console()
url = "http://127.0.0.1:8080/api/v1/analyze"

console.print("[bold cyan][*] Initializing XDR Fuzzer... Searching for a threat signature.[/bold cyan]")

attempts = 0
found = False

while not found:
    attempts += 1
    
    # Generate 41 random features
    # We mix small floats (0-1) and large ints (0-1000) to mimic real traffic
    fuzzed_features = [random.uniform(0, 1) for _ in range(41)]
    
    # We "spice" some specific indices known for attacks (count, serror, etc.)
    fuzzed_features = random.uniform(200, 511) # count
    fuzzed_features = random.uniform(0.8, 1.0) # serror_rate
    fuzzed_features = random.uniform(1000, 90000) # src_bytes
    
    payload = {"features": fuzzed_features}
    
    try:
        response = requests.post(url, json=payload)
        data = response.json()
        
        confidence = data.get("confidence", "0%")
        status = data.get("status", "SAFE")

        if status == "THREAT DETECTED":
            console.print(f"\n[bold green][!] CRACKED IT! Attempt #{attempts}[/bold green]")
            console.print(f"[bold red]VERDICT: {status} ({confidence})[/bold red]")
            console.print(f"Malicious Array: {fuzzed_features}")
            found = True
        else:
            # Print progress every 50 attempts so you know it's working
            if attempts % 50 == 0:
                console.print(f"[*] Tried {attempts} combinations... Latest confidence: {confidence}")
                
    except Exception as e:
        console.print(f"[bold red]Error: {e}[/bold red]")
        break

    # Small sleep so we don't absolutely nuke your CPU
    time.sleep(0.01)