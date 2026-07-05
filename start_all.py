import subprocess
import sys
import time

processes = []

commands = [
    ["uvicorn", "agents.recon_agent:app", "--port", "9001"],
    ["uvicorn", "agents.threat_intel_agent:app", "--port", "9002"],
    ["uvicorn", "agents.compliance_mapper_agent:app", "--port", "9003"],
    ["uvicorn", "agents.report_writer_agent:app", "--port", "9004"],
    ["uvicorn", "server:app", "--port", "8000"],
]

print("Starting all services...")
for cmd in commands:
    p = subprocess.Popen(cmd)
    processes.append(p)
    time.sleep(1)  # small stagger so logs don't interleave too chaotically

print(f"\n{len(processes)} services started. Press Ctrl+C to stop all.\n")

try:
    for p in processes:
        p.wait()
except KeyboardInterrupt:
    print("\nStopping all services...")
    for p in processes:
        p.terminate()
    sys.exit(0)