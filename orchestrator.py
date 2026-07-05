import httpx
import uuid
import asyncio
import sys

AGENTS = {
    "recon": "http://localhost:9001/",
    "threat_intel": "http://localhost:9002/",
    "compliance_mapper": "http://localhost:9003/",
    "report_writer": "http://localhost:9004/",
}

async def call_agent(client: httpx.AsyncClient, agent_url: str, part: dict) -> dict:
    """Sends a Task to an agent and returns its first Artifact's data."""
    task_id = str(uuid.uuid4())
    payload = {
        "jsonrpc": "2.0",
        "id": str(uuid.uuid4()),
        "method": "tasks/send",
        "params": {
            "id": task_id,
            "message": {
                "role": "user",
                "parts": [part]
            }
        }
    }
    response = await client.post(agent_url, json=payload, timeout=180.0)
    response.raise_for_status()
    result = response.json()["result"]

    if result["status"]["state"] == "failed":
        raise RuntimeError(f"Agent at {agent_url} failed: {result['status'].get('error')}")

    artifact = result["artifacts"][0]
    return artifact["parts"][0]["data"]

async def discover_agent(client: httpx.AsyncClient, agent_url: str) -> dict:
    """Fetches an agent's Agent Card to confirm it's alive and see its capabilities."""
    response = await client.get(f"{agent_url}.well-known/agent.json", timeout=10.0)
    response.raise_for_status()
    return response.json()

async def run_triage(cve_id: str):
    async with httpx.AsyncClient() as client:
        # Step 0: discover all agents before starting (real A2A behavior)
        print("Discovering agents...")
        for name, url in AGENTS.items():
            card = await discover_agent(client, url)
            print(f"  ✓ {card['name']} ready at {url}")

        # Step 1: Recon
        print("\n[Recon] fetching CVE data...")
        cve_result = await call_agent(
            client, AGENTS["recon"],
            {"type": "text", "text": cve_id}
        )
        cve_data = cve_result
        print(f"  ✓ Retrieved {cve_data['cve_id']} (CVSS {cve_data['cvss_score']})")

        # Step 2: Threat Intel — needs cve_data
        print("\n[Threat Intel] mapping ATT&CK techniques...")
        threat_result = await call_agent(
            client, AGENTS["threat_intel"],
            {"type": "data", "data": cve_data}
        )
        attack_techniques = threat_result["attack_techniques"]
        print(f"  ✓ Found {len(attack_techniques)} technique(s): {[t['technique_id'] for t in attack_techniques]}")

        # Step 3: Compliance Mapper — needs cve_data AND attack_techniques
        print("\n[Compliance Mapper] assessing controls...")
        compliance_result = await call_agent(
            client, AGENTS["compliance_mapper"],
            {"type": "data", "data": {
                "cve_data": cve_data,
                "attack_techniques": attack_techniques
            }}
        )
        compliance_mapping = compliance_result["compliance_mapping"]
        print("  ✓ Compliance assessment complete")

        # Step 4: Report Writer — needs everything
        print("\n[Report Writer] synthesizing final report...")
        report_result = await call_agent(
            client, AGENTS["report_writer"],
            {"type": "data", "data": {
                "cve_data": cve_data,
                "attack_techniques": attack_techniques,
                "compliance_mapping": compliance_mapping
            }}
        )
        print("  ✓ Report complete\n")
        print("=" * 60)
        print(report_result["final_report"])

if __name__ == "__main__":
    cve_id = sys.argv[1] if len(sys.argv) > 1 else "CVE-2021-44228"
    asyncio.run(run_triage(cve_id))