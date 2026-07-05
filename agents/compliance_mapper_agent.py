from fastapi import FastAPI, Request
from langchain_anthropic import ChatAnthropic
from dotenv import load_dotenv
import uuid

load_dotenv()

app = FastAPI()
llm = ChatAnthropic(model="claude-haiku-4-5", temperature=0)

COMPLIANCE_AGENT_CARD = {
    "name": "Compliance Mapper Agent",
    "description": "Maps a vulnerability and its associated ATT&CK techniques to relevant compliance controls, severity tier, and remediation timeframe.",
    "url": "http://localhost:9003/",
    "version": "1.0.0",
    "capabilities": {"streaming": False},
    "skills": [
        {
            "id": "map_compliance",
            "name": "Map Compliance Controls",
            "description": "Given CVE data and ATT&CK techniques, returns NIST CSF mapping, severity tier, and remediation guidance.",
            "inputModes": ["data"],
            "outputModes": ["data"]
        }
    ]
}

@app.get("/.well-known/agent.json")
async def agent_card():
    return COMPLIANCE_AGENT_CARD

@app.post("/")
async def handle_task(request: Request):
    body = await request.json()
    params = body.get("params", {})
    message = params.get("message", {})
    parts = message.get("parts", [])
    input_data = next((p["data"] for p in parts if p.get("type") == "data"), None)

    task_id = params.get("id", str(uuid.uuid4()))

    try:
        cve_data = input_data["cve_data"]
        attack_techniques = input_data.get("attack_techniques", [])

        technique_summary = "\n".join(
            f"- {t['technique_id']} ({t['name']}): {t['description'][:200]}..."
            for t in attack_techniques
        ) if attack_techniques else "No high-confidence ATT&CK techniques were identified."

        compliance_prompt = (
            f"You are a compliance analyst mapping a security vulnerability to relevant controls.\n\n"
            f"Vulnerability: {cve_data['description'][:500]}\n"
            f"CVSS Score: {cve_data['cvss_score']} (out of 10)\n\n"
            f"Associated MITRE ATT&CK techniques:\n{technique_summary}\n\n"
            f"Based on this information, provide:\n"
            f"1. Relevant NIST CSF function(s) this falls under (Identify, Protect, Detect, Respond, Recover) with brief reasoning\n"
            f"2. Severity tier per common compliance frameworks (Critical/High/Medium/Low) based on the CVSS score\n"
            f"3. A recommended remediation timeframe (e.g. '72 hours for Critical', '30 days for Medium') "
            f"based on typical compliance SLA conventions\n"
            f"4. Whether this requires escalation/reporting to leadership (Yes/No) and why\n\n"
            f"Be concise — 1-2 sentences per point. If ATT&CK techniques are unavailable, base your "
            f"assessment on the CVSS score and vulnerability description alone."
        )

        compliance_response = await llm.ainvoke(compliance_prompt)

        artifact = {
            "name": "compliance_mapping",
            "parts": [{"type": "data", "data": {"compliance_mapping": compliance_response.content.strip()}}]
        }

        return {
            "jsonrpc": "2.0",
            "id": body.get("id"),
            "result": {"id": task_id, "status": {"state": "completed"}, "artifacts": [artifact]}
        }
    except Exception as e:
        return {
            "jsonrpc": "2.0",
            "id": body.get("id"),
            "result": {"id": task_id, "status": {"state": "failed", "error": str(e)}}
        }