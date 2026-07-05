from fastapi import FastAPI, Request
from langchain_anthropic import ChatAnthropic
from dotenv import load_dotenv
import uuid

load_dotenv()

app = FastAPI()
llm = ChatAnthropic(model="claude-haiku-4-5", temperature=0)

REPORT_WRITER_AGENT_CARD = {
    "name": "Report Writer Agent",
    "description": "Synthesizes CVE data, ATT&CK techniques, and compliance assessment into a final human-readable security triage report.",
    "url": "http://localhost:9004/",
    "version": "1.0.0",
    "capabilities": {"streaming": False},
    "skills": [
        {
            "id": "write_report",
            "name": "Write Triage Report",
            "description": "Given all triage data, produces a polished markdown report for a security team lead.",
            "inputModes": ["data"],
            "outputModes": ["data"]
        }
    ]
}

@app.get("/.well-known/agent.json")
async def agent_card():
    return REPORT_WRITER_AGENT_CARD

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
        compliance_mapping = input_data["compliance_mapping"]

        technique_list = "\n".join(
            f"- {t['technique_id']}: {t['name']} (confidence: {t['similarity_score']:.2f})"
            for t in attack_techniques
        ) if attack_techniques else "No high-confidence ATT&CK techniques identified — recommend manual analyst review."

        report_prompt = (
            f"Write a concise, professional security triage report for the following vulnerability. "
            f"Format it in clean markdown with headers. Target audience: security team lead reviewing "
            f"daily triage output.\n\n"
            f"CVE ID: {cve_data['cve_id']}\n"
            f"CVSS Score: {cve_data['cvss_score']}\n"
            f"Description: {cve_data['description'][:400]}\n\n"
            f"Identified ATT&CK Techniques:\n{technique_list}\n\n"
            f"Compliance Assessment:\n{compliance_mapping}\n\n"
            f"Structure the report with: a one-line executive summary, key findings, and a clear "
            f"recommended action. Keep it under 300 words total."
        )

        report_response = await llm.ainvoke(report_prompt)

        artifact = {
            "name": "final_report",
            "parts": [{"type": "data", "data": {"final_report": report_response.content.strip()}}]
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