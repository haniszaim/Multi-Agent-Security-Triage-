from fastapi import FastAPI, Request
from langchain_mcp_adapters.client import MultiServerMCPClient
import json
import uuid

app = FastAPI()
tools = None

RECON_AGENT_CARD = {
    "name": "Recon Agent",
    "description": "Fetches vulnerability data for a given CVE ID from the National Vulnerability Database.",
    "url": "http://localhost:9001/",
    "version": "1.0.0",
    "capabilities": {"streaming": False},
    "skills": [
        {
            "id": "fetch_cve_data",
            "name": "Fetch CVE Data",
            "description": "Given a CVE ID, returns its description, CVSS score, and affected products.",
            "inputModes": ["text"],
            "outputModes": ["text"]
        }
    ]
}

@app.on_event("startup")
async def startup():
    global tools
    client = MultiServerMCPClient({
        "cve_lookup": {
            "command": "python",
            "args": ["cve_server.py"],
            "transport": "stdio",
        }
    })
    tool_list = await client.get_tools()
    tools = {t.name: t for t in tool_list}

@app.get("/.well-known/agent.json")
async def agent_card():
    return RECON_AGENT_CARD

@app.post("/")
async def handle_task(request: Request):
    body = await request.json()

    params = body.get("params", {})
    message = params.get("message", {})
    parts = message.get("parts", [])
    cve_id = next((p["text"] for p in parts if p.get("type") == "text"), None)

    task_id = params.get("id", str(uuid.uuid4()))

    try:
        cve_tool = tools["fetch_cve_data"]
        result = await cve_tool.ainvoke({"cve_id": cve_id})
        cve_data = json.loads(result[0]["text"])

        artifact = {
            "name": "cve_data",
            "parts": [{"type": "data", "data": cve_data}]
        }

        return {
            "jsonrpc": "2.0",
            "id": body.get("id"),
            "result": {
                "id": task_id,
                "status": {"state": "completed"},
                "artifacts": [artifact]
            }
        }
    except Exception as e:
        return {
            "jsonrpc": "2.0",
            "id": body.get("id"),
            "result": {
                "id": task_id,
                "status": {"state": "failed", "error": str(e)}
            }
        }