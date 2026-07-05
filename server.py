from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sse_starlette.sse import EventSourceResponse
import json
import httpx
import uuid

from graph import build_graph  # kept for the original LangGraph endpoint

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---- LangGraph-backed pipeline (original) ----
graph = None

@app.on_event("startup")
async def startup():
    global graph
    graph = await build_graph()

@app.get("/triage")
async def triage(cve_id: str):
    async def event_generator():
        initial_state = {
            "cve_id": cve_id,
            "cve_data": None,
            "attack_techniques": None,
            "search_query": None,
            "compliance_mapping": None,
            "final_report": None,
            "retry_count": 0
        }

        async for step in graph.astream(initial_state):
            for node_name, node_output in step.items():
                yield {
                    "event": "node_update",
                    "data": json.dumps({
                        "node": node_name,
                        "output": node_output
                    }, default=str)
                }

        yield {"event": "done", "data": "{}"}

    return EventSourceResponse(event_generator())


# ---- A2A-backed pipeline (independent agent services) ----
AGENTS = {
    "recon": "http://localhost:9001/",
    "threat_intel": "http://localhost:9002/",
    "compliance_mapper": "http://localhost:9003/",
    "report_writer": "http://localhost:9004/",
}

async def call_agent(client: httpx.AsyncClient, agent_url: str, part: dict) -> dict:
    task_id = str(uuid.uuid4())
    payload = {
        "jsonrpc": "2.0",
        "id": str(uuid.uuid4()),
        "method": "tasks/send",
        "params": {
            "id": task_id,
            "message": {"role": "user", "parts": [part]}
        }
    }
    response = await client.post(agent_url, json=payload, timeout=120.0)
    response.raise_for_status()
    result = response.json()["result"]
    if result["status"]["state"] == "failed":
        raise RuntimeError(f"Agent at {agent_url} failed: {result['status'].get('error')}")
    artifact = result["artifacts"][0]
    return artifact["parts"][0]["data"]

@app.get("/triage-a2a")
async def triage_a2a(cve_id: str):
    async def event_generator():
        async with httpx.AsyncClient() as client:
            cve_data = await call_agent(client, AGENTS["recon"], {"type": "text", "text": cve_id})
            yield {"event": "node_update", "data": json.dumps({"node": "recon", "output": {"cve_data": cve_data}}, default=str)}

            threat_result = await call_agent(client, AGENTS["threat_intel"], {"type": "data", "data": cve_data})
            attack_techniques = threat_result["attack_techniques"]
            yield {"event": "node_update", "data": json.dumps({"node": "threat_intel", "output": {"attack_techniques": attack_techniques}}, default=str)}

            compliance_result = await call_agent(client, AGENTS["compliance_mapper"], {
                "type": "data",
                "data": {"cve_data": cve_data, "attack_techniques": attack_techniques}
            })
            compliance_mapping = compliance_result["compliance_mapping"]
            yield {"event": "node_update", "data": json.dumps({"node": "compliance_mapper", "output": {"compliance_mapping": compliance_mapping}}, default=str)}

            report_result = await call_agent(client, AGENTS["report_writer"], {
                "type": "data",
                "data": {"cve_data": cve_data, "attack_techniques": attack_techniques, "compliance_mapping": compliance_mapping}
            })
            yield {"event": "node_update", "data": json.dumps({"node": "report_writer", "output": {"final_report": report_result["final_report"]}}, default=str)}

        yield {"event": "done", "data": "{}"}

    return EventSourceResponse(event_generator())