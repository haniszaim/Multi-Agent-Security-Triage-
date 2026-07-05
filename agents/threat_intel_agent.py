from fastapi import FastAPI, Request
from langchain_mcp_adapters.client import MultiServerMCPClient
from langchain_anthropic import ChatAnthropic
from dotenv import load_dotenv
import json
import uuid

load_dotenv()

app = FastAPI()
tools = None
llm = ChatAnthropic(model="claude-haiku-4-5", temperature=0)

THREAT_INTEL_AGENT_CARD = {
    "name": "Threat Intel Agent",
    "description": "Maps vulnerability descriptions to relevant MITRE ATT&CK techniques using semantic search and LLM reranking.",
    "url": "http://localhost:9002/",
    "version": "1.0.0",
    "capabilities": {"streaming": False},
    "skills": [
        {
            "id": "map_attack_techniques",
            "name": "Map ATT&CK Techniques",
            "description": "Given CVE data, returns relevant MITRE ATT&CK techniques with confidence scores.",
            "inputModes": ["data"],
            "outputModes": ["data"]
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
    return THREAT_INTEL_AGENT_CARD

@app.post("/")
async def handle_task(request: Request):
    body = await request.json()
    params = body.get("params", {})
    message = params.get("message", {})
    parts = message.get("parts", [])
    cve_data = next((p["data"] for p in parts if p.get("type") == "data"), None)

    task_id = params.get("id", str(uuid.uuid4()))

    try:
        retry_count = 0
        attack_techniques = []
        search_query = None

        while retry_count < 2 and not attack_techniques:
            summarize_prompt = (
                f"In exactly one short phrase (10-15 words, no markdown, no headers, no alternatives), "
                f"state the core exploitation technique in this vulnerability. "
                f"Focus on the mechanism (e.g. injection, deserialization, buffer overflow), not product names.\n\n"
                f"Vulnerability description: {cve_data['description']}"
            )
            summary_response = await llm.ainvoke(summarize_prompt)
            search_query = summary_response.content.strip()

            search_tool = tools["search_attack_techniques"]
            search_limit = 15 if retry_count == 0 else 25
            result = await search_tool.ainvoke({"query": search_query, "limit": search_limit})
            candidates = [json.loads(item["text"]) for item in result]

            candidates_text = "\n\n".join(
                f"[{i}] {c['technique_id']} - {c['name']}\n{c['description'][:300]}..."
                for i, c in enumerate(candidates)
            )

            rerank_prompt = (
                f"A vulnerability has this exploitation mechanism: {search_query}\n\n"
                f"Below are {len(candidates)} candidate MITRE ATT&CK techniques found via semantic search. "
                f"Select the 1-3 techniques that are relevant to this exploitation mechanism.\n\n"
                f"IMPORTANT: MITRE ATT&CK techniques are broad umbrella categories, not exact vulnerability "
                f"matches. A technique should be selected if this vulnerability is a SPECIFIC INSTANCE of that "
                f"broader category, even if the technique's description doesn't mention this exact mechanism.\n\n"
                f"Worked example: A vulnerability describing 'JNDI injection allowing remote code execution via "
                f"a public-facing web application' SHOULD match 'T1190 - Exploit Public-Facing Application', "
                f"because JNDI injection is one specific way of exploiting a public-facing application, even "
                f"though T1190's description never mentions JNDI specifically. Reject only techniques that "
                f"describe a genuinely different attack surface (e.g. physical access, insider threat, supply "
                f"chain compromise) with no reasonable relationship to this vulnerability's mechanism.\n\n"
                f"Respond with ONLY the technique IDs of relevant matches, comma-separated (e.g. T1190, T1059). "
                f"If truly none of the candidates fit even at a general category level, respond with: NONE\n\n"
                f"Candidates:\n{candidates_text}"
            )
            rerank_response = await llm.ainvoke(rerank_prompt)
            selected_ids = [tid.strip() for tid in rerank_response.content.strip().split(",")]

            if selected_ids != ["NONE"]:
                attack_techniques = [c for c in candidates if c["technique_id"] in selected_ids]

            retry_count += 1

        artifact = {
            "name": "attack_techniques",
            "parts": [{"type": "data", "data": {
                "attack_techniques": attack_techniques,
                "search_query": search_query
            }}]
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