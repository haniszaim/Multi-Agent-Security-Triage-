from typing import TypedDict, Optional
from langgraph.graph import StateGraph, START , END # building block for the graph
from langchain_anthropic import ChatAnthropic
from langchain_mcp_adapters.client import MultiServerMCPClient # connect to MCP and pull tools
import asyncio #mcp tool calls and langgraph execution are async
import json
from dotenv import load_dotenv
import sys

load_dotenv()


#shared inventory of tools that can be used by the graph nodes
class TriageState(TypedDict):
    cve_id: str
    cve_data: Optional[dict]
    attack_techniques: Optional[list]
    search_query: Optional[str]
    compliance_mapping: Optional[str]
    final_report: Optional[str]
    retry_count: Optional[int]

llm = ChatAnthropic(model="claude-haiku-4-5", temperature=0)

async def build_graph():
    client = MultiServerMCPClient(
        {
            "cve_lookup": {
                "command": "python",
                "args": ["cve_server.py"],
                "transport": "stdio",

            }
        }
    )
    tool_list = await client.get_tools()
    tools = {t.name: t for t in tool_list} # lookup tools by name

    async def recon_node(state: TriageState) -> dict:
        cve_tool = tools["fetch_cve_data"]
        result = await cve_tool.ainvoke({"cve_id": state["cve_id"]})
        cve_data = json.loads(result[0]["text"])
        return {"cve_data": cve_data}
    
    async def threat_intel_node(state: TriageState) -> dict:
        cve_data = state["cve_data"]
        retry_count = state.get("retry_count",0) or 0

        # Step 1: distill the CVE into a focused query (cleaned up prompt)
        summarize_prompt = (
            f"In exactly one short phrase (10-15 words, no markdown, no headers, no alternatives), "
            f"state the core exploitation technique in this vulnerability. "
            f"Focus on the mechanism (e.g. injection, deserialization, buffer overflow), not product names.\n\n"
            f"Vulnerability description: {cve_data['description']}"
            )
        summary_response = await llm.ainvoke(summarize_prompt)
        focused_query = summary_response.content.strip()
        

        # Step 2: cast a WIDER net — get top 15 candidates instead of top 5
        search_tool = tools["search_attack_techniques"]
        search_limit = 15 if retry_count == 0 else 25  # widen the net on retry
        result = await search_tool.ainvoke({"query": focused_query, "limit": search_limit})
        attack_data = [json.loads(item["text"]) for item in result]
     
        # Step 3: build a reranking prompt — show Claude all candidates, ask it to pick the real matches
        candidates_text = "\n\n".join(
            f"[{i}] {c['technique_id']} - {c['name']}\n{c['description'][:300]}..."
            for i, c in enumerate(attack_data)
        )

        rerank_prompt = (
            f"A vulnerability has this exploitation mechanism: {focused_query}\n\n"
            f"Below are {len(attack_data)} candidate MITRE ATT&CK techniques found via semantic search. "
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


          # Step 4: filter candidates down to only the LLM-selected ones
        if selected_ids == ["NONE"]:
            final_techniques = []
        else:
            final_techniques = [c for c in attack_data if c["technique_id"] in selected_ids]

        print(f"[threat_intel] attempt {retry_count + 1}, found {len(final_techniques)} technique(s)")
        return {
            "attack_techniques": final_techniques,
            "search_query": focused_query,
            "retry_count": retry_count + 1
        }
    
    def route_after_threat_intel(state:TriageState) -> str:
        attack_techniques = state.get("attack_techniques")
        retry_count = state.get("retry_count", 0)

        if not attack_techniques and retry_count < 2:
            return "threat_intel"  # loop back and retry
        return "compliance_mapper"  # proceed either way after 1 retry
    
    async def compliance_mapper_node(state: TriageState) -> dict:
        cve_data = state["cve_data"]
        attack_techniques = state["attack_techniques"]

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

        return {"compliance_mapping": compliance_response.content.strip()}
    
    async def report_writer_node(state: TriageState) -> dict:
        cve_data = state["cve_data"]
        attack_techniques = state["attack_techniques"]
        compliance_mapping = state["compliance_mapping"]

        technique_list = "\n".join(
            f"- {t['technique_id']}: {t['name']} (confidence: {t['similarity_score']:.2f})"
            for t in attack_techniques
        )if attack_techniques else "No high-confidence ATT&CK techniques identified — recommend manual analyst review."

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

        return {"final_report": report_response.content.strip()}


    graph_builder = StateGraph(TriageState)
    graph_builder.add_node("recon", recon_node)
    graph_builder.add_node("threat_intel", threat_intel_node)
    graph_builder.add_node("compliance_mapper", compliance_mapper_node)
    graph_builder.add_node("report_writer", report_writer_node)


    graph_builder.add_edge(START, "recon")
    graph_builder.add_edge("recon", "threat_intel")
    graph_builder.add_conditional_edges(
        "threat_intel",
        route_after_threat_intel,
        {"threat_intel": "threat_intel", "compliance_mapper": "compliance_mapper"}
    )
    graph_builder.add_edge("compliance_mapper", "report_writer")
    graph_builder.add_edge("report_writer", END)

    return graph_builder.compile()

async def main():
    cve_id = sys.argv[1] if len(sys.argv) > 1 else "CVE-2021-44228"
    graph = await build_graph()
    result = await graph.ainvoke({
        "cve_id": cve_id,
        "cve_data": None,
        "attack_techniques": None,
        "search_query": None,
        "compliance_mapping": None,
        "final_report": None,
        "retry_count": 0
    })
    print(result["final_report"])

if __name__ == "__main__":
    asyncio.run(main())