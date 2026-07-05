#Recon Agent that uses a tool to fetch CVE data from the NVD API and answer questions about vulnerabilities.

import asyncio
from dotenv import load_dotenv
from langchain_mcp_adapters.client import MultiServerMCPClient
from langgraph.prebuilt import create_react_agent
from langchain_anthropic import ChatAnthropic

load_dotenv()

async def main():
    #connect to MCP and pull tools
    client = MultiServerMCPClient(
         {
        "cve_lookup":{
            "command": "python",
            "args": ["cve_server.py"],
            "transport": "stdio",
        }
    }
    )
    tools = await client.get_tools()

    # 2. Set up LLM (Claude) that will be decide when to use the tools
    llm = ChatAnthropic(model="claude-haiku-4-5")

    #3.Build the agent (ReAct loop, prebuilt by LangGraph)
    agent = create_react_agent(llm, tools)

    #4. Ask it something that requires a tool to answer
    response = await agent.ainvoke(
    {"messages": [{"role": "user", "content": "Search MITRE ATT&CK for techniques related to exploiting JNDI lookup for remote code execution."}]}
    )

    #Print the final answer
    print(response["messages"][-1].content)

if __name__ == "__main__":
    asyncio.run(main())