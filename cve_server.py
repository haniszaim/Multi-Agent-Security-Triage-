from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel
from typing import Optional
from qdrant_client import QdrantClient
from sentence_transformers import SentenceTransformer
import requests


mcp = FastMCP("cve-lookup-server")
embed_model = SentenceTransformer('all-MiniLM-L6-v2')
qdrant_client = QdrantClient(host="localhost", port=6333)

class CVEData(BaseModel):
    cve_id: str
    description: Optional[str]
    cvss_score: Optional[float]
    affected_products: list[str]

class AttackTechnique(BaseModel):
    technique_id: str
    name: str
    description: str
    similarity_score: float

@mcp.tool()
def fetch_cve_data(cve_id: str) -> CVEData:
    """Fetches vulnerability data for a given CVE ID, 
    including description, CVSS score, and affected products."""

    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    params = {"cveId": cve_id}
    response = requests.get(url, params=params)
    data = response.json()


    if not data.get("vulnerabilities"):
        return CVEData(cve_id=cve_id, description="Not found", cvss_score=None, affected_products=[])
    
    cve = data["vulnerabilities"][0]["cve"]
    cve_id_out =cve["id"]

    description = None
    for d in cve["descriptions"]:
        if d["lang"] == "en":
            description = d["value"]
            break

    cvss_score = None
    metrics = cve.get("metrics", {})
    if "cvssMetricV31" in metrics:
        cvss_score = metrics["cvssMetricV31"][0]["cvssData"]["baseScore"]
    elif "cvssMetricV2" in metrics:
        cvss_score = metrics["cvssMetricV2"][0]["cvssData"]["baseScore"]


    affected_products = []
    for config in cve.get("configurations", []):
        for node in config["nodes"]:
            for entry in node["cpeMatch"]:
                affected_products.append(entry["criteria"])
                
    return CVEData(
        cve_id=cve_id_out,
        description=description,
        cvss_score=cvss_score,
        affected_products=affected_products
    )

@mcp.tool()
def search_attack_techniques(query: str, limit: int = 5) -> list[AttackTechnique]:
    """Searches MITRE ATT&CK techniques by semantic similarity 
    to a given query, such as a vulnerability description or attack behavior. 
    Returns the most relevant techniques with their IDs, names, descriptions, and similarity scores."""
    
    query_vector = embed_model.encode(query).tolist()
    
    results = qdrant_client.query_points(
        collection_name="mitre_attack_techniques",
        query=query_vector,
        limit=limit
    ).points

    techniques = []
    for r in results:
        techniques.append(AttackTechnique(
            technique_id=r.payload["technique_id"],
            name=r.payload["name"],
            description=r.payload["description"],
            similarity_score=r.score
        ))
    
    return techniques


if __name__ == "__main__":
    mcp.run()