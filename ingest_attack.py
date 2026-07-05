import json 
from qdrant_client import QdrantClient
from qdrant_client.http.models import VectorParams, Distance, PointStruct
from sentence_transformers import SentenceTransformer

# Load the clean techniques
with open("data/enterprise-attack.json", "r", encoding="utf-8") as f:
    data = json.load(f)

technique = []
for obj in data["objects"]:
    if obj["type"] == "attack-pattern":
        if obj.get("x_mitre_deprecated", False) or obj.get("revoked", False):
            continue
        if "name" not in obj:
            continue

        technique_id = None
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                technique_id = ref.get("external_id")
                break
        
        technique.append({
            "id": technique_id,
            "name": obj["name"],
            "description": obj["description"],
        })
 
print(f"Loaded ({len(technique)}) techniques from the MITRE ATT&CK framework.")

#2 set up the embedding model
model = SentenceTransformer("all-MiniLM-L6-v2")  # was: all-MiniLM-L6-v2

#3 set up the Qdrant client and create a collection
client = QdrantClient(host="localhost", port=6333)

collection_name = "mitre_attack_techniques"
client.recreate_collection(
    collection_name=collection_name,
    vectors_config=VectorParams(size=384, distance=Distance.COSINE),
)

#4 Embed each technique and upload to Qdrant
points = []
for i, tech in enumerate(technique):
    text_to_embed =f"{tech['name']}: {tech['description']}"
    vector = model.encode(text_to_embed).tolist()

    points.append(PointStruct(
        id = i,
        vector =vector,
        payload = {
            "technique_id": tech["id"],
            "name": tech["name"],
            "description": tech["description"],
                
        }
    ))

    client.upsert(collection_name=collection_name, points=points)
    print(f"uploaded {len(points)} points to Qdrant collection.")
