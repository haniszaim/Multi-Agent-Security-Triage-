from qdrant_client import QdrantClient
from sentence_transformers import SentenceTransformer

model = SentenceTransformer('all-MiniLM-L6-v2')
client = QdrantClient(host="localhost", port=6333)

query = "remote code execution via untrusted input exploiting a public facing application"
query_vector = model.encode(query).tolist()

results = client.query_points(
    collection_name="mitre_attack_techniques",
    query=query_vector,
    limit=5
).points

for r in results:
    print(r.score, "-", r.payload["technique_id"], "-", r.payload["name"])