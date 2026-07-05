import json

with open("enterprise-attack.json", "r", encoding="utf-8") as f:
    data = json.load(f)

print("Total objects:", len(data["objects"]))

techniques = []
for obj in data["objects"]:
    if obj["type"] == "attack-pattern":
        if obj.get("x_mitre_deprecated", False) or obj.get("revoked", False):
            continue

        if "name" not in obj:
            print("Missing 'name' in object:", obj.get("id"))
            continue

        # find the mitre-attack external reference to get the technique ID
        technique_id = None
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                technique_id = ref.get("external_id")
                break

        technique = {
            "id": technique_id,
            "name": obj["name"],
            "description": obj["description"],
        }
        techniques.append(technique)

print("Clean techniques:", len(techniques))
print(techniques[0])