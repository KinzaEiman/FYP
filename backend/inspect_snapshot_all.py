# inspect_snapshot_all.py
import json
from pathlib import Path
from collections import Counter

base = Path("attack-stix-data") / "enterprise-attack"
if not base.exists():
    print("ERROR: folder not found:", base.resolve())
    raise SystemExit(1)

json_files = sorted([p for p in base.glob("*.json")])
print("Found", len(json_files), "json files in", base.resolve())
for i, p in enumerate(json_files[:10], 1):
    print(f" {i}. {p.name}  ({p.stat().st_size} bytes)")

# load objects from all files (but stop early if too large)
all_objs = []
for p in json_files:
    print("Loading", p.name)
    data = json.loads(p.read_text(encoding="utf-8"))
    objs = data.get("objects") or []
    print("  objects in file:", len(objs))
    all_objs.extend(objs)

print("\nTotal objects aggregated:", len(all_objs))
types = Counter(o.get("type") for o in all_objs)
print("\nTop object types:")
for t, c in types.most_common(10):
    print(f"  {t}: {c}")

techs = [o for o in all_objs if o.get("type") == "attack-pattern"]
print("\nTotal attack-pattern (techniques):", len(techs))
if techs:
    t0 = techs[0]
    print("\nSample technique keys:", list(t0.keys()))
    ext = t0.get("external_references", [])
    print("Sample external_references (first 3):", ext[:3])
    print("Sample name:", t0.get("name"))
    print("Sample external_id:", next((e.get("external_id") for e in ext if e.get("external_id")), None))
else:
    print("No techniques found.")
