# extract_mitre_techniques.py
import json, csv, pathlib, datetime

BASE = pathlib.Path(r"C:\Users\HP\Desktop\Module2&3\backend\attack-stix-data\enterprise-attack")
OUT_DIR = pathlib.Path(r"C:\Users\HP\Desktop\Module2&3\backend")
CSV_OUT = OUT_DIR / "mitre_techniques.csv"
SUMMARY_OUT = OUT_DIR / "mitre_summary.txt"

files = sorted(BASE.glob("*.json"))
print(f"Found {len(files)} files")

techniques = {}  # key = external_id or id -> dict

obj_type_counts = {}
total_objects = 0

for f in files:
    print("Loading", f.name)
    data = json.loads(f.read_text(encoding="utf-8"))
    objs = data.get("objects") or []
    total_objects += len(objs)
    for o in objs:
        t = o.get("type")
        obj_type_counts[t] = obj_type_counts.get(t, 0) + 1
        if t != "attack-pattern":
            continue
        # get external id (T####)
        external_id = None
        for er in o.get("external_references", []) if o.get("external_references") else []:
            if er.get("source_name") and "mitre" in er.get("source_name").lower():
                if er.get("external_id"):
                    external_id = er.get("external_id")
                    break
                elif er.get("url"):
                    # fallback: try to parse /T#### from url
                    import re
                    m = re.search(r'/T\d+', er.get("url",""))
                    if m:
                        external_id = m.group(0).lstrip('/')
                        break
        key = external_id or o.get("id")
        if key in techniques:
            # keep newer modified if available
            try:
                existing = techniques[key].get("modified") or techniques[key].get("created")
                newmod = o.get("modified") or o.get("created")
                if newmod and existing and newmod > existing:
                    techniques[key] = o
            except Exception:
                pass
        else:
            techniques[key] = o

# write CSV
fieldnames = ["id","external_id","name","short_description","domains","platforms","data_sources","modified","created"]
with open(CSV_OUT, "w", newline="", encoding="utf-8") as csvf:
    writer = csv.DictWriter(csvf, fieldnames=fieldnames)
    writer.writeheader()
    for key, o in sorted(techniques.items(), key=lambda x: x[0]):
        # build fields
        external_id = ""
        for er in o.get("external_references", []) if o.get("external_references") else []:
            if er.get("external_id") and er.get("source_name") and "mitre" in er.get("source_name").lower():
                external_id = er.get("external_id")
                break
        name = o.get("name","")
        desc = o.get("description","").replace("\n"," ").strip()[:320]  # short desc
        domains = ",".join(o.get("x_mitre_domains", [])) if o.get("x_mitre_domains") else ""
        platforms = ",".join(o.get("x_mitre_platforms", [])) if o.get("x_mitre_platforms") else ""
        datasources = ",".join(o.get("x_mitre_data_sources", [])) if o.get("x_mitre_data_sources") else ""
        modified = o.get("modified","")
        created = o.get("created","")
        writer.writerow({
            "id": o.get("id",""),
            "external_id": external_id,
            "name": name,
            "short_description": desc,
            "domains": domains,
            "platforms": platforms,
            "data_sources": datasources,
            "modified": modified,
            "created": created
        })

# write summary
with open(SUMMARY_OUT, "w", encoding="utf-8") as s:
    s.write(f"Files processed: {len(files)}\n")
    s.write(f"Total STIX objects seen (aggregate): {total_objects}\n")
    s.write(f"Total attack-pattern (techniques) unique extracted: {len(techniques)}\n\n")
    s.write("Top object types (counts):\n")
    for k, v in sorted(obj_type_counts.items(), key=lambda x: x[1], reverse=True)[:30]:
        s.write(f"  {k}: {v}\n")
    s.write("\nGenerated CSV: " + str(CSV_OUT) + "\n")
    s.write("Generated at: " + datetime.datetime.utcnow().isoformat() + "Z\n")

print("Done.")
print("Techniques unique:", len(techniques))
print("CSV written to:", CSV_OUT)
print("Summary written to:", SUMMARY_OUT)
