"""
MITRE ATT&CK Data Builder
Steps 2–4: SQLite DB, CSV Mappings, Summary
"""

import json, csv, sqlite3, pathlib, collections

BASE = pathlib.Path(r"C:\Users\HP\Desktop\Module2&3\backend\attack-stix-data\enterprise-attack")
OUT_DIR = pathlib.Path(r"C:\Users\HP\Desktop\Module2&3\backend")

DB_FILE = OUT_DIR / "mitre.db"
SUMMARY_FILE = OUT_DIR / "mitre_summary_report.txt"

# CSVs
TACTICS_CSV = OUT_DIR / "technique_tactics.csv"
DATASOURCES_CSV = OUT_DIR / "technique_datasources.csv"
PLATFORMS_CSV = OUT_DIR / "technique_platforms.csv"

# Collect all JSON files
files = sorted(BASE.glob("*.json"))
print(f"Found {len(files)} enterprise ATT&CK JSON files")

techniques = {}
obj_type_counts = collections.Counter()
domain_counts = collections.Counter()
datasource_counts = collections.Counter()

# Load JSONs
for f in files:
    print("Loading", f.name)
    data = json.loads(f.read_text(encoding="utf-8"))
    for obj in data.get("objects", []):
        obj_type_counts[obj.get("type")] += 1
        if obj.get("type") != "attack-pattern":
            continue

        # external_id
        external_id = None
        for er in obj.get("external_references", []) or []:
            if er.get("external_id") and "mitre" in er.get("source_name","").lower():
                external_id = er["external_id"]
                break
        key = external_id or obj.get("id")

        # Deduplicate: keep latest modified
        if key in techniques:
            old_mod = techniques[key].get("modified") or ""
            new_mod = obj.get("modified") or ""
            if new_mod > old_mod:
                techniques[key] = obj
        else:
            techniques[key] = obj

# -------------------------
# Step 2 → SQLite Database
# -------------------------
if DB_FILE.exists():
    DB_FILE.unlink()

conn = sqlite3.connect(DB_FILE)
cur = conn.cursor()

cur.execute("""CREATE TABLE techniques (
    id TEXT PRIMARY KEY,
    external_id TEXT,
    name TEXT,
    description TEXT,
    domain TEXT,
    created TEXT,
    modified TEXT
)""")

cur.execute("CREATE TABLE tactics_map (technique_id TEXT, tactic TEXT)")
cur.execute("CREATE TABLE datasources_map (technique_id TEXT, datasource TEXT)")
cur.execute("CREATE TABLE platforms_map (technique_id TEXT, platform TEXT)")

for key, o in techniques.items():
    # core fields
    external_id = None
    for er in o.get("external_references", []) or []:
        if er.get("external_id") and "mitre" in er.get("source_name","").lower():
            external_id = er["external_id"]
            break

    domain = ",".join(o.get("x_mitre_domains", [])) if o.get("x_mitre_domains") else ""
    cur.execute("INSERT INTO techniques VALUES (?,?,?,?,?,?,?)", (
        o.get("id"),
        external_id,
        o.get("name"),
        o.get("description"),
        domain,
        o.get("created"),
        o.get("modified")
    ))

    # tactics
    for k in o.get("kill_chain_phases", []) or []:
        tactic = k.get("phase_name")
        if tactic:
            cur.execute("INSERT INTO tactics_map VALUES (?,?)", (o.get("id"), tactic))

    # datasources
    for ds in o.get("x_mitre_data_sources", []) or []:
        cur.execute("INSERT INTO datasources_map VALUES (?,?)", (o.get("id"), ds))
        datasource_counts[ds] += 1

    # platforms
    for p in o.get("x_mitre_platforms", []) or []:
        cur.execute("INSERT INTO platforms_map VALUES (?,?)", (o.get("id"), p))

    # domain count
    for d in o.get("x_mitre_domains", []) or []:
        domain_counts[d] += 1

conn.commit()
conn.close()
print(f"SQLite DB written: {DB_FILE}")

# -------------------------
# Step 3 → CSV Mappings
# -------------------------
with open(TACTICS_CSV, "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["external_id","name","tactic"])
    for o in techniques.values():
        eid = None
        for er in o.get("external_references", []) or []:
            if er.get("external_id") and "mitre" in er.get("source_name","").lower():
                eid = er["external_id"]
                break
        for k in o.get("kill_chain_phases", []) or []:
            w.writerow([eid or o.get("id"), o.get("name"), k.get("phase_name")])

with open(DATASOURCES_CSV, "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["external_id","name","datasource"])
    for o in techniques.values():
        eid = None
        for er in o.get("external_references", []) or []:
            if er.get("external_id") and "mitre" in er.get("source_name","").lower():
                eid = er["external_id"]
                break
        for ds in o.get("x_mitre_data_sources", []) or []:
            w.writerow([eid or o.get("id"), o.get("name"), ds])

with open(PLATFORMS_CSV, "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["external_id","name","platform"])
    for o in techniques.values():
        eid = None
        for er in o.get("external_references", []) or []:
            if er.get("external_id") and "mitre" in er.get("source_name","").lower():
                eid = er["external_id"]
                break
        for p in o.get("x_mitre_platforms", []) or []:
            w.writerow([eid or o.get("id"), o.get("name"), p])

print("CSV mappings written.")

# -------------------------
# Step 4 → Summary Report
# -------------------------
with open(SUMMARY_FILE, "w", encoding="utf-8") as f:
    f.write(f"Total techniques: {len(techniques)}\n\n")
    f.write("Counts per domain:\n")
    for d, c in domain_counts.most_common():
        f.write(f"  {d}: {c}\n")
    f.write("\nTop 20 data sources:\n")
    for ds, c in datasource_counts.most_common(20):
        f.write(f"  {ds}: {c}\n")

print(f"Summary report written: {SUMMARY_FILE}")
