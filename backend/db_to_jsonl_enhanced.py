# db_to_jsonl_enhanced.py
import sqlite3, json, pathlib

DB = pathlib.Path(r"C:\Users\HP\Desktop\Module2&3\backend\mitre.db")
OUT = pathlib.Path(r"C:\Users\HP\Desktop\Module2&3\backend\mitre_techniques.jsonl")

conn = sqlite3.connect(str(DB))
cur = conn.cursor()

cur.execute("SELECT id, external_id, name, description, domain FROM techniques")
rows = cur.fetchall()

with open(OUT, "w", encoding="utf-8") as f:
    for r in rows:
        tid, extid, name, desc, domain = r

        # fetch distinct tactics
        cur.execute("SELECT DISTINCT tactic FROM tactics_map WHERE technique_id = ?", (tid,))
        tactics = [row[0] for row in cur.fetchall() if row[0]]

        # fetch distinct data sources
        cur.execute("SELECT DISTINCT datasource FROM datasources_map WHERE technique_id = ?", (tid,))
        datasources = [row[0] for row in cur.fetchall() if row[0]]

        # fetch distinct platforms
        cur.execute("SELECT DISTINCT platform FROM platforms_map WHERE technique_id = ?", (tid,))
        platforms = [row[0] for row in cur.fetchall() if row[0]]

        obj = {
            "id": tid,
            "external_id": extid,
            "name": name,
            "description": desc,
            "x_mitre_domains": domain.split(",") if domain else [],
            "kill_chain_phases": [{"phase_name": t} for t in tactics] if tactics else [],
            "x_mitre_data_sources": datasources,
            "x_mitre_platforms": platforms,
            "tactics": tactics
        }
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")

conn.close()
print("Wrote", OUT)
