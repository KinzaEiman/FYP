# db_to_jsonl.py
import sqlite3, json, pathlib

DB = pathlib.Path(r"C:\Users\HP\Desktop\Module2&3\backend\mitre.db")
OUT = pathlib.Path(r"C:\Users\HP\Desktop\Module2&3\backend\mitre_techniques.jsonl")

conn = sqlite3.connect(str(DB))
cur = conn.cursor()
cur.execute("SELECT id, external_id, name, description, domain FROM techniques")
rows = cur.fetchall()

with open(OUT, "w", encoding="utf-8") as f:
    for r in rows:
        obj = {
            "id": r[0],
            "external_id": r[1],
            "name": r[2],
            "description": r[3],
            "x_mitre_domains": r[4].split(",") if r[4] else []
        }
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")

conn.close()
print("Wrote", OUT)
