# sanitize_jsonl.py
import json, pathlib
p = pathlib.Path(r"C:\Users\HP\Desktop\Module2&3\backend\mitre_techniques.jsonl")
out = pathlib.Path(r"C:\Users\HP\Desktop\Module2&3\backend\mitre_techniques_clean.jsonl")
bad = {"â€™":"’","â€œ":'"',"â€":'"',"â€“":"-"}
with p.open("r", encoding="utf-8", errors="replace") as r, out.open("w", encoding="utf-8") as w:
    for line in r:
        for k,v in bad.items():
            line = line.replace(k, v)
        try:
            obj = json.loads(line)
        except Exception:
            continue
        w.write(json.dumps(obj, ensure_ascii=False) + "\n")
print("Wrote", out)
