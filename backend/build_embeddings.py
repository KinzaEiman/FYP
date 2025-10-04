# build_embeddings.py
import json, pathlib, numpy as np, sys
from sentence_transformers import SentenceTransformer

BASE = pathlib.Path(__file__).resolve().parent
JSONL_PATH = BASE / "mitre_techniques.jsonl"
EMB_OUT = BASE / "embeddings.npy"
META_OUT = BASE / "meta.jsonl"
FAISS_OUT = BASE / "index.faiss"
MODEL_NAME = "all-MiniLM-L6-v2"

if not JSONL_PATH.exists():
    print("ERROR: mitre_techniques.jsonl not found at", JSONL_PATH)
    sys.exit(1)

techniques = []
with JSONL_PATH.open("r", encoding="utf-8") as f:
    for line in f:
        if not line.strip():
            continue
        try:
            techniques.append(json.loads(line))
        except Exception:
            continue

print(f"Loaded {len(techniques)} technique entries.")

corpus = []
for t in techniques:
    name = t.get("name","") or ""
    desc = t.get("description","") or ""
    # tactics normalization for building better text
    tactics = t.get("tactics") or []
    if not tactics and t.get("kill_chain_phases"):
        try:
            tactics = [k.get("phase_name") for k in t.get("kill_chain_phases") if k.get("phase_name")]
        except Exception:
            tactics = []
    text = f"{name}. {' '.join(tactics)}. {desc}"
    corpus.append(text)

print("Loading model:", MODEL_NAME)
model = SentenceTransformer(MODEL_NAME)

print("Encoding corpus...")
embeddings = model.encode(corpus, show_progress_bar=True, convert_to_numpy=True, batch_size=64)

np.save(EMB_OUT, embeddings.astype('float32'))
print("Saved embeddings to", EMB_OUT)

with META_OUT.open("w", encoding="utf-8") as mf:
    for t in techniques:
        out = {
            "id": t.get("id"),
            "external_id": t.get("external_id") or next((er.get("external_id") for er in (t.get("external_references") or []) if er.get("external_id") and "mitre" in (er.get("source_name","").lower())), None),
            "name": t.get("name"),
            "description": t.get("description"),
            "domains": t.get("x_mitre_domains") or t.get("x_mitre_domain") or [],
            "platforms": t.get("x_mitre_platforms") or t.get("x_mitre_platform") or [],
            "data_sources": t.get("x_mitre_data_sources") or t.get("data_sources") or [],
            "tactics": t.get("tactics") or [k.get("phase_name") for k in (t.get("kill_chain_phases") or [])] if t.get("kill_chain_phases") else []
        }
        mf.write(json.dumps(out, ensure_ascii=False) + "\n")
print("Saved meta to", META_OUT)

# Try to build FAISS index
try:
    import faiss
    d = embeddings.shape[1]
    # normalize for IP-based similarity
    emb_norm = embeddings.astype('float32')
    faiss.normalize_L2(emb_norm)
    index = faiss.IndexFlatIP(d)
    index.add(emb_norm)
    faiss.write_index(index, str(FAISS_OUT))
    print("Built and saved FAISS index to", FAISS_OUT)
except Exception as e:
    print("FAISS not available or failed:", e)
    print("Will use cosine similarity fallback.")
print("Done.")
