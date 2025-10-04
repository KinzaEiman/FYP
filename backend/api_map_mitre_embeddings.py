# api_map_mitre_embeddings.py
"""
Embedding-based MITRE mapper API (robust, relative paths, normalizes metadata fields).
Supports:
 - POST /map with {"text": "...", "top_k": N, "min_score": 0.5}
   * top_k > 0: return top-N matches (FAISS if available)
   * top_k == 0 and min_score provided: return all matches with score >= min_score (ranked)
   * top_k == 0 and no min_score: return full ranked list (careful: can be large)
"""
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Optional, List, Dict, Any
import pathlib
import json
import numpy as np
import uvicorn
import logging
from sentence_transformers import SentenceTransformer
from sklearn.metrics.pairwise import cosine_similarity

# optionally use faiss if available
try:
    import faiss
    HAS_FAISS = True
except Exception:
    HAS_FAISS = False

LOG = logging.getLogger("uvicorn")
BASE = pathlib.Path(__file__).resolve().parent
EMB_IN = BASE / "embeddings.npy"
META_IN = BASE / "meta.jsonl"
FAISS_IN = BASE / "index.faiss"
MODEL_NAME = "all-MiniLM-L6-v2"
TOP_K_DEFAULT = 5
TOP_K_MAX = 50000  # safety cap

app = FastAPI(title="MITRE Mapper (Embeddings)")

class QueryIn(BaseModel):
    text: str
    top_k: int = TOP_K_DEFAULT
    min_score: Optional[float] = None  # used when top_k == 0 to filter returned matches

# -------------------- load & normalize meta --------------------
if not META_IN.exists():
    raise RuntimeError(f"meta.jsonl not found at {META_IN}. Run build_embeddings.py first.")

meta: List[Dict[str, Any]] = []
with META_IN.open("r", encoding="utf-8") as f:
    for line in f:
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except Exception:
            # ignore malformed lines
            continue

        norm: Dict[str, Any] = {}
        norm["id"] = obj.get("id")
        # external_id may be top-level or in external_references
        ext = obj.get("external_id")
        if not ext:
            for er in (obj.get("external_references") or []):
                if er.get("source_name", "").lower().startswith("mitre") and er.get("external_id"):
                    ext = er.get("external_id")
                    break
        norm["external_id"] = ext
        norm["name"] = obj.get("name")
        norm["description"] = obj.get("description") or ""

        # domains (try several keys)
        domains = obj.get("domains") or obj.get("x_mitre_domains") or obj.get("x_mitre_domain")
        if isinstance(domains, str):
            norm["domains"] = [d.strip() for d in domains.split(",") if d.strip()]
        elif isinstance(domains, list):
            norm["domains"] = domains
        else:
            norm["domains"] = []

        # tactics: either 'tactics' (list of strings) or 'kill_chain_phases' (list of dicts)
        tactics_val = obj.get("tactics")
        if not tactics_val and obj.get("kill_chain_phases"):
            try:
                tactics_val = [k.get("phase_name") for k in obj.get("kill_chain_phases") if k.get("phase_name")]
            except Exception:
                tactics_val = []
        if isinstance(tactics_val, str):
            norm["tactics"] = [tactics_val]
        elif isinstance(tactics_val, list):
            norm["tactics"] = [t for t in tactics_val if isinstance(t, str)]
        else:
            norm["tactics"] = []

        # platforms: try multiple keys
        platforms = obj.get("platforms") or obj.get("x_mitre_platforms") or obj.get("x_mitre_platform")
        if isinstance(platforms, str):
            norm["platforms"] = [p.strip() for p in platforms.split(",") if p.strip()]
        elif isinstance(platforms, list):
            norm["platforms"] = platforms
        else:
            norm["platforms"] = []

        # data_sources: try multiple keys
        ds = obj.get("data_sources") or obj.get("x_mitre_data_sources") or obj.get("x_mitre_data_source")
        if isinstance(ds, str):
            norm["data_sources"] = [s.strip() for s in ds.split(",") if s.strip()]
        elif isinstance(ds, list):
            norm["data_sources"] = ds
        else:
            norm["data_sources"] = []

        meta.append(norm)

if not meta:
    raise RuntimeError("No meta entries loaded after normalization.")

LOG.info(f"Loaded {len(meta)} meta entries (normalized).")

# -------------------- load embeddings --------------------
if not EMB_IN.exists():
    raise RuntimeError(f"embeddings.npy not found at {EMB_IN}. Run build_embeddings.py first.")

emb = np.load(str(EMB_IN)).astype("float32")

def normalize_matrix(a: np.ndarray) -> np.ndarray:
    norms = np.linalg.norm(a, axis=1, keepdims=True)
    norms[norms == 0] = 1.0
    return a / norms

emb_norm = normalize_matrix(emb)

# -------------------- try faiss --------------------
use_faiss = False
index = None
if HAS_FAISS:
    try:
        if FAISS_IN.exists():
            index = faiss.read_index(str(FAISS_IN))
        else:
            d = emb_norm.shape[1]
            index = faiss.IndexFlatIP(d)
            index.add(emb_norm)
        use_faiss = True
        LOG.info("FAISS index ready and will be used for top-k searches.")
    except Exception as e:
        LOG.warning("FAISS available but failed to load/build index: %s. Falling back to cosine similarity.", e)
        use_faiss = False

# -------------------- load encoder --------------------
model = SentenceTransformer(MODEL_NAME)
LOG.info(f"Loaded SentenceTransformer model: {MODEL_NAME}")

@app.get("/health")
def health():
    return {
        "meta_count": len(meta),
        "emb_shape": list(emb.shape),
        "faiss": use_faiss
    }

def build_result_from_index(idx: int, score: float) -> Dict[str, Any]:
    m = meta[int(idx)]
    return {
        "id": m.get("id"),
        "external_id": m.get("external_id"),
        "name": m.get("name"),
        "description": m.get("description"),
        "domains": m.get("domains"),
        "tactics": m.get("tactics"),
        "platforms": m.get("platforms"),
        "data_sources": m.get("data_sources"),
        "score": float(score)
    }

@app.post("/map")
def map_vulnerability(q: QueryIn):
    text = (q.text or "").strip()
    if not text:
        raise HTTPException(status_code=400, detail="Empty query text.")

    # normalize and cap top_k
    top_k = max(0, int(q.top_k))
    if top_k > TOP_K_MAX:
        top_k = TOP_K_MAX

    min_score = float(q.min_score) if q.min_score is not None else None

    # encode query
    try:
        qvec = model.encode([text], convert_to_numpy=True)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to encode query text: {e}")

    qvec = qvec.astype("float32")
    qvec = qvec / (np.linalg.norm(qvec, axis=1, keepdims=True) + 1e-12)

    results: List[Dict[str, Any]] = []

    # If we have FAISS and request a finite top_k > 0, use FAISS for speed
    if use_faiss and index is not None and top_k > 0:
        D, I = index.search(qvec, top_k)
        for score, idx in zip(D[0], I[0]):
            if idx < 0 or idx >= len(meta):
                continue
            results.append(build_result_from_index(int(idx), float(score)))
        return results

    # Otherwise compute full cosine similarities (safe fallback)
    sims = cosine_similarity(qvec, emb_norm).flatten()
    # If top_k == 0 and min_score is set, filter by score threshold
    if top_k == 0 and min_score is not None:
        filtered = [(i, float(sims[i])) for i in range(len(sims)) if float(sims[i]) >= min_score]
        filtered.sort(key=lambda x: x[1], reverse=True)
    else:
        # rank all and then slice if top_k > 0, otherwise return full ranked list
        ranked = sorted(((i, float(sims[i])) for i in range(len(sims))), key=lambda x: x[1], reverse=True)
        if top_k == 0:
            filtered = ranked
        else:
            filtered = ranked[:top_k]

    for idx, score in filtered:
        results.append(build_result_from_index(int(idx), float(score)))

    return results

@app.get("/tech/{external_id}")
def get_by_external(external_id: str):
    key = (external_id or "").lower()
    for m in meta:
        if (m.get("external_id") or "").lower() == key or (m.get("id") or "").lower() == key:
            m2 = m.copy()
            m2["score"] = 1.0
            return m2
    raise HTTPException(status_code=404, detail="Technique not found")

if __name__ == "__main__":
    uvicorn.run("api_map_mitre_embeddings:app", host="0.0.0.0", port=8001, reload=True)
