# frontend_mitre_embeddings.py
import streamlit as st
import requests
import pandas as pd
from typing import List, Dict

API = "http://127.0.0.1:8001"

# Configuration (defaults; UI allows adjusting threshold)
DEFAULT_SCORE_THRESHOLD = 0.40   # default starting threshold
DISPLAY_CAP = 20                 # show at most this many by default
REQUEST_K = 200                  # ask backend for up to this many candidates
MAX_CAP = 1000                    # hard safety cap

st.set_page_config(page_title="API → MITRE Mapper (Filtered)", layout="wide")
st.title("🔍 API Vulnerability → MITRE Technique Mapper")

st.markdown("""
Paste a vulnerability description below. The app will:
- request candidate matches from the backend (up to a safe limit),
- filter matches by a confidence **score** (adjustable),
- display the top matches (default: 20) with a Load more button.
""")

# score legend and slider
st.markdown("**Score legend:** 🔴 < 0.40 (low) — 🟡 0.40–0.72 (plausible) — 🟢 ≥ 0.72 (strong)")
score_threshold = st.slider("Score threshold (hide results below):", min_value=0.0, max_value=1.0, value=DEFAULT_SCORE_THRESHOLD, step=0.01)

vuln_text = st.text_area("Enter Vulnerability Description", height=200)

# session state for pagination
if "display_limit" not in st.session_state:
    st.session_state.display_limit = DISPLAY_CAP

if st.button("Map vulnerability"):
    # reset pagination on new query
    st.session_state.display_limit = DISPLAY_CAP

    if not vuln_text.strip():
        st.warning("Please enter a vulnerability description.")
    else:
        try:
            with st.spinner("Querying backend health to determine result size..."):
                try:
                    health = requests.get(f"{API}/health", timeout=10).json()
                    meta_count = int(health.get("meta_count", 0))
                except Exception:
                    meta_count = 0
                top_k = min((meta_count if meta_count > 0 else REQUEST_K), MAX_CAP, REQUEST_K)

            st.info(f"Requesting up to {top_k} candidate matches from backend (then filtering by score >= {score_threshold})")

            with st.spinner(f"Requesting {top_k} matches from /map..."):
                resp = requests.post(f"{API}/map", json={"text": vuln_text, "top_k": top_k}, timeout=120)
                resp.raise_for_status()
                raw_results = resp.json()

            if not raw_results:
                st.warning("No matches returned by the backend.")
            else:
                # Defensive normalization + filtering
                candidates = []
                for r in raw_results:
                    external_id = r.get("external_id") or r.get("id") or "N/A"
                    name = r.get("name") or ""
                    score = float(r.get("score") or 0.0)
                    desc = r.get("description") or ""

                    # tactics normalization
                    tactics = r.get("tactics") or []
                    if not tactics and r.get("kill_chain_phases"):
                        try:
                            tactics = [k.get("phase_name") for k in r.get("kill_chain_phases") if k.get("phase_name")]
                        except Exception:
                            tactics = []

                    platforms = r.get("platforms") or r.get("x_mitre_platforms") or []
                    data_sources = r.get("data_sources") or r.get("x_mitre_data_sources") or []
                    domains = r.get("domains") or r.get("x_mitre_domains") or []

                    candidates.append({
                        "external_id": external_id,
                        "name": name,
                        "score": score,
                        "tactics": tactics,
                        "platforms": platforms,
                        "data_sources": data_sources,
                        "domains": domains,
                        "description": desc
                    })

                # Apply score threshold and sort by score desc
                filtered = [c for c in candidates if c["score"] >= score_threshold]
                filtered.sort(key=lambda x: x["score"], reverse=True)

                total_filtered = len(filtered)
                if total_filtered == 0:
                    st.warning(f"No matches with score ≥ {score_threshold:.2f}. Try lowering the threshold or adjust the input text.")
                else:
                    # Determine how many to show (pagination)
                    display_limit = st.session_state.display_limit
                    to_display = filtered[:display_limit]
                    st.info(f"Showing top {len(to_display)} of {total_filtered} matches (score ≥ {score_threshold:.2f}).")

                    # Build dataframe for summary table
                    rows = []
                    for c in to_display:
                        rows.append({
                            "external_id": c["external_id"],
                            "name": c["name"],
                            "score": round(c["score"], 3),
                            "tactics": ", ".join(c["tactics"]) if c["tactics"] else "",
                            "platforms": ", ".join(c["platforms"]) if c["platforms"] else "",
                            "data_sources": ", ".join(c["data_sources"]) if c["data_sources"] else ""
                        })

                    df = pd.DataFrame(rows)
                    if not df.empty:
                        df_display = df.sort_values("score", ascending=False).reset_index(drop=True)
                        st.subheader("Matched techniques (filtered & sorted)")
                        st.dataframe(df_display)
                    else:
                        st.write("No techniques to display after filtering.")

                    # Expandable detailed descriptions
                    st.subheader("Detailed technique descriptions")
                    for c in to_display:
                        score = c["score"]
                        if score >= 0.72:
                            score_tag = "🟢"
                        elif score >= 0.40:
                            score_tag = "🟡"
                        else:
                            score_tag = "🔴"
                        st.markdown(f"**{c['external_id']} — {c['name']}**  \nScore: {score:.3f} {score_tag}")
                        if c["tactics"]:
                            st.write(f"**Tactics:** {', '.join(c['tactics'])}")
                        if c["platforms"]:
                            st.write(f"**Platforms:** {', '.join(c['platforms'])}")
                        if c["data_sources"]:
                            st.write(f"**Data sources:** {', '.join(c['data_sources'])}")
                        if c["domains"]:
                            st.write(f"**Domains:** {', '.join(c['domains'])}")
                        st.info(c["description"] or "No description available.")
                        st.markdown("---")

                    # Load more button
                    if display_limit < total_filtered:
                        if st.button("Load more"):
                            st.session_state.display_limit = min(display_limit + DISPLAY_CAP, total_filtered)
                            st.experimental_rerun()

                    # Aggregated tactics across the filtered set
                    st.subheader("Aggregated tactics (from filtered matches)")
                    tactic_counts = {}
                    for c in filtered:
                        for t in c["tactics"]:
                            if not t:
                                continue
                            tactic_counts[t] = tactic_counts.get(t, 0) + 1
                    if tactic_counts:
                        tactic_df = pd.DataFrame([{"tactic": k, "count": v} for k, v in sorted(tactic_counts.items(), key=lambda x: -x[1])])
                        st.table(tactic_df)
                    else:
                        st.write("No tactics found among the filtered matches.")

        except requests.exceptions.RequestException as re:
            st.error(f"Network or backend error: {re}")
        except Exception as e:
            st.error(f"Unexpected error: {e}")
