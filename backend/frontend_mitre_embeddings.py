# frontend_mitre_embeddings.py
import streamlit as st
import requests
import pandas as pd

API = "http://127.0.0.1:8001"

st.set_page_config(page_title="API → MITRE Mapper", layout="wide")
st.title("🔍 API Vulnerability → MITRE Technique Mapper")

st.write("Paste a vulnerability description below, and the system will find the closest MITRE ATT&CK techniques.")

vuln_text = st.text_area("Enter Vulnerability Description", height=200)
top_k = st.slider("Number of results", 1, 10, 3)

if st.button("Map vulnerability"):
    if not vuln_text.strip():
        st.warning("Please enter a vulnerability description.")
    else:
        try:
            resp = requests.post(f"{API}/map", json={"text": vuln_text, "top_k": top_k}, timeout=60)
            resp.raise_for_status()
            results = resp.json()

            for r in results:
                st.markdown(f"### {r.get('external_id') or r.get('id')} — {r.get('name')}")
                st.write(f"**Similarity Score:** {r.get('score'):.3f}")

                # Defensive extraction / normalization
                # tactics may be list of strings or not present
                tactics = r.get("tactics") or []
                # some records might have kill_chain_phases form
                if not tactics and r.get("kill_chain_phases"):
                    try:
                        tactics = [k.get("phase_name") for k in r.get("kill_chain_phases") if k.get("phase_name")]
                    except Exception:
                        tactics = []

                platforms = r.get("platforms") or r.get("x_mitre_platforms") or []
                data_sources = r.get("data_sources") or r.get("x_mitre_data_sources") or []
                domains = r.get("domains") or r.get("x_mitre_domains") or []

                col1, col2 = st.columns(2)

                with col1:
                    st.write("**Tactics:**")
                    if tactics:
                        st.table(pd.DataFrame({"Tactic": tactics}))
                    else:
                        st.write("—")

                    st.write("**Platforms:**")
                    if platforms:
                        st.table(pd.DataFrame({"Platform": platforms}))
                    else:
                        st.write("—")

                with col2:
                    st.write("**Data Sources:**")
                    if data_sources:
                        st.table(pd.DataFrame({"Data Source": data_sources}))
                    else:
                        st.write("—")

                    st.write("**Domains:**")
                    if domains:
                        st.table(pd.DataFrame({"Domain": domains}))
                    else:
                        st.write("—")

                st.write("**Description:**")
                st.info(r.get("description") or "No description available.")
                st.markdown("---")

        except Exception as e:
            st.error(f"Error: {e}")
