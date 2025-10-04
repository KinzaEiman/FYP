from fastapi import FastAPI
from pydantic import BaseModel
from typing import List
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import A4
from io import BytesIO
from fastapi.responses import StreamingResponse
import csv

app = FastAPI(title="API Compliance Demo")

# --- MITRE Mapping (simple dictionary for demo) ---
MITRE_MAPPING = {
    "SQL Injection": {"technique": "T1190", "tactic": "Initial Access"},
    "Broken Authentication": {"technique": "T1078", "tactic": "Credential Access"},
    "Cross-Site Scripting": {"technique": "T1059.007", "tactic": "Execution"},
    "Sensitive Data Exposure": {"technique": "T1537", "tactic": "Exfiltration"}
}

# --- Request Models ---
class VulnInput(BaseModel):
    vulnerability: str

class VulnBatchInput(BaseModel):
    vulnerabilities: List[str]

# --- Endpoints for Module 2 ---
@app.post("/mitre/map")
def map_vulnerability(input: VulnInput):
    return MITRE_MAPPING.get(input.vulnerability, {"technique": "Unknown", "tactic": "Unmapped"})

@app.post("/mitre/map-batch")
def map_batch(input: VulnBatchInput):
    results = []
    for v in input.vulnerabilities:
        mapping = MITRE_MAPPING.get(v, {"technique": "Unknown", "tactic": "Unmapped"})
        results.append({"vulnerability": v, **mapping})
    return {"results": results}

# --- PDF Report (Module 3) ---
@app.post("/report/pdf")
def generate_pdf(input: VulnBatchInput):
    buffer = BytesIO()
    c = canvas.Canvas(buffer, pagesize=A4)
    c.setFont("Helvetica-Bold", 14)
    c.drawString(50, 800, "API Compliance Report (MITRE Mapping)")
    y = 760
    for v in input.vulnerabilities:
        mapping = MITRE_MAPPING.get(v, {"technique": "Unknown", "tactic": "Unmapped"})
        c.setFont("Helvetica", 12)
        c.drawString(50, y, f"{v} -> {mapping['technique']} ({mapping['tactic']})")
        y -= 20
    c.save()
    buffer.seek(0)
    return StreamingResponse(buffer, media_type="application/pdf", headers={"Content-Disposition": "attachment; filename=report.pdf"})

# --- CSV Report (Module 3) ---
@app.post("/report/csv")
def generate_csv(input: VulnBatchInput):
    buffer = BytesIO()
    writer = csv.writer(buffer)
    writer.writerow(["Vulnerability", "Technique", "Tactic"])
    for v in input.vulnerabilities:
        mapping = MITRE_MAPPING.get(v, {"technique": "Unknown", "tactic": "Unmapped"})
        writer.writerow([v, mapping["technique"], mapping["tactic"]])
    buffer.seek(0)
    return StreamingResponse(buffer, media_type="text/csv", headers={"Content-Disposition": "attachment; filename=report.csv"})
