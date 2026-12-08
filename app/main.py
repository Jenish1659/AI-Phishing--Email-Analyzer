import uuid
import datetime
from pathlib import Path
from typing import Optional, List, Dict, Any
from contextlib import asynccontextmanager

from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Query
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import httpx

from app.config import settings
from app.db import init_db, save_analysis, get_recent_analyses, get_analysis_by_id, delete_analysis, clear_history
from app.engine.models import AnalysisReport, ParsedEmail, RiskScore, AIAssessment
from app.parser.email_parser import EmailParser
from app.engine.scoring import evaluate_email_security
from app.ai.security_explainer import SecurityExplainer
from app.engine.yara_generator import generate_yara_rule, generate_ioc_bundle

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: initialize database
    await init_db()
    yield

app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    lifespan=lifespan
)

# CORS middleware for development flexibility
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class TextAnalysisRequest(BaseModel):
    text: str
    api_key: Optional[str] = None

class VerifyKeyRequest(BaseModel):
    api_key: str

async def process_analysis(
    raw_content: bytes | str,
    api_key_override: Optional[str] = None
) -> AnalysisReport:
    # 1. Parse email components
    parsed_email = EmailParser.parse_raw_message(raw_content)

    # 2. Run heuristic security rules and compute risk score
    risk_score, findings = evaluate_email_security(parsed_email)

    # 3. Generate AI Assessment (Gemini or Offline Expert Synthesizer)
    ai_assessment = await SecurityExplainer.generate_assessment(
        parsed_email, risk_score, findings, api_key_override
    )

    # 4. Construct complete report
    report = AnalysisReport(
        id=str(uuid.uuid4()),
        created_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        email=parsed_email,
        findings=findings,
        risk=risk_score,
        ai_assessment=ai_assessment
    )
    # Generate associated YARA detection rule
    report.yara_rule = generate_yara_rule(report)

    # 5. Persist in SQLite history
    await save_analysis(report)

    return report

@app.post("/api/analyze/text", response_model=AnalysisReport)
async def analyze_text_endpoint(req: TextAnalysisRequest):
    if not req.text or not req.text.strip():
        raise HTTPException(status_code=400, detail="Email text cannot be empty.")
    return await process_analysis(req.text, req.api_key)

@app.post("/api/analyze/file", response_model=AnalysisReport)
async def analyze_file_endpoint(
    file: UploadFile = File(...),
    api_key: Optional[str] = Form(None)
):
    contents = await file.read()
    if not contents:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    return await process_analysis(contents, api_key)

@app.get("/api/history")
async def get_history_endpoint(limit: int = Query(50, ge=1, le=100)):
    return await get_recent_analyses(limit)

@app.get("/api/history/{report_id}", response_model=AnalysisReport)
async def get_history_item_endpoint(report_id: str):
    report = await get_analysis_by_id(report_id)
    if not report:
        raise HTTPException(status_code=404, detail="Analysis report not found.")
    return report

@app.get("/api/analysis/{report_id}/yara")
async def get_yara_rule_endpoint(report_id: str):
    report = await get_analysis_by_id(report_id)
    if not report:
        raise HTTPException(status_code=404, detail="Analysis report not found.")
    return {"yara_rule": report.yara_rule or generate_yara_rule(report)}

@app.get("/api/analysis/{report_id}/iocs")
async def get_iocs_endpoint(report_id: str):
    report = await get_analysis_by_id(report_id)
    if not report:
        raise HTTPException(status_code=404, detail="Analysis report not found.")
    return generate_ioc_bundle(report)

@app.delete("/api/history/{report_id}")
async def delete_history_item_endpoint(report_id: str):
    success = await delete_analysis(report_id)
    if not success:
        raise HTTPException(status_code=404, detail="Report not found.")
    return {"status": "success", "message": "Report deleted."}

@app.delete("/api/history")
async def clear_all_history_endpoint():
    count = await clear_history()
    return {"status": "success", "deleted_count": count}

@app.post("/api/settings/verify-key")
async def verify_key_endpoint(req: VerifyKeyRequest):
    key = req.api_key.strip()
    if not key:
        return {"valid": False, "message": "API key cannot be empty."}
    
    endpoint = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key={key}"
    payload = {"contents": [{"parts": [{"text": "ping"}]}]}
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.post(endpoint, json=payload)
            if resp.status_code == 200:
                return {"valid": True, "message": "Google Gemini API key verified successfully!"}
            else:
                return {"valid": False, "message": f"API key validation failed (HTTP {resp.status_code})."}
    except Exception as e:
        return {"valid": False, "message": f"Connection error: {str(e)}"}

@app.get("/api/samples")
async def get_samples_endpoint():
    samples_dir = settings.BASE_DIR / "samples"
    samples: List[Dict[str, str]] = []
    if samples_dir.exists():
        for p in sorted(samples_dir.glob("*.eml")):
            try:
                content = p.read_text(encoding="utf-8", errors="replace")
                title = p.stem.replace("_", " ").title()
                samples.append({
                    "filename": p.name,
                    "title": title,
                    "content": content
                })
            except Exception:
                pass
    return samples

# Mount static files
static_dir = Path(__file__).resolve().parent / "static"
static_dir.mkdir(parents=True, exist_ok=True)
app.mount("/", StaticFiles(directory=static_dir, html=True), name="static")
