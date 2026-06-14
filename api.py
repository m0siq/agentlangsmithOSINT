#!/usr/bin/env python3
"""
🛡️ CyberSec Intelligence Agent - API REST con FastAPI
Expone el agente como un servicio HTTP con documentación automática.
"""
import os
import uuid
from typing import Optional
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from dotenv import load_dotenv

load_dotenv()

# ── Modelos Pydantic ─────────────────────────────────────────────────────────

class QueryRequest(BaseModel):
    """Request para analizar una consulta de seguridad."""
    query: str
    session_id: Optional[str] = None
    
    class Config:
        json_schema_extra = {
            "example": {
                "query": "Analiza la IP 45.33.32.156",
                "session_id": "user-123"
            }
        }


class QueryResponse(BaseModel):
    """Response del agente con el reporte y metadatos."""
    session_id: str
    query: str
    intent: Optional[str]
    threat_level: Optional[str]
    threat_score: Optional[int]
    report: str
    analysis_steps: list
    status: str = "success"


# ── Aplicación FastAPI ────────────────────────────────────────────────────────

app = FastAPI(
    title="🛡️ CyberSec Intelligence Agent API",
    description="""
## Agente de Inteligencia de Ciberseguridad

Powered by **LangGraph** con trazas automáticas en **LangSmith**.

### Capacidades:
- 🔍 **Análisis de IPs**: Geolocalización, reputación y nivel de abuso
- 🐛 **Búsqueda de CVEs**: Información de vulnerabilidades desde NIST NVD  
- 🌐 **Inteligencia OSINT**: Investigación de dominios y actores de amenaza
- 📊 **Evaluación de amenazas**: Puntuación de riesgo 0-100
- 📝 **Reportes detallados**: Análisis con recomendaciones de seguridad

### Configuración requerida:
- `OPENAI_API_KEY`: API key de OpenAI
- `LANGSMITH_API_KEY`: Para visualizar trazas en LangSmith (opcional)
    """,
    version="1.0.0",
    contact={
        "name": "CyberSec Agent",
        "url": "https://github.com/your-repo"
    }
)

# Habilitar CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Endpoints ─────────────────────────────────────────────────────────────────

@app.get("/", tags=["Health"])
async def root():
    """Endpoint de bienvenida."""
    return {
        "message": "🛡️ CyberSec Intelligence Agent API",
        "version": "1.0.0",
        "status": "running",
        "langsmith_enabled": bool(os.getenv("LANGSMITH_API_KEY")),
        "docs": "/docs",
        "redoc": "/redoc"
    }


@app.get("/health", tags=["Health"])
async def health_check():
    """Verificación del estado del servicio."""
    return {
        "status": "healthy",
        "openai_configured": bool(os.getenv("OPENAI_API_KEY")),
        "langsmith_configured": bool(os.getenv("LANGSMITH_API_KEY")),
        "virustotal_configured": bool(os.getenv("VIRUSTOTAL_API_KEY")),
        "abuseipdb_configured": bool(os.getenv("ABUSEIPDB_API_KEY"))
    }


@app.post("/analyze", response_model=QueryResponse, tags=["Agent"])
async def analyze(request: QueryRequest):
    """
    Analiza una consulta de ciberseguridad.
    
    El agente detecta automáticamente la intención y ejecuta el análisis apropiado:
    - IPs → Análisis de geolocalización y reputación
    - CVEs → Búsqueda en NIST NVD
    - Dominios → Inteligencia OSINT
    - General → Respuesta con conocimiento de seguridad
    """
    if not request.query.strip():
        raise HTTPException(status_code=400, detail="La consulta no puede estar vacía")
    
    try:
        from agent import run_agent
        
        session_id = request.session_id or str(uuid.uuid4())[:8]
        state = run_agent(request.query, session_id=session_id)
        
        return QueryResponse(
            session_id=session_id,
            query=request.query,
            intent=state.get("intent"),
            threat_level=state.get("threat_level"),
            threat_score=state.get("threat_score"),
            report=state.get("report", "No se pudo generar el reporte"),
            analysis_steps=state.get("analysis_steps", []),
            status="success"
        )
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error al procesar la consulta: {str(e)}")


@app.post("/analyze/ip", tags=["Agent"])
async def analyze_ip_endpoint(ip_address: str):
    """Analiza una IP específica directamente."""
    query = f"Analiza en detalle la IP {ip_address} y determina si es peligrosa"
    request = QueryRequest(query=query, session_id=f"ip-{ip_address[:10]}")
    return await analyze(request)


@app.post("/analyze/cve", tags=["Agent"])
async def analyze_cve_endpoint(cve_id: str):
    """Busca información de un CVE específico."""
    query = f"Dame información completa sobre la vulnerabilidad {cve_id}"
    request = QueryRequest(query=query, session_id=f"cve-{cve_id[:10]}")
    return await analyze(request)


@app.get("/examples", tags=["Agent"])
async def get_examples():
    """Retorna ejemplos de consultas para probar el agente."""
    return {
        "examples": [
            {
                "category": "Análisis de IP",
                "queries": [
                    "Analiza la IP 45.33.32.156",
                    "¿Es peligrosa la IP 194.165.16.11?",
                    "Verifica la IP 8.8.8.8"
                ]
            },
            {
                "category": "Vulnerabilidades CVE",
                "queries": [
                    "¿Qué es CVE-2021-44228?",
                    "Información sobre CVE-2017-0144",
                    "¿Qué es Log4Shell?"
                ]
            },
            {
                "category": "OSINT",
                "queries": [
                    "Investiga malware-c2.example.com",
                    "Analiza el dominio suspicious-site.ru"
                ]
            },
            {
                "category": "General",
                "queries": [
                    "¿Qué es un ataque de phishing?",
                    "Explica el framework MITRE ATT&CK",
                    "¿Cómo prevenir ataques de ransomware?"
                ]
            }
        ]
    }


# ── Punto de entrada ──────────────────────────────────────────────────────────

if __name__ == "__main__":
    import uvicorn
    
    port = int(os.getenv("PORT", 8000))
    host = os.getenv("HOST", "0.0.0.0")
    
    print(f"\n🛡️  CyberSec Intelligence Agent API")
    print(f"📍 Servidor: http://{host}:{port}")
    print(f"📚 Documentación: http://localhost:{port}/docs")
    print(f"📊 LangSmith: {'Habilitado' if os.getenv('LANGSMITH_API_KEY') else 'No configurado'}\n")
    
    uvicorn.run(app, host=host, port=port, reload=True)
