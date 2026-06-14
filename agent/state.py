"""
Estado del Agente de Ciberseguridad.
Define la estructura de datos que fluye a través del grafo LangGraph.
"""
from typing import Annotated, List, Optional
from typing_extensions import TypedDict
from langgraph.graph.message import add_messages


class ThreatLevel(str):
    """Niveles de amenaza para clasificación."""
    UNKNOWN = "DESCONOCIDO"
    LOW = "BAJO"
    MEDIUM = "MEDIO"
    HIGH = "ALTO"
    CRITICAL = "CRÍTICO"


class AgentState(TypedDict):
    """
    Estado principal del agente de ciberseguridad.
    
    Attributes:
        messages: Historial de mensajes (con reducción automática via add_messages)
        user_query: Consulta original del usuario
        intent: Intención detectada (analyze_ip, search_cve, osint, general)
        entities: Entidades extraídas (IPs, CVEs, dominios, etc.)
        ip_analysis: Resultado del análisis de IP
        cve_info: Información de vulnerabilidades CVE
        osint_data: Datos de inteligencia de fuentes abiertas
        threat_level: Nivel de amenaza evaluado
        threat_score: Puntuación numérica de amenaza (0-100)
        report: Reporte final generado
        error: Mensaje de error si ocurre alguno
        analysis_steps: Lista de pasos realizados para el reporte
    """
    messages: Annotated[list, add_messages]
    user_query: str
    intent: Optional[str]
    entities: Optional[dict]
    ip_analysis: Optional[dict]
    cve_info: Optional[dict]
    osint_data: Optional[dict]
    threat_level: Optional[str]
    threat_score: Optional[int]
    report: Optional[str]
    error: Optional[str]
    analysis_steps: List[str]
