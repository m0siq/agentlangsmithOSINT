"""
Nodos del grafo LangGraph para el Agente de Ciberseguridad.
Cada función representa un nodo del grafo de estado.
"""
import json
import re
import os
from typing import Literal
from langchain_openai import AzureChatOpenAI
from langchain_core.messages import HumanMessage, AIMessage, SystemMessage

from agent.state import AgentState
from agent.tools import analyze_ip_geolocation, get_cve_info, search_osint, check_virustotal


# Inicializar el LLM
def get_llm(temperature: float = 0.1) -> AzureChatOpenAI:
    """Obtiene el modelo LLM de Azure OpenAI configurado."""
    return AzureChatOpenAI(
        azure_deployment=os.getenv("AZURE_OPENAI_DEPLOYMENT_NAME", "gpt-4o-mini"),
        azure_endpoint=os.getenv("AZURE_OPENAI_ENDPOINT"),
        api_key=os.getenv("AZURE_OPENAI_API_KEY"),
        api_version=os.getenv("AZURE_OPENAI_API_VERSION", "2024-08-01-preview"),
        temperature=temperature
    )


# ─────────────────────────────────────────────────────────────────────────────
# NODO 1: Clasificador de Intención
# ─────────────────────────────────────────────────────────────────────────────

def classify_intent(state: AgentState) -> AgentState:
    """
    Analiza la consulta del usuario e identifica:
    1. La intención (analyze_ip, search_cve, osint, general)
    2. Las entidades relevantes (IPs, CVEs, dominios, etc.)
    """
    llm = get_llm(temperature=0)
    user_query = state["user_query"]

    system_prompt = """Eres un clasificador de intenciones para un agente de ciberseguridad.
    
Analiza la consulta del usuario y responde ÚNICAMENTE con un JSON válido con este formato:
{
  "intent": "analyze_ip" | "search_cve" | "osint" | "general",
  "entities": {
    "ips": ["lista de IPs encontradas"],
    "cves": ["lista de CVE IDs encontrados"],
    "domains": ["lista de dominios encontrados"],
    "hashes": ["lista de hashes encontrados"],
    "keywords": ["otras palabras clave de seguridad"]
  },
  "primary_target": "el objetivo principal del análisis"
}

Reglas:
- "analyze_ip": si el usuario quiere analizar/verificar una IP específica
- "search_cve": si menciona CVE, vulnerabilidad, exploit, o número de CVE
- "osint": si pregunta sobre dominios, actores de amenaza, o investigación general
- "general": preguntas generales de seguridad sin objetivo específico"""

    messages = [
        SystemMessage(content=system_prompt),
        HumanMessage(content=user_query)
    ]

    response = llm.invoke(messages)
    
    try:
        # Extraer JSON de la respuesta
        content = response.content.strip()
        # Limpiar posibles marcadores de código markdown
        content = re.sub(r'```json\n?', '', content)
        content = re.sub(r'```\n?', '', content)
        parsed = json.loads(content)
        
        return {
            **state,
            "intent": parsed.get("intent", "general"),
            "entities": parsed.get("entities", {}),
            "analysis_steps": state.get("analysis_steps", []) + 
                            [f"✅ Intención detectada: {parsed.get('intent', 'general')}"]
        }
    except (json.JSONDecodeError, Exception) as e:
        return {
            **state,
            "intent": "general",
            "entities": {},
            "analysis_steps": state.get("analysis_steps", []) + 
                            ["⚠️ No se pudo clasificar la intención, usando modo general"]
        }


# ─────────────────────────────────────────────────────────────────────────────
# NODO 2: Analizador de IP
# ─────────────────────────────────────────────────────────────────────────────

def analyze_ip_node(state: AgentState) -> AgentState:
    """
    Nodo que analiza IPs sospechosas:
    - Geolocalización
    - Reputación y nivel de abuso
    - Verificación en VirusTotal (si está configurado)
    """
    entities = state.get("entities", {})
    ips = entities.get("ips", [])

    if not ips:
        # Intentar extraer IP de la consulta directamente
        ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        ips = re.findall(ip_pattern, state["user_query"])

    if not ips:
        return {
            **state,
            "ip_analysis": {"error": "No se encontraron IPs para analizar"},
            "analysis_steps": state.get("analysis_steps", []) + 
                            ["❌ No se encontraron IPs en la consulta"]
        }

    ip_results = {}
    steps = []

    for ip in ips[:3]:  # Máximo 3 IPs por consulta
        steps.append(f"🔍 Analizando IP: {ip}")
        geo_data = analyze_ip_geolocation(ip)
        vt_data = check_virustotal(ip)
        
        ip_results[ip] = {
            "geolocation": geo_data,
            "virustotal": vt_data
        }

        if geo_data.get("is_private"):
            steps.append(f"  📍 {ip} es una IP privada/local")
        elif geo_data.get("valid"):
            geo = geo_data.get("geolocation", {})
            steps.append(f"  📍 Ubicación: {geo.get('city', 'N/A')}, {geo.get('country', 'N/A')}")
            steps.append(f"  🏢 ISP: {geo.get('isp', 'N/A')}")
            abuse = geo_data.get("abuse_confidence", 0)
            if abuse > 0:
                steps.append(f"  ⚠️ Confianza de abuso: {abuse}%")

    return {
        **state,
        "ip_analysis": ip_results,
        "analysis_steps": state.get("analysis_steps", []) + steps
    }


# ─────────────────────────────────────────────────────────────────────────────
# NODO 3: Buscador de CVEs
# ─────────────────────────────────────────────────────────────────────────────

def search_cve_node(state: AgentState) -> AgentState:
    """
    Nodo que busca información de vulnerabilidades CVE en la base de datos NIST NVD.
    """
    entities = state.get("entities", {})
    cves = entities.get("cves", [])

    if not cves:
        # Intentar extraer CVE de la consulta
        cve_pattern = r'CVE-\d{4}-\d{4,7}'
        cves = re.findall(cve_pattern, state["user_query"].upper())

    if not cves:
        return {
            **state,
            "cve_info": {"error": "No se encontraron IDs de CVE para buscar"},
            "analysis_steps": state.get("analysis_steps", []) + 
                            ["❌ No se encontraron CVEs en la consulta"]
        }

    cve_results = {}
    steps = []

    for cve_id in cves[:3]:  # Máximo 3 CVEs
        steps.append(f"🔍 Buscando información de: {cve_id}")
        cve_data = get_cve_info(cve_id)
        cve_results[cve_id] = cve_data

        if cve_data.get("found"):
            steps.append(f"  📋 CVE encontrado: {cve_id}")
            if cve_data.get("cvss_score"):
                steps.append(f"  🎯 CVSS Score: {cve_data['cvss_score']} ({cve_data.get('severity', 'N/A')})")
            if cve_data.get("published_date"):
                steps.append(f"  📅 Publicado: {cve_data['published_date']}")
        else:
            steps.append(f"  ❓ CVE {cve_id} no encontrado en NIST NVD")

    return {
        **state,
        "cve_info": cve_results,
        "analysis_steps": state.get("analysis_steps", []) + steps
    }


# ─────────────────────────────────────────────────────────────────────────────
# NODO 4: Buscador OSINT
# ─────────────────────────────────────────────────────────────────────────────

def search_osint_node(state: AgentState) -> AgentState:
    """
    Nodo de inteligencia de fuentes abiertas (OSINT).
    Investiga dominios, actores de amenaza, y otros indicadores.
    """
    entities = state.get("entities", {})
    domains = entities.get("domains", [])
    keywords = entities.get("keywords", [])
    
    query = state["user_query"]
    
    # Determinar qué buscar
    targets = domains if domains else keywords[:2] if keywords else [query[:50]]
    
    osint_results = {}
    steps = []

    for target in targets[:2]:
        steps.append(f"🌐 Buscando inteligencia OSINT para: {target}")
        osint_data = search_osint(target)
        osint_results[target] = osint_data

        risk = osint_data.get("risk_score", 0)
        if risk >= 75:
            steps.append(f"  🚨 ALERTA: Riesgo muy alto ({risk}/100)")
        elif risk >= 50:
            steps.append(f"  ⚠️ Riesgo moderado-alto ({risk}/100)")
        elif risk > 0:
            steps.append(f"  ℹ️ Riesgo bajo ({risk}/100)")
        
        intel = osint_data.get("threat_intel", [])
        for info in intel[:2]:
            steps.append(f"  📌 {info}")

    return {
        **state,
        "osint_data": osint_results,
        "analysis_steps": state.get("analysis_steps", []) + steps
    }


# ─────────────────────────────────────────────────────────────────────────────
# NODO 5: Evaluador de Amenaza
# ─────────────────────────────────────────────────────────────────────────────

def evaluate_threat(state: AgentState) -> AgentState:
    """
    Evalúa el nivel de amenaza consolidando todos los datos recopilados.
    Genera una puntuación de riesgo (0-100) y nivel de amenaza.
    """
    threat_score = 0
    threat_factors = []

    # Evaluar análisis de IP
    ip_analysis = state.get("ip_analysis", {})
    if ip_analysis and "error" not in ip_analysis:
        for ip, data in ip_analysis.items():
            geo = data.get("geolocation", {})
            abuse = geo.get("abuse_confidence", 0)
            reputation = geo.get("reputation", {})
            
            if abuse >= 80:
                threat_score += 40
                threat_factors.append(f"IP {ip} con confianza de abuso muy alta ({abuse}%)")
            elif abuse >= 50:
                threat_score += 25
                threat_factors.append(f"IP {ip} con historial de abuso moderado ({abuse}%)")
            elif abuse >= 20:
                threat_score += 10
                threat_factors.append(f"IP {ip} con algunos reportes de abuso ({abuse}%)")

            if reputation.get("is_tor"):
                threat_score += 20
                threat_factors.append(f"IP {ip} es un nodo Tor")
            if reputation.get("is_proxy") or reputation.get("is_vpn"):
                threat_score += 10
                threat_factors.append(f"IP {ip} usa VPN/Proxy")

            vt = data.get("virustotal", {})
            if vt.get("available") and vt.get("malicious", 0) > 5:
                threat_score += 30
                threat_factors.append(f"IP {ip} detectada como maliciosa en VirusTotal")

    # Evaluar CVEs
    cve_info = state.get("cve_info", {})
    if cve_info and "error" not in cve_info:
        for cve_id, cve_data in cve_info.items():
            cvss = cve_data.get("cvss_score", 0) or 0
            if cvss >= 9.0:
                threat_score += 35
                threat_factors.append(f"{cve_id} es CRÍTICA (CVSS: {cvss})")
            elif cvss >= 7.0:
                threat_score += 25
                threat_factors.append(f"{cve_id} es de alta severidad (CVSS: {cvss})")
            elif cvss >= 4.0:
                threat_score += 15
                threat_factors.append(f"{cve_id} es de severidad media (CVSS: {cvss})")
            elif cvss > 0:
                threat_score += 5
                threat_factors.append(f"{cve_id} es de baja severidad (CVSS: {cvss})")

    # Evaluar OSINT
    osint_data = state.get("osint_data", {})
    if osint_data:
        for target, data in osint_data.items():
            risk = data.get("risk_score", 0)
            threat_score += risk // 3  # 1/3 del risk score de OSINT

            if data.get("threat_intel"):
                threat_factors.append(f"Inteligencia de amenaza encontrada para {target}")

    # Limitar a 100
    threat_score = min(100, max(0, threat_score))

    # Determinar nivel de amenaza
    if threat_score >= 75:
        threat_level = "CRÍTICO"
    elif threat_score >= 50:
        threat_level = "ALTO"
    elif threat_score >= 25:
        threat_level = "MEDIO"
    elif threat_score > 0:
        threat_level = "BAJO"
    else:
        threat_level = "DESCONOCIDO"

    # Si no hay datos concretos, evaluar con LLM
    if not threat_factors and state.get("intent") == "general":
        threat_level = "DESCONOCIDO"
        threat_score = 0

    steps = state.get("analysis_steps", [])
    steps.append(f"📊 Evaluación completada: {threat_level} (Score: {threat_score}/100)")
    if threat_factors:
        steps.append(f"🔑 Factores principales: {', '.join(threat_factors[:2])}")

    return {
        **state,
        "threat_level": threat_level,
        "threat_score": threat_score,
        "analysis_steps": steps
    }


# ─────────────────────────────────────────────────────────────────────────────
# NODO 6: Generador de Reporte
# ─────────────────────────────────────────────────────────────────────────────

def generate_report(state: AgentState) -> AgentState:
    """
    Genera un reporte de seguridad detallado usando el LLM,
    consolidando toda la información recopilada.
    """
    llm = get_llm(temperature=0.3)

    # Preparar contexto con todos los datos
    context_parts = [f"Consulta del usuario: {state['user_query']}\n"]

    threat_level = state.get("threat_level", "DESCONOCIDO")
    threat_score = state.get("threat_score", 0)
    context_parts.append(f"Nivel de amenaza evaluado: {threat_level} ({threat_score}/100)\n")

    if state.get("ip_analysis") and "error" not in state.get("ip_analysis", {}):
        context_parts.append("\n=== ANÁLISIS DE IPs ===")
        for ip, data in state["ip_analysis"].items():
            geo = data.get("geolocation", {})
            geo_info = geo.get("geolocation", {})
            context_parts.append(f"\nIP: {ip}")
            if geo_info:
                context_parts.append(f"  País: {geo_info.get('country', 'N/A')}")
                context_parts.append(f"  ISP: {geo_info.get('isp', 'N/A')}")
                context_parts.append(f"  Abuso: {geo.get('abuse_confidence', 0)}%")
            context_parts.append(f"  IP Privada: {geo.get('is_private', False)}")

    if state.get("cve_info") and "error" not in state.get("cve_info", {}):
        context_parts.append("\n=== VULNERABILIDADES CVE ===")
        for cve_id, cve_data in state["cve_info"].items():
            context_parts.append(f"\n{cve_id}:")
            context_parts.append(f"  Descripción: {cve_data.get('description', 'N/A')[:300]}...")
            context_parts.append(f"  CVSS Score: {cve_data.get('cvss_score', 'N/A')}")
            context_parts.append(f"  Severidad: {cve_data.get('severity', 'N/A')}")
            context_parts.append(f"  Publicado: {cve_data.get('published_date', 'N/A')}")

    if state.get("osint_data"):
        context_parts.append("\n=== INTELIGENCIA OSINT ===")
        for target, data in state["osint_data"].items():
            context_parts.append(f"\nObjetivo: {target}")
            context_parts.append(f"  Riesgo: {data.get('risk_score', 0)}/100")
            for intel in data.get("threat_intel", []):
                context_parts.append(f"  • {intel}")

    context = "\n".join(context_parts)

    system_prompt = """Eres un analista experto en ciberseguridad. 
    Genera un reporte de seguridad claro, detallado y accionable en español.
    
    El reporte debe incluir:
    1. 🎯 RESUMEN EJECUTIVO (2-3 líneas)
    2. 🔍 HALLAZGOS DETALLADOS (con los datos proporcionados)
    3. ⚠️ INDICADORES DE COMPROMISO (si los hay)
    4. 🛡️ RECOMENDACIONES (acciones concretas)
    5. 📊 CONCLUSIÓN
    
    Usa emojis para mejor legibilidad. Sé específico y técnico pero también claro."""

    messages = [
        SystemMessage(content=system_prompt),
        HumanMessage(content=f"Genera un reporte basado en los siguientes datos:\n\n{context}")
    ]

    response = llm.invoke(messages)
    report = response.content

    return {
        **state,
        "report": report,
        "messages": state.get("messages", []) + [AIMessage(content=report)],
        "analysis_steps": state.get("analysis_steps", []) + 
                        ["✅ Reporte de seguridad generado exitosamente"]
    }


# ─────────────────────────────────────────────────────────────────────────────
# NODO 7: Respuesta General (para preguntas sin objetivo específico)
# ─────────────────────────────────────────────────────────────────────────────

def general_response(state: AgentState) -> AgentState:
    """
    Responde a preguntas generales de ciberseguridad usando el LLM.
    """
    llm = get_llm(temperature=0.5)

    system_prompt = """Eres un experto en ciberseguridad con amplio conocimiento en:
    - Análisis de amenazas y vulnerabilidades
    - Frameworks de seguridad (MITRE ATT&CK, NIST, ISO 27001)
    - Respuesta a incidentes
    - Hacking ético y pentesting
    - Malware y ransomware
    - OSINT y threat intelligence
    
    Responde en español de forma clara, precisa y útil.
    Usa emojis para mejor legibilidad cuando sea apropiado."""

    messages = [
        SystemMessage(content=system_prompt),
        HumanMessage(content=state["user_query"])
    ]

    response = llm.invoke(messages)
    report = response.content

    return {
        **state,
        "report": report,
        "threat_level": "DESCONOCIDO",
        "threat_score": 0,
        "messages": state.get("messages", []) + [AIMessage(content=report)],
        "analysis_steps": state.get("analysis_steps", []) + 
                        ["✅ Respuesta general generada"]
    }


# ─────────────────────────────────────────────────────────────────────────────
# FUNCIÓN DE ENRUTAMIENTO
# ─────────────────────────────────────────────────────────────────────────────

def route_by_intent(state: AgentState) -> Literal["analyze_ip", "search_cve", "osint", "general"]:
    """
    Función de enrutamiento del grafo.
    Determina qué nodo ejecutar basándose en la intención detectada.
    """
    intent = state.get("intent", "general")
    
    if intent == "analyze_ip":
        return "analyze_ip"
    elif intent == "search_cve":
        return "search_cve"
    elif intent == "osint":
        return "osint"
    else:
        return "general"
