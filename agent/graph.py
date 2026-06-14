"""
Definición del grafo LangGraph para el Agente de Ciberseguridad.
Construye y compila el StateGraph con todos los nodos y edges.
"""
from langgraph.graph import StateGraph, END

from agent.state import AgentState
from agent.nodes import (
    classify_intent,
    analyze_ip_node,
    search_cve_node,
    search_osint_node,
    evaluate_threat,
    generate_report,
    general_response,
    route_by_intent
)


def build_graph():
    """
    Construye y compila el grafo del agente de ciberseguridad.
    
    Flujo:
    START → classify_intent → [router]
                                  ├── analyze_ip → evaluate_threat → generate_report → END
                                  ├── search_cve → evaluate_threat → generate_report → END
                                  ├── osint      → evaluate_threat → generate_report → END
                                  └── general    → general_response → END
    """
    # Crear el grafo de estado
    builder = StateGraph(AgentState)

    # ── Agregar nodos ────────────────────────────────────────────────────────
    builder.add_node("classify_intent", classify_intent)
    builder.add_node("analyze_ip", analyze_ip_node)
    builder.add_node("search_cve", search_cve_node)
    builder.add_node("search_osint", search_osint_node)
    builder.add_node("evaluate_threat", evaluate_threat)
    builder.add_node("generate_report", generate_report)
    builder.add_node("general_response", general_response)

    # ── Definir edges (flujo del grafo) ─────────────────────────────────────
    
    # Punto de entrada
    builder.set_entry_point("classify_intent")

    # Router condicional después de clasificar intención
    builder.add_conditional_edges(
        "classify_intent",
        route_by_intent,
        {
            "analyze_ip": "analyze_ip",
            "search_cve": "search_cve",
            "osint": "search_osint",
            "general": "general_response"
        }
    )

    # Después de cada análisis específico, evaluar amenaza
    builder.add_edge("analyze_ip", "evaluate_threat")
    builder.add_edge("search_cve", "evaluate_threat")
    builder.add_edge("search_osint", "evaluate_threat")

    # Después de evaluar amenaza, generar reporte
    builder.add_edge("evaluate_threat", "generate_report")

    # Nodos finales
    builder.add_edge("generate_report", END)
    builder.add_edge("general_response", END)

    # Compilar el grafo (el tracing de LangSmith se activa automáticamente)
    graph = builder.compile()

    return graph


# Instancia global del grafo (lazy initialization)
_graph = None


def get_graph():
    """Obtiene o crea la instancia del grafo."""
    global _graph
    if _graph is None:
        _graph = build_graph()
    return _graph


def run_agent(user_query: str, session_id: str = None) -> dict:
    """
    Ejecuta el agente con una consulta del usuario.
    
    Args:
        user_query: La consulta del usuario
        session_id: ID de sesión opcional para tracking en LangSmith
    
    Returns:
        El estado final del agente con el reporte generado
    """
    from langchain_core.messages import HumanMessage
    
    graph = get_graph()
    
    # Estado inicial
    initial_state = {
        "messages": [HumanMessage(content=user_query)],
        "user_query": user_query,
        "intent": None,
        "entities": None,
        "ip_analysis": None,
        "cve_info": None,
        "osint_data": None,
        "threat_level": None,
        "threat_score": None,
        "report": None,
        "error": None,
        "analysis_steps": []
    }
    
    # Configuración para LangSmith
    config = {
        "metadata": {
            "session_id": session_id or "interactive",
            "agent_version": "1.0.0"
        }
    }
    
    # Ejecutar el grafo
    final_state = graph.invoke(initial_state, config=config)
    
    return final_state
