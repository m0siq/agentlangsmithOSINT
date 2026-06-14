#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Script de prueba para verificar la correcta instalación y funcionamiento del agente.
Ejecuta sin necesitar OPENAI_API_KEY para verificar la estructura básica.
"""
import sys
import os
import io

# Fix Windows console encoding
if sys.platform == "win32":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')


def test_imports():
    """Prueba que todas las importaciones funcionan correctamente."""
    print("🔍 Verificando imports...")
    
    tests = [
        ("langgraph", "langgraph.graph"),
        ("langchain", "langchain_openai"),
        ("langchain_core", "langchain_core.messages"),
        ("langsmith", "langsmith"),
        ("fastapi", "fastapi"),
        ("rich", "rich.console"),
        ("requests", "requests"),
        ("dotenv", "dotenv"),
    ]
    
    all_ok = True
    for name, module in tests:
        try:
            __import__(module)
            print(f"  ✅ {name}")
        except ImportError as e:
            print(f"  ❌ {name}: {e}")
            all_ok = False
    
    return all_ok


def test_state_structure():
    """Verifica que la estructura del estado es correcta."""
    print("\n🔍 Verificando estructura del estado...")
    try:
        from agent.state import AgentState
        # Verificar campos
        fields = AgentState.__annotations__
        expected = ["messages", "user_query", "intent", "entities", "ip_analysis", 
                   "cve_info", "osint_data", "threat_level", "threat_score", 
                   "report", "error", "analysis_steps"]
        
        for field in expected:
            if field in fields:
                print(f"  ✅ Campo '{field}' presente")
            else:
                print(f"  ❌ Campo '{field}' FALTANTE")
                return False
        return True
    except Exception as e:
        print(f"  ❌ Error: {e}")
        return False


def test_graph_structure():
    """Verifica que el grafo se puede construir (sin LLM calls)."""
    print("\n🔍 Verificando estructura del grafo...")
    try:
        # Mock de OpenAI para evitar llamadas reales
        os.environ.setdefault("OPENAI_API_KEY", "sk-test-dummy-key-for-structure-testing")
        
        from agent.graph import build_graph
        graph = build_graph()
        
        # Verificar nodos del grafo
        graph_obj = graph.get_graph()
        nodes = list(graph_obj.nodes.keys())
        
        expected_nodes = ["classify_intent", "analyze_ip", "search_cve", 
                         "search_osint", "evaluate_threat", "generate_report", 
                         "general_response"]
        
        for node in expected_nodes:
            if node in nodes:
                print(f"  ✅ Nodo '{node}' presente")
            else:
                print(f"  ❌ Nodo '{node}' FALTANTE")
        
        print(f"\n  📊 Total nodos: {len(nodes)}")
        edges = graph_obj.edges
        print(f"  🔗 Total edges: {len(edges)}")
        
        return True
    except Exception as e:
        print(f"  ❌ Error construyendo grafo: {e}")
        return False


def test_tools():
    """Prueba las herramientas con datos reales."""
    print("\n🔍 Probando herramientas...")
    
    # Test IP analysis (IP privada, sin API key necesaria)
    try:
        from agent.tools import analyze_ip_geolocation
        result = analyze_ip_geolocation("192.168.1.1")
        
        if result.get("is_private"):
            print(f"  ✅ Análisis de IP privada: correcto ({result['ip']})")
        else:
            print(f"  ⚠️  IP privada no detectada correctamente")
    except Exception as e:
        print(f"  ❌ Error en análisis de IP: {e}")
    
    # Test OSINT
    try:
        from agent.tools import search_osint
        result = search_osint("example.com")
        print(f"  ✅ OSINT search: OK (tipo: {result.get('query_type', 'N/A')})")
    except Exception as e:
        print(f"  ❌ Error en OSINT: {e}")
    
    # Test CVE (con API real de NIST - puede ser lento)
    print("  ℹ️  Prueba de CVE omitida (requiere conexión a NVD)")


def test_env():
    """Verifica las variables de entorno."""
    print("\n🔍 Verificando variables de entorno...")
    
    vars_to_check = [
        ("AZURE_OPENAI_API_KEY", True, "Azure OpenAI API Key"),
        ("AZURE_OPENAI_ENDPOINT", True, "Azure OpenAI Endpoint"),
        ("AZURE_OPENAI_DEPLOYMENT_NAME", False, "Nombre del deployment (default: gpt-4o-mini)"),
        ("AZURE_OPENAI_API_VERSION", False, "API Version (default: 2024-08-01-preview)"),
        ("LANGSMITH_API_KEY", False, "LangSmith (trazas)"),
        ("LANGSMITH_PROJECT", False, "Proyecto LangSmith"),
        ("VIRUSTOTAL_API_KEY", False, "VirusTotal (opcional)"),
        ("ABUSEIPDB_API_KEY", False, "AbuseIPDB (opcional)"),
    ]
    
    from dotenv import load_dotenv
    load_dotenv()
    
    all_required_ok = True
    for var, required, name in vars_to_check:
        value = os.getenv(var)
        if value and value != f"tu_{var.lower()}_aqui":
            masked = value[:8] + "..." if len(value) > 8 else "***"
            print(f"  ✅ {name}: {masked}")
        elif required:
            print(f"  ❌ {name}: NO CONFIGURADO (requerido)")
            all_required_ok = False
        else:
            print(f"  ⚠️  {name}: no configurado (opcional)")
    
    return all_required_ok


def main():
    """Ejecuta todas las pruebas."""
    print("=" * 60)
    print("🛡️  CyberSec Intelligence Agent - Verificación del Sistema")
    print("=" * 60)
    
    results = []
    
    results.append(("Imports", test_imports()))
    results.append(("Estructura del Estado", test_state_structure()))
    results.append(("Estructura del Grafo", test_graph_structure()))
    test_tools()
    results.append(("Variables de Entorno", test_env()))
    
    print("\n" + "=" * 60)
    print("📊 Resumen de pruebas:")
    all_passed = True
    for name, passed in results:
        status = "✅ PASSED" if passed else "❌ FAILED"
        print(f"  {status} - {name}")
        if not passed:
            all_passed = False
    
    print("=" * 60)
    if all_passed:
        print("\n🎉 ¡Todo está correctamente configurado!")
        print("   Ejecuta: python main.py")
        print("   O para la API: python api.py")
    else:
        print("\n⚠️  Algunos tests fallaron. Revisa los errores arriba.")
        print("   Asegúrate de:")
        print("   1. Instalar dependencias: pip install -r requirements.txt")
        print("   2. Configurar el archivo .env con tus API keys")
    
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
