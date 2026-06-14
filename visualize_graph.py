#!/usr/bin/env python3
"""
Script para visualizar el grafo del agente LangGraph.
Genera una imagen PNG del grafo de estado.
"""
import os
from dotenv import load_dotenv

load_dotenv()

def visualize_graph():
    """Visualiza el grafo del agente."""
    from agent.graph import build_graph
    
    print("🏗️ Construyendo el grafo...")
    graph = build_graph()
    
    print("📊 Generando visualización...")
    
    # Obtener representación en Mermaid
    try:
        mermaid = graph.get_graph().draw_mermaid()
        print("\n🔷 Representación Mermaid del grafo:\n")
        print(mermaid)
        
        # Guardar en archivo
        with open("graph_visualization.md", "w", encoding="utf-8") as f:
            f.write("# Grafo del Agente de Ciberseguridad\n\n")
            f.write("```mermaid\n")
            f.write(mermaid)
            f.write("\n```\n")
        
        print("\n✅ Grafo guardado en: graph_visualization.md")
        print("   (Ábrelo en GitHub, VS Code o cualquier visor de Mermaid)")
        
    except Exception as e:
        print(f"Error generando Mermaid: {e}")
    
    # Intentar guardar como PNG
    try:
        png_data = graph.get_graph().draw_mermaid_png()
        with open("graph_visualization.png", "wb") as f:
            f.write(png_data)
        print("✅ Imagen PNG guardada en: graph_visualization.png")
    except Exception as e:
        print(f"ℹ️  No se pudo generar PNG (requiere conexión a internet): {e}")
    
    # Mostrar estructura del grafo
    print("\n📋 Estructura del grafo:")
    try:
        graph_obj = graph.get_graph()
        print(f"  Nodos: {list(graph_obj.nodes.keys())}")
        print(f"  Edges: {[(e.source, e.target) for e in graph_obj.edges]}")
    except Exception as e:
        print(f"  Error: {e}")


if __name__ == "__main__":
    visualize_graph()
