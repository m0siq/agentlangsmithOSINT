#!/usr/bin/env python3
"""
CyberSec Intelligence Agent - Punto de entrada CLI
Agente de inteligencia de ciberseguridad basado en LangGraph con trazas en LangSmith.
"""
import os
import sys
import uuid
import io

# Fix encoding para Windows (permite emojis en la consola)
if sys.platform == "win32":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")

from dotenv import load_dotenv
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn

# Cargar variables de entorno
load_dotenv()

console = Console()

BANNER = """
╔═══════════════════════════════════════════════════════════════╗
║          🛡️  CYBERSEC INTELLIGENCE AGENT  🛡️                  ║
║                                                               ║
║        Powered by LangGraph + LangSmith Tracing              ║
║                                                               ║
║  Comandos: 'salir' | 'exit' | 'help' | 'demo'               ║
╚═══════════════════════════════════════════════════════════════╝
"""

HELP_TEXT = """
📚 **Ejemplos de consultas:**

🔍 **Análisis de IP:**
  • Analiza la IP 45.33.32.156
  • ¿Es peligrosa la IP 194.165.16.11?
  • Verifica la reputación de 8.8.8.8

🐛 **Vulnerabilidades CVE:**
  • ¿Qué es la CVE-2021-44228?
  • Dame información sobre Log4Shell
  • Busca la vulnerabilidad CVE-2017-0144

🌐 **OSINT / Inteligencia:**
  • Investiga el dominio malware-c2.example.com
  • Analiza la amenaza ransomware-group.onion

💡 **General:**
  • ¿Qué es un ataque de fuerza bruta?
  • Explícame el framework MITRE ATT&CK
  • ¿Cómo proteger mi servidor contra DDoS?
"""

DEMO_QUERIES = [
    "Analiza la IP 45.33.32.156 y dime si es peligrosa",
    "¿Qué es la vulnerabilidad CVE-2021-44228 (Log4Shell)?",
    "Investiga el dominio malware-c2.example.com",
    "¿Qué es un ataque de tipo ransomware y cómo protegerse?"
]


def check_environment():
    """Verifica que las variables de entorno necesarias estén configuradas."""
    issues = []
    
    if not os.getenv("AZURE_OPENAI_API_KEY"):
        issues.append("❌ AZURE_OPENAI_API_KEY no configurada")
    elif not os.getenv("AZURE_OPENAI_ENDPOINT"):
        issues.append("❌ AZURE_OPENAI_ENDPOINT no configurada")
    else:
        deploy = os.getenv("AZURE_OPENAI_DEPLOYMENT_NAME", "gpt-4o-mini")
        console.print(f"  ✅ Azure OpenAI configurado (deployment: {deploy})", style="green")
    
    if not os.getenv("LANGSMITH_API_KEY"):
        issues.append("⚠️  LANGSMITH_API_KEY no configurada (las trazas no se enviarán)")
    else:
        console.print("  ✅ LangSmith API Key configurada", style="green")
        console.print(f"  📊 Proyecto LangSmith: {os.getenv('LANGSMITH_PROJECT', 'default')}", style="blue")
    
    if os.getenv("VIRUSTOTAL_API_KEY"):
        console.print("  ✅ VirusTotal API Key configurada", style="green")
    else:
        console.print("  ℹ️  VirusTotal no configurado (opcional)", style="dim")
    
    if os.getenv("ABUSEIPDB_API_KEY"):
        console.print("  ✅ AbuseIPDB API Key configurada", style="green")
    else:
        console.print("  ℹ️  AbuseIPDB no configurado (opcional)", style="dim")
    
    return issues


def display_result(state: dict):
    """Muestra el resultado del agente de forma formateada."""
    
    # Panel de nivel de amenaza
    threat_level = state.get("threat_level", "DESCONOCIDO")
    threat_score = state.get("threat_score", 0)
    
    threat_colors = {
        "CRÍTICO": "red",
        "ALTO": "red3",
        "MEDIO": "yellow",
        "BAJO": "green",
        "DESCONOCIDO": "blue"
    }
    
    threat_emojis = {
        "CRÍTICO": "🚨",
        "ALTO": "🔴",
        "MEDIO": "🟡",
        "BAJO": "🟢",
        "DESCONOCIDO": "🔵"
    }
    
    color = threat_colors.get(threat_level, "blue")
    emoji = threat_emojis.get(threat_level, "🔵")
    
    if threat_level != "DESCONOCIDO":
        console.print(
            Panel(
                f"{emoji} Nivel de Amenaza: [bold]{threat_level}[/bold]  |  Score: {threat_score}/100",
                style=color,
                title="📊 Evaluación de Riesgo",
                border_style=color
            )
        )
    
    # Pasos de análisis
    steps = state.get("analysis_steps", [])
    if steps:
        console.print("\n[bold blue]🔄 Pasos de análisis ejecutados:[/bold blue]")
        for step in steps:
            console.print(f"  {step}")
    
    # Reporte principal
    report = state.get("report", "")
    if report:
        console.print(
            Panel(
                report,
                title="📋 Reporte de Seguridad",
                border_style="blue",
                padding=(1, 2)
            )
        )


def run_demo():
    """Ejecuta una demostración del agente."""
    console.print("\n[bold cyan]🎬 Modo Demo - Ejecutando consultas de ejemplo...[/bold cyan]\n")
    
    for i, query in enumerate(DEMO_QUERIES, 1):
        console.print(f"\n[bold]Demo {i}/{len(DEMO_QUERIES)}:[/bold] {query}")
        console.print("─" * 60)
        
        try:
            from agent import run_agent
            
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=console,
                transient=True
            ) as progress:
                task = progress.add_task(f"🤖 Analizando...", total=None)
                state = run_agent(query, session_id=f"demo-{i}")
            
            display_result(state)
            
        except Exception as e:
            console.print(f"[red]Error en demo: {e}[/red]")
        
        if i < len(DEMO_QUERIES):
            input("\n  Presiona Enter para continuar con la siguiente demo...")


def main():
    """Función principal del CLI interactivo."""
    
    # Mostrar banner
    console.print(BANNER, style="bold cyan")
    
    # Verificar entorno
    console.print("[bold]📋 Verificando configuración...[/bold]")
    issues = check_environment()
    
    if "❌ AZURE_OPENAI_API_KEY no configurada" in issues or "❌ AZURE_OPENAI_ENDPOINT no configurada" in issues:
        console.print("\n[red]ERROR: Azure OpenAI no está configurado.[/red]")
        console.print("Configura AZURE_OPENAI_API_KEY y AZURE_OPENAI_ENDPOINT en tu archivo .env")
        sys.exit(1)
    
    for issue in issues:
        if issue.startswith("❌"):
            console.print(f"[red]{issue}[/red]")
        else:
            console.print(f"[yellow]{issue}[/yellow]")
    
    # Importar el agente (después de verificar env)
    try:
        from agent import run_agent
        console.print("\n[green]✅ Agente cargado correctamente[/green]")
    except ImportError as e:
        console.print(f"\n[red]Error importando el agente: {e}[/red]")
        console.print("Asegúrate de instalar las dependencias: pip install -r requirements.txt")
        sys.exit(1)
    
    console.print("\n[dim]Escribe 'help' para ver ejemplos de consultas o 'demo' para ver una demostración.[/dim]")
    
    # Loop interactivo
    session_id = str(uuid.uuid4())[:8]
    
    while True:
        try:
            console.print()
            user_input = console.input("[bold green]🔍 Tu consulta >[/bold green] ").strip()
            
            if not user_input:
                continue
            
            if user_input.lower() in ["salir", "exit", "quit", "q"]:
                console.print("\n[cyan]👋 ¡Hasta luego! Las trazas están disponibles en LangSmith.[/cyan]")
                break
            
            if user_input.lower() == "help":
                console.print(Panel(HELP_TEXT, title="📚 Ayuda", border_style="blue"))
                continue
            
            if user_input.lower() == "demo":
                run_demo()
                continue
            
            # Ejecutar el agente
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=console,
                transient=True
            ) as progress:
                task = progress.add_task("🤖 Analizando tu consulta...", total=None)
                state = run_agent(user_input, session_id=session_id)
            
            display_result(state)
            
            # Mostrar link de LangSmith si está configurado
            if os.getenv("LANGSMITH_API_KEY"):
                project = os.getenv("LANGSMITH_PROJECT", "default")
                console.print(f"\n[dim]📊 Ver traza en: https://smith.langchain.com → Proyecto: {project}[/dim]")
        
        except KeyboardInterrupt:
            console.print("\n\n[cyan]👋 ¡Hasta luego![/cyan]")
            break
        except Exception as e:
            console.print(f"\n[red]❌ Error inesperado: {e}[/red]")
            console.print("[dim]Inténtalo de nuevo o escribe 'salir' para salir.[/dim]")


if __name__ == "__main__":
    main()
