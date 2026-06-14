# 🛡️ CyberSec Intelligence Agent

Agente de inteligencia de ciberseguridad construido con **LangGraph** y trazado en **LangSmith**.

## 🎯 ¿Qué hace?

Este agente actúa como un analista de ciberseguridad inteligente que puede:

- 🔍 **Analizar IPs sospechosas**: Geolocalización, ASN, historial de reportes
- 🐛 **Buscar vulnerabilidades (CVE)**: Información de vulnerabilidades conocidas
- 📊 **Evaluar nivel de amenaza**: Clasifica el riesgo como BAJO, MEDIO, ALTO o CRÍTICO
- 📝 **Generar reportes**: Produce informes detallados de seguridad con recomendaciones
- 🌐 **Buscar información OSINT**: Investigación de dominios y actores maliciosos

## 🏗️ Arquitectura

El agente utiliza un **grafo de estado** con los siguientes nodos:

```
[Usuario] → [Clasificador de Intención] → [Router]
                                              │
                    ┌─────────────────────────┼──────────────────────┐
                    ▼                         ▼                      ▼
          [Analizador de IP]        [Buscador de CVEs]    [Buscador OSINT]
                    │                         │                      │
                    └─────────────────────────┼──────────────────────┘
                                              ▼
                                    [Evaluador de Amenaza]
                                              │
                                              ▼
                                    [Generador de Reporte]
                                              │
                                              ▼
                                       [Respuesta Final]
```

## 🚀 Instalación

### Opción 1: Instalación local

```bash
# Clonar o descargar el proyecto
cd agentlangchain

# Crear entorno virtual
python -m venv venv
.\venv\Scripts\activate  # Windows
# source venv/bin/activate  # Linux/Mac

# Instalar dependencias
pip install -r requirements.txt

# Configurar variables de entorno
cp .env.example .env
# Editar .env con tus API keys
```

### Opción 2: Docker

```bash
docker-compose up --build
```

## ⚙️ Configuración

Crea un archivo `.env` con las siguientes variables:

```env
# LangSmith (obligatorio para trazas)
LANGSMITH_TRACING=true
LANGSMITH_API_KEY=tu_langsmith_api_key
LANGSMITH_PROJECT=cybersec-intelligence-agent

# OpenAI
OPENAI_API_KEY=tu_openai_api_key

# APIs opcionales (mejoran el análisis real)
VIRUSTOTAL_API_KEY=tu_virustotal_key  # opcional
ABUSEIPDB_API_KEY=tu_abuseipdb_key   # opcional
```

## 🎮 Uso

### Modo interactivo (CLI)
```bash
python main.py
```

### Modo API REST
```bash
python api.py
# Servidor en http://localhost:8000
```

### Ejemplos de consultas

```
> Analiza la IP 45.33.32.156
> ¿Qué vulnerabilidades tiene CVE-2021-44228?
> Investiga el dominio malware-example.com
> Genera un reporte de amenaza para 192.168.1.1
> ¿Es peligrosa la IP 8.8.8.8?
```

## 📊 Visualizar Trazas en LangSmith

1. Ve a [smith.langchain.com](https://smith.langchain.com)
2. Selecciona el proyecto `cybersec-intelligence-agent`
3. Observa cada nodo del grafo ejecutándose en tiempo real

## 🐳 Docker

```bash
# Construir y ejecutar
docker-compose up --build

# Ejecutar en segundo plano
docker-compose up -d

# Ver logs
docker-compose logs -f
```

## 📁 Estructura del Proyecto

```
agentlangchain/
├── main.py              # Punto de entrada CLI
├── api.py               # API REST con FastAPI
├── agent/
│   ├── __init__.py
│   ├── graph.py         # Definición del grafo LangGraph
│   ├── nodes.py         # Nodos del agente
│   ├── state.py         # Estado del agente
│   └── tools.py         # Herramientas del agente
├── requirements.txt
├── docker-compose.yml
├── Dockerfile
├── .env.example
└── README.md
```

## 🔬 LangSmith Tracing

El agente registra automáticamente en LangSmith:
- ⏱️ Tiempo de ejecución de cada nodo
- 📥 Inputs y outputs de cada paso
- 🔢 Tokens utilizados por el LLM
- 🛤️ El camino tomado por el grafo
- ❌ Errores y excepciones
