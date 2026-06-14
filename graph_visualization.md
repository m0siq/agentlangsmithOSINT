# Grafo del Agente de Ciberseguridad

```mermaid
---
config:
  flowchart:
    curve: linear
---
graph TD;
	__start__([<p>__start__</p>]):::first
	classify_intent(classify_intent)
	analyze_ip(analyze_ip)
	search_cve(search_cve)
	search_osint(search_osint)
	evaluate_threat(evaluate_threat)
	generate_report(generate_report)
	general_response(general_response)
	__end__([<p>__end__</p>]):::last
	__start__ --> classify_intent;
	analyze_ip --> evaluate_threat;
	classify_intent -.-> analyze_ip;
	classify_intent -. &nbsp;general&nbsp; .-> general_response;
	classify_intent -.-> search_cve;
	classify_intent -. &nbsp;osint&nbsp; .-> search_osint;
	evaluate_threat --> generate_report;
	search_cve --> evaluate_threat;
	search_osint --> evaluate_threat;
	general_response --> __end__;
	generate_report --> __end__;
	classDef default fill:#f2f0ff,line-height:1.2
	classDef first fill-opacity:0
	classDef last fill:#bfb6fc

```
