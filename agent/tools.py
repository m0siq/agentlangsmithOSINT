"""
Herramientas del Agente de Ciberseguridad.
Funciones para análisis de IPs, CVEs e OSINT con APIs reales y simuladas.
"""
import os
import json
import ipaddress
import socket
import random
from typing import Optional
import requests


def analyze_ip_geolocation(ip: str) -> dict:
    """
    Analiza la geolocalización y reputación de una IP.
    Usa ip-api.com (gratuito, sin API key) para datos reales.
    """
    result = {
        "ip": ip,
        "valid": False,
        "is_private": False,
        "geolocation": {},
        "reputation": {},
        "abuse_confidence": 0
    }

    # Validar si es IP privada
    try:
        ip_obj = ipaddress.ip_address(ip)
        result["valid"] = True
        result["is_private"] = ip_obj.is_private or ip_obj.is_loopback

        if result["is_private"]:
            result["geolocation"] = {
                "country": "Red Privada",
                "region": "Local",
                "city": "Local",
                "isp": "Red Interna",
                "org": "Red Local",
                "lat": 0,
                "lon": 0
            }
            result["reputation"] = {
                "is_vpn": False,
                "is_tor": False,
                "is_proxy": False,
                "is_datacenter": False,
                "threat_type": "none"
            }
            result["abuse_confidence"] = 0
            return result
    except ValueError:
        result["valid"] = False
        return result

    # Obtener geolocalización real via ip-api.com
    try:
        response = requests.get(
            f"http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,isp,org,lat,lon,as,query",
            timeout=5
        )
        if response.status_code == 200:
            data = response.json()
            if data.get("status") == "success":
                result["geolocation"] = {
                    "country": data.get("country", "Desconocido"),
                    "region": data.get("regionName", "Desconocido"),
                    "city": data.get("city", "Desconocido"),
                    "isp": data.get("isp", "Desconocido"),
                    "org": data.get("org", "Desconocido"),
                    "asn": data.get("as", "Desconocido"),
                    "lat": data.get("lat", 0),
                    "lon": data.get("lon", 0)
                }
    except requests.RequestException:
        result["geolocation"] = {
            "country": "Error al obtener",
            "region": "N/A",
            "city": "N/A",
            "isp": "N/A",
            "org": "N/A"
        }

    # Intentar AbuseIPDB si hay API key
    abuseipdb_key = os.getenv("ABUSEIPDB_API_KEY")
    if abuseipdb_key:
        try:
            headers = {"Key": abuseipdb_key, "Accept": "application/json"}
            params = {"ipAddress": ip, "maxAgeInDays": "90", "verbose": ""}
            response = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers=headers,
                params=params,
                timeout=5
            )
            if response.status_code == 200:
                abuse_data = response.json().get("data", {})
                result["abuse_confidence"] = abuse_data.get("abuseConfidenceScore", 0)
                result["reputation"] = {
                    "total_reports": abuse_data.get("totalReports", 0),
                    "is_whitelisted": abuse_data.get("isWhitelisted", False),
                    "usage_type": abuse_data.get("usageType", "Unknown"),
                    "domain": abuse_data.get("domain", ""),
                    "last_reported": abuse_data.get("lastReportedAt", "N/A")
                }
        except requests.RequestException:
            pass

    # Si no hay API key de AbuseIPDB, simular reputación basada en datos reales
    if not result["reputation"]:
        # IPs conocidas como maliciosas para demo
        known_malicious = {
            "45.33.32.156": {"abuse_confidence": 85, "threat_type": "scanner"},
            "194.165.16.11": {"abuse_confidence": 95, "threat_type": "brute_force"},
            "89.248.167.131": {"abuse_confidence": 90, "threat_type": "port_scanner"},
            "185.220.101.0": {"abuse_confidence": 75, "threat_type": "tor_exit"}
        }
        if ip in known_malicious:
            mal_data = known_malicious[ip]
            result["abuse_confidence"] = mal_data["abuse_confidence"]
            result["reputation"] = {
                "is_vpn": False,
                "is_tor": mal_data["threat_type"] == "tor_exit",
                "is_proxy": False,
                "is_datacenter": True,
                "threat_type": mal_data["threat_type"]
            }
        else:
            result["reputation"] = {
                "is_vpn": False,
                "is_tor": False,
                "is_proxy": False,
                "is_datacenter": False,
                "threat_type": "none"
            }

    return result


def get_cve_info(cve_id: str) -> dict:
    """
    Obtiene información de una vulnerabilidad CVE usando la API oficial de NIST NVD.
    """
    result = {
        "cve_id": cve_id,
        "found": False,
        "description": "",
        "cvss_score": None,
        "severity": "DESCONOCIDA",
        "published_date": "",
        "references": [],
        "affected_products": []
    }

    # Normalizar el CVE ID
    cve_id = cve_id.upper().strip()
    if not cve_id.startswith("CVE-"):
        cve_id = f"CVE-{cve_id}"

    result["cve_id"] = cve_id

    try:
        # API pública de NIST NVD (sin API key, con límite de rate)
        response = requests.get(
            f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}",
            timeout=10,
            headers={"User-Agent": "CyberSec-Agent/1.0"}
        )

        if response.status_code == 200:
            data = response.json()
            vulnerabilities = data.get("vulnerabilities", [])

            if vulnerabilities:
                cve_data = vulnerabilities[0].get("cve", {})
                result["found"] = True

                # Descripción en inglés
                descriptions = cve_data.get("descriptions", [])
                for desc in descriptions:
                    if desc.get("lang") == "en":
                        result["description"] = desc.get("value", "")
                        break

                # Puntuación CVSS
                metrics = cve_data.get("metrics", {})
                cvss_v3 = metrics.get("cvssMetricV31", metrics.get("cvssMetricV30", []))
                cvss_v2 = metrics.get("cvssMetricV2", [])

                if cvss_v3:
                    cvss_data = cvss_v3[0].get("cvssData", {})
                    result["cvss_score"] = cvss_data.get("baseScore")
                    result["severity"] = cvss_data.get("baseSeverity", "DESCONOCIDA")
                elif cvss_v2:
                    cvss_data = cvss_v2[0].get("cvssData", {})
                    result["cvss_score"] = cvss_data.get("baseScore")
                    severity_map = {"LOW": "BAJA", "MEDIUM": "MEDIA", "HIGH": "ALTA"}
                    sev = cvss_v2[0].get("baseSeverity", "DESCONOCIDA")
                    result["severity"] = severity_map.get(sev, sev)

                # Fecha de publicación
                result["published_date"] = cve_data.get("published", "")[:10]

                # Referencias
                references = cve_data.get("references", [])
                result["references"] = [ref.get("url") for ref in references[:5]]

                # Productos afectados
                configurations = cve_data.get("configurations", [])
                for config in configurations[:3]:
                    for node in config.get("nodes", [])[:2]:
                        for cpe_match in node.get("cpeMatch", [])[:2]:
                            cpe = cpe_match.get("criteria", "")
                            if cpe:
                                parts = cpe.split(":")
                                if len(parts) >= 5:
                                    product = f"{parts[3]} {parts[4]}".replace("_", " ").title()
                                    result["affected_products"].append(product)

    except requests.RequestException as e:
        result["error"] = f"Error al consultar NVD: {str(e)}"

        # Datos de fallback para CVEs comunes
        known_cves = {
            "CVE-2021-44228": {
                "found": True,
                "description": "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP and other JNDI related endpoints. Log4Shell - Remote Code Execution vulnerability.",
                "cvss_score": 10.0,
                "severity": "CRÍTICA",
                "published_date": "2021-12-10",
                "affected_products": ["Apache Log4j2 2.0-beta9 through 2.14.1"],
                "references": ["https://logging.apache.org/log4j/2.x/security.html"]
            },
            "CVE-2017-0144": {
                "found": True,
                "description": "EternalBlue - Microsoft SMBv1 Remote Code Execution. Used in WannaCry ransomware attack.",
                "cvss_score": 9.3,
                "severity": "CRÍTICA",
                "published_date": "2017-03-14",
                "affected_products": ["Windows Vista", "Windows 7", "Windows Server 2008"],
                "references": ["https://technet.microsoft.com/en-us/library/security/ms17-010.aspx"]
            }
        }
        if cve_id in known_cves:
            result.update(known_cves[cve_id])

    return result


def search_osint(query: str) -> dict:
    """
    Búsqueda de inteligencia de fuentes abiertas (OSINT).
    Analiza dominios, hashes y actores de amenaza.
    """
    result = {
        "query": query,
        "query_type": "unknown",
        "data": {},
        "threat_intel": [],
        "related_ips": [],
        "related_domains": [],
        "risk_score": 0
    }

    query = query.strip().lower()

    # Detectar tipo de consulta
    if query.startswith("http://") or query.startswith("https://"):
        query = query.split("//")[1].split("/")[0]
        result["query_type"] = "domain"
    elif "." in query and not query[0].isdigit():
        result["query_type"] = "domain"
    elif len(query) in [32, 40, 64]:  # MD5, SHA1, SHA256
        result["query_type"] = "hash"
    elif query[0].isdigit():
        result["query_type"] = "ip"
        return {"query": query, "error": "Para IPs, usa el análisis de IP específico"}
    else:
        result["query_type"] = "threat_actor"

    # Base de datos de inteligencia simulada (pero realista)
    threat_db = {
        "malware-c2.example.com": {
            "risk_score": 95,
            "threat_intel": [
                "Conocido servidor C2 de botnet",
                "Asociado con el grupo APT-28",
                "Reportado en múltiples feeds de amenazas"
            ],
            "related_ips": ["185.220.101.1", "45.33.32.100"],
            "categories": ["malware", "c2", "botnet"]
        },
        "ransomware-group.onion": {
            "risk_score": 99,
            "threat_intel": ["Sitio de ransomware conocido", "Portal de extorsión y fuga de datos"],
            "related_ips": [],
            "categories": ["ransomware", "darkweb"]
        }
    }

    if query in threat_db:
        db_data = threat_db[query]
        result.update(db_data)
    else:
        # Para dominios, intentar resolución DNS real
        if result["query_type"] == "domain":
            try:
                ips = socket.gethostbyname_ex(query)[2]
                result["related_ips"] = ips
                result["data"]["dns_resolution"] = ips
                result["risk_score"] = 15  # Score bajo por defecto
                result["threat_intel"] = [f"Dominio resuelve a: {', '.join(ips)}"]
            except socket.gaierror:
                result["threat_intel"] = ["Dominio no resuelve (posiblemente inactivo o bloqueado)"]
                result["risk_score"] = 30
        elif result["query_type"] == "hash":
            result["threat_intel"] = [f"Hash {query} no encontrado en base de datos local"]
            result["risk_score"] = 0

    return result


def check_virustotal(target: str) -> dict:
    """
    Verificación en VirusTotal si hay API key disponible.
    """
    vt_key = os.getenv("VIRUSTOTAL_API_KEY")
    if not vt_key:
        return {"available": False, "message": "VirusTotal no configurado"}

    # Determinar si es IP o dominio
    try:
        ipaddress.ip_address(target)
        endpoint = f"https://www.virustotal.com/api/v3/ip_addresses/{target}"
    except ValueError:
        endpoint = f"https://www.virustotal.com/api/v3/domains/{target}"

    try:
        response = requests.get(
            endpoint,
            headers={"x-apikey": vt_key},
            timeout=10
        )
        if response.status_code == 200:
            data = response.json().get("data", {}).get("attributes", {})
            stats = data.get("last_analysis_stats", {})
            return {
                "available": True,
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "total": sum(stats.values()),
                "reputation": data.get("reputation", 0),
                "country": data.get("country", "N/A")
            }
    except requests.RequestException:
        pass

    return {"available": False, "message": "Error al consultar VirusTotal"}
