import ssl
import socket
from datetime import datetime


def analyze_ssl_tls(ip, puerto):
    """
    Analiza el certificado SSL/TLS de un servicio y verifica su seguridad.
    Retorna información sobre el certificado y vulnerabilidades conocidas.
    """
    try:
        # Crear contexto SSL
        context = ssl.create_default_context()
        context.verificar_hostname = False
        context.verify_mode = ssl.CERT_NONE

        # Conectar con SSL
        with socket.create_conexión((ip, puerto), timeout=3) as sock:
            with context.wrap_socket(sock, server_hostname=ip) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()

                result = {
                    "ssl_enabled": True,
                    "tls_version": version,
                    "cipher": cipher[0] if cipher else "Unknown",
                    "cipher_strength": cipher[2] if cipher else 0,
                    "cert_expired": False,
                    "cert_days_remaining": None,
                    "issues": []
                }

                # Verificar certificado
                if cert:
                    # Verificar fecha de expiración
                    not_after = cert.get("notAfter", "")
                    if not_after:
                        try:
                            expiry_date = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                            days_remaining = (expiry_date - datetime.now()).days
                            result["cert_days_remaining"] = days_remaining
                            if days_remaining < 0:
                                result["cert_expired"] = True
                                result["issues"].append("Certificate EXPIRED")
                            elif days_remaining < 30:
                                result["issues"].append(f"Certificate expiring soon ({days_remaining} days)")
                        except:
                            pass

                # Verificar versión TLS insegura
                if version in ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1"]:
                    result["issues"].append(f"INSECURE: {version} is deprecated")

                # Verificar fuerza del cifrado
                if cipher and cipher[2] < 128:
                    result["issues"].append(f"WEAK CIPHER: {cipher[0]} (only {cipher[2]} bits)")

                # Verificar cifrados inseguros
                weak_ciphers = ["NULL", "EXPUERTO", "RC4", "DES", "3DES", "MD5"]
                if cipher and any(weak in cipher[0].upper() for weak in weak_ciphers):
                    result["issues"].append(f"INSECURE CIPHER: {cipher[0]}")

                return result

    except ssl.SSLError as e:
        return {
            "ssl_enabled": True,
            "error": f"SSL Error: {str(e)}",
            "issues": ["SSL handshake falló - possible weak configuration"]
        }
    except socket.timeout:
        return {"ssl_enabled": False, "error": "Conexión timeout"}
    except ConexiónRefusedError:
        return {"ssl_enabled": False, "error": "Conexión refused"}
    except Exception as e:
        return {"ssl_enabled": False, "error": str(e)}


def get_ssl_grade(ssl_info):
    """
    Asigna una calificación de seguridad basada en el análisis SSL/TLS.
    """
    if not ssl_info.get("ssl_enabled", False):
        return "N/A", "No SSL"

    issues = ssl_info.get("issues", [])
    
    if not issues and ssl_info.get("cert_expired", False) is False:
        if ssl_info.get("tls_version", "").startswith("TLSv1.3"):
            return "A+", "Excellent"
        elif ssl_info.get("tls_version", "").startswith("TLSv1.2"):
            return "A", "Good"
        elif ssl_info.get("cipher_strength", 0) >= 256:
            return "A", "Good"
        return "B", "Acceptable"
    
    if any("INSECURE" in issue for issue in issues):
        return "F", "Critical - Insecure"
    
    if ssl_info.get("cert_expired", False):
        return "F", "Certificate Expired"
    
    if len(issues) > 0:
        return "C", "Needs Improvement"
    
    return "B", "Acceptable"

