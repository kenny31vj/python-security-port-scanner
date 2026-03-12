import socket
import random
import subprocess
import re


def tcp_os_fingerprint(ip, puerto=80):
    """
    Realiza fingerprinting del sistema operativo mediante analisis de TCP.
    Utiliza caracteristicas de las respuestas TCP para identificar el SO.
    """
    try:
        # Enviar paquetes TCP con diferentes flags para observar respuestas
        responses = {}
        
        # Test 1: SYN scan basico para obtener TTL
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        s.settimeout(3)
        
        # Intentamos obtener informacion mediante banner grabbing
        # y analisis de respuestas TCP
        s.close()
        
        # Metodo alternativo: Analisis de banner y comportamiento
        return analyze_remote_behavior(ip, puerto)
        
    except Exception as e:
        return {"os_guess": "Unknown", "confidence": "Low", "details": str(e)}


def analyze_remote_behavior(ip, puerto):
    """
    Analiza el comportamiento remoto para identificar el SO.
    """
    os_hints = []
    confidence = "Low"
    
    # Puerto comun para fingerprinting
    if puerto not in [80, 22, 21, 23, 25]:
        puerto = 80
    
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2)
        s.connect((ip, puerto))
        
        # Enviar solicitud HTTP basica
        if puerto in [80, 8080, 8000]:
            request = f"GET / HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\n\r\n"
            s.send(request.encode('ascii'))
            response = s.recv(1024).decode(errors='ignore')
            
            # Analizar headers para detectar SO
            response_lower = response.lower()
            
            if "server: nginx" in response_lower:
                os_hints.append("Linux (Nginx)")
                confidence = "Medium"
            elif "server: apache" in response_lower:
                os_hints.append("Linux/Unix (Apache)")
                confidence = "Medium"
            elif "server: microsoft" in response_lower or "server: iis" in response_lower:
                os_hints.append("Windows Server (IIS)")
                confidence = "Medium"
            elif "server: lighttpd" in response_lower:
                os_hints.append("Linux (Lighttpd)")
                confidence = "Medium"
            elif "server: caddy" in response_lower:
                os_hints.append("Linux/Windows (Caddy)")
                confidence = "Medium"
            elif "server: gunicorn" in response_lower or "server: python" in response_lower:
                os_hints.append("Linux (Python/FastAPI/Flask)")
                confidence = "Medium"
                
        # SSH fingerprinting
        elif puerto == 22:
            banner = s.recv(1024).decode(errors='ignore')
            if "OpenSSH" in banner:
                os_hints.append("Linux/Unix (OpenSSH)")
                confidence = "High"
                # Detectar version de OpenSSH
                if "7." in banner or "8." in banner or "9." in banner:
                    os_hints.append("Modern Linux distribution")
            elif "PuTTY" in banner:
                os_hints.append("Windows (PuTTY)")
                confidence = "High"
            elif "WinSCP" in banner:
                os_hints.append("Windows (WinSCP)")
                confidence = "High"
                
        # FTP fingerprinting
        elif puerto == 21:
            banner = s.recv(1024).decode(errors='ignore')
            if "vsftpd" in banner.lower():
                os_hints.append("Linux (vsftpd)")
                confidence = "High"
            elif "proftpd" in banner.lower():
                os_hints.append("Linux/Unix (ProFTPD)")
                confidence = "High"
            elif "microsoft" in banner.lower():
                os_hints.append("Windows Server (IIS FTP)")
                confidence = "High"
                
        s.close()
        
    except Exception as e:
        os_hints.append(f"Error: {str(e)}")
    
    if not os_hints:
        os_hints.append("Unknown")
    
    return {
        "os_guess": " / ".join(os_hints),
        "confidence": confidence,
        "method": "Banner analysis + Service fingerprinting"
    }


def icmp_fingerprint(ip):
    """
    Intenta obtener el TTL mediante ICMP para inferir el SO.
    """
    try:
        # Usar ping para obtener TTL
        result = subprocess.run(
            ['ping', '-n', '1', '-w', '500', ip],
            capture_output=True,
            text=True,
            timeout=3
        )
        
        output = result.stdout
        # Buscar TTL en la respuesta
        ttl_match = re.search(r'TTL[=<](\d+)', output, re.IGNORECASE)
        
        if ttl_match:
            ttl = int(ttl_match.group(1))
            
            # Inferir SO basado en TTL inicial
            if ttl <= 64:
                return "Linux/Unix (TTL suggests Linux kernel 2.4+)"
            elif ttl <= 128:
                return "Windows (TTL suggests Windows NT/2000/XP)"
            elif ttl <= 255:
                return "Network Device/Unix (TTL suggests older system)"
                
    except Exception as e:
        pass
    
    return "Unknown"
