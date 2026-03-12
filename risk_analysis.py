def analyze_riesgo(puerto):
    """
    Analiza el riesgo de un puerto abierto y proporciona recomendaciones de seguridad.
    """
    
    # Riesgos altos - Servicios críticos o inseguros
    high_riesgo = {
        21: "CRITICAL: Disable FTP or use SFTP/FTPS",
        23: "CRITICAL: Disable Telnet - use SSH instead",
        135: "HIGH: Windows RPC - restrict access with firewall",
        139: "HIGH: NetBIOS - disable if not needed",
        445: "HIGH: SMB - restrict to internal networks only",
        3389: "HIGH: RDP - use VPN or restrict with firewall",
        1433: "HIGH: MSSQL - restrict to application servers only",
        3306: "HIGH: MySQL - bind to localhost or use SSL",
        5432: "HIGH: PostgreSQL - restrict network access",
        6379: "HIGH: Redis - enable authentication and bind localhost",
        27017: "HIGH: MongoDB - enable auth and restrict network",
        11211: "CRITICAL: Memcached - can be used for DDoS amplification",
        161: "HIGH: SNMP - use v3 and change default community",
        69: "CRITICAL: TFTP - often used for network boot attacks",
        53: "MEDIUM: DNS - ensure recursion is disabled",
        502: "CRITICAL: Modbus - OT/ICS seguridad riesgo",
        102: "CRITICAL: S7comm - Industrial system exposure",
        1883: "MEDIUM: MQTT - ensure authentication is enabled",
    }
    
    # Riesgos medios - Servicios que requieren configuración adicional
    medium_riesgo = {
        22: "MEDIUM: Use key-based authentication and disable root login",
        80: "MEDIUM: Consider using HTTPS",
        8080: "MEDIUM: Secure proxy configuration",
        8000: "MEDIUM: Dev server - don't expose to internet",
        3000: "MEDIUM: Dev server - restrict access",
        5000: "MEDIUM: Dev server - restrict access",
        8081: "MEDIUM: Alternative HTTP - secure or disable",
        5900: "MEDIUM: VNC - use SSH tunnel instead",
        25: "MEDIUM: Configure SMTP restrictions",
        110: "MEDIUM: Use POP3S instead",
        143: "MEDIUM: Use IMAPS instead",
        993: "MEDIUM: Ensure TLS is configured properly",
        995: "MEDIUM: Ensure TLS is configured properly",
        3690: "MEDIUM: Subversion - restrict access",
        9418: "MEDIUM: Git - don't expose publicly",
        5000: "MEDIUM: UPnP - disable if not needed",
        5060: "MEDIUM: SIP - protect against VoIP attacks",
    }
    
    # Riesgos bajos - Servicios generalmente seguros
    low_riesgo = {
        443: "LOW: Ensure TLS configuration is secure",
        8443: "LOW: Ensure TLS configuration is secure",
        2222: "LOW: Change default SSH puerto if needed",
        222: "LOW: Change default SSH puerto if needed",
    }
    
    # Puertos adicionales de seguridad crítica
    critical_puertos = {
        20: "FTP Data - Use SFTP instead",
        69: "TFTP - Disable if not needed",
        111: "RPC - Restrict access",
        515: "LPD - Disable if not needed",
        520: "RIP - Disable if not needed",
        514: "Syslog - Secure with TLS",
        512: "rexec - Disable",
        513: "rlogin - Disable",
        514: "rsh - Disable",
    }
    
    # Verificar primero riesgos críticos
    if puerto in high_riesgo:
        return "HIGH 🔴", high_riesgo[puerto]
    
    if puerto in medium_riesgo:
        return "MEDIUM 🟡", medium_riesgo[puerto]
    
    if puerto in low_riesgo:
        return "LOW 🟢", low_riesgo[puerto]
    
    # Servicios específicos con recomendaciones
    servicio_recommendations = {
        "FTP": "Use SFTP or FTPS instead",
        "Telnet": "Disable immediately - sends passwords in plaintext",
        "SSH": "Use key-based auth, disable root login",
        "HTTP": "Consider HTTPS",
        "HTTPS": "Ensure TLS 1.3 and strong ciphers",
        "SMB": "Disable if not needed, or use SMB signing",
        "RDP": "Use VPN, NLA, and limit access",
        "MySQL": "Bind to localhost, use SSL",
        "PostgreSQL": "Use SSL, restrict IP access",
        "MongoDB": "Enable authentication",
        "Redis": "Bind to localhost, enable requirepass",
        "Oracle": "Use SSL and strong passwords",
        "MSSQL": "Encrypt conexións, restrict access",
        "VNC": "Use SSH tunnel",
        "LDAP": "Use LDAPS (636) or LDAP over TLS",
        "Kerberos": "Ensure strong encryption",
        "SNMP": "Use v3, change community strings",
        "NFS": "Restrict to specific IPs",
        "FTP": "Use SFTP",
        "Telnet": "Use SSH",
        "HTTP": "Use HTTPS",
        "FTP": "Use SFTP",
    }
    
    return "UNKNOWN ⚪", "Review servicio configuration"


def get_cve_related_riesgo(servicio):
    """
    Proporciona información de riesgo basada en vulnerabilidades conocidas del servicio.
    """
    cve_riesgos = {
        "FTP": {
            "riesgo": "HIGH",
            "vulnerabilities": [
                "CVE-2021-41773 (Apache Path Traversal)",
                "Anonymous FTP access",
                "FTP Bounce attack"
            ],
            "recommendation": "Disable FTP, use SFTP"
        },
        "SMB": {
            "riesgo": "CRITICAL",
            "vulnerabilities": [
                "EternalBlue (MS17-010)",
                "SMBleed",
                "SMBGhost"
            ],
            "recommendation": "Disable SMBv1, apply patches"
        },
        "RDP": {
            "riesgo": "HIGH",
            "vulnerabilities": [
                "BlueKeep (CVE-2019-0708)",
                "DejaBlue",
                "RDP brute force"
            ],
            "recommendation": "Use NLA, VPN, limit attempts"
        },
        "SSH": {
            "riesgo": "MEDIUM",
            "vulnerabilities": [
                "Weak key exchange",
                "Old protocol versions"
            ],
            "recommendation": "Use strong key exchange algorithms"
        },
    }
    
    return cve_riesgos.get(servicio, None)

