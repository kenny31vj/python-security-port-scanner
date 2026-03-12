import socket
import re


def check_ftp_anonymous(ip, port=21):
    """Verifica si el servidor FTP permite acceso anonimo."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3)
        s.connect((ip, port))
        banner = s.recv(1024).decode(errors='ignore')
        s.send(b"USER anonymous\r\n")
        response = s.recv(1024).decode(errors='ignore')
        s.send(b"PASS anonymous@example.com\r\n")
        response2 = s.recv(1024).decode(errors='ignore')
        s.close()
        if "230" in response or "230" in response2:
            return True, "Anonymous FTP access ALLOWED - Critical security risk!"
        return False, "Anonymous FTP not allowed"
    except Exception as e:
        return False, f"Could not check: {str(e)}"


def check_telnet_authentication(ip, port=23):
    """Analiza si Telnet esta expuesto."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3)
        s.connect((ip, port))
        banner = s.recv(1024).decode(errors='ignore')
        s.close()
        if banner:
            return True, "Telnet is exposed - Credentials in PLAINTEXT"
        return False, "Telnet not accessible"
    except Exception as e:
        return False, "Telnet not running"


def check_smb_signing(ip, port=445):
    """Verifica si SMB tiene signing requerido."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3)
        s.connect((ip, port))
        s.send(b"\x00\x00\x00\x85\xff\x53\x4d\x42\x72\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
        response = s.recv(1024)
        s.close()
        if response:
            return True, "SMB exposed - Verify signing is required"
        return False, "SMB not accessible"
    except Exception as e:
        return False, "SMB not accessible"


def check_rdp_nla(ip, port=3389):
    """Verifica si RDP tiene Network Level Authentication."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3)
        s.connect((ip, port))
        s.send(b"\x03\x00\x00\x0b\x06\xd0\x00\x00\x00\x00\x00")
        response = s.recv(1024)
        s.close()
        if response and len(response) > 0:
            return True, "RDP exposed - Ensure NLA is enabled"
        return False, "RDP not accessible"
    except Exception as e:
        return False, "RDP not accessible"


def check_ssh_version(ip, port=22):
    """Verifica la version de SSH."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3)
        s.connect((ip, port))
        banner = s.recv(1024).decode(errors='ignore')
        s.close()
        issues = []
        if "SSH-1.99" in banner or "SSH-1.0" in banner:
            issues.append("SSHv1 detected - CRITICAL")
        if "OpenSSH" in banner:
            v_match = re.search(r'OpenSSH_(\d+)', banner)
            if v_match and int(v_match.group(1)) < 7:
                issues.append(f"Old OpenSSH version")
        if issues:
            return True, " / ".join(issues)
        return False, f"SSH: {banner.strip()[:30]}"
    except Exception as e:
        return False, "SSH not accessible"


def check_http_methods(ip, port=80):
    """Verifica metodos HTTP inseguros."""
    dangerous_methods = ["PUT", "DELETE", "TRACE", "CONNECT"]
    found = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3)
        s.connect((ip, port))
        s.send(b"OPTIONS / HTTP/1.1\r\nHost: " + ip.encode() + b"\r\n\r\n")
        response = s.recv(4096).decode(errors='ignore')
        s.close()
        if "Allow:" in response:
            for method in dangerous_methods:
                if method in response:
                    found.append(method)
        if found:
            return True, f"Dangerous methods: {', '.join(found)}"
        return False, "Only safe methods"
    except Exception as e:
        return False, "HTTP not accessible"


def run_security_checks(ip, open_ports):
    """Ejecuta verificaciones de seguridad."""
    results = []
    
    for port in open_ports:
        if port == 21:
            is_vuln, msg = check_ftp_anonymous(ip, port)
            if is_vuln:
                results.append({"check": "FTP Anonymous", "port": port, "status": "VULNERABLE", "message": msg})
        elif port == 23:
            is_vuln, msg = check_telnet_authentication(ip, port)
            if is_vuln:
                results.append({"check": "Telnet Plaintext", "port": port, "status": "VULNERABLE", "message": msg})
        elif port == 22:
            is_vuln, msg = check_ssh_version(ip, port)
            if is_vuln:
                results.append({"check": "SSH Version", "port": port, "status": "WARNING", "message": msg})
        elif port in [139, 445]:
            is_vuln, msg = check_smb_signing(ip, port)
            if is_vuln:
                results.append({"check": "SMB Signing", "port": port, "status": "WARNING", "message": msg})
        elif port == 3389:
            is_vuln, msg = check_rdp_nla(ip, port)
            if is_vuln:
                results.append({"check": "RDP NLA", "port": port, "status": "WARNING", "message": msg})
        elif port in [80, 8080, 8000, 443, 8443]:
            is_vuln, msg = check_http_methods(ip, port)
            if is_vuln:
                results.append({"check": "HTTP Methods", "port": port, "status": "WARNING", "message": msg})
    
    return results
