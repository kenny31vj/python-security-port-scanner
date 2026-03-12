import socket


def buscar_servicio(puerto):
    """
    Busca el servicio asociado a un puerto específico.
    Primero consulta una lista de puertos comunes, luego la base de datos del sistema.
    """
    
    puertos_comunes = {
        # Puertos de correo y transferencia de archivos
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        53: "DNS",
        67: "DHCP",
        68: "DHCP",
        69: "TFTP",
        80: "HTTP",
        110: "POP3",
        119: "NNTP",
        123: "NTP",
        137: "NetBIOS",
        138: "NetBIOS",
        139: "SMB",
        143: "IMAP",
        161: "SNMP",
        162: "SNMP Trap",
        179: "BGP",
        194: "IRC",
        389: "LDAP",
        443: "HTTPS",
        445: "SMB",
        465: "SMTPS",
        514: "Syslog",
        515: "LPD",
        520: "RIP",
        587: "SMTP Submission",
        636: "LDAPS",
        993: "IMAPS",
        995: "POP3S",
        
        # Bases de datos
        1433: "MSSQL",
        1521: "Oracle DB",
        3306: "MySQL",
        5432: "PostgreSQL",
        6379: "Redis",
        27017: "MongoDB",
        
        # Servicios web y desarrollo
        3000: "Servidor Desarrollo",
        3128: "Proxy Squid",
        4000: "Servidor Desarrollo",
        4567: "Sinatra",
        5000: "Flask",
        5001: "Servidor Desarrollo",
        8000: "HTTP Alternativo",
        8008: "HTTP Alternativo",
        8080: "Proxy HTTP",
        8081: "HTTP Alternativo",
        8086: "InfluxDB",
        8088: "Hadoop",
        8089: "Splunk",
        8090: "HTTP Alternativo",
        8443: "HTTPS Alternativo",
        8888: "Jupyter",
        9000: "SonarQube",
        
        # Panel de control
        2082: "cPanel",
        2083: "cPanel SSL",
        2086: "WHM",
        2087: "WHM SSL",
        2222: "DirectAdmin",
        
        # Enterprise
        2181: "Zookeeper",
        2483: "Oracle SSL",
        2484: "Oracle SSL",
        3690: "Subversion",
        4444: "Metasploit",
        4848: "Glassfish",
        5601: "Kibana",
        5672: "RabbitMQ",
        5900: "VNC",
        5985: "WinRM",
        5986: "WinRM SSL",
        6667: "IRC",
        7001: "WebLogic",
        7002: "WebLogic SSL",
        9042: "Cassandra",
        9092: "Kafka",
        9200: "Elasticsearch",
        9418: "Git",
        
        # Servicios adicionales de seguridad
        88: "Kerberos",
        389: "LDAP",
        636: "LDAPS",
        1723: "PPTP",
        1812: "RADIUS",
        1813: "RADIUS Accounting",
        2049: "NFS",
        3128: "Squid",
        3389: "RDP",
        5000: "UPnP",
        5060: "SIP",
        8443: "HTTPS Alternativo",
        
        # IoT y dispositivos
        1883: "MQTT",
        5683: "CoAP",
        
        # OT/Industrial
        102: "S7comm",
        502: "Modbus",
        44818: "EtherNet/IP",
    }

    # Primero buscar en lista manual de puertos comunes
    if puerto in puertos_comunes:
        return puertos_comunes[puerto]

    # Luego intentar con la base de datos del sistema
    try:
        servicio = socket.getservbyport(puerto)
        return servicio.upper()
    except OSError:
        return "Desconocido"
