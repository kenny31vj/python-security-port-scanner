import socket
import argparse
import logging
import ipaddress
import re
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from tqdm import tqdm
from datetime import datetime

from http_probe import http_probe
from vulnerability_lookup import verificar_cve
from banner import grab_banner
from api_lookup import buscar_servicio
from risk_analysis import analyze_riesgo
from report import generate_pdf_report
from ssl_analyzer import analyze_ssl_tls, get_ssl_grade
from os_fingerprint import analyze_remote_behavior, icmp_fingerprint
from security_checks import run_security_checks


# Configurar registro de seguridad
def setup_security_logging(objetivo):
    nombre_archivo_log = f"registro_seguridad_{objetivo}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
    
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(levelname)s - %(message)s',
        handlers=[
            logging.FileHandler(nombre_archivo_log, encoding='utf-8'),
            logging.StreamHandler()
        ]
    )
    return logging.getLogger(__name__)


def validar_objetivo(objetivo):
    try:
        ipaddress.ip_address(objetivo)
        return True, "Direccion IP valida", objetivo
    except ValueError:
        pass
    
    patron_nombre_host = r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$'
    
    if re.match(patron_nombre_host, objetivo):
        try:
            socket.gethostbyname(objetivo)
            return True, "Nombre de host valido", objetivo
        except socket.gaierror:
            return False, f"No se puede resolver: {objetivo}", None
    
    try:
        red = ipaddress.ip_network(objetivo, strict=False)
        return True, f"Rango de red: {red}", str(red.network_address)
    except ValueError:
        pass
    
    return False, f"Formato invalido: {objetivo}", None


def escanear_puerto(ip, puerto, registrador):
    resultado = None
    
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1)
        resultado_conexion = s.connect_ex((ip, puerto))
        
        if resultado_conexion == 0:
            registrador.info(f"Puerto {puerto} abierto en {ip}")
            
            servicio = buscar_servicio(puerto)
            banner = grab_banner(ip, puerto)

            info_http = None
            if servicio in ["HTTP", "HTTPS", "HTTP Proxy", "HTTP Alt", "HTTPS Alt"]:
                banner = http_probe(ip, puerto)
                info_http = banner

            info_ssl = None
            calificacion_ssl = "N/A"
            if servicio in ["HTTPS", "FTPS", "IMAPS", "POP3S", "LDAPS", "SMTPS"]:
                info_ssl = analyze_ssl_tls(ip, puerto)
                calificacion_ssl, _ = get_ssl_grade(info_ssl)

            riesgo, solucion = analyze_riesgo(puerto)
            info_cve = verificar_cve(servicio)

            s.close()

            print(f"[+] Puerto: {puerto:5d} | {servicio:15s} | Riesgo: {riesgo}")

            resultado = {
                "puerto": puerto,
                "servicio": servicio,
                "banner": banner,
                "riesgo": riesgo,
                "solucion": solucion,
                "cve": info_cve,
                "info_ssl": info_ssl,
                "calificacion_ssl": calificacion_ssl,
                "info_http": info_http
            }
        else:
            s.close()
            
    except socket.timeout:
        pass
    except socket.error:
        pass
    except Exception as e:
        registrador.error(f"Error escaneando puerto {puerto}: {e}")
    
    return resultado


def main():
    print("""
╔═══════════════════════════════════════════════════════════╗
║     ESCANER DE PUERTOS DE SEGURIDAD - VERSION 2.0        ║
║     Analizador Automatico de Vulnerabilidades de Red        ║
╚═══════════════════════════════════════════════════════════╝
    """)
    
    if len(sys.argv) > 1:
        objetivo = sys.argv[1]
    else:
        objetivo = input("Ingresa la IP o dominio a escanear: ").strip()
    
    if not objetivo:
        print("[-] Error: Debes ingresar una IP o dominio")
        return
    
    es_valido, mensaje, objetivo_limpio = validar_objetivo(objetivo)
    if not es_valido:
        print(f"[-] ERROR: {mensaje}")
        return
    
    print(f"[✓] Objetivo validado: {objetivo_limpio}")
    print(f"[i] Iniciando escaneo completo...\n")
    
    registrador = setup_security_logging(objetivo_limpio)
    registrador.info(f"Iniciando escaneo en objetivo: {objetivo_limpio}")
    
    puertos = [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 
        1723, 3306, 3389, 5432, 5900, 8080, 8443, 9200, 27017,
        7, 9, 13, 26, 37, 79, 81, 88, 106, 113, 119, 144, 179, 199, 389, 427, 
        444, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 
        1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1755, 1900, 2000, 2001, 
        2049, 2121, 2717, 3000, 3128, 3300, 3986, 4899, 5000, 5009, 5051, 5060,
        5101, 5190, 5357, 5631, 5666, 5800, 6000, 6001, 6646, 7070, 8008, 8009, 
        8081, 8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156
    ]
    puertos = sorted(list(set(puertos)))
    
    print(f"[*] Escaneando {len(puertos)} puertos comunes...\n")
    
    resultados = []
    
    tiempo_inicio = datetime.now()
    
    with ThreadPoolExecutor(max_workers=200) as ejecutor:
        futuros = {ejecutor.submit(escanear_puerto, objetivo_limpio, puerto, registrador): puerto for puerto in puertos}

        for futuro in tqdm(as_completed(futuros), total=len(futuros), desc="Escaneando"):
            try:
                resultado = futuro.result()
                if resultado:
                    resultados.append(resultado)
            except Exception as e:
                pass
    
    duracion_escaneo = (datetime.now() - tiempo_inicio).total_seconds()
    
    print(f"\n[✓] Escaneo completado en {duracion_escaneo:.2f} segundos")
    print(f"[✓] Se encontraron {len(resultados)} puertos abiertos\n")
    
    info_so = None
    if resultados:
        print("[*] Ejecutando identificacion de sistema operativo...")
        
        puertos_comunes = [80, 443, 22, 21, 8080]
        puerto_so = None
        
        for rp in resultados:
            if rp['puerto'] in puertos_comunes:
                puerto_so = rp['puerto']
                break
        
        if not puerto_so:
            puerto_so = resultados[0]['puerto']
        
        info_so = analyze_remote_behavior(objetivo_limpio, puerto_so)
        icmp_fingerprint(objetivo_limpio)
        
        print(f"[✓] Sistema Operativo: {info_so.get('os_guess', 'Desconocido')}\n")
    
    problemas_seguridad = []
    if resultados:
        print("[*] Ejecutando verificaciones de seguridad...")
        
        puertos_abiertos = [r['puerto'] for r in resultados]
        problemas_seguridad = run_security_checks(objetivo_limpio, puertos_abiertos)
        
        if problemas_seguridad:
            print(f"\n[!] Se encontraron {len(problemas_seguridad)} problemas de seguridad:\n")
            for problema in problemas_seguridad:
                print(f"    [{problema['status']}] Puerto {problema['port']}: {problema['message']}")
        else:
            print("[✓] No se detectaron problemas de seguridad criticos\n")
    
    print("[*] Generando reporte PDF...")
    generate_pdf_report(objetivo_limpio, resultados, info_so, problemas_seguridad)
    
    print(f"\n{'='*65}")
    print(f"                    RESUMEN DEL ESCANEO")
    print(f"{'='*65}")
    print(f"  Objetivo: {objetivo_limpio}")
    print(f"  Duracion: {duracion_escaneo:.2f} segundos")
    print(f"  Puertos abiertos: {len(resultados)}")
    print(f"  Problemas de seguridad: {len(problemas_seguridad)}")
    
    if resultados:
        print(f"\n  PUERTOS ABIERTOS DETECTADOS:")
        print(f"  {'-'*60}")
        for r in resultados:
            ssl_info = f" | SSL: {r.get('calificacion_ssl', 'N/A')}" if r.get('calificacion_ssl') != 'N/A' else ""
            print(f"    Puerto {r['puerto']:5d} | {r['servicio']:18s} | {r['riesgo']}{ssl_info}")
    
    if problemas_seguridad:
        print(f"\n  PROBLEMAS DE SEGURIDAD ENCONTRADOS:")
        print(f"  {'-'*60}")
        for problema in problemas_seguridad:
            print(f"    [!] {problema['check']}: {problema['message']}")
    
    print(f"\n{'='*65}")
    print(f"  Escaneo finalizado. Revisa el archivo PDF generado.")
    print(f"{'='*65}\n")


if __name__ == "__main__":
    main()
