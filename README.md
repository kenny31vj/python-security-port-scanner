# Escáner de Puertos de Seguridad - Analizador Avanzado de Vulnerabilidades de Red

![Python](https://img.shields.io/badge/Python-3.8+-blue.svg)
![License](https://img.shields.io/badge/License-MIT-green.svg)
![Security](https://img.shields.io/badge/Security-Tool-red.svg)

**Escáner de Puertos de Seguridad** es una herramienta avanzada de escaneo de puertos y análisis de vulnerabilidades diseñada para profesionales de ciberseguridad. Ofrece capacidades de detección de servicios, análisis SSL/TLS, fingerprinting de SO y verificación de configuraciones inseguras.

## Características Principales

### Escaneo Avanzado
- **Escaneo de puertos TCP** con hilos paralelos (hasta 200 hilos)
- **Detección automática de servicios** (más de 80 puertos comunes)
- **Banner grabbing** para identificar versiones de software
- **Análisis HTTP/HTTPS** con detección de métodos peligrosos

### Análisis de Seguridad
- **Análisis SSL/TLS** completo (versiones, cifrados, certificados)
- **Detección de vulnerabilidades** mediante API del NIST (CVEs)
- **Verificación de configuraciones inseguras** (FTP anónimo, Telnet, etc.)
- **Clasificación de riesgos** por puerto (ALTO, MEDIO, BAJO)

### Fingerprinting y Reportes
- **Detección de Sistema Operativo** por banners y TTL
- **Generación de reportes PDF** profesionales
- **Logging de seguridad** para auditorías
- **Resumen ejecutivo** con recomendaciones

## Estructura del Proyecto

```
python-security-port-scanner/
├── scanner.py              # Script principal
├── api_lookup.py           # Detección de servicios por puerto
├── banner.py               # Banner grabbing
├── http_probe.py           # Análisis HTTP/HTTPS
├── risk_analysis.py        # Análisis de riesgos
├── vulnerability_lookup.py # Búsqueda de CVEs
├── report.py               # Generación de reportes PDF
├── ssl_analyzer.py         # Análisis SSL/TLS
├── os_fingerprint.py       # Fingerprinting de SO
├── security_checks.py      # Verificaciones de seguridad
├── requisitos.txt        # Dependencias
└── README.md               # Esta documentación
```

## Instalación

### Requisitos Previos
- Python 3.8 o superior
- pip (gestor de paquetes de Python)

### Instalación de Dependencias

```
bash
# Clonar el repositorio
git clone https://github.com/kenny31vj/python-security-port-scanner.git
cd python-security-port-scanner


### Dependencias Principales
- `reportlab` - Generación de PDFs
- `tqdm` - Barras de progreso
- `requests` - Consultas a APIs

## Uso Básico

### Escaneo Simple
```bash
py scanner.py --target 192.168.1.1
```

### Escaneo Completo con Todas las Funciones
```bash
py scanner.py --target 192.168.1.1 --security-checks --os-detect --ports common
```

### Escaneo de Rango Personalizado
```bash
py scanner.py --target example.com --start-port 1 --end-port 1000 --threads 100
```

## Opciones de Línea de Comandos

| Opción | Descripción | Valor por Defecto |
|--------|-------------|-------------------|
| `--target` | IP, hostname o red (CIDR) | **Requerido** |
| `--start-port` | Puerto inicial | 1 |
| `--end-port` | Puerto final | 1024 |
| `--ports` | Rango predefinido: `common`, `all`, `quick` | `common` |
| `--threads` | Número de hilos paralelos | 200 |
| `--timeout` | Timeout de conexión (segundos) | 1.0 |
| `--os-detect` | Habilitar fingerprinting de SO | False |
| `--security-checks` | Ejecutar verificaciones de seguridad | False |
| `--verbose`, `-v` | Salida detallada | False |

## Módulos de Seguridad

### 1. **SSL/TLS Analyzer** (`ssl_analyzer.py`)
- Detecta versiones inseguras (SSLv3, TLSv1.0, TLSv1.1)
- Analiza certificados (expiración, firma)
- Verifica cifrados débiles (RC4, DES, 3DES)
- Asigna calificación de seguridad (A+ a F)

### 2. **OS Fingerprinting** (`os_fingerprint.py`)
- Análisis de banners HTTP, SSH, FTP
- Detección por TTL (Time To Live)
- Identificación de Linux/Windows/Network Devices

### 3. **Security Checks** (`security_checks.py`)
- **FTP anónimo** - Verifica acceso sin autenticación
- **Telnet** - Detecta conexiones en texto plano
- **SMB signing** - Verifica protección contra MITM
- **SNMP comunidades por defecto** (public, private)
- **RDP NLA** - Verifica Network Level Authentication
- **Métodos HTTP peligrosos** (PUT, DELETE, TRACE)

### 4. **Vulnerability Lookup** (`vulnerability_lookup.py`)
- Consulta API del NIST (National Vulnerability Database)
- Devuelve CVEs relevantes para cada servicio
- Incluye severidad y descripción

## Reportes Generados

La herramienta genera dos tipos de salida:

### 1. **Reporte PDF** (`scan_report_[TARGET].pdf`)
- Tabla detallada de puertos abiertos
- Información de SSL/TLS
- Problemas de seguridad detectados
- Recomendaciones específicas
- Resumen ejecutivo de riesgos

### 2. **Log de Seguridad** (`security_scan_[TARGET]_[TIMESTAMP].log`)
- Registro completo de actividades
- Timestamps para auditoría
- Errores y advertencias
- Información de debugging

## Ejemplos Prácticos

### Ejemplo 1: Auditoría de Seguridad Completa
```
bash
py scanner.py --target 192.168.1.100 \
  --ports common \
  --security-checks \
  --os-detect \
  --threads 150 \
  --verbose
```

### Ejemplo 2: Escaneo Rápido de Red
```bash
py scanner.py --target 192.168.1.0/24 \
  --ports quick \
  --timeout 0.5 \
  --threads 300
```

### Ejemplo 3: Análisis de Servidor Web
```
bash
py scanner.py --target example.com \
  --start-port 80 \
  --end-port 443 \
  --security-checks
```

## Consideraciones de Seguridad y Ética

### Uso Responsable
1. **Solo escanea sistemas que poseas o tengas permiso explícito para probar**
2. **No uses esta herramienta para actividades ilegales**
3. **Respeta las políticas de uso aceptable de redes**

### Limitaciones Técnicas
- Solo escanea puertos TCP (no UDP)
- Timeouts pueden afectar la precisión en redes lentas
- Algunas verificaciones requieren acceso a internet (API NIST)

## Solución de Problemas

### Error: "AttributeError: 'int' object has no attribute 'get'"
**Solución:** Asegúrate de tener la última versión del código. Este error fue corregido en la versión actual.

### Error: "No module named 'reportlab'"
**Solución:** Instala las dependencias:
```bash
pip install reportlab tqdm requests
```

### Error: "Connection timeout"
**Solución:** Aumenta el timeout:
```
bash
py scanner.py --target ejemplo.com --timeout 3.0
```

## Contribuciones

Las contribuciones son bienvenidas. Por favor:

1. Haz fork del repositorio
2. Crea una rama para tu feature (`git checkout -b feature/AmazingFeature`)
3. Commit tus cambios (`git commit -m 'Add some AmazingFeature'`)
4. Push a la rama (`git push origin feature/AmazingFeature`)
5. Abre un Pull Request

## Licencia

Este proyecto está bajo la Licencia MIT. Ver el archivo `LICENSE` para más detalles.

## Autor
**KENNY JEREZ** 
**Escáner de Puertos de Seguridad** Proyecto desarrollado como herramienta educativa de ciberseguridad.

## Agradecimientos

- **NIST National Vulnerability Database** por la API de CVEs
- **ReportLab** por la generación de PDFs
- **Comunidad de seguridad** por las mejores prácticas

---

**ADVERTENCIA:** Esta herramienta es solo para fines educativos y de pruebas autorizadas. El uso indebido puede violar leyes locales e internacionales.
