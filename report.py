from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.enums import TA_LEFT, TA_CENTER
from reportlab.lib.pagesizes import letter
from datetime import datetime


def generate_pdf_report(objetivo, results, os_info=None, seguridad_issues=None):
    """
    Genera un reporte PDF completo con toda la información del escaneo.
    """
    # Preparar nombre de archivo
    safe_objetivo = objetivo.replace("/", "_").replace("\\", "_")
    filename = f"escanear_report_{safe_objetivo}.pdf"

    pdf = SimpleDocTemplate(filename, pagesize=letter, topMargin=30, bottomMargin=30)

    # Estilos
    title_style = ParagraphStyle(
        name="Title",
        fontSize=16,
        leading=20,
        alignment=TA_CENTER,
        spaceAfter=20,
        textColor=colors.darkblue,
    )

    subtitle_style = ParagraphStyle(
        name="Subtitle",
        fontSize=12,
        leading=14,
        alignment=TA_LEFT,
        spaceAfter=10,
        textColor=colors.darkgrey,
    )

    section_style = ParagraphStyle(
        name="Section",
        fontSize=14,
        leading=16,
        alignment=TA_LEFT,
        spaceAfter=10,
        spaceBefore=15,
        textColor=colors.darkblue,
    )

    header_style = ParagraphStyle(
        name="HeaderText",
        fontSize=9,
        leading=11,
        alignment=TA_LEFT,
        textColor=colors.whitesmoke,
    )

    table_style_paragraph = ParagraphStyle(
        name="TableText",
        fontSize=8,
        leading=10,
        alignment=TA_LEFT,
        spaceAfter=0,
        spaceBefore=0,
    )

    # Contenido del PDF
    story = []

    # Título
    title = Paragraph("ESCANEO DE SEGURIDAD", title_style)
    story.append(title)

    # Información del escaneo
    escanear_info = Paragraph(
        f"<b>Objetivo:</b> {objetivo}<br/>"
        f"<b>Fecha:</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}<br/>"
        f"<b>Puertos Abiertos:</b> {len(results)}",
        subtitle_style
    )
    story.append(escanear_info)
    story.append(Spacer(1, 20))

    # Sección de información del SO
    if os_info:
        story.append(Paragraph("Sistema Operativo Detectado", section_style))
        
        os_data = [
            [Paragraph("<b>SO:</b>", table_style_paragraph), 
             Paragraph(str(os_info.get('os_guess', 'Unknown')), table_style_paragraph)],
            [Paragraph("<b>Confianza:</b>", table_style_paragraph), 
             Paragraph(str(os_info.get('confidence', 'Low')), table_style_paragraph)],
        ]
        
        os_table = Table(os_data, colWidths=[150, 350])
        os_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.lightgrey),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
        ]))
        story.append(os_table)
        story.append(Spacer(1, 15))

    # Sección de problemas de seguridad
    if seguridad_issues:
        story.append(Paragraph("Problemas de Seguridad Encontrados", section_style))
        
        issue_data = [[Paragraph(h, header_style) for h in ["Control", "Puerto", "Estado", "Detalles"]]]
        
        for issue in seguridad_issues:
            issue_data.append([
                Paragraph(str(issue.get('check', '')), table_style_paragraph),
                Paragraph(str(issue.get('port', '')), table_style_paragraph),
                Paragraph(str(issue.get('status', '')), table_style_paragraph),
                Paragraph(str(issue.get('message', ''))[:80], table_style_paragraph),
            ])
        
        issue_table = Table(issue_data, colWidths=[100, 50, 70, 280])
        issue_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.darkred),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.black),
            ('FONTSIZE', (0, 0), (-1, -1), 8),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.lightgrey])
        ]))
        story.append(issue_table)
        story.append(Spacer(1, 15))

    # Sección de puertos abiertos
    story.append(Paragraph("Puertos Abiertos Detectados", section_style))

    # Cabecera de la tabla
    data = [[Paragraph(h, header_style) for h in ["Puerto", "Servicio", "Riesgo", "SSL", "Banner", "Solucion"]]]

    # Datos de puertos
    if not results:
        data.append([Paragraph("No se detectaron puertos abiertos", table_style_paragraph)] + [Paragraph("-", table_style_paragraph)] * 5)
    else:
        for r in results:
            # Usar las claves correctas del diccionario
            ssl_grade = r.get('calificacion_ssl', 'N/A')
            
            # Obtener banner
            banner = r.get('banner', '')
            if banner and len(str(banner)) > 50:
                banner = str(banner)[:50] + '...'
            
            # Obtener solucion
            solucion = r.get('solucion', '')
            if solucion and len(str(solucion)) > 60:
                solucion = str(solucion)[:60] + '...'

            data.append([
                Paragraph(str(r.get('puerto', '')), table_style_paragraph),
                Paragraph(str(r.get('servicio', '')), table_style_paragraph),
                Paragraph(str(r.get('riesgo', '')), table_style_paragraph),
                Paragraph(str(ssl_grade), table_style_paragraph),
                Paragraph(str(banner) if banner else '-', table_style_paragraph),
                Paragraph(str(solucion) if solucion else '-', table_style_paragraph)
            ])

    # Ancho de columnas
    col_widths = [40, 70, 80, 50, 180, 140]

    # Crear tabla
    table = Table(data, colWidths=col_widths)
    table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.darkgrey),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.black),
        ('FONTSIZE', (0, 0), (-1, -1), 7),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.lightgrey])
    ]))

    story.append(table)

    # Resumen de riesgo
    story.append(Spacer(1, 20))
    story.append(Paragraph("Resumen de Riesgos", section_style))
    
    # Contar puertos por nivel de riesgo
    riesgo_counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    for r in results:
        riesgo = str(r.get('riesgo', ''))
        if 'HIGH' in riesgo:
            riesgo_counts["HIGH"] += 1
        elif 'MEDIUM' in riesgo:
            riesgo_counts["MEDIUM"] += 1
        elif 'LOW' in riesgo:
            riesgo_counts["LOW"] += 1
        else:
            riesgo_counts["UNKNOWN"] += 1
    
    summary_data = [
        [Paragraph(f"<b>{riesgo_counts['HIGH']}</b>", table_style_paragraph), 
         Paragraph("Alto Riesgo", table_style_paragraph)],
        [Paragraph(f"<b>{riesgo_counts['MEDIUM']}</b>", table_style_paragraph), 
         Paragraph("Riesgo Medio", table_style_paragraph)],
        [Paragraph(f"<b>{riesgo_counts['LOW']}</b>", table_style_paragraph), 
         Paragraph("Bajo Riesgo", table_style_paragraph)],
        [Paragraph(f"<b>{riesgo_counts['UNKNOWN']}</b>", table_style_paragraph), 
         Paragraph("Riesgo Desconocido", table_style_paragraph)],
    ]
    
    summary_table = Table(summary_data, colWidths=[100, 200])
    summary_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, -1), colors.lightgrey),
        ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
        ('ALIGN', (0, 0), (0, -1), 'CENTER'),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
        ('FONTSIZE', (0, 0), (-1, -1), 10),
    ]))
    story.append(summary_table)

    # Footer
    story.append(Spacer(1, 30))
    footer = Paragraph(
        f"<i>Reporte generado por Security Scanner v2.0</i><br/>"
        f"<i>Escaneo completado: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</i>",
        ParagraphStyle(name="Footer", fontSize=8, alignment=TA_CENTER, textColor=colors.grey)
    )
    story.append(footer)

    # Construir PDF
    pdf.build(story)

    print(f"[+] Reporte guardado: {filename}")
    return filename

