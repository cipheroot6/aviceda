with open("backend/main.py", "r") as f:
    content = f.read()

content = content.replace("pdf_bytes = report.generate_technical_pdf(sessions[0])", "pdf_bytes = await asyncio.to_thread(report.generate_technical_pdf, sessions[0])")
content = content.replace("pdf_bytes = report.generate_executive_pdf(row)", "pdf_bytes = await asyncio.to_thread(report.generate_executive_pdf, row)")
content = content.replace("pdf_bytes = report.generate_technical_pdf(row)", "pdf_bytes = await asyncio.to_thread(report.generate_technical_pdf, row)")
content = content.replace("html_content = report.generate_html_report(row)", "html_content = await asyncio.to_thread(report.generate_html_report, row)")

with open("backend/main.py", "w") as f:
    f.write(content)

