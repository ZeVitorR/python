import base64
import io
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from pypdf import PdfReader, PdfWriter

app = FastAPI(title="PDF Password Protector API")

# Definindo o formato dos dados que a API vai receber
class PDFRequest(BaseModel):
    pdf_base64: str
    password: str

# Definindo o formato dos dados que a API vai responder
class PDFResponse(BaseModel):
    pdf_base64_protected: str

@app.post("/protect-pdf", response_model=PDFResponse)
async def protect_pdf(request: PDFRequest):
    try:
        # 1. Decodificar o Base64 enviado pelo usuário para bytes
        pdf_bytes = base64.b64decode(request.pdf_base64)
    except Exception:
        raise HTTPException(status_code=400, detail="String Base64 inválida.")

    try:
        # 2. Ler o PDF a partir dos bytes na memória
        input_stream = io.BytesIO(pdf_bytes)
        reader = PdfReader(input_stream)
        writer = PdfWriter()

        # Copiar todas as páginas do PDF original para o novo PDF
        for page in reader.pages:
            writer.add_page(page)

        # 3. Criptografar o PDF com a senha fornecida
        # O PyPDF usa criptografia AES-256 por padrão nas versões mais recentes
        writer.encrypt(request.password)

        # 4. Salvar o PDF criptografado em um buffer de memória
        output_stream = io.BytesIO()
        writer.write(output_stream)
        protected_pdf_bytes = output_stream.getvalue()

        # 5. Converter o PDF protegido de volta para Base64
        protected_base64 = base64.b64encode(protected_pdf_bytes).decode('utf-8')

        return PDFResponse(pdf_base64_protected=protected_base64)

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Erro ao processar o PDF: {str(e)}")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)