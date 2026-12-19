FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY requirements*.txt ./
RUN pip install -r requirements.txt && python -m spacy download en_core_web_sm
RUN groupadd -r gateway && useradd -r -g gateway gateway
COPY gateway gateway
COPY data data
COPY web web
USER gateway
EXPOSE 8000
CMD ["uvicorn","gateway.main:create_app","--factory","--host","0.0.0.0","--port","8000","--workers","1","--no-proxy-headers","--no-access-log"]
