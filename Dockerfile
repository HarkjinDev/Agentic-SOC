FROM python:3.11-slim
WORKDIR /app
COPY requirements.lock.txt .
RUN pip install --no-cache-dir -r requirements.lock.txt
COPY soc soc
COPY services services
COPY data data
RUN useradd --uid 10001 --create-home soc
USER soc
CMD ["uvicorn", "services.core.app:app", "--host", "0.0.0.0", "--port", "8000"]
