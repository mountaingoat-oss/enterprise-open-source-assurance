FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 EOSA_DATA_DIR=/data
WORKDIR /app
COPY dashboard/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY scripts /app/scripts
COPY dashboard /app/dashboard
RUN useradd --create-home --uid 10001 eosa && mkdir -p /data && chown -R eosa:eosa /app /data
USER eosa
EXPOSE 8000
CMD ["uvicorn", "dashboard.app:app", "--host", "0.0.0.0", "--port", "8000"]
