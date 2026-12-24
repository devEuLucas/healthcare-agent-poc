# One image for the Doctor API, Patient API, seed job and Streamlit UI.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .
RUN useradd --create-home --uid 10001 app && mkdir -p /app/data && chown -R app:app /app
USER app

EXPOSE 8001 8002 8501
CMD ["python", "-m", "uvicorn", "services.doctor_api.main:app", "--host", "0.0.0.0", "--port", "8001"]
