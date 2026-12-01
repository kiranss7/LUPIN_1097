# Dockerfile for PromptShield AI Security Assessment Platform
FROM python:3.11-slim

WORKDIR /app

# Ensure security boundaries: avoid running as root if desired, or run unprivileged
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PROMPTSHIELD_HOST=0.0.0.0 \
    PROMPTSHIELD_PORT=8000 \
    PROMPTSHIELD_SAMPLE_PORT=8001 \
    PROMPTSHIELD_SAMPLE_URL=http://127.0.0.1:8001 \
    PROMPTSHIELD_PROVIDER=mock

# Copy and install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application source code
COPY . .

# Expose Dashboard (8000) and Sample AI/RAG Target (8001)
EXPOSE 8000 8001

# Start the combined server (Dashboard on :8000 and Mock Target on :8001)
CMD ["python", "app.py"]
