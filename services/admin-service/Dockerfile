FROM python:3.11-slim

# VULN: Installing unnecessary tools that enable command injection
RUN apt-get update && apt-get install -y iputils-ping curl netcat-openbsd && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .

# VULN: Running as root
EXPOSE 5003
CMD ["python", "app.py"]
