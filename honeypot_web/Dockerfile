FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY app.py /app/app.py

# The honeypot listens on port 5010 by default in app.py. Expose that port
# so Docker port mappings can target the correct container port.
EXPOSE 5010
CMD ["python", "app.py"]