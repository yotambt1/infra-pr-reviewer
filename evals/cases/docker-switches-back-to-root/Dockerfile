FROM python:3.13-slim
RUN useradd -u 10001 app
USER app
COPY app.py /app/
USER root
CMD ["python", "/app/app.py"]
