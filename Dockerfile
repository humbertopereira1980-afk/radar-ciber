FROM python:3.12-slim
WORKDIR /app
COPY server.py ./
COPY public ./public
ENV HOST=0.0.0.0 PORT=8787 DATA_DIR=/data PYTHONUNBUFFERED=1
RUN mkdir -p /data && useradd -r app && chown app /data
USER app
EXPOSE 8787
CMD ["python", "server.py"]
