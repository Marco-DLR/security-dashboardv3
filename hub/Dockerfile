FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /opt/yankuilotl
COPY hub /opt/yankuilotl/hub
RUN pip install --no-cache-dir /opt/yankuilotl/hub \
    && useradd --system --uid 10001 --create-home --home-dir /nonexistent --shell /usr/sbin/nologin yankuilotl
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=5 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/readyz', timeout=3)"
CMD ["uvicorn", "yankuilotl_hub.api:app", "--host", "0.0.0.0", "--port", "8080"]
