FROM python:3.12-slim
WORKDIR /app
COPY requirements.lock pyproject.toml LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir -r requirements.lock && pip install --no-deps . && useradd --uid 10001 --create-home ankhor
USER 10001:10001
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
CMD ["ankhor-inspect"]
