FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app/backend

COPY backend/pyproject.toml backend/README.md ./
COPY backend/src ./src

RUN python -m pip install --upgrade pip && \
    pip install .

EXPOSE 8400

CMD ["sentinel-defense-lab-api"]
