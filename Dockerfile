FROM python:3.12-slim

WORKDIR /app
COPY . /app
RUN python -m pip install --no-cache-dir /app

ENTRYPOINT ["promptshield"]
CMD ["redteam"]
