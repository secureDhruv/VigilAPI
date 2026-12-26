FROM python:3.12-slim

WORKDIR /app

RUN pip install --no-cache-dir fastapi uvicorn

COPY lab_target.py .

EXPOSE 9000

CMD ["uvicorn", "lab_target:app", "--host", "0.0.0.0", "--port", "9000"]