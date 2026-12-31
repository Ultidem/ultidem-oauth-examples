FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY main.py ultidem_verify.py age_check.py ./
COPY static ./static
EXPOSE 4009
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "4009"]
