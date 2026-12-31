FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY manage.py ./
COPY ultidem_example ./ultidem_example
EXPOSE 4008
CMD ["python", "manage.py", "runserver", "0.0.0.0:4008"]
