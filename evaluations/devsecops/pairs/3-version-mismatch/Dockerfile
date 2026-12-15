FROM python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
WORKDIR /app
COPY requirements.txt extra.lock ./
RUN pip install --no-cache-dir --require-hashes -r requirements.txt && pip install --no-cache-dir --require-hashes --no-deps -r extra.lock
COPY app.py .
