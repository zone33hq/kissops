FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY . ./

ENV PYTHONUNBUFFERED=1
EXPOSE 8000
# Three workers: gunicorn's default is one, and the traffic bot's /slow/ page
# sleeps 2-6s, so with one worker every other request queued behind it — the
# uptime check on / included, which then reported up to 5s of latency the shop
# did not really have.
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "3", "demo.wsgi:application"]
