# 쓰리웨이 AI 노출 진단 - 시놀로지 Container Manager용 이미지
FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# 진단 이력(DB)이 담기는 폴더 - 아래 docker-compose.yml에서 나스의 실제 폴더와 연결(마운트)한다.
VOLUME ["/app/data"]

EXPOSE 5000

CMD ["gunicorn", "-w", "2", "-b", "0.0.0.0:5000", "--timeout", "60", "app:app"]
