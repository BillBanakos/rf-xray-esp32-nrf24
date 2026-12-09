# Single-container Docker image for RF X-ray (ESP32 + nRF24L01+PA+LNA)
# Only the firmware (firmware/rx_esp32) is flashed to the ESP32; the entire UI & decoder runs here.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    RFXRAY_WEB=1 \
    RFXRAY_WEB_PORT=8988 \
    RFXRAY_AUTO_SIM=1

WORKDIR /rfxray

# Install lightweight runtime dependencies for Matplotlib WebAgg + Serial + NumPy
COPY app/requirements.txt ./app/requirements.txt
RUN pip install --no-cache-dir -r app/requirements.txt

# Copy app + offline OUI vendor database (31k MAC prefixes)
COPY app/ ./app/

RUN mkdir -p /rfxray/app/recordings /rfxray/app/screenshots

EXPOSE 8988

CMD ["python", "app/show.py", "--web"]
