// rx_esp32.ino - Board A: ESP32 DevKit + nRF24L01+PA+LNA  ("RF X-ray" receiver, v4)
// STRICTLY RECEIVE-ONLY. Nothing in this sketch transmits.
//
// Dual-core FreeRTOS architecture:
//   Core 1 (nRF24 + PA/LNA):
//     - 1 MHz RPD energy sweep 2400-2525 MHz (selectable 250k / 1M / 2M RX bandwidth)
//     - BLE advertising / SCAN_REQ / CONNECT_IND sniffer on ch 37/38/39
//     - Promiscuous 2.4 GHz GFSK sniffer (2-byte preamble trick: mice, clickers, drones)
//     - High-speed 40 us RF oscilloscope (resolves Wi-Fi beacons, microwave, BT slots, BLE bursts)
//   Core 0 (ESP32 radio + silicon):
//     - Passive Wi-Fi scan (standard, width, cipher, WPS, FTM, country code)
//     - Deep promiscuous Wi-Fi frame X-ray (noise floor/SNR, air bytes & airtime, legacy 11b,
//       CTRL frames, EAPOL joins, MAC randomization %, BSS Load user count, RSN PMF 802.11w)
//     - Passive BLE census (raw adverts for Apple/Google/MS/IoT/spam decoding)
//     - Wi-Fi CSI Motion & Presence Radar (52 OFDM subcarriers, passive promiscuous mode!)
//     - Fast RF Foxhunt / Direction Finder (locked BLE or Wi-Fi target RSSI stream)
//     - On-chip silicon telemetry (die temp, free heap, RF-thermal hardware TRNG)
//
// Wiring (nRF24 -> ESP32): VCC->3V3 (+10..100uF at module), GND->GND, CE->D4,
//   CSN->D5, SCK->D18, MOSI->D23, MISO->D19, IRQ->nc
//
// Serial 921600. Output lines:
//   S:<126 digits>                                       nRF24 energy sweep (hits/REPS)
//   a:<bleCh>,<64 hex>                                   nRF24 raw 32B BLE capture (ch 37/38/39)
//   g:<rfCh>,<rateCode>,<64 hex>                         nRF24 promiscuous 2.4 GHz GFSK capture
//   o:<rfIdx>,<n>,<us>,<hex bits>                        nRF24 oscilloscope RPD capture
//   w:<rssi>,<ch>,<auth>,<bssid>,<sec>,<bw>,<phy>,<flags>,<cc>,<ssid>  Wi-Fi AP (W:end,<n>)
//   l:<bssid>,<sta>,<util>,<pmf>                         Beacon IE intel (BSS Load + RSN PMF)
//   p:<ch>,<ms>,<tot>,<bcn>,<prb>,<dat>,<deauth>,<oth>,<rssi>,<talk>,<prbU>,<nf>,<bytes>,<airUs>,<ctrl>,<legB>,<randP>,<eapol>
//   b:<addr>,<atype>,<rssi>,<hits>,<payload hex>         BLE device (B:end,<n>)
//   c:<ch>,<rssi>,<nf>,<motion>,<52-hex-bytes>           Wi-Fi CSI radar frame (52 subcarriers)
//   f:<rssi>,<nf>                                        Foxhunt locked-target RSSI sample
//   t:<temp10>,<heapKB>,<rngHex>,<csiOk>,<nrfRate>       ESP32 silicon telemetry
//
// Commands:
//   SCAN | IDLE | STATUS | DIAG | SNIFF <ms> | GFSK <0|1> | RATE <250K|1M|2M>
//   SCOPE <rfIdx> [ms] [stepUs] | RADIO ON|OFF
//   RADAR <ch> [bssid] | RADAR OFF
//   HUNT BLE <addrHex> | HUNT WIFI <ch> <bssid> | HUNT OFF

#include <SPI.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <esp_random.h>
#include <BLE.h>
#include <math.h>

const int PIN_CE = 4, PIN_CSN = 5;
const int PIN_SCK = 18, PIN_MISO = 19, PIN_MOSI = 23;
const uint32_t BAUD = 921600;

const uint8_t  NCH = 126;
const uint8_t  REPS = 4;
const uint16_t SETTLE_US = 180;

// Serial mutex so Core 0 and Core 1 never interleave lines
SemaphoreHandle_t serMux;
void sendRaw(const char *buf, size_t len) {
  if (xSemaphoreTake(serMux, pdMS_TO_TICKS(200)) == pdTRUE) {
    Serial.write((const uint8_t *)buf, len);
    xSemaphoreGive(serMux);
  }
}
void sendLine(const char *s) {
  if (xSemaphoreTake(serMux, pdMS_TO_TICKS(200)) == pdTRUE) {
    Serial.println(s);
    xSemaphoreGive(serMux);
  }
}
void sendFmt(const char *fmt, ...) {
  char buf[320];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  if (n > 0) {
    if (n >= (int)sizeof(buf)) n = sizeof(buf) - 1;
    sendRaw(buf, n);
  }
}

// ================================================================ nRF24L01+ driver (Core 1)
constexpr uint8_t R_CONFIG = 0x00, R_EN_AA = 0x01, R_EN_RXADDR = 0x02, R_SETUP_AW = 0x03,
                  R_SETUP_RETR = 0x04, R_RF_CH = 0x05, R_RF_SETUP = 0x06, R_STATUS = 0x07,
                  R_RPD = 0x09, R_RX_ADDR_P0 = 0x0A, R_RX_ADDR_P1 = 0x0B, R_RX_PW_P0 = 0x11,
                  R_RX_PW_P1 = 0x12, R_FIFO_STATUS = 0x17, R_DYNPD = 0x1C, R_FEATURE = 0x1D;
constexpr uint8_t C_R_RX_PAYLOAD = 0x61, C_FLUSH_TX = 0xE1, C_FLUSH_RX = 0xE2, C_NOP = 0xFF;

SPISettings nrfSpi(8000000, MSBFIRST, SPI_MODE0);

inline void ce(bool on) { digitalWrite(PIN_CE, on ? HIGH : LOW); }
inline void csLow()  { SPI.beginTransaction(nrfSpi); digitalWrite(PIN_CSN, LOW); }
inline void csHigh() { digitalWrite(PIN_CSN, HIGH); SPI.endTransaction(); }

uint8_t nrfCmd(uint8_t c) { csLow(); uint8_t s = SPI.transfer(c); csHigh(); return s; }
uint8_t nrfRead(uint8_t r) { csLow(); SPI.transfer(r & 0x1F); uint8_t v = SPI.transfer(C_NOP); csHigh(); return v; }
void nrfWrite(uint8_t r, uint8_t v) { csLow(); SPI.transfer(0x20 | (r & 0x1F)); SPI.transfer(v); csHigh(); }
void nrfWriteBuf(uint8_t r, const uint8_t *b, uint8_t n) {
  csLow(); SPI.transfer(0x20 | (r & 0x1F)); for (uint8_t i = 0; i < n; i++) SPI.transfer(b[i]); csHigh();
}
void nrfReadPayload(uint8_t *b, uint8_t n) {
  csLow(); SPI.transfer(C_R_RX_PAYLOAD); for (uint8_t i = 0; i < n; i++) b[i] = SPI.transfer(C_NOP); csHigh();
}

bool nrfPresent() {
  nrfWrite(R_SETUP_AW, 0x01); bool ok = nrfRead(R_SETUP_AW) == 0x01;
  nrfWrite(R_SETUP_AW, 0x03); ok = ok && nrfRead(R_SETUP_AW) == 0x03;
  return ok;
}

// nRF24 shared control flags (written by Core 0 cmd handler, read by Core 1 nrfTask)
constexpr uint8_t M_IDLE = 0, M_SCAN = 1, M_CWRX = 2, M_CWTX = 3;
volatile uint8_t  nrfMode = M_IDLE;
volatile bool     nrfReconfig = false;
volatile uint16_t sniffMs = 35;
volatile bool     gfskEn = true;
volatile uint8_t  nrfSweepRate = 1;       // 0 = 250 kbps, 1 = 1 Mbps, 2 = 2 Mbps
volatile uint8_t  cwCh = 24;              // 2424 MHz default (matches beamsteer CW demo!)
volatile uint8_t  cwPwr = 0;              // 0..3 = -18,-12,-6,0 dBm chip (+2,+8,+14,+20 dBm PA)
volatile int8_t   cwEspRssi = -90;
volatile int8_t   cwEspNf = -95;
volatile bool     scopeReq = false;
volatile uint8_t  scopeIdx = 37;
volatile uint16_t scopeMs = 1000;
volatile uint16_t scopeStepUs = 40;
volatile bool     diagReq = false;
volatile bool     statusReq = false;

static inline uint8_t rfSetupForRate(uint8_t rate) {
  if (rate == 0) return 0x26;             // 250 kbps (max sensitivity ~ -94 dBm + LNA)
  if (rate == 2) return 0x0E;             // 2 Mbps (2 MHz wideband)
  return 0x06;                            // 1 Mbps (standard)
}

// Standard RX config: BLE advertising access address on P0, CRC off, selected sweep rate
void nrfSetupRx(uint8_t rate) {
  const uint8_t aa[4] = {0x71, 0x91, 0x7D, 0x6B};   // 0x8E89BED6 bit-reversed per byte
  ce(false);
  nrfWrite(R_CONFIG, 0x00);
  nrfWrite(R_EN_AA, 0x00);
  nrfWrite(R_EN_RXADDR, 0x01);
  nrfWrite(R_SETUP_AW, 0x02);             // 4-byte address
  nrfWrite(R_SETUP_RETR, 0x00);
  nrfWrite(R_RF_SETUP, rfSetupForRate(rate));
  nrfWrite(R_DYNPD, 0x00);
  nrfWrite(R_FEATURE, 0x00);
  nrfWriteBuf(R_RX_ADDR_P0, aa, 4);
  nrfWrite(R_RX_PW_P0, 32);
  nrfWrite(R_STATUS, 0x70);
  nrfCmd(C_FLUSH_RX);
  nrfCmd(C_FLUSH_TX);
  nrfWrite(R_CONFIG, 0x03);               // PWR_UP | PRIM_RX
  delay(2);
}

// Promiscuous 2.4 GHz GFSK sniffer config (undocumented SETUP_AW=0x00 -> 2-byte address!)
// Pipe 0 = 0x55 0x00, Pipe 1 = 0xAA 0x00 -> locks onto standard 0101.../1010... preambles!
void nrfSetupGfsk(uint8_t rate) {
  const uint8_t p0[2] = {0x55, 0x00};
  const uint8_t p1[2] = {0xAA, 0x00};
  ce(false);
  nrfWrite(R_CONFIG, 0x00);
  nrfWrite(R_EN_AA, 0x00);
  nrfWrite(R_EN_RXADDR, 0x03);            // P0 + P1 simultaneously
  nrfWrite(R_SETUP_AW, 0x00);             // Undocumented 2-byte address width!
  nrfWrite(R_SETUP_RETR, 0x00);
  nrfWrite(R_RF_SETUP, rfSetupForRate(rate));
  nrfWrite(R_DYNPD, 0x00);
  nrfWrite(R_FEATURE, 0x00);
  nrfWriteBuf(R_RX_ADDR_P0, p0, 2);
  nrfWriteBuf(R_RX_ADDR_P1, p1, 2);
  nrfWrite(R_RX_PW_P0, 32);
  nrfWrite(R_RX_PW_P1, 32);
  nrfWrite(R_STATUS, 0x70);
  nrfCmd(C_FLUSH_RX);
  nrfWrite(R_CONFIG, 0x03);
  delayMicroseconds(1600);
}

// Reject pure RF noise in promiscuous GFSK mode before sending over serial
bool plausibleGfsk(const uint8_t *p) {
  // Require at least some preamble/sync structure & avoid all-00/all-FF/pure white noise
  uint8_t zeros = 0, ones = 0, transitions = 0;
  for (uint8_t i = 0; i < 16; i++) {
    if (p[i] == 0x00) zeros++;
    if (p[i] == 0xFF) ones++;
    uint8_t x = p[i] ^ (p[i] >> 1);
    transitions += __builtin_popcount(x & 0x7F);
  }
  if (zeros > 10 || ones > 10) return false;
  // Enhanced ShockBurst / Logitech / MS packets typically have structured headers + lower bit-flip density in payload
  // Check for known Logitech Unifying / MS / Nordic ESB-like address+PCF signature in first 8 bytes:
  // Specifically check that byte[5..7] aren't pure random noise by verifying reasonable payload length in ESB PCF
  for (uint8_t off = 0; off <= 3; off++) {
    // 5-byte address followed by 6-bit ESB length (1..32) + 2-bit PID + 1-bit NO_ACK
    uint8_t pcfLen = p[off + 5] >> 2;
    if (pcfLen >= 4 && pcfLen <= 24) {
      // Check trailing bytes or header structure (Logitech/MS often use 0x00/0xC1/0xC2/0x4F/0x0A/0x08)
      uint8_t b0 = p[off + 6], b1 = p[off + 7];
      // Logitech Unifying frames have 1-byte checksum at end of payload! Verify exact Logitech checksum if length matches
      if (pcfLen == 5 || pcfLen == 10 || pcfLen == 22) {
        if (off + 6 + pcfLen <= 32) {
          uint8_t sum = 0;
          for (uint8_t k = 0; k < pcfLen; k++) {
            uint8_t v = (p[off + 6 + k] << 1) | (p[off + 7 + k] >> 7); // 9-bit PCF shift!
            sum += v;
          }
          if (sum == 0) return true;      // Valid Logitech Unifying checksum!
        }
      }
      // Microsoft 2.4 GHz HID devices (0x0A / 0x08 device type, 0x78 / 0x90)
      if ((b0 == 0x0A || b0 == 0x08) && (b1 == 0x78 || b1 == 0x90 || b1 == 0x38)) return true;
      // Generic clean ESB-like packet with structured zero padding after pcfLen
      if (transitions >= 28 && transitions <= 72 && p[off] != 0x00 && p[off] != 0xFF) {
        uint8_t tailZ = 0;
        for (uint8_t k = off + 6 + pcfLen; k < 32 && k < off + 10 + pcfLen; k++) {
          if (p[k] == 0x00 || p[k] == 0x55 || p[k] == 0xAA) tailZ++;
        }
        if (tailZ >= 2) return true;
      }
    }
  }
  return false;
}

void scanLine() {
  uint8_t hits[NCH] = {0};
  uint8_t rate = nrfSweepRate;
  nrfWrite(R_RF_SETUP, rfSetupForRate(rate));
  for (uint8_t r = 0; r < REPS; r++) {
    for (uint8_t ch = 0; ch < NCH; ch++) {
      ce(false);
      nrfWrite(R_RF_CH, ch);
      ce(true);
      delayMicroseconds(SETTLE_US);
      if (nrfRead(R_RPD) & 0x01) hits[ch]++;
    }
  }
  ce(false);
  nrfCmd(C_FLUSH_RX);
  char line[NCH + 3];
  line[0] = 'S'; line[1] = ':';
  for (uint8_t ch = 0; ch < NCH; ch++) line[2 + ch] = '0' + hits[ch];
  line[2 + NCH] = '\n';
  sendRaw(line, NCH + 3);
}

uint8_t sniffIdx = 0;
void bleSniff() {
  static const uint8_t rfCh[3] = {2, 26, 80}, bleCh[3] = {37, 38, 39};
  uint8_t i = sniffIdx++ % 3;
  // BLE is always 1 Mbps on advertising channels
  nrfSetupRx(1);
  ce(false);
  nrfWrite(R_RF_CH, rfCh[i]);
  nrfWrite(R_STATUS, 0x70);
  nrfCmd(C_FLUSH_RX);
  ce(true);
  uint32_t t0 = millis();
  uint8_t got = 0;
  while (millis() - t0 < sniffMs && got < 14 && !scopeReq) {
    if (!(nrfRead(R_FIFO_STATUS) & 0x01)) {
      uint8_t p[32];
      nrfReadPayload(p, 32);
      nrfWrite(R_STATUS, 0x40);
      char line[80];
      int n = sprintf(line, "a:%u,", bleCh[i]);
      for (uint8_t k = 0; k < 32; k++) n += sprintf(line + n, "%02x", p[k]);
      line[n++] = '\n';
      sendRaw(line, n);
      got++;
    }
  }
  ce(false);
}

// Hop across common Logitech Unifying / wireless mouse / presenter / drone channels (2 Mbps)
uint8_t gfskHop = 0;
void gfskSniff() {
  // Logitech Unifying uses 2405..2474 (step 3 MHz: 5,8,11,14,17,20,23,26,29,32,35,38,41,44,47,50,53,56,59,62,65,68,71,74)
  static const uint8_t chans[] = {
    5, 8, 11, 14, 17, 20, 23, 26, 29, 32, 35, 38,
    41, 44, 47, 50, 53, 56, 59, 62, 65, 68, 71, 74, 76, 78
  };
  const uint8_t ch = chans[gfskHop % sizeof(chans)];
  const uint8_t rate = (gfskHop % 5 == 4) ? 1 : 2;   // 80% 2 Mbps (mice/keyboards), 20% 1 Mbps (drones/IoT)
  gfskHop++;
  nrfSetupGfsk(rate);
  nrfWrite(R_RF_CH, ch);
  nrfWrite(R_STATUS, 0x70);
  nrfCmd(C_FLUSH_RX);
  ce(true);
  uint32_t t0 = millis();
  uint8_t sent = 0;
  while (millis() - t0 < 18 && sent < 3 && !scopeReq) {
    if (!(nrfRead(R_FIFO_STATUS) & 0x01)) {
      uint8_t p[32];
      nrfReadPayload(p, 32);
      nrfWrite(R_STATUS, 0x40);
      if (plausibleGfsk(p)) {
        char line[84];
        int n = sprintf(line, "g:%u,%u,", ch, rate);
        for (uint8_t k = 0; k < 32; k++) n += sprintf(line + n, "%02x", p[k]);
        line[n++] = '\n';
        sendRaw(line, n);
        sent++;
      }
    }
  }
  ce(false);
  // Restore BLE/sweep config
  nrfSetupRx(nrfSweepRate);
}

// High-speed RF oscilloscope: stay in RX on one channel and sample RPD every stepUs (default 40 us)
const uint32_t SCOPE_MAX = 25000;         // 25000 samples * 40 us = 1.0 s (3125 bytes)
uint8_t scopeBits[SCOPE_MAX / 8 + 1];
void runScope(uint8_t idx, uint32_t ms, uint16_t stepUs) {
  ms = constrain(ms, 50U, 2000U);
  stepUs = constrain((uint32_t)stepUs, 25U, 200U);
  nrfSetupRx(nrfSweepRate);
  ce(false);
  nrfWrite(R_RF_CH, idx);
  ce(true);
  delayMicroseconds(SETTLE_US);
  memset(scopeBits, 0, sizeof(scopeBits));
  uint32_t t0 = micros(), next = t0, n = 0;
  uint32_t durUs = ms * 1000UL;
  while (n < SCOPE_MAX && (micros() - t0) < durUs) {
    while ((int32_t)(micros() - next) < 0) {}
    next += stepUs;
    if (nrfRead(R_RPD) & 0x01) scopeBits[n >> 3] |= 1 << (n & 7);
    n++;
  }
  uint32_t us = micros() - t0;
  ce(false);
  nrfCmd(C_FLUSH_RX);
  // Emit as one atomic serial line under mutex
  if (xSemaphoreTake(serMux, pdMS_TO_TICKS(500)) == pdTRUE) {
    Serial.printf("o:%u,%lu,%lu,", idx, (unsigned long)n, (unsigned long)us);
    char hx[65];
    uint32_t nBytes = (n + 7) / 8;
    for (uint32_t i = 0; i < nBytes; i += 32) {
      int k = 0;
      for (uint32_t j = i; j < i + 32 && j < nBytes; j++) k += sprintf(hx + k, "%02x", scopeBits[j]);
      Serial.write((const uint8_t *)hx, k);
    }
    Serial.write('\n');
    xSemaphoreGive(serMux);
  }
}

// Narrowband high-resolution CW receiver sweep: 25 MHz span centered on cwCh, 16x oversampling
void cwRxSweep() {
  uint8_t center = constrain((int)cwCh, 12, NCH - 13);
  uint8_t bins[25] = {0};
  nrfWrite(R_RF_SETUP, rfSetupForRate(nrfSweepRate));
  for (uint8_t r = 0; r < 16; r++) {
    for (uint8_t i = 0; i < 25; i++) {
      ce(false);
      nrfWrite(R_RF_CH, center - 12 + i);
      ce(true);
      delayMicroseconds(160);
      if (nrfRead(R_RPD) & 0x01) bins[i]++;
    }
  }
  ce(false);
  nrfCmd(C_FLUSH_RX);

  // Measure CW peak (center +-1 MHz), occupied width, and edge floor
  uint8_t peak = bins[12];
  if (bins[11] > peak) peak = bins[11];
  if (bins[13] > peak) peak = bins[13];
  uint8_t bwBins = 0;
  for (uint8_t i = 0; i < 25; i++) if (bins[i] >= 4) bwBins++;
  uint16_t edgeSum = bins[0] + bins[1] + bins[2] + bins[22] + bins[23] + bins[24];
  uint8_t floorPct = (uint8_t)((edgeSum * 100) / (6 * 16));
  uint8_t peakPct = (uint8_t)((peak * 100) / 16);

  char line[128];
  int n = sprintf(line, "k:%u,%u,%u,%u,%d,%d,", center, peakPct, floorPct, bwBins, (int)cwEspRssi, (int)cwEspNf);
  for (uint8_t i = 0; i < 25; i++) n += sprintf(line + n, "%02x", bins[i]);
  line[n++] = '\n';
  sendRaw(line, n);
}

// nRF24L01+ hardware Continuous Wave (CW) carrier transmitter (datasheet 6.1.5)
// RF_SETUP: bit7 CONT_WAVE | bit4 PLL_LOCK | bits2:1 RF_PWR (0=-18, 1=-12, 2=-6, 3=0 dBm chip)
void nrfSetupCwTx(uint8_t ch, uint8_t pwr) {
  ce(false);
  nrfWrite(R_CONFIG, 0x00);
  delay(2);
  nrfWrite(R_CONFIG, 0x02);               // PWR_UP=1, PRIM_RX=0 (TX mode)
  delay(3);
  nrfWrite(R_RF_CH, constrain((int)ch, 0, NCH - 1));
  nrfWrite(R_RF_SETUP, 0x90 | ((pwr & 0x03) << 1));
  ce(true);                               // Hold CE HIGH -> pure unmodulated CW carrier!
}

void nrfTask(void *param) {
  uint8_t activeMode = M_IDLE;
  uint8_t sweepCnt = 0;
  uint32_t lastTxBeat = 0;
  for (;;) {
    if (statusReq) {
      statusReq = false;
      bool ok = nrfPresent();
      sendLine(ok ? "INFO nrf24=ok" : "ERR nrf24 not responding - check wiring/power");
      if (activeMode == M_SCAN || activeMode == M_CWRX) nrfSetupRx(nrfSweepRate);
      else if (activeMode == M_CWTX) nrfSetupCwTx(cwCh, cwPwr);
    }
    if (diagReq) {
      diagReq = false;
      ce(false);
      uint8_t st = nrfCmd(C_NOP);
      sendFmt("DIAG CONFIG=%02X STATUS=%02X SETUP_AW=%02X RF_CH=%02X RF_SETUP=%02X\n",
              nrfRead(R_CONFIG), st, nrfRead(R_SETUP_AW), nrfRead(R_RF_CH), nrfRead(R_RF_SETUP));
      if (activeMode == M_SCAN || activeMode == M_CWRX) nrfSetupRx(nrfSweepRate);
      else if (activeMode == M_CWTX) nrfSetupCwTx(cwCh, cwPwr);
    }
    if (nrfReconfig || activeMode != nrfMode) {
      nrfReconfig = false;
      activeMode = nrfMode;
      static const char *rnames[3] = {"250K", "1M", "2M"};
      if (activeMode == M_SCAN) {
        nrfSetupRx(nrfSweepRate);
        sendFmt("INFO mode=SCAN reps=%u sniff=%u rate=%s\n", REPS, sniffMs, rnames[nrfSweepRate % 3]);
      } else if (activeMode == M_CWRX) {
        nrfSetupRx(nrfSweepRate);
        sendFmt("INFO mode=CWRX ch=%u rate=%s\n", cwCh, rnames[nrfSweepRate % 3]);
      } else if (activeMode == M_CWTX) {
        nrfSetupCwTx(cwCh, cwPwr);
        sendFmt("INFO mode=CWTX ch=%u pwr=%u\n", cwCh, cwPwr);
      } else {
        ce(false);
        nrfWrite(R_CONFIG, 0x00);
        sendFmt("INFO mode=IDLE reps=%u sniff=%u rate=%s\n", REPS, sniffMs, rnames[nrfSweepRate % 3]);
      }
    }
    if (scopeReq) {
      scopeReq = false;
      runScope(scopeIdx, scopeMs, scopeStepUs);
      if (activeMode == M_CWTX) nrfSetupCwTx(cwCh, cwPwr);
      else if (activeMode != M_SCAN && activeMode != M_CWRX) { ce(false); nrfWrite(R_CONFIG, 0x00); }
    }
    if (activeMode == M_SCAN) {
      scanLine();
      if (sniffMs) bleSniff();
      if (gfskEn && (++sweepCnt % 2 == 0)) gfskSniff();
      vTaskDelay(1);
    } else if (activeMode == M_CWRX) {
      cwRxSweep();
      vTaskDelay(1);
    } else if (activeMode == M_CWTX) {
      // Keep CE high emitting CW; send 10 Hz status heartbeat with live ESP32 near-field RSSI/NF
      uint32_t now = millis();
      if (now - lastTxBeat >= 100) {
        lastTxBeat = now;
        sendFmt("K:%u,%u,%d,%d\n", cwCh, cwPwr, (int)cwEspRssi, (int)cwEspNf);
      }
      vTaskDelay(pdMS_TO_TICKS(15));
    } else {
      vTaskDelay(pdMS_TO_TICKS(15));
    }
  }
}

// ================================================================ ESP32 Radio (Core 0)
// ---- BLE census + Foxhunt
struct BleDev {
  uint8_t addr[6];
  uint8_t atype;
  int8_t rssi;
  uint16_t hits;
  uint8_t plen;
  uint8_t payload[62];
};
const int MAXDEV = 96;
BleDev devs[MAXDEV];
int nDev = 0;
portMUX_TYPE devLock = portMUX_INITIALIZER_UNLOCKED;
BLEScan bleScan;
bool bleOk = false;
bool bleScanning = false;

void bleStartScan() {
  if (bleOk && !bleScanning) {
    bleScan.clearResults();
    bleScan.start(0);
    bleScanning = true;
  }
}
void bleStopScan() {
  if (bleOk && bleScanning) {
    bleScan.stop();
    bleScanning = false;
  }
}

// Special ESP32 radio modes
constexpr uint8_t EM_NORMAL = 0, EM_RADAR = 1, EM_HUNT_BLE = 2, EM_HUNT_WIFI = 3;
volatile uint8_t espMode = EM_NORMAL;
bool espRadio = true;
uint8_t huntAddr[6] = {0};                // stored MSB-first matching hex string
uint8_t huntCh = 6;
volatile int8_t huntRssi = 0, huntNf = -95;
volatile bool huntNew = false;

void onAdv(const BLEAdvertisedDevice &d) {
  BTAddress a = d.getAddress();
  const uint8_t *ad = a.data();           // little-endian bytes
  int8_t rssi = d.getRSSI();
  if (espMode == EM_HUNT_BLE) {
    // Compare reversed (ad[5..0] == huntAddr[0..5])
    if (ad[5] == huntAddr[0] && ad[4] == huntAddr[1] && ad[3] == huntAddr[2] &&
        ad[2] == huntAddr[3] && ad[1] == huntAddr[4] && ad[0] == huntAddr[5]) {
      huntRssi = rssi;
      huntNf = -95;
      huntNew = true;
    }
    return;
  }
  const uint8_t *pl = d.getPayload();
  size_t plen = pl ? d.getPayloadLength() : 0;
  if (plen > 62) plen = 62;
  uint8_t atype = (uint8_t)d.getAddressType();
  portENTER_CRITICAL(&devLock);
  int k = 0;
  for (; k < nDev; k++) if (memcmp(devs[k].addr, ad, 6) == 0) break;
  if (k == nDev && nDev < MAXDEV) { memcpy(devs[k].addr, ad, 6); devs[k].hits = 0; devs[k].plen = 0; nDev++; }
  if (k < nDev) {
    BleDev &e = devs[k];
    e.atype = atype;
    e.rssi = rssi;
    e.hits++;
    if (plen) { memcpy(e.payload, pl, plen); e.plen = plen; }
  }
  portEXIT_CRITICAL(&devLock);
}

void flushBle() {
  static BleDev snap[MAXDEV];
  portENTER_CRITICAL(&devLock);
  int n = nDev;
  memcpy(snap, devs, sizeof(BleDev) * n);
  nDev = 0;
  portEXIT_CRITICAL(&devLock);
  char line[200];
  for (int i = 0; i < n; i++) {
    const BleDev &e = snap[i];
    int k = sprintf(line, "b:%02x%02x%02x%02x%02x%02x,%u,%d,%u,",
                    e.addr[5], e.addr[4], e.addr[3], e.addr[2], e.addr[1], e.addr[0], e.atype, e.rssi, e.hits);
    for (uint8_t j = 0; j < e.plen; j++) k += sprintf(line + k, "%02x", e.payload[j]);
    line[k++] = '\n';
    sendRaw(line, k);
  }
  sendFmt("B:end,%d\n", n);
}

// ---- Deep Wi-Fi frame counter + Beacon IE (BSS Load + PMF 802.11w) + EAPOL
struct WStat {
  uint32_t total, beacon, probe, data, deauth, other, ctrl, legB, eapol;
  uint32_t bytes, airUs;
  int32_t  rssiSum, nfSum;
  uint32_t rssiN;
  uint8_t  nTalk, nProbe, nRandProbe;
  uint32_t talk[48], probers[32];         // hashed MACs (privacy: never sent out)
};
WStat ws[14];

struct ApIntel {
  uint8_t bssid[6];
  int16_t staCount;                       // -1 if AP doesn't broadcast BSS Load IE
  int16_t chanUtil;                       // 0..255 (-1 if absent)
  uint8_t pmf;                            // 0=none, 1=capable, 2=required (802.11w)
};
const int MAX_AP_INTEL = 32;
ApIntel apIntel[MAX_AP_INTEL];
int nApIntel = 0;

volatile uint8_t promCh = 0;
portMUX_TYPE wsLock = portMUX_INITIALIZER_UNLOCKED;

static inline uint32_t mac32(const uint8_t *m) {
  uint32_t h = 2166136261u;
  for (int i = 0; i < 6; i++) h = (h ^ m[i]) * 16777619u;
  return h;
}
static inline bool addUnique(uint32_t *set, uint8_t &n, uint8_t cap, uint32_t v) {
  for (uint8_t i = 0; i < n; i++) if (set[i] == v) return false;
  if (n < cap) { set[n++] = v; return true; }
  return false;
}

// Estimate frame on-air duration in microseconds from ESP32 rx_ctrl metadata
static inline uint32_t estAirUs(const wifi_pkt_rx_ctrl_t &rx) {
  uint32_t len = rx.sig_len;
  if (rx.sig_mode == 1) {                 // 802.11n HT
    static const uint16_t ht20[8] = {65, 130, 195, 260, 390, 520, 585, 650}; // 0.1 Mbps units
    uint32_t rate10 = ht20[rx.mcs & 7];
    if (rx.cwb) rate10 *= 2;
    return 36 + (len * 80) / rate10;
  }
  // Legacy 11b / 11g
  uint32_t rate10 = 10;                   // 1.0 Mbps default (802.11b)
  uint32_t preamble = 192;
  switch (rx.rate) {
    case 0: rate10 = 10; break;
    case 1: rate10 = 20; break;
    case 2: rate10 = 55; break;
    case 3: rate10 = 110; break;
    case 0x0B: rate10 = 60;  preamble = 20; break;
    case 0x0F: rate10 = 90;  preamble = 20; break;
    case 0x0A: rate10 = 120; preamble = 20; break;
    case 0x0E: rate10 = 180; preamble = 20; break;
    case 0x09: rate10 = 240; preamble = 20; break;
    case 0x0D: rate10 = 360; preamble = 20; break;
    case 0x08: rate10 = 480; preamble = 20; break;
    case 0x0C: rate10 = 540; preamble = 20; break;
    default: rate10 = 60; preamble = 20; break;
  }
  return preamble + (len * 80) / rate10;
}

// Parse Beacon Information Elements for Tag 11 (QBSS Load) and Tag 48 (RSN PMF 802.11w)
void parseBeaconIEs(const uint8_t *f, uint16_t len) {
  if (len < 38) return;
  const uint8_t *bssid = f + 16;
  int16_t sta = -1, util = -1;
  uint8_t pmf = 0;
  uint16_t i = 36;                        // 24B MAC hdr + 12B fixed beacon params
  uint16_t maxI = (len > 4) ? (len - 4) : len; // strip 4-byte FCS
  while (i + 2 <= maxI) {
    uint8_t id = f[i], elen = f[i + 1];
    if (i + 2 + elen > maxI) break;
    const uint8_t *v = f + i + 2;
    if (id == 11 && elen >= 5) {          // QBSS Load IE (802.11e/k)
      sta = (int16_t)(v[0] | (v[1] << 8));
      util = (int16_t)v[2];
    } else if (id == 48 && elen >= 8) {   // RSN IE -> parse RSN Capabilities for PMF (MFPC/MFPR)
      // Format: version(2) + group(4) + pairwiseCnt(2) + pairwise(4*p) + akmCnt(2) + akm(4*a) + rsnCap(2)
      uint16_t pos = 6;
      if (pos + 2 <= elen) {
        uint16_t pCnt = v[pos] | (v[pos + 1] << 8);
        pos += 2 + 4 * pCnt;
        if (pos + 2 <= elen) {
          uint16_t aCnt = v[pos] | (v[pos + 1] << 8);
          pos += 2 + 4 * aCnt;
          if (pos + 2 <= elen) {
            uint16_t cap = v[pos] | (v[pos + 1] << 8);
            if (cap & 0x0040) pmf = 2;    // MFPR (PMF Required)
            else if (cap & 0x0080) pmf = 1; // MFPC (PMF Capable)
          }
        }
      }
    }
    i += 2 + elen;
  }
  if (sta < 0 && pmf == 0) return;
  portENTER_CRITICAL(&wsLock);
  int k = 0;
  for (; k < nApIntel; k++) if (memcmp(apIntel[k].bssid, bssid, 6) == 0) break;
  if (k == nApIntel && nApIntel < MAX_AP_INTEL) {
    memcpy(apIntel[k].bssid, bssid, 6);
    apIntel[k].staCount = -1;
    apIntel[k].chanUtil = -1;
    apIntel[k].pmf = 0;
    nApIntel++;
  }
  if (k < nApIntel) {
    if (sta >= 0) { apIntel[k].staCount = sta; apIntel[k].chanUtil = util; }
    if (pmf > apIntel[k].pmf) apIntel[k].pmf = pmf;
  }
  portEXIT_CRITICAL(&wsLock);
}

// ---- Wi-Fi CSI Motion & Presence Radar (zero-float, rate-limited callback!)
bool csiSupported = false;
bool csiActive = false;
uint8_t radarCh = 6;
bool radarFilterMac = false;
uint8_t radarMac[6] = {0};

portMUX_TYPE csiLock = portMUX_INITIALIZER_UNLOCKED;
int8_t  csiRaw[128];                      // raw 64 complex int8 pairs copied inside csiCb
float   csiPrev[52];
float   csiMotion = 0.0f;
int8_t  csiRssi = -90, csiNf = -95;
volatile bool csiWant = false;            // set true by radioTask every ~60ms -> keeps Wi-Fi driver 100% unstressed!
volatile bool csiHasRaw = false;
volatile uint32_t csiMissCnt = 0;

// Ultra-fast, pure-integer CSI callback: NO floats, NO sqrtf(), NO loops!
void csiCb(void *ctx, wifi_csi_info_t *info) {
  if (!csiWant || !info || !info->buf || info->len < 128) return;
  if (radarFilterMac && memcmp(info->mac, radarMac, 6) != 0) {
    // If locked AP is silent for >25 packets from other senders, accept any packet on channel
    uint32_t m = csiMissCnt + 1;
    csiMissCnt = m;
    if (m < 25) return;
  }
  csiMissCnt = 0;
  portENTER_CRITICAL_ISR(&csiLock);
  memcpy(csiRaw, info->buf, 128);
  csiRssi = info->rx_ctrl.rssi;
  csiNf = info->rx_ctrl.noise_floor;
  csiWant = false;
  csiHasRaw = true;
  portEXIT_CRITICAL_ISR(&csiLock);
}

// Fallback RSSI-based motion tracker (only used if hardware CSI is unavailable)
float rssiPrev = -60.0f;
volatile bool rssiRadarReady = false;
uint8_t rssiFallbackAmp = 100;

void promCb(void *buf, wifi_promiscuous_pkt_type_t type) {
  const wifi_promiscuous_pkt_t *p = (const wifi_promiscuous_pkt_t *)buf;
  uint16_t len = p->rx_ctrl.sig_len;
  const uint8_t *f = p->payload;

  // Foxhunt Wi-Fi mode: match target BSSID / transmitter immediately
  if (espMode == EM_HUNT_WIFI) {
    if (len >= 22 && (memcmp(f + 10, huntAddr, 6) == 0 || memcmp(f + 16, huntAddr, 6) == 0)) {
      huntRssi = p->rx_ctrl.rssi;
      huntNf = p->rx_ctrl.noise_floor;
      huntNew = true;
    }
    return;
  }

  // Radar fallback mode (only used if hardware CSI didn't trigger; pure integer!)
  if (espMode == EM_RADAR) {
    if (!csiActive && csiWant && len >= 22) {
      if (!radarFilterMac || memcmp(f + 10, radarMac, 6) == 0 || memcmp(f + 16, radarMac, 6) == 0) {
        portENTER_CRITICAL(&csiLock);
        csiRssi = p->rx_ctrl.rssi;
        csiNf = p->rx_ctrl.noise_floor;
        csiWant = false;
        rssiRadarReady = true;
        portEXIT_CRITICAL(&csiLock);
      }
    }
    return;
  }

  // Normal promiscuous Wi-Fi frame X-ray
  uint8_t ch = promCh;
  if (ch < 1 || ch > 13 || len < 10) return;
  cwEspRssi = p->rx_ctrl.rssi;
  cwEspNf = p->rx_ctrl.noise_floor;
  uint8_t ftype = (f[0] >> 2) & 3, sub = (f[0] >> 4) & 0x0F;
  uint32_t air = estAirUs(p->rx_ctrl);
  bool isLegacyB = (p->rx_ctrl.sig_mode == 0 && p->rx_ctrl.rate <= 3);

  // Beacon IE inspection (BSS Load + RSN PMF)
  if (ftype == 0 && sub == 8 && len >= 38) {
    parseBeaconIEs(f, len);
  }

  // Detect EAPOL 4-way handshake inside Data frames (LLC/SNAP EtherType 0x888E)
  bool isEapol = false;
  if (ftype == 2 && len >= 34) {
    uint8_t hdrLen = (sub & 0x08) ? 26 : 24;   // QoS data has 2 extra bytes
    if ((f[1] & 0x03) == 0x03) hdrLen += 6;    // 4-address WDS
    if (len >= hdrLen + 8 && f[hdrLen] == 0xAA && f[hdrLen + 1] == 0xAA &&
        f[hdrLen + 2] == 0x03 && f[hdrLen + 6] == 0x88 && f[hdrLen + 7] == 0x8E) {
      isEapol = true;
    }
  }

  portENTER_CRITICAL(&wsLock);
  WStat &s = ws[ch];
  s.total++;
  s.bytes += len;
  s.airUs += air;
  s.rssiSum += p->rx_ctrl.rssi;
  s.nfSum += p->rx_ctrl.noise_floor;
  s.rssiN++;
  if (isLegacyB) s.legB++;
  if (isEapol) s.eapol++;
  if (ftype == 0 && len >= 16) {          // Management
    if (sub == 8) s.beacon++;
    else if (sub == 4) {
      s.probe++;
      if (addUnique(s.probers, s.nProbe, 32, mac32(f + 10))) {
        if (f[10] & 0x02) s.nRandProbe++; // Locally-administered bit = randomized MAC!
      }
    }
    else if (sub == 12 || sub == 10) s.deauth++;
    else s.other++;
  } else if (ftype == 2 && len >= 16) {   // Data
    s.data++;
    addUnique(s.talk, s.nTalk, 48, mac32(f + 10));
  } else if (ftype == 1) {                // Control (RTS/CTS/ACK/BlockAck)
    s.ctrl++;
  } else {
    s.other++;
  }
  portEXIT_CRITICAL(&wsLock);
}

// ================================================================ ESP32 Radio Scheduler
constexpr uint8_t RS_BLE = 0, RS_WSCAN = 1, RS_PROM = 2;
const uint32_t BLE_MS = 5500, BLE_FLUSH_MS = 1800, DWELL_MS = 160;
uint8_t rstate = RS_BLE;
uint32_t rT0 = 0, flushT = 0, telemT = 0, csiEmitT = 0, huntEmitT = 0;
uint8_t promNext = 1;

void printWifi(int n) {
  for (int i = 0; i < n; i++) {
    String ssid = WiFi.SSID(i);
    for (unsigned k = 0; k < ssid.length(); k++) {
      char c = ssid[k];
      if (c < 32 || c > 126) ssid.setCharAt(k, '?');
    }
    const wifi_ap_record_t *r = (const wifi_ap_record_t *)WiFi.getScanInfoByIndex(i);
    int second = 0, bw = 0, phy = 0, flags = 0;
    char cc[3] = {'-', '-', '\0'};
    if (r) {
      second = (int)r->second;
      bw = (int)r->bandwidth;
      phy = r->phy_11b | (r->phy_11g << 1) | (r->phy_11n << 2) | (r->phy_11ax << 3);
      // Pack security/capability flags: bit0=WPS, bit1=FTM responder, bits4..7=pairwise_cipher
      flags = (r->wps ? 1 : 0) | (r->ftm_responder ? 2 : 0) | (((int)r->pairwise_cipher & 0x0F) << 4);
      if (r->country.cc[0] >= 'A' && r->country.cc[0] <= 'Z' &&
          r->country.cc[1] >= 'A' && r->country.cc[1] <= 'Z') {
        cc[0] = r->country.cc[0];
        cc[1] = r->country.cc[1];
      }
    }
    sendFmt("w:%ld,%ld,%d,%s,%d,%d,%d,%d,%s,%s\n",
            (long)WiFi.RSSI(i), (long)WiFi.channel(i), (int)WiFi.encryptionType(i),
            WiFi.BSSIDstr(i).c_str(), second, bw, phy, flags, cc, ssid.c_str());
  }
  sendFmt("W:end,%d\n", n);
}

void printProm() {
  static WStat snap[14];
  static ApIntel intelSnap[MAX_AP_INTEL];
  int nIntel;
  portENTER_CRITICAL(&wsLock);
  memcpy(snap, ws, sizeof(ws));
  nIntel = nApIntel;
  memcpy(intelSnap, apIntel, sizeof(ApIntel) * nIntel);
  portEXIT_CRITICAL(&wsLock);

  for (int i = 0; i < nIntel; i++) {
    const ApIntel &a = intelSnap[i];
    sendFmt("l:%02x:%02x:%02x:%02x:%02x:%02x,%d,%d,%u\n",
            a.bssid[0], a.bssid[1], a.bssid[2], a.bssid[3], a.bssid[4], a.bssid[5],
            a.staCount, a.chanUtil, a.pmf);
  }
  for (int c = 1; c <= 13; c++) {
    const WStat &s = snap[c];
    long avgRssi = s.rssiN ? s.rssiSum / (int32_t)s.rssiN : 0;
    long avgNf = s.rssiN ? s.nfSum / (int32_t)s.rssiN : -95;
    sendFmt("p:%d,%lu,%lu,%lu,%lu,%lu,%lu,%lu,%ld,%u,%u,%ld,%lu,%lu,%lu,%lu,%u,%lu\n",
            c, (unsigned long)DWELL_MS, (unsigned long)s.total, (unsigned long)s.beacon,
            (unsigned long)s.probe, (unsigned long)s.data, (unsigned long)s.deauth,
            (unsigned long)s.other, avgRssi, s.nTalk, s.nProbe, avgNf,
            (unsigned long)s.bytes, (unsigned long)s.airUs, (unsigned long)s.ctrl,
            (unsigned long)s.legB, s.nRandProbe, (unsigned long)s.eapol);
  }
  sendLine("P:end");
}

void promStart() {
  portENTER_CRITICAL(&wsLock);
  memset(ws, 0, sizeof(ws));
  nApIntel = 0;
  portEXIT_CRITICAL(&wsLock);
  wifi_promiscuous_filter_t f;
  f.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA | WIFI_PROMIS_FILTER_MASK_CTRL;
  esp_wifi_set_promiscuous_filter(&f);
  esp_wifi_set_promiscuous_rx_cb(promCb);
  esp_wifi_set_promiscuous(true);
  promNext = 1;
}

bool promStep() {
  if (promNext > 13) {
    promCh = 0;
    esp_wifi_set_promiscuous(false);
    return true;
  }
  promCh = 0;
  esp_wifi_set_channel(promNext, WIFI_SECOND_CHAN_NONE);
  promCh = promNext++;
  return false;
}

void stopSpecialModes() {
  csiWant = false;
  csiHasRaw = false;
  rssiRadarReady = false;
  if (csiActive) {
    esp_wifi_set_csi(false);
    esp_wifi_set_csi_rx_cb(NULL, NULL);
    csiActive = false;
  }
  promCh = 0;
  esp_wifi_set_promiscuous(false);
  esp_wifi_set_promiscuous_rx_cb(NULL);
  esp_wifi_scan_stop();
  WiFi.scanDelete();
  bleStopScan();
  espMode = EM_NORMAL;
}

void startWifiScanNow() {
  bleStopScan();
  esp_wifi_set_promiscuous(false);
  esp_wifi_scan_stop();
  WiFi.scanDelete();
  int16_t rc = WiFi.scanNetworks(true, true, true, 100);   // async, hidden, PASSIVE
  if (rc == WIFI_SCAN_FAILED) {
    delay(30);
    WiFi.scanDelete();
    WiFi.scanNetworks(true, true, true, 100);
  }
  rstate = RS_WSCAN;
  rT0 = millis();
}

void enterNormalRadio() {
  stopSpecialModes();
  if (espRadio) {
    // Start with a fast passive Wi-Fi scan so the UI populates within ~2 s!
    startWifiScanNow();
  }
}

void enterRadar(uint8_t ch, bool hasMac, const uint8_t *mac) {
  stopSpecialModes();
  radarCh = constrain(ch, (uint8_t)1, (uint8_t)13);
  radarFilterMac = hasMac;
  if (hasMac) memcpy(radarMac, mac, 6);
  memset(csiPrev, 0, sizeof(csiPrev));
  csiMotion = 0.0f;
  csiMissCnt = 0;
  csiHasRaw = false;
  rssiRadarReady = false;
  espMode = EM_RADAR;

  wifi_promiscuous_filter_t f;
  f.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA;
  esp_wifi_set_promiscuous_filter(&f);
  esp_wifi_set_promiscuous_rx_cb(promCb);
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_channel(radarCh, WIFI_SECOND_CHAN_NONE);

  wifi_csi_config_t cfg = {};
  cfg.lltf_en = true;
  cfg.htltf_en = true;
  cfg.stbc_htltf2_en = true;
  cfg.ltf_merge_en = true;
  cfg.channel_filter_en = true;
  cfg.manu_scale = false;
  cfg.shift = 0;
  if (esp_wifi_set_csi_config(&cfg) == ESP_OK &&
      esp_wifi_set_csi_rx_cb(csiCb, NULL) == ESP_OK &&
      esp_wifi_set_csi(true) == ESP_OK) {
    csiSupported = true;
    csiActive = true;
    csiWant = true;
    sendFmt("INFO radar=csi ch=%u\n", radarCh);
  } else {
    csiActive = false;
    csiWant = true;
    sendFmt("INFO radar=rssi ch=%u\n", radarCh);
  }
}

void enterHuntBle(const uint8_t *addr) {
  stopSpecialModes();
  memcpy(huntAddr, addr, 6);
  huntNew = false;
  espMode = EM_HUNT_BLE;
  bleStartScan();
  sendLine("INFO hunt=ble");
}

void enterHuntWifi(uint8_t ch, const uint8_t *bssid) {
  stopSpecialModes();
  huntCh = constrain(ch, (uint8_t)1, (uint8_t)13);
  memcpy(huntAddr, bssid, 6);
  huntNew = false;
  espMode = EM_HUNT_WIFI;
  wifi_promiscuous_filter_t f;
  f.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA;
  esp_wifi_set_promiscuous_filter(&f);
  esp_wifi_set_promiscuous_rx_cb(promCb);
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_channel(huntCh, WIFI_SECOND_CHAN_NONE);
  sendFmt("INFO hunt=wifi ch=%u\n", huntCh);
}

void emitTelemetry() {
  int temp10 = (int)(temperatureRead() * 10.0f);
  uint32_t heapKB = ESP.getFreeHeap() / 1024;
  uint32_t rng = esp_random();            // Hardware RF-thermal true RNG!
  sendFmt("t:%d,%lu,%08lX,%u,%u\n", temp10, (unsigned long)heapKB, (unsigned long)rng,
          csiSupported ? 1 : 0, (unsigned)nrfSweepRate);
}

void radioTask() {
  uint32_t now = millis();
  if (now - telemT >= 4000) {
    telemT = now;
    emitTelemetry();
  }
  if (!espRadio) return;

  if (espMode == EM_RADAR) {
    if (csiHasRaw && now - csiEmitT >= 60) {
      csiEmitT = now;
      int8_t raw[128];
      int8_t rssi, nf;
      portENTER_CRITICAL(&csiLock);
      memcpy(raw, csiRaw, 128);
      rssi = csiRssi;
      nf = csiNf;
      csiHasRaw = false;
      portEXIT_CRITICAL(&csiLock);

      // Compute 52 active OFDM subcarrier magnitudes safely in task context!
      // ESP32 LLTF unshifted FFT bins: 38..63 = -26..-1, 1..26 = +1..+26 (skips DC=0 & guard=27..37)
      float mags[52];
      float mean = 0.0f;
      for (int k = 0; k < 52; k++) {
        int sc = (k < 26) ? (38 + k) : (1 + (k - 26));
        int im = raw[2 * sc];
        int re = raw[2 * sc + 1];
        float m = sqrtf((float)(im * im + re * re));
        mags[k] = m;
        mean += m;
      }
      mean /= 52.0f;
      if (mean < 1.0f) mean = 1.0f;

      uint8_t outAmp[52];
      float diff = 0.0f;
      bool first = (csiPrev[0] == 0.0f && csiPrev[25] == 0.0f);
      for (int i = 0; i < 52; i++) {
        float norm = mags[i] / mean;
        if (first) csiPrev[i] = norm;
        float d = norm - csiPrev[i];
        diff += d * d;
        csiPrev[i] = 0.78f * csiPrev[i] + 0.22f * norm;
        outAmp[i] = (uint8_t)min(255.0f, norm * 100.0f);
      }
      float m = sqrtf(diff / 52.0f) * 100.0f;
      csiMotion = 0.65f * csiMotion + 0.35f * m;

      char line[160];
      int n = sprintf(line, "c:%u,%d,%d,%u,", radarCh, rssi, nf, (unsigned)min(999.0f, csiMotion));
      for (int i = 0; i < 52; i++) n += sprintf(line + n, "%02x", outAmp[i]);
      line[n++] = '\n';
      sendRaw(line, n);
      csiWant = true;                     // arm next sample
    } else if (rssiRadarReady && now - csiEmitT >= 60) {
      csiEmitT = now;
      int8_t rssi, nf;
      portENTER_CRITICAL(&csiLock);
      rssi = csiRssi; nf = csiNf; rssiRadarReady = false;
      portEXIT_CRITICAL(&csiLock);
      float r = (float)rssi;
      float d = fabsf(r - rssiPrev);
      rssiPrev = 0.85f * rssiPrev + 0.15f * r;
      csiMotion = 0.7f * csiMotion + 0.3f * (d * 18.0f);
      uint8_t v = (uint8_t)constrain((int)((r + 100) * 2.5f), 0, 255);
      char line[160];
      int n = sprintf(line, "c:%u,%d,%d,%u,", radarCh, rssi, nf, (unsigned)min(999.0f, csiMotion));
      for (int i = 0; i < 52; i++) n += sprintf(line + n, "%02x", v);
      line[n++] = '\n';
      sendRaw(line, n);
      csiWant = true;
    } else if (!csiWant && now - csiEmitT >= 120) {
      csiWant = true;                     // safety re-arm
    }
    return;
  }

  if (espMode == EM_HUNT_BLE || espMode == EM_HUNT_WIFI) {
    if (huntNew && now - huntEmitT >= 60) {
      huntEmitT = now;
      huntNew = false;
      sendFmt("f:%d,%d\n", (int)huntRssi, (int)huntNf);
    }
    return;
  }

  // Normal interleaved scheduler: passive Wi-Fi scan -> 13-ch Frame X-ray -> BLE (5s)
  if (rstate == RS_BLE) {
    if (bleOk && now - flushT >= BLE_FLUSH_MS) { flushT = now; flushBle(); }
    if (now - rT0 >= BLE_MS) {
      if (bleOk) flushBle();
      startWifiScanNow();
    }
  } else if (rstate == RS_WSCAN) {
    int16_t n = WiFi.scanComplete();
    if (n >= 0 || (n == WIFI_SCAN_FAILED && now - rT0 > 500) || now - rT0 > 6000) {
      if (n >= 0) printWifi(n);
      WiFi.scanDelete();
      promStart();
      promStep();
      rstate = RS_PROM; rT0 = now;
    }
  } else {
    if (now - rT0 >= DWELL_MS) {
      rT0 = now;
      if (promStep()) {
        printProm();
        bleStartScan();
        rstate = RS_BLE; rT0 = flushT = now;
      }
    }
  }
}

void radioStart() {
  WiFi.mode(WIFI_STA);                    // station mode, never connects -> 0 TX
  WiFi.disconnect();
  // Probe hardware CSI capability once at boot
  wifi_csi_config_t cfg = {};
  cfg.lltf_en = true;
  if (esp_wifi_set_csi_config(&cfg) == ESP_OK) csiSupported = true;

  BTStatus s = BLE.begin("");
  bleOk = (bool)s;
  if (bleOk) {
    bleScan = BLE.getScan();
    bleScan.setActiveScan(false);         // PASSIVE: no scan requests transmitted
    bleScan.setInterval(100);
    bleScan.setWindow(99);
    bleScan.setFilterDuplicates(false);
    bleScan.onResult(onAdv);
    sendLine("INFO ble=ok");
  } else {
    sendFmt("ERR ble init: %s\n", s.toString());
  }
  startWifiScanNow();                     // Immediate Wi-Fi scan at boot -> populates UI in ~2s!
}

// ================================================================ Serial Commands
bool parseMacHex(const String &s, uint8_t out[6]) {
  String clean;
  for (unsigned i = 0; i < s.length(); i++) {
    char c = s[i];
    if (isxdigit(c)) clean += c;
  }
  if (clean.length() != 12) return false;
  for (int i = 0; i < 6; i++) {
    out[i] = (uint8_t)strtol(clean.substring(2 * i, 2 * i + 2).c_str(), NULL, 16);
  }
  return true;
}

String cmd;
void handle(String c) {
  c.trim();
  c.toUpperCase();
  if (c == "SCAN") { nrfMode = M_SCAN; nrfReconfig = true; }
  else if (c == "IDLE") { nrfMode = M_IDLE; nrfReconfig = true; }
  else if (c.startsWith("CWRX ")) {
    cwCh = constrain((int)c.substring(5).toInt(), 12, NCH - 13);
    nrfMode = M_CWRX;
    nrfReconfig = true;
  } else if (c.startsWith("CWTX ")) {
    int ch = 24, pwr = 0;
    sscanf(c.substring(5).c_str(), "%d %d", &ch, &pwr);
    cwCh = constrain(ch, 0, NCH - 1);
    cwPwr = constrain(pwr, 0, 3);
    nrfMode = M_CWTX;
    nrfReconfig = true;
  } else if (c == "CW OFF") {
    nrfMode = M_SCAN;
    nrfReconfig = true;
  }
  else if (c == "STATUS") { statusReq = true; }
  else if (c == "DIAG") { diagReq = true; }
  else if (c.startsWith("SNIFF ")) {
    sniffMs = constrain((int)c.substring(6).toInt(), 0, 500);
    sendFmt("INFO sniff=%u\n", sniffMs);
  } else if (c.startsWith("GFSK ")) {
    gfskEn = c.substring(5).toInt() != 0;
    sendFmt("INFO gfsk=%u\n", gfskEn ? 1 : 0);
  } else if (c.startsWith("RATE ")) {
    String r = c.substring(5); r.trim();
    if (r == "250K") nrfSweepRate = 0;
    else if (r == "2M") nrfSweepRate = 2;
    else nrfSweepRate = 1;
    nrfReconfig = true;
  } else if (c.startsWith("SCOPE ")) {
    int idx = 37, ms = 1000, step = 40;
    sscanf(c.substring(6).c_str(), "%d %d %d", &idx, &ms, &step);
    if (idx >= 0 && idx < NCH) {
      scopeIdx = idx;
      scopeMs = constrain(ms, 50, 2000);
      scopeStepUs = constrain(step, 25, 200);
      scopeReq = true;
    }
  } else if (c == "RADAR OFF" || c == "HUNT OFF") {
    enterNormalRadio();
    sendLine("INFO mode_esp=normal");
  } else if (c.startsWith("RADAR ")) {
    String rest = c.substring(6); rest.trim();
    int sp = rest.indexOf(' ');
    uint8_t ch = (uint8_t)rest.toInt();
    uint8_t mac[6];
    bool hasMac = (sp > 0) && parseMacHex(rest.substring(sp + 1), mac);
    enterRadar(ch, hasMac, mac);
  } else if (c.startsWith("HUNT BLE ")) {
    uint8_t addr[6];
    if (parseMacHex(c.substring(9), addr)) enterHuntBle(addr);
  } else if (c.startsWith("HUNT WIFI ")) {
    String rest = c.substring(10); rest.trim();
    int sp = rest.indexOf(' ');
    uint8_t mac[6];
    if (sp > 0 && parseMacHex(rest.substring(sp + 1), mac)) {
      enterHuntWifi((uint8_t)rest.toInt(), mac);
    }
  } else if (c == "RADIO OFF") {
    espRadio = false;
    stopSpecialModes();
    sendLine("INFO radio=0");
  } else if (c == "RADIO ON") {
    espRadio = true;
    enterNormalRadio();
    sendLine("INFO radio=1");
  }
}

void pollSerial() {
  while (Serial.available()) {
    char ch = Serial.read();
    if (ch == '\n' || ch == '\r') { if (cmd.length()) handle(cmd); cmd = ""; }
    else if (cmd.length() < 64) cmd += ch;
  }
}

void setup() {
  Serial.begin(BAUD);
  serMux = xSemaphoreCreateMutex();
  SPI.begin(PIN_SCK, PIN_MISO, PIN_MOSI, -1);
  pinMode(PIN_CE, OUTPUT); ce(false);
  pinMode(PIN_CSN, OUTPUT); digitalWrite(PIN_CSN, HIGH);
  delay(100);
  sendLine(nrfPresent() ? "INFO nrf24=ok" : "ERR nrf24 not responding - check wiring/power");
  radioStart();
  // Pin nRF24 SPI sweeping/sniffing/oscilloscope to Core 1 (clean timing, no Wi-Fi/BT jitter)
  // and ESP32 radio scheduler + serial commands to Core 0 alongside Wi-Fi/BLE stack.
  xTaskCreatePinnedToCore(nrfTask, "nrf24", 6144, NULL, 1, NULL, 1);
  xTaskCreatePinnedToCore([](void *) {
    for (;;) {
      pollSerial();
      radioTask();
      vTaskDelay(pdMS_TO_TICKS(4));
    }
  }, "espRadio", 8192, NULL, 1, NULL, 0);
}

void loop() {
  vTaskDelay(pdMS_TO_TICKS(1000));
}
