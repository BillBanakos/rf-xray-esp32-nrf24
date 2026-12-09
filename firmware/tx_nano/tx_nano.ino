// tx_nano.ino - Board B: Arduino Nano + nRF24L01+ (PCB/PIFA antenna module)
// Two jobs, one button:
//   BEACON mode (at power-up): BLE advertising packets named BLE_NAME   -> LED solid ON
//   TX mode: 200 numbered packets/s on LINK_CH for the ESP32 receiver   -> LED blinks 1..4 times = power step
// Button:
//   long press (>0.8 s)        switch BEACON <-> TX   (TX always starts at the lowest power)
//   short press (TX mode only) next TX power: -18 -> -12 -> -6 -> 0 dBm -> -18 ...
//
// Wiring (nRF24 -> Nano):
//   VCC  -> 3V3 (solder 10 uF at the module)   GND -> GND
//   CE   -> D9    CSN -> D10    SCK -> D13    MOSI -> D11    MISO -> D12    IRQ -> nc
//   Button: D2 -> GND (internal pull-up).  LED: D3 -> 330 ohm -> GND
//   (The Nano's onboard LED is on D13 = SCK, so it can't be used.)
//
// Arduino IDE: board "Arduino Nano" (clones: Processor "ATmega328P (Old Bootloader)").
// No libraries needed. BLE trick after Dmitry Grinberg, "Bit-banging Bluetooth Low Energy" (2013).

#include <SPI.h>
#include <string.h>

const uint8_t  PIN_CE = 9, PIN_CSN = 10, PIN_BTN = 2, PIN_LED = 3;
const uint8_t  LINK_CH = 76;                 // 2476 MHz - must match the receiver ("CH" command)
const char     BLE_NAME[] = "IEEE SB Patras"; // max 16 characters
const uint8_t  BLE_MAC[6] = {0x5A, 0x3B, 0x2C, 0x1D, 0x0E, 0xC5}; // LSB first; top 2 bits of MSB = 11 (random static)
const uint8_t  ADDR[5] = {'S', 'B', 'P', 'A', 'T'};
const uint16_t TX_PERIOD_US = 5000;          // 200 packets/s
const uint16_t ADV_PERIOD_MS = 50;           // one advertising event (3 channels) every 50 ms

static_assert(sizeof(BLE_NAME) - 1 <= 16, "BLE_NAME too long for a 32-byte nRF24 payload");

constexpr uint8_t R_CONFIG = 0x00, R_EN_AA = 0x01, R_EN_RXADDR = 0x02, R_SETUP_AW = 0x03,
                  R_SETUP_RETR = 0x04, R_RF_CH = 0x05, R_RF_SETUP = 0x06, R_STATUS = 0x07,
                  R_RX_ADDR_P0 = 0x0A, R_TX_ADDR = 0x10, R_DYNPD = 0x1C, R_FEATURE = 0x1D;
constexpr uint8_t C_W_TX_PAYLOAD = 0xA0, C_FLUSH_TX = 0xE1, C_FLUSH_RX = 0xE2, C_NOP = 0xFF;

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
void nrfWritePayload(const uint8_t *b, uint8_t n) {
  csLow(); SPI.transfer(C_W_TX_PAYLOAD); for (uint8_t i = 0; i < n; i++) SPI.transfer(b[i]); csHigh();
}

// Pulse CE to send what's in the TX FIFO, wait for TX_DS.
bool fireAndWait() {
  ce(true); delayMicroseconds(15); ce(false);
  uint32_t t0 = micros();
  while (!(nrfCmd(C_NOP) & 0x20)) {
    if (micros() - t0 > 2000) { nrfWrite(R_STATUS, 0x70); return false; }
  }
  nrfWrite(R_STATUS, 0x70);
  return true;
}

// ================================================================ BLE encoder
// BLE-ENCODER-BEGIN
uint8_t swapbits(uint8_t a) {
  uint8_t v = 0;
  for (uint8_t i = 0; i < 8; i++) { v = (v << 1) | (a & 1); a >>= 1; }
  return v;
}

// CRC-24, polynomial 0x00065B, register in dst[0..2] (pre-loaded with 0x555555)
void bleCrc(const uint8_t *data, uint8_t len, uint8_t *dst) {
  while (len--) {
    uint8_t d = *data++;
    for (uint8_t v = 0; v < 8; v++, d >>= 1) {
      uint8_t t = dst[0] >> 7;
      dst[0] <<= 1; if (dst[1] & 0x80) dst[0] |= 1;
      dst[1] <<= 1; if (dst[2] & 0x80) dst[1] |= 1;
      dst[2] <<= 1;
      if (t != (d & 1)) { dst[2] ^= 0x5B; dst[1] ^= 0x06; }
    }
  }
}

// Data whitening, LFSR x^7 + x^4 + 1 seeded from the channel index
void bleWhiten(uint8_t *data, uint8_t len, uint8_t coeff) {
  while (len--) {
    for (uint8_t m = 1; m; m <<= 1) {
      if (coeff & 0x80) { coeff ^= 0x11; *data ^= m; }
      coeff <<= 1;
    }
    data++;
  }
}

// packet = PDU header + payload + 3 CRC bytes pre-filled with 0x55. Encoded in place.
void blePacketEncode(uint8_t *packet, uint8_t len, uint8_t chan) {
  uint8_t dataLen = len - 3;
  bleCrc(packet, dataLen, packet + dataLen);
  for (uint8_t i = 0; i < 3; i++) packet[dataLen + i] = swapbits(packet[dataLen + i]);
  bleWhiten(packet, len, swapbits(chan) | 2);
  for (uint8_t i = 0; i < len; i++) packet[i] = swapbits(packet[i]);  // nRF sends MSB first, BLE is LSB first
}

// Builds the advertising PDU for one channel into buf, returns its length.
uint8_t bleBuildAdv(uint8_t *buf, uint8_t chan) {
  const uint8_t n = strlen(BLE_NAME);
  uint8_t L = 0;
  buf[L++] = 0x40;                 // ADV_IND, TxAdd = random address
  buf[L++] = 6 + 3 + 2 + n;        // payload length: AdvA + flags AD + name AD
  for (uint8_t i = 0; i < 6; i++) buf[L++] = BLE_MAC[i];
  buf[L++] = 2; buf[L++] = 0x01; buf[L++] = 0x06;   // Flags: LE general discoverable, BR/EDR not supported
  buf[L++] = n + 1; buf[L++] = 0x09;                // Complete Local Name
  for (uint8_t i = 0; i < n; i++) buf[L++] = BLE_NAME[i];
  buf[L++] = 0x55; buf[L++] = 0x55; buf[L++] = 0x55; // CRC init
  blePacketEncode(buf, L, chan);
  return L;
}
// BLE-ENCODER-END

const uint8_t BLE_RF_CH[3] = {2, 26, 80};   // 2402, 2426, 2480 MHz
const uint8_t BLE_IDX[3]   = {37, 38, 39};

void setupBle() {
  ce(false);
  nrfWrite(R_CONFIG, 0x00);
  nrfWrite(R_EN_AA, 0x00);
  nrfWrite(R_EN_RXADDR, 0x00);
  nrfWrite(R_SETUP_AW, 0x02);              // 4-byte address = BLE access address
  nrfWrite(R_SETUP_RETR, 0x00);
  nrfWrite(R_RF_SETUP, 0x06);              // 1 Mbps, 0 dBm
  nrfWrite(R_DYNPD, 0x00);
  nrfWrite(R_FEATURE, 0x00);
  const uint8_t aa[4] = {0x71, 0x91, 0x7D, 0x6B};   // 0x8E89BED6, bit-reversed per byte
  nrfWriteBuf(R_TX_ADDR, aa, 4);
  nrfWrite(R_STATUS, 0x70);
  nrfCmd(C_FLUSH_TX); nrfCmd(C_FLUSH_RX);
  nrfWrite(R_CONFIG, 0x02);                // PWR_UP, PTX, nRF CRC off (BLE CRC done in software)
  delay(5);
}

void bleAdvertise() {
  uint8_t buf[32];
  for (uint8_t i = 0; i < 3; i++) {
    uint8_t L = bleBuildAdv(buf, BLE_IDX[i]);
    nrfWrite(R_RF_CH, BLE_RF_CH[i]);
    nrfCmd(C_FLUSH_TX);
    nrfWritePayload(buf, L);
    fireAndWait();
  }
}

// ================================================================ link transmitter
uint32_t seq = 0;
uint8_t pwr = 0;   // 0..3 = -18, -12, -6, 0 dBm

void setupLink() {
  ce(false);
  nrfWrite(R_CONFIG, 0x00);
  nrfWrite(R_EN_AA, 0x00);
  nrfWrite(R_EN_RXADDR, 0x01);
  nrfWrite(R_SETUP_AW, 0x03);              // 5-byte address
  nrfWrite(R_SETUP_RETR, 0x00);
  nrfWrite(R_RF_CH, LINK_CH);
  nrfWrite(R_RF_SETUP, pwr << 1);          // 1 Mbps + power bits
  nrfWrite(R_DYNPD, 0x00);
  nrfWrite(R_FEATURE, 0x00);
  nrfWriteBuf(R_TX_ADDR, ADDR, 5);
  nrfWriteBuf(R_RX_ADDR_P0, ADDR, 5);
  nrfWrite(R_STATUS, 0x70);
  nrfCmd(C_FLUSH_TX); nrfCmd(C_FLUSH_RX);
  nrfWrite(R_CONFIG, 0x0E);                // EN_CRC | CRC 2 bytes | PWR_UP | PTX
  delay(5);
}

void sendLinkPacket() {
  uint8_t p[5] = {(uint8_t)seq, (uint8_t)(seq >> 8), (uint8_t)(seq >> 16), (uint8_t)(seq >> 24), pwr};
  nrfCmd(C_FLUSH_TX);
  nrfWritePayload(p, 5);
  fireAndWait();
  seq++;
}

// ================================================================ UI
bool beaconMode = true;
uint32_t tTx = 0, tAdv = 0;

void enterMode(bool beacon) {
  beaconMode = beacon;
  if (beacon) { setupBle(); Serial.println(F("BEACON mode")); }
  else { pwr = 0; setupLink(); tTx = micros(); Serial.println(F("TX mode, power -18 dBm")); }
}

bool btnPrev = HIGH, longDone = false;
uint32_t tDown = 0;

void pollButton() {
  bool b = digitalRead(PIN_BTN);
  uint32_t now = millis();
  if (b == LOW && btnPrev == HIGH) { tDown = now; longDone = false; }
  if (b == LOW && !longDone && now - tDown > 800) { longDone = true; enterMode(!beaconMode); }
  if (b == HIGH && btnPrev == LOW && !longDone && now - tDown > 30 && !beaconMode) {
    pwr = (pwr + 1) & 3;
    nrfWrite(R_RF_SETUP, pwr << 1);
    Serial.print(F("TX power step ")); Serial.println(pwr);
  }
  btnPrev = b;
}

void updateLed() {
  if (beaconMode) { digitalWrite(PIN_LED, HIGH); return; }
  uint16_t t = millis() % 2000;            // pwr+1 blinks, then a pause
  bool on = (t / 250 <= pwr) && (t % 250 < 120);
  digitalWrite(PIN_LED, on ? HIGH : LOW);
}

void setup() {
  Serial.begin(115200);
  pinMode(PIN_CE, OUTPUT); ce(false);
  pinMode(PIN_CSN, OUTPUT); digitalWrite(PIN_CSN, HIGH);
  pinMode(PIN_BTN, INPUT_PULLUP);
  pinMode(PIN_LED, OUTPUT);
  SPI.begin();
  delay(100);
  nrfWrite(R_SETUP_AW, 0x01);
  bool ok = nrfRead(R_SETUP_AW) == 0x01;
  Serial.println(ok ? F("nrf24 ok") : F("ERR nrf24 not responding - check wiring/power"));
  if (!ok) {                                // fast blink forever = wiring problem
    while (true) { digitalWrite(PIN_LED, !digitalRead(PIN_LED)); delay(80); }
  }
  enterMode(true);
}

void loop() {
  pollButton();
  updateLed();
  if (beaconMode) {
    if (millis() - tAdv >= ADV_PERIOD_MS) { tAdv = millis(); bleAdvertise(); }
  } else {
    uint32_t now = micros();
    if (now - tTx >= TX_PERIOD_US) {
      tTx += TX_PERIOD_US;
      if (now - tTx > 10UL * TX_PERIOD_US) tTx = now;
      sendLinkPacket();
    }
  }
}
