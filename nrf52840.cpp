#include <Arduino.h>
#include <bluefruit.h>
#include <Adafruit_LittleFS.h>
#include <InternalFileSystem.h>
#include <string.h>

using namespace Adafruit_LittleFS_Namespace;

// ================= PER BEACON AANPASSEN =================
#define BEACON_ID 0   // 0..4, uniek per beacon

const uint8_t AES_KEY[16] = {
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

// ================= INSTELLINGEN =================
#define SLAAPTIJD_SECONDEN 5
#define ZENDTIJD_MS 300
#define TELLER_SPRONG 1000   // flash wordt maar 1x per 1000 cycli beschreven

const uint16_t BEACON_COMPANY_ID = 0xFFFF;
static const char* TELLER_BESTAND = "/limiet.bin";

uint32_t teller = 0;
uint32_t limiet = 0;

// ================= AES-128 (alleen encrypt) =================
static uint8_t sbox[256];

static void initSbox() {
  uint8_t p = 1, q = 1;
  do {
    p = p ^ (uint8_t)(p << 1) ^ ((p & 0x80) ? 0x1B : 0);
    q ^= q << 1; q ^= q << 2; q ^= q << 4;
    if (q & 0x80) q ^= 0x09;
    uint8_t x = q ^ (uint8_t)((q << 1) | (q >> 7)) ^ (uint8_t)((q << 2) | (q >> 6))
                  ^ (uint8_t)((q << 3) | (q >> 5)) ^ (uint8_t)((q << 4) | (q >> 4));
    sbox[p] = x ^ 0x63;
  } while (p != 1);
  sbox[0] = 0x63;
}

static inline uint8_t xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1B : 0)); }

static void aesEncryptBlock(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]) {
  // sleuteluitbreiding
  uint8_t rk[176];
  memcpy(rk, key, 16);
  uint8_t rcon = 1;
  for (int i = 16; i < 176; i += 4) {
    uint8_t t[4] = { rk[i - 4], rk[i - 3], rk[i - 2], rk[i - 1] };
    if (i % 16 == 0) {
      uint8_t tmp = t[0];
      t[0] = sbox[t[1]] ^ rcon;
      t[1] = sbox[t[2]];
      t[2] = sbox[t[3]];
      t[3] = sbox[tmp];
      rcon = xtime(rcon);
    }
    for (int j = 0; j < 4; j++) rk[i + j] = rk[i - 16 + j] ^ t[j];
  }

  uint8_t s[16], n[16];
  for (int i = 0; i < 16; i++) s[i] = in[i] ^ rk[i];

  for (int round = 1; round <= 10; round++) {
    // SubBytes + ShiftRows
    for (int c = 0; c < 4; c++)
      for (int r = 0; r < 4; r++)
        n[r + 4 * c] = sbox[s[r + 4 * ((c + r) & 3)]];
    // MixColumns (niet in laatste ronde)
    if (round < 10) {
      for (int c = 0; c < 4; c++) {
        uint8_t* a = &n[4 * c];
        uint8_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
        uint8_t all = a0 ^ a1 ^ a2 ^ a3;
        s[4 * c + 0] = a0 ^ all ^ xtime(a0 ^ a1);
        s[4 * c + 1] = a1 ^ all ^ xtime(a1 ^ a2);
        s[4 * c + 2] = a2 ^ all ^ xtime(a2 ^ a3);
        s[4 * c + 3] = a3 ^ all ^ xtime(a3 ^ a0);
      }
    } else {
      memcpy(s, n, 16);
    }
    // AddRoundKey
    for (int i = 0; i < 16; i++) s[i] ^= rk[16 * round + i];
  }
  memcpy(out, s, 16);
}

// ================= AES-CMAC (RFC 4493) =================
static void xor128(uint8_t* out, const uint8_t* a, const uint8_t* b) {
  for (int i = 0; i < 16; i++) out[i] = a[i] ^ b[i];
}

static void leftShift1(uint8_t* out, const uint8_t* in) {
  uint8_t carry = 0;
  for (int i = 15; i >= 0; i--) {
    uint8_t nc = (in[i] & 0x80) ? 1 : 0;
    out[i] = (uint8_t)((in[i] << 1) | carry);
    carry = nc;
  }
}

static void genSubkeys(const uint8_t key[16], uint8_t* k1, uint8_t* k2) {
  uint8_t zero[16] = {0}, L[16];
  aesEncryptBlock(key, zero, L);
  leftShift1(k1, L);
  if (L[0] & 0x80) k1[15] ^= 0x87;
  leftShift1(k2, k1);
  if (k1[0] & 0x80) k2[15] ^= 0x87;
}

static bool aesCmac(const uint8_t key[16], const uint8_t* msg, size_t len, uint8_t mac[16]) {
  uint8_t k1[16], k2[16];
  genSubkeys(key, k1, k2);

  size_t n = (len + 15) / 16;
  bool compleet = (len != 0) && (len % 16 == 0);
  if (n == 0) { n = 1; compleet = false; }

  uint8_t last[16];
  if (compleet) {
    xor128(last, msg + 16 * (n - 1), k1);
  } else {
    uint8_t pad[16] = {0};
    size_t rest = len - 16 * (n - 1);
    if (rest) memcpy(pad, msg + 16 * (n - 1), rest);
    pad[rest] = 0x80;
    xor128(last, pad, k2);
  }

  uint8_t x[16] = {0}, y[16];
  for (size_t i = 0; i + 1 < n; i++) {
    xor128(y, x, msg + 16 * i);
    aesEncryptBlock(key, y, x);
  }
  xor128(y, x, last);
  aesEncryptBlock(key, y, mac);
  return true;
}

// ================= TELLER (flash) =================
static uint32_t leesLimiet() {
  uint32_t v = 0;
  File f(InternalFS);
  if (f.open(TELLER_BESTAND, FILE_O_READ)) {
    f.read((uint8_t*)&v, sizeof(v));
    f.close();
  }
  return v;
}

static void schrijfLimiet(uint32_t v) {
  InternalFS.remove(TELLER_BESTAND);
  File f(InternalFS);
  if (f.open(TELLER_BESTAND, FILE_O_WRITE)) {
    f.write((uint8_t*)&v, sizeof(v));
    f.close();
  }
}

static void initTeller() {
  InternalFS.begin();
  limiet = leesLimiet();
  teller = limiet;            // begin boven elke eerder gebruikte waarde
  limiet += TELLER_SPRONG;
  schrijfLimiet(limiet);
}

static void volgendeTeller() {
  teller++;
  if (teller >= limiet) {
    limiet += TELLER_SPRONG;
    schrijfLimiet(limiet);
  }
}

// Pakket: [0..1] company ID | [2] ID | [3..6] teller | [7..17] tag (11 bytes)
static bool maakPakket(uint8_t* mfg18) {
  mfg18[0] = BEACON_COMPANY_ID & 0xFF;
  mfg18[1] = (BEACON_COMPANY_ID >> 8) & 0xFF;

  uint8_t* p = &mfg18[2];
  p[0] = BEACON_ID;
  p[1] = (teller >> 24) & 0xFF;
  p[2] = (teller >> 16) & 0xFF;
  p[3] = (teller >> 8) & 0xFF;
  p[4] = teller & 0xFF;

  uint8_t tag[16];
  if (!aesCmac(AES_KEY, p, 5, tag)) return false;
  memcpy(&p[5], tag, 11);
  return true;
}

// ================= SETUP / LOOP =================
void setup() {
  initSbox();
  initTeller();

  Bluefruit.begin(0, 0);          // geen peripheral/central verbindingen nodig
  Bluefruit.setTxPower(8);        // dBm (max +8 op nRF52840)
  Bluefruit.autoConnLed(false);   // geen blauwe led
}

void loop() {
  volgendeTeller();

  uint8_t mfgData[18];
  if (maakPakket(mfgData)) {
    Bluefruit.Advertising.stop();
    Bluefruit.Advertising.clearData();
    Bluefruit.Advertising.setType(BLE_GAP_ADV_TYPE_NONCONNECTABLE_NONSCANNABLE_UNDIRECTED);
    Bluefruit.Advertising.addFlags(BLE_GAP_ADV_FLAGS_LE_ONLY_GENERAL_DISC_MODE);
    Bluefruit.Advertising.addData(BLE_GAP_AD_TYPE_MANUFACTURER_SPECIFIC_DATA, mfgData, sizeof(mfgData));
    Bluefruit.Advertising.setInterval(48, 48);   // 30 ms (eenheden van 0,625 ms)
    Bluefruit.Advertising.start(0);

    delay(ZENDTIJD_MS);
    Bluefruit.Advertising.stop();
  }

  delay(SLAAPTIJD_SECONDEN * 1000UL);   // tickless idle = laag verbruik
}

