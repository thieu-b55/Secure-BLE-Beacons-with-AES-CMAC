#include <NimBLEDevice.h>
#include <Preferences.h>
#include "mbedtls/aes.h"
#include "esp_sleep.h"
#include <string.h>

// ================= PER BEACON AANPASSEN =================
#define BEACON_ID 0   // 0..4, uniek per beacon

// Sleutel van DEZE beacon (zelfde als bij dezelfde ID in de ontvanger)
const uint8_t AES_KEY[16] = {
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

// ================= INSTELLINGEN =================
#define SLAAPTIJD_SECONDEN 5
#define ZENDTIJD_MS 300
#define TELLER_SPRONG 1000   // NVS wordt maar 1x per 1000 cycli beschreven

const uint16_t BEACON_COMPANY_ID = 0xFFFF;

// Overleeft deep sleep, niet een stroomonderbreking
RTC_DATA_ATTR uint32_t teller = 0;
RTC_DATA_ATTR uint32_t limiet = 0;
RTC_DATA_ATTR bool geinitialiseerd = false;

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

static void genSubkeys(mbedtls_aes_context* ctx, uint8_t* k1, uint8_t* k2) {
  uint8_t zero[16] = {0}, L[16];
  mbedtls_aes_crypt_ecb(ctx, MBEDTLS_AES_ENCRYPT, zero, L);
  leftShift1(k1, L);
  if (L[0] & 0x80) k1[15] ^= 0x87;
  leftShift1(k2, k1);
  if (k1[0] & 0x80) k2[15] ^= 0x87;
}

// AES-128-CMAC, resultaat in mac[16]
static bool aesCmac(const uint8_t key[16], const uint8_t* msg, size_t len, uint8_t mac[16]) {
  mbedtls_aes_context ctx;
  mbedtls_aes_init(&ctx);
  if (mbedtls_aes_setkey_enc(&ctx, key, 128) != 0) {
    mbedtls_aes_free(&ctx);
    return false;
  }

  uint8_t k1[16], k2[16];
  genSubkeys(&ctx, k1, k2);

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
    mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_ENCRYPT, y, x);
  }
  xor128(y, x, last);
  mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_ENCRYPT, y, mac);

  mbedtls_aes_free(&ctx);
  return true;
}

// ================= FUNCTIES =================
// Teller loopt altijd door, ook na een stroomonderbreking:
// in NVS staat een "plafond" dat boven elke gebruikte teller ligt.
static void volgendeTeller() {
  Preferences prefs;
  if (!geinitialiseerd) {
    prefs.begin("beacon", false);
    limiet = prefs.getUInt("limiet", 0);
    teller = limiet;
    limiet += TELLER_SPRONG;
    prefs.putUInt("limiet", limiet);
    prefs.end();
    geinitialiseerd = true;
  }
  teller++;
  if (teller >= limiet) {
    limiet += TELLER_SPRONG;
    prefs.begin("beacon", false);
    prefs.putUInt("limiet", limiet);
    prefs.end();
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

// ================= SETUP =================
void setup() {
  volgendeTeller();

  NimBLEDevice::init("");
  NimBLEDevice::setPower(ESP_PWR_LVL_P9);

  NimBLEAdvertising* pAdvertising = NimBLEDevice::getAdvertising();
  pAdvertising->setConnectableMode(BLE_GAP_CONN_MODE_NON);
  pAdvertising->enableScanResponse(false);
  pAdvertising->setMinInterval(48);   // 30 ms
  pAdvertising->setMaxInterval(48);

  uint8_t mfgData[18];
  if (maakPakket(mfgData)) {
    NimBLEAdvertisementData advData;
    advData.setFlags(BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP);
    advData.setManufacturerData(mfgData, sizeof(mfgData));
    pAdvertising->setAdvertisementData(advData);

    pAdvertising->start();
    delay(ZENDTIJD_MS);
    pAdvertising->stop();
  }

  NimBLEDevice::deinit(true);

  esp_sleep_enable_timer_wakeup(SLAAPTIJD_SECONDEN * 1000000ULL);
  esp_deep_sleep_start();
}

void loop() {}

