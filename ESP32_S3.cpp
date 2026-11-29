#include <NimBLEDevice.h>
#include <Preferences.h>
#include <strings.h>
#include "mbedtls/aes.h"

// ================= INSTELLINGEN =================
const uint16_t BEACON_COMPANY_ID = 0xFFFF;
const uint32_t DUPLICAAT_VENSTER_MS = 1500;   // burst van identieke pakketten
const uint32_t AANWEZIG_TIMEOUT_MS = 30000;   // zonder pakket = weg
const uint32_t OPSLAG_STAP = 20;              // bewaar teller pas na +20 (~100 s)

struct Beacon {
  const char* mac;               // kleine letters, zoals NimBLE ze toont
  uint8_t id;                    // = BEACON_ID op de zender
  uint8_t key[16];               // eigen sleutel van deze beacon
  volatile uint32_t laatsteTeller;
  uint32_t laatsteTijd;
  volatile uint32_t laatstGezien;
};

// VUL MAC-ADRESSEN EN DE 5 GEGENEREERDE SLEUTELS IN
Beacon beacons[] = {
  {"aa:bb:cc:dd:ee:01", 0,
   {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00}, 0, 0, 0},
  {"aa:bb:cc:dd:ee:02", 1,
   {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00}, 0, 0, 0},
  {"aa:bb:cc:dd:ee:03", 2,
   {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00}, 0, 0, 0},
  {"aa:bb:cc:dd:ee:04", 3,
   {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00}, 0, 0, 0},
  {"aa:bb:cc:dd:ee:05", 4,
   {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00}, 0, 0, 0},
};
const int AANTAL = sizeof(beacons) / sizeof(beacons[0]);

uint32_t opgeslagen[AANTAL];     // laatst naar NVS geschreven teller per beacon

// ================= QUEUE (callback -> verwerkingstask) =================
struct AdvItem {
  char mac[18];                  // "aa:bb:cc:dd:ee:ff" + \0
  int8_t rssi;
  uint8_t p[16];                 // 1 ID + 4 teller + 11 tag
};

static QueueHandle_t advQueue = nullptr;
static volatile uint32_t gemist = 0;          // queue vol
static volatile bool wisAanvraag = false;     // 'r' via seriële poort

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

// Controle met de RFC 4493-testvectoren, uitvoer in de seriële monitor
static void cmacZelftest() {
  const uint8_t key[16] = {0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,
                           0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c};
  const uint8_t msg16[16] = {0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,
                             0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a};
  const uint8_t verw0[16]  = {0xbb,0x1d,0x69,0x29,0xe9,0x59,0x37,0x28,
                              0x7f,0xa3,0x7d,0x12,0x9b,0x75,0x67,0x46};
  const uint8_t verw16[16] = {0x07,0x0a,0x16,0xb4,0x6b,0x4d,0x41,0x44,
                              0xf7,0x9b,0xdd,0x9d,0xd0,0x4a,0x28,0x7c};
  uint8_t out[16];

  bool ok0 = aesCmac(key, nullptr, 0, out) && memcmp(out, verw0, 16) == 0;
  bool ok16 = aesCmac(key, msg16, 16, out) && memcmp(out, verw16, 16) == 0;
  Serial.printf("[ZELFTEST] AES-CMAC: leeg=%s, 16 bytes=%s\n",
                ok0 ? "OK" : "FOUT", ok16 ? "OK" : "FOUT");
}

// ================= NVS (alleen aangeroepen vanuit de verwerkingstask) =================
static void sleutelNaam(int i, char* buf) {
  snprintf(buf, 8, "t%d", i);
}

static void laadTellers() {
  Preferences prefs;
  prefs.begin("ontvanger", true);            // alleen lezen
  for (int i = 0; i < AANTAL; i++) {
    char k[8];
    sleutelNaam(i, k);
    uint32_t t = prefs.getUInt(k, 0);
    opgeslagen[i] = t;
    beacons[i].laatsteTeller = t;
    // Zorgt dat een pakket met precies deze teller NIET als "burst" telt
    // direct na het opstarten (unsigned wrap is hier bedoeld)
    beacons[i].laatsteTijd = (uint32_t)(0 - DUPLICAAT_VENSTER_MS);
  }
  prefs.end();
}

static void bewaarTellersIndienNodig() {
  Preferences prefs;
  bool open = false;
  for (int i = 0; i < AANTAL; i++) {
    uint32_t t = beacons[i].laatsteTeller;
    if (t >= opgeslagen[i] + OPSLAG_STAP) {
      if (!open) {
        prefs.begin("ontvanger", false);
        open = true;
      }
      char k[8];
      sleutelNaam(i, k);
      prefs.putUInt(k, t);
      opgeslagen[i] = t;
    }
  }
  if (open) prefs.end();
}

static void wisTellers() {
  Preferences prefs;
  prefs.begin("ontvanger", false);
  prefs.clear();
  prefs.end();
  for (int i = 0; i < AANTAL; i++) {
    opgeslagen[i] = 0;
    beacons[i].laatsteTeller = 0;
    beacons[i].laatsteTijd = (uint32_t)(0 - DUPLICAAT_VENSTER_MS);
  }
  Serial.println("[INFO] Alle tellers gewist");
}

// ================= FUNCTIES =================
// p = 1 ID + 4 teller + 11 tag
static bool tagGeldig(const uint8_t* p, const uint8_t* key) {
  uint8_t tag[16];
  if (!aesCmac(key, p, 5, tag)) return false;

  uint8_t verschil = 0;                      // vergelijking in constante tijd
  for (int i = 0; i < 11; i++) verschil |= tag[i] ^ p[5 + i];
  return verschil == 0;
}

static int zoekBeacon(const char* mac) {
  for (int i = 0; i < AANTAL; i++) {
    if (strcasecmp(mac, beacons[i].mac) == 0) return i;
  }
  return -1;
}

bool isAanwezig(int i) {
  return beacons[i].laatstGezien != 0 &&
         (millis() - beacons[i].laatstGezien) < AANWEZIG_TIMEOUT_MS;
}

// ================= VERWERKING (draait in eigen task) =================
static void verwerk(const AdvItem& item) {
  // 1. MAC-adres in de lijst? (goedkope voorfilter)
  int b = zoekBeacon(item.mac);
  if (b < 0) return;

  Beacon& bc = beacons[b];
  const uint8_t* p = item.p;

  // 2. Hoort het ID in het pakket bij dit adres?
  if (p[0] != bc.id) {
    Serial.printf("[WAARSCHUWING] ID klopt niet bij MAC %s\n", item.mac);
    return;
  }

  // 3. Tag controleren met de sleutel van DEZE beacon
  if (!tagGeldig(p, bc.key)) {
    Serial.printf("[WAARSCHUWING] Ongeldige tag van MAC %s\n", item.mac);
    return;
  }

  uint32_t t = ((uint32_t)p[1] << 24) | ((uint32_t)p[2] << 16) |
               ((uint32_t)p[3] << 8) | p[4];

  // 4. Vers? (replay-bescherming, teller per beacon)
  uint32_t nu = millis();
  if (t > bc.laatsteTeller) {
    bc.laatsteTeller = t;
    bc.laatsteTijd = nu;
    bc.laatstGezien = nu;
    Serial.printf("[GELDIG] Beacon %d | MAC: %s | RSSI: %d dBm | Teller: %lu\n",
                  bc.id, item.mac, item.rssi, (unsigned long)t);
  } else if (t == bc.laatsteTeller && (nu - bc.laatsteTijd) < DUPLICAAT_VENSTER_MS) {
    bc.laatstGezien = nu;            // zelfde burst, stil verwerken
  } else {
    Serial.printf("[WAARSCHUWING] Replay van beacon %d\n", bc.id);
  }
}

static void verwerkingsTask(void*) {
  AdvItem item;
  for (;;) {
    if (wisAanvraag) {
      wisTellers();
      wisAanvraag = false;
    }

    // Time-out zodat wisAanvraag en NVS-opslag ook zonder verkeer worden afgehandeld
    if (xQueueReceive(advQueue, &item, pdMS_TO_TICKS(100)) == pdTRUE) {
      verwerk(item);
    }

    bewaarTellersIndienNodig();
  }
}

// ================= SCAN-CALLBACK: alleen filteren, kopiëren, doorgeven =================
class MijnScanCallbacks : public NimBLEScanCallbacks {
  void onResult(const NimBLEAdvertisedDevice* dev) override {
    if (!dev->haveManufacturerData()) return;

    std::string mfg = dev->getManufacturerData();
    if (mfg.length() != 18) return;

    const uint8_t* raw = (const uint8_t*)mfg.data();
    uint16_t companyId = raw[0] | (raw[1] << 8);
    if (companyId != BEACON_COMPANY_ID) return;

    AdvItem item;
    std::string mac = dev->getAddress().toString();
    strncpy(item.mac, mac.c_str(), sizeof(item.mac) - 1);
    item.mac[sizeof(item.mac) - 1] = '\0';
    item.rssi = (int8_t)dev->getRSSI();
    memcpy(item.p, &raw[2], 16);

    // Nooit blokkeren in de NimBLE-hosttask: time-out 0
    if (xQueueSend(advQueue, &item, 0) != pdTRUE) {
      gemist++;
    }
  }
};

// ================= SETUP & LOOP =================
void setup() {
  Serial.begin(115200);
  delay(1000);
  Serial.println("Start ESP32-S3 CMAC Beacon Ontvanger...");
  Serial.println("Stuur 'r' om alle tellers te wissen");

  cmacZelftest();
  laadTellers();

  advQueue = xQueueCreate(16, sizeof(AdvItem));
  xTaskCreate(verwerkingsTask, "verwerk", 6144, nullptr, 1, nullptr);

  NimBLEDevice::init("");
  NimBLEScan* pScan = NimBLEDevice::getScan();
  pScan->setScanCallbacks(new MijnScanCallbacks(), true);
  pScan->setMaxResults(0);
  pScan->setActiveScan(false);
  pScan->setInterval(100);
  pScan->setWindow(99);
  pScan->start(0, false);
}

void loop() {
  static uint32_t laatsteStatus = 0;
  static uint32_t gemeldGemist = 0;

  while (Serial.available()) {
    char c = Serial.read();
    if (c == 'r' || c == 'R') wisAanvraag = true;   // de task voert het uit
  }

  if (millis() - laatsteStatus >= 5000) {
    laatsteStatus = millis();
    for (int i = 0; i < AANTAL; i++) {
      Serial.printf("Beacon %d: %s\n", beacons[i].id, isAanwezig(i) ? "aanwezig" : "weg");
    }
    if (gemist != gemeldGemist) {
      gemeldGemist = gemist;
      Serial.printf("[WAARSCHUWING] Queue vol, %lu pakketten gemist\n", (unsigned long)gemist);
    }
  }

  delay(200);
}
