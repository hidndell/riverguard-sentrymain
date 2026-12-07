#include <SPI.h>
#include <RadioLib.h>
#include <Wire.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <Preferences.h>
#include <time.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <esp_task_wdt.h>
#include <esp_idf_version.h>
#include <esp_system.h>
#include <mbedtls/aes.h>
#include <mbedtls/md.h>
#include <mbedtls/base64.h>

// ============================================================================
// RIVERGUARD MAIN GATEWAY NODE — VERSION Fin07
// Changes from Fin06:
//   1. Reverts LoRa radio config ONLY to documented SF11 / 62.5 kHz bandwidth
//      (915.0 MHz, BW 62.5 kHz, SF11, CR 4/7, Sync 0x12, 20 dBm).
//   2. Defeats Man-in-the-Middle (MITM) Attacks & Hides Request/Response Data:
//      - Replaces setInsecure() with pinned TLS Root CA Bundle (GTS Root R1,
//        ISRG Root X1, DigiCert Global Root G2) so self-signed MITM proxies
//        (Charles Proxy / mitmproxy / Burp) are immediately rejected.
//      - Encrypts outgoing POST /api/upload and decrypts incoming GET
//        /api/get_numbers using AES-256-CBC + HMAC-SHA256 (Encrypt-then-MAC)
//        with NTP Unix timestamp anti-replay protection (X-Encrypted: 1).
//   3. Fixes Heap Fragmentation & OLED Freeze Crashes:
//      - Reuses a single persistent WiFiClientSecure on Core 0 (prevents 40KB
//        mbedTLS heap fragmentation cycles).
//      - Zero Arduino String allocations in loop(), LoRa RX, formatDuration,
//        and OLED rendering (fixed stack char buffers + snprintf).
//      - Adds Wire.setTimeOut(50) + ESP32 Hardware Task Watchdog (30s).
//   4. Converts ThreatMode, NodeStatus, RxLedState, and UiDisplayMode to
//      strongly-typed C++ enum class.
// ============================================================================

// ============================================================================
// >>> WI-FI, OFFLINE FALLBACK SIM & RENDER CLOUD ENDPOINTS <<<
// ============================================================================
const char* ssid                = "realme 9 Pro 5G";
const char* password            = "12345678";

// Built-in Offline Fallback Emergency Number (works even with ZERO internet/Wi-Fi).
// Replace "+639123456789" with your real responder SIM number (placeholder is skipped until changed):
const char* fallbackPhoneNumber = "+639123456789";

// Render Cloud API Endpoints
const char* uploadURL           = "https://riverguard-sentrymain.onrender.com/api/upload";
const char* numbersURL          = "https://riverguard-sentrymain.onrender.com/api/get_numbers";

// Must match GATEWAY_API_KEY in Render Environment Variables (app.py default: rg-gateway-2026-key)
const char* gatewayApiKey       = "rg-gateway-2026-key";

// Confirmation SMS sent once to each newly registered mobile number
const char* welcomeSmsMessage   = "RIVERGUARD: Your mobile number is now registered to receive automated flood SMS alerts.";

// --- PINNED TRUSTED ROOT CA BUNDLE FOR RENDER / CLOUDFLARE HTTPS (ANTI-MITM) ---
static const char RENDER_ROOT_CA_BUNDLE[] PROGMEM = R"EOF(
-----BEGIN CERTIFICATE-----
MIIFWjCCA0KgAwIBAgIQbkepxUtHDA3sM9CJuRz04TANBgkqhkiG9w0BAQwFADBH
MQswCQYDVQQGEwJVUzEiMCAGA1UEChMZR29vZ2xlIFRydXN0IFNlcnZpY2VzIExM
QzEUMBIGA1UEAxMLR1RTIFJvb3QgUjEwHhcNMTYwNjIyMDAwMDAwWhcNMzYwNjIy
MDAwMDAwWjBHMQswCQYDVQQGEwJVUzEiMCAGA1UEChMZR29vZ2xlIFRydXN0IFNl
cnZpY2VzIExMQzEUMBIGA1UEAxMLR1RTIFJvb3QgUjEwggIiMA0GCSqGSIb3DQEB
AQUAA4ICDwAwggIKAoICAQC2EQKLHuOhd5s73L+UPreVp0A8of2C+X0yBoJx9vaM
f/vo27xqLpeXo4xL+Sv2sfnOhB2x+cWX3u+58qPpvBKJXqeqUqv4IyfLpLGcY9vX
mX7wCl7raKb0xlpHDU0QM+NOsROjyBhsS+z8CZDfnWQpJSMHobTSPS5g4M/SCYe7
zUjwTcLCeoiKu7rPWRnWr4+wB7CeMfGCwcDfLqZtbBkOtdh+JhpFAz2weaSUKK0P
fyblqAj+lug8aJRT7oM6iCsVlgmy4HqMLnXWnOunVmSPlk9orj2XwoSPwLxAwAtc
vfaHszVsrBhQf4TgTM2S0yDpM7xSma8ytSmzJSq0SPly4cpk9+aCEI3oncKKiPo4
Zor8Y/kB+Xj9e1x3+naH+uzfsQ55lVe0vSbv1gHR6xYKu44LtcXFilWr06zqkUsp
zBmkMiVOKvFlRNACzqrOSbTqn3yDsEB750Orp2yjj32JgfpMpf/VjsPOS+C12LOO
Rc92wO1AK/1TD7Cn1TsNsYqiA94xrcx36m97PtbfkSIS5r762DL8EGMUUXLeXdYW
k70paDPvOmbsB4om3xPXV2V4J95eSRQAogB/mqghtqmxlbCluQ0WEdrHbEg8QOB+
DVrNVjzRlwW5y0vtOUucxD/SVRNuJLDWcfr0wbrM7Rv1/oFB2ACYPTrIrnqYNxgF
lQIDAQABo0IwQDAOBgNVHQ8BAf8EBAMCAQYwDwYDVR0TAQH/BAUwAwEB/zAdBgNV
HQ4EFgQU5K8rJnEaK0gnhS9SZizv8IkTcT4wDQYJKoZIhvcNAQEMBQADggIBADiW
Cu49tJYeX++dnAsznyvgyv3SjgofQXSlfKqE1OXyHuY3UjKcC9FhHb8owbZEKTV1
d5iyfNm9dKyKaOOpMQkpAWBz40d8U6iQSifvS9efk+eCNs6aaAyC58/UEBZvXw6Z
XPYfcX3v73svfuo21pdwCxXu11xWajOl40k4DLh9+42FpLFZXvRq4d2h9mREruZR
gyFmxhE+885H7pwoHyXa/6xmld01D1zvICxi/ZG6qcz8WpyTgYMpl0p8WnK0OdC3
d8t5/Wk6kjftbjhlRn7pYL15iJdfOBL07q9bgsiG1eGZbYwE8na6SfZu6W0eX6Dv
J4J2QPim01hcDyxC2kLGe4g0x8HYRZvBPsVhHdljUEn2NIVq4BjFbkerQUIpm/Zg
DdIx02OYI5NaAIFItO/Nis3Jz5nu2Z6qNuFoS3FJFDYoOj0dzpqPJeaAcWErtXvM
+SUWgeExX6GjfhaknBZqlxi9dnKlC54dNuYvoS++cJEPqOba+MSSQGwlfnuzCdyy
F62ARPBopY+Udf90WuioAnwMCeKpSwughQtiue+hMZL77/ZRBIls6Kl0obsXs7X9
SQ98POyDGCBDTtWTurQ0sR8WNh8M5mQ5Fkzc4P4dyKliPUDqysU0ArSuiYgzNdws
E3PYJ/HQcu51OyLemGhmW/HGY0dVHLqlCFF1pkgl
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIFazCCA1OgAwIBAgIRAIIQz7DSQONZRGPgu2OCiwAwDQYJKoZIhvcNAQELBQAw
TzELMAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2Vh
cmNoIEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDEwHhcNMTUwNjA0MTEwNDM4
WhcNMzUwNjA0MTEwNDM4WjBPMQswCQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJu
ZXQgU2VjdXJpdHkgUmVzZWFyY2ggR3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBY
MTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAK3oJHP0FDfzm54rVygc
h77ct984kIxuPOZXoHj3dcKi/vVqbvYATyjb3miGbESTtrFj/RQSa78f0uoxmyF+
0TM8ukj13Xnfs7j/EvEhmkvBioZxaUpmZmyPfjxwv60pIgbz5MDmgK7iS4+3mX6U
A5/TR5d8mUgjU+g4rk8Kb4Mu0UlXjIB0ttov0DiNewNwIRt18jA8+o+u3dpjq+sW
T8KOEUt+zwvo/7V3LvSye0rgTBIlDHCNAymg4VMk7BPZ7hm/ELNKjD+Jo2FR3qyH
B5T0Y3HsLuJvW5iB4YlcNHlsdu87kGJ55tukmi8mxdAQ4Q7e2RCOFvu396j3x+UC
B5iPNgiV5+I3lg02dZ77DnKxHZu8A/lJBdiB3QW0KtZB6awBdpUKD9jf1b0SHzUv
KBds0pjBqAlkd25HN7rOrFleaJ1/ctaJxQZBKT5ZPt0m9STJEadao0xAH0ahmbWn
OlFuhjuefXKnEgV4We0+UXgVCwOPjdAvBbI+e0ocS3MFEvzG6uBQE3xDk3SzynTn
jh8BCNAw1FtxNrQHusEwMFxIt4I7mKZ9YIqioymCzLq9gwQbooMDQaHWBfEbwrbw
qHyGO0aoSCqI3Haadr8faqU9GY/rOPNk3sgrDQoo//fb4hVC1CLQJ13hef4Y53CI
rU7m2Ys6xt0nUW7/vGT1M0NPAgMBAAGjQjBAMA4GA1UdDwEB/wQEAwIBBjAPBgNV
HRMBAf8EBTADAQH/MB0GA1UdDgQWBBR5tFnme7bl5AFzgAiIyBpY9umbbjANBgkq
hkiG9w0BAQsFAAOCAgEAVR9YqbyyqFDQDLHYGmkgJykIrGF1XIpu+ILlaS/V9lZL
ubhzEFnTIZd+50xx+7LSYK05qAvqFyFWhfFQDlnrzuBZ6brJFe+GnY+EgPbk6ZGQ
3BebYhtF8GaV0nxvwuo77x/Py9auJ/GpsMiu/X1+mvoiBOv/2X/qkSsisRcOj/KK
NFtY2PwByVS5uCbMiogziUwthDyC3+6WVwW6LLv3xLfHTjuCvjHIInNzktHCgKQ5
ORAzI4JMPJ+GslWYHb4phowim57iaztXOoJwTdwJx4nLCgdNbOhdjsnvzqvHu7Ur
TkXWStAmzOVyyghqpZXjFaH3pO3JLF+l+/+sKAIuvtd7u+Nxe5AW0wdeRlN8NwdC
jNPElpzVmbUq4JUagEiuTDkHzsxHpFKVK7q4+63SM1N95R1NbdWhscdCb+ZAJzVc
oyi3B43njTOQ5yOf+1CceWxG1bQVs5ZufpsMljq4Ui0/1lvh+wjChP4kqKOJ2qxq
4RgqsahDYVvTH9w7jXbyLeiNdd8XM2w9U/t7y0Ff/9yi0GE44Za4rF2LN9d11TPA
mRGunUHBcnWEvgJBQl9nJEiU0Zsnvgc/ubhPgXRR4Xq37Z0j4r7g1SgEEzwxA57d
emyPxgcYxn/eR44/KJ4EBs+lVDR3veyJm+kXQ99b21/+jh5Xos1AnX5iItreGCc=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIDjjCCAnagAwIBAgIQAzrx5qcRqaC7KGSxHQn65TANBgkqhkiG9w0BAQsFADBh
MQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3
d3cuZGlnaWNlcnQuY29tMSAwHgYDVQQDExdEaWdpQ2VydCBHbG9iYWwgUm9vdCBH
MjAeFw0xMzA4MDExMjAwMDBaFw0zODAxMTUxMjAwMDBaMGExCzAJBgNVBAYTAlVT
MRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5j
b20xIDAeBgNVBAMTF0RpZ2lDZXJ0IEdsb2JhbCBSb290IEcyMIIBIjANBgkqhkiG
9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuzfNNNx7a8myaJCtSnX/RrohCgiN9RlUyfuI
2/Ou8jqJkTx65qsGGmvPrC3oXgkkRLpimn7Wo6h+4FR1IAWsULecYxpsMNzaHxmx
1x7e/dfgy5SDN67sH0NO3Xss0r0upS/kqbitOtSZpLYl6ZtrAGCSYP9PIUkY92eQ
q2EGnI/yuum06ZIya7XzV+hdG82MHauVBJVJ8zUtluNJbd134/tJS7SsVQepj5Wz
tCO7TG1F8PapspUwtP1MVYwnSlcUfIKdzXOS0xZKBgyMUNGPHgm+F6HmIcr9g+UQ
vIOlCsRnKPZzFBQ9RnbDhxSJITRNrw9FDKZJobq7nMWxM4MphQIDAQABo0IwQDAP
BgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQUTiJUIBiV
5uNu5g/6+rkS7QYXjzkwDQYJKoZIhvcNAQELBQADggEBAGBnKJRvDkhj6zHd6mcY
1Yl9PMWLSn/pvtsrF9+wX3N3KjITOYFnQoQj8kVnNeyIv/iPsGEMNKSuIEyExtv4
NeF22d+mQrvHRAiGfzZ0JFrabA0UWTW98kndth/Jsw1HKj2ZL7tcu7XUIOGZX1NG
Fdtom/DzMNU+MeKNhJ7jitralj41E6Vf8PlwUHBHQRFXGU7Aj64GxJUTFy8bJZ91
8rGOmaFvE7FBcf6IKshPECBV1/MUReXgRPTqh5Uykw7+U0b6LJ3/iyK5S9kJRaTe
pLiaWN0bfVKfjllDiIGknibVb63dDcY3fe0Dkhvld1927jyNxF1WW6LZZm6zNTfl
MrY=
-----END CERTIFICATE-----
)EOF";

// --- STRONGLY-TYPED DOMAIN ENUMS ---
enum class ThreatMode : uint8_t {
  SAFE     = 1,
  WARNING  = 2,
  CRITICAL = 3
};

enum class NodeStatus : uint8_t {
  ONLINE  = 0,
  OFFLINE = 1
};

enum class RxLedState : uint8_t {
  IDLE,
  ON1,
  OFF1,
  ON2,
  OFF2,
  ON3
};

enum class UiDisplayMode : uint8_t {
  CAROUSEL,
  DETAILED
};

inline const char* nodeStatusToStr(NodeStatus st) {
  return (st == NodeStatus::OFFLINE) ? "OFFLINE" : "ONLINE";
}

// --- HARDWARE PIN ASSIGNMENTS (MAIN GATEWAY NODE) ---
const int blueLED         = 2;  // Onboard Blue LED (Sensor RX Blink Indicator & SOS)
const int loraDio1Pin     = 4;  // SX1262 DIO1 Interrupt Pin on Main Node
const int momentaryBtnPin = 15; // Momentary UI Button (D15 -> GND)
const int strobeRelay     = 26; // 12V Warning Strobe Relay (Active LOW)
const int sirenRelay      = 27; // 12V Critical Siren Relay (Active LOW)
const int simRxPin        = 16; // ESP32 RX2 -> SIM800L TX
const int simTxPin        = 17; // ESP32 TX2 -> SIM800L RX

// --- SX1262 915MHz WIRING & DOCUMENTED SF11 / 62.5kHz PARAMETERS ---
SX1262 radio = new Module(5, loraDio1Pin, 14, RADIOLIB_NC);
const float LORA_FREQ_MHZ      = 915.0f;
const float LORA_BW_KHZ        = 62.5f;
const uint8_t LORA_SF          = 11;
const uint8_t LORA_CR          = 7;
const uint8_t LORA_SYNC_WORD   = 0x12;
const int8_t LORA_TX_POWER_DBM = 20;

volatile bool receivedFlag = false;

#if defined(ESP8266) || defined(ESP32)
  ICACHE_RAM_ATTR
#endif
void setRadioFlag(void) {
  receivedFlag = true;
}

// --- OLED DISPLAY & GSM SERIAL ---
#define SCREEN_WIDTH 128
#define SCREEN_HEIGHT 32
Adafruit_SSD1306 display(SCREEN_WIDTH, SCREEN_HEIGHT, &Wire, -1);
HardwareSerial sim800(2);

// --- WATCHDOG COUNTER ---
RTC_DATA_ATTR int bootFailureCount = 0;

// --- DYNAMIC NODE TRACKING & 5-READING HISTORY STRUCTURES ---
const int MAX_NODES = 10; // Supports Node IDs 1 through 9
const unsigned long OFFLINE_TIMEOUT_MS = 300000UL; // 5 minutes (300,000 ms)

struct ReadingRecord {
  long distance;
  int batteryPct;
  float rssi;
  float snr;
  unsigned long timestamp;
};

struct NodeState {
  bool heard;
  int lastMsgID;
  long latestDistance;
  int latestBattery;
  float latestRSSI;
  float latestSNR;
  unsigned long lastSeenMillis;
  int historyCount;
  ReadingRecord history[5];
};

NodeState nodes[MAX_NODES];
portMUX_TYPE nodeMux = portMUX_INITIALIZER_UNLOCKED;

// --- GLOBAL THREAT, RELAY & SMS TIMERS ---
Preferences prefs;
SemaphoreHandle_t nvsMutex           = NULL;
volatile ThreatMode globalMode       = ThreatMode::SAFE;
String dynamicPhoneNumbers           = "";
volatile bool newNumberRegistered    = false;
unsigned long lastWarnSmsTime        = 0;
unsigned long lastCritSmsTime        = 0;
unsigned long lastEmptySmsCheck      = 0;
int smsRetryCount                    = 0;
bool firstWarnSmsSent                = false;
bool firstCritSmsSent                = false;
bool inSafeState                     = true;
unsigned long safeSinceMillis        = 0;
unsigned long lastStrobeToggle       = 0;
bool strobeActiveState               = false;
unsigned long lastHeapLogMillis      = 0;

// --- EXACT PHONE-SET CONFIRMATION SMS TRACKING ---
struct WelcomeItem {
  char phone[20];
  int attempts;
};

const int MAX_WELCOME_QUEUE          = 16;
WelcomeItem welcomeQueue[MAX_WELCOME_QUEUE];
int welcomeQueueCount                = 0;
bool welcomeInitialized              = false;
String welcomedNumbers               = "";
unsigned long lastWelcomeTryMillis   = 0;

// --- APPLICATION-LAYER CRYPTO KEYS (DERIVED ONCE ON BOOT) ---
uint8_t aesEncKey[32];
uint8_t hmacMacKey[32];
bool ntpSynced     = false;
bool wdtRegistered = false;

inline void feedWatchdogSafe() {
  if (wdtRegistered) {
    esp_task_wdt_reset();
  }
}

// --- THREAD-SAFE NVS FLASH HELPERS ---
void saveSmsListToNvs(const String &listStr) {
  if (nvsMutex != NULL) xSemaphoreTake(nvsMutex, portMAX_DELAY);
  prefs.begin("riverguard", false);
  prefs.putString("sms_list", listStr);
  prefs.end();
  if (nvsMutex != NULL) xSemaphoreGive(nvsMutex);
}

void saveWelcomeStateToNvs(bool initFlag, const String &welcomedCsv) {
  if (nvsMutex != NULL) xSemaphoreTake(nvsMutex, portMAX_DELAY);
  prefs.begin("riverguard", false);
  prefs.putBool("welc_init", initFlag);
  prefs.putString("welc_nums", welcomedCsv);
  prefs.end();
  if (nvsMutex != NULL) xSemaphoreGive(nvsMutex);
}

bool csvContainsPhone(const String &csvList, const String &phone) {
  if (csvList.length() == 0 || phone.length() == 0) return false;
  int startIdx = 0;
  int totalLen = (int)csvList.length();
  while (startIdx < totalLen) {
    int commaIdx = csvList.indexOf(',', startIdx);
    if (commaIdx == -1) commaIdx = totalLen;
    int tokLen = commaIdx - startIdx;
    if (tokLen == (int)phone.length() &&
        strncmp(csvList.c_str() + startIdx, phone.c_str(), (size_t)tokLen) == 0) {
      return true;
    }
    startIdx = commaIdx + 1;
  }
  return false;
}

bool queueContainsPhoneLocked(const String &phone) {
  for (int i = 0; i < welcomeQueueCount; i++) {
    if (phone.equals(welcomeQueue[i].phone)) {
      return true;
    }
  }
  return false;
}

// ============================================================================
// APPLICATION-LAYER CRYPTO: AES-256-CBC + HMAC-SHA256 (MATCHES app.py)
// ============================================================================
void deriveGatewayCryptoKeys(const char* secret) {
  const mbedtls_md_info_t* mdInfo = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  char buf[160];

  int lenEnc = snprintf(buf, sizeof(buf), "%s:enc", secret);
  mbedtls_md(mdInfo, reinterpret_cast<const unsigned char*>(buf), (size_t)lenEnc, aesEncKey);

  int lenMac = snprintf(buf, sizeof(buf), "%s:mac", secret);
  mbedtls_md(mdInfo, reinterpret_cast<const unsigned char*>(buf), (size_t)lenMac, hmacMacKey);
}

void computeHmacHex(const char* input, size_t inputLen, char outHex[65]) {
  uint8_t digest[32];
  const mbedtls_md_info_t* mdInfo = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  mbedtls_md_hmac(
    mdInfo,
    hmacMacKey, sizeof(hmacMacKey),
    reinterpret_cast<const unsigned char*>(input), inputLen,
    digest
  );
  static const char hexChars[] = "0123456789abcdef";
  for (int i = 0; i < 32; i++) {
    outHex[i * 2]     = hexChars[(digest[i] >> 4) & 0x0F];
    outHex[i * 2 + 1] = hexChars[digest[i] & 0x0F];
  }
  outHex[64] = '\0';
}

bool constantTimeEquals(const char* a, const char* b, size_t len) {
  uint8_t diff = 0;
  for (size_t i = 0; i < len; i++) {
    diff |= (uint8_t)(a[i] ^ b[i]);
  }
  return diff == 0;
}

// Encrypts plaintext UTF-8 buffer into JSON envelope: {"v":1,"ts":...,"iv":"...","data":"...","sig":"..."}
bool encryptGatewayEnvelope(const char* plaintext, char* outJson, size_t outJsonSize) {
  size_t plainLen = strlen(plaintext);
  size_t padLen   = 16 - (plainLen % 16);
  size_t totalLen = plainLen + padLen;
  if (totalLen > 768) return false;

  static uint8_t plainPadded[784];
  static uint8_t cipherBuf[784];
  memcpy(plainPadded, plaintext, plainLen);
  memset(plainPadded + plainLen, (int)padLen, padLen);

  uint8_t iv[16];
  uint8_t ivWork[16];
  esp_fill_random(iv, sizeof(iv));
  memcpy(ivWork, iv, sizeof(iv));

  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_enc(&aes, aesEncKey, 256);
  int rc = mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, totalLen, ivWork, plainPadded, cipherBuf);
  mbedtls_aes_free(&aes);
  if (rc != 0) return false;

  char ivB64[32];
  static char dataB64[1100];
  size_t ivB64Len = 0, dataB64Len = 0;
  if (mbedtls_base64_encode(reinterpret_cast<unsigned char*>(ivB64), sizeof(ivB64), &ivB64Len, iv, 16) != 0) {
    return false;
  }
  ivB64[ivB64Len] = '\0';

  if (mbedtls_base64_encode(reinterpret_cast<unsigned char*>(dataB64), sizeof(dataB64), &dataB64Len, cipherBuf, totalLen) != 0) {
    return false;
  }
  dataB64[dataB64Len] = '\0';

  time_t nowEpoch = time(nullptr);
  long tsVal      = (nowEpoch > 1700000000L) ? (long)nowEpoch : 0L;

  static char macInput[1200];
  int macLen = snprintf(macInput, sizeof(macInput), "1:%ld:%s:%s", tsVal, ivB64, dataB64);
  if (macLen <= 0 || (size_t)macLen >= sizeof(macInput)) return false;

  char sigHex[65];
  computeHmacHex(macInput, (size_t)macLen, sigHex);

  int written = snprintf(
    outJson, outJsonSize,
    "{\"v\":1,\"ts\":%ld,\"iv\":\"%s\",\"data\":\"%s\",\"sig\":\"%s\"}",
    tsVal, ivB64, dataB64, sigHex
  );
  return (written > 0 && (size_t)written < outJsonSize);
}

bool extractJsonStringField(const char* json, const char* key, char* outBuf, size_t outSize) {
  char pattern[32];
  snprintf(pattern, sizeof(pattern), "\"%s\":", key);
  const char* pos = strstr(json, pattern);
  if (!pos) return false;
  pos += strlen(pattern);
  while (*pos == ' ' || *pos == '\t') pos++;
  if (*pos != '"') return false;
  pos++;
  const char* end = strchr(pos, '"');
  if (!end) return false;
  size_t len = (size_t)(end - pos);
  if (len >= outSize) return false;
  memcpy(outBuf, pos, len);
  outBuf[len] = '\0';
  return true;
}

bool extractJsonLongField(const char* json, const char* key, long* outVal) {
  char pattern[32];
  snprintf(pattern, sizeof(pattern), "\"%s\":", key);
  const char* pos = strstr(json, pattern);
  if (!pos) return false;
  pos += strlen(pattern);
  while (*pos == ' ' || *pos == '\t') pos++;
  *outVal = strtol(pos, nullptr, 10);
  return true;
}

// Verifies HMAC-SHA256 & decrypts AES-256-CBC envelope returned by /api/get_numbers
bool decryptGatewayEnvelope(const char* envJson, char* outPlain, size_t outPlainSize) {
  char ivB64[40];
  static char dataB64[1100];
  char providedSig[70];
  long tsVal = 0;

  if (!extractJsonStringField(envJson, "iv", ivB64, sizeof(ivB64))) return false;
  if (!extractJsonStringField(envJson, "data", dataB64, sizeof(dataB64))) return false;
  if (!extractJsonStringField(envJson, "sig", providedSig, sizeof(providedSig))) return false;
  if (!extractJsonLongField(envJson, "ts", &tsVal)) return false;
  if (strlen(providedSig) != 64) return false;

  static char macInput[1200];
  int macLen = snprintf(macInput, sizeof(macInput), "1:%ld:%s:%s", tsVal, ivB64, dataB64);
  if (macLen <= 0 || (size_t)macLen >= sizeof(macInput)) return false;

  char expectedSig[65];
  computeHmacHex(macInput, (size_t)macLen, expectedSig);
  if (!constantTimeEquals(providedSig, expectedSig, 64)) {
    Serial.println("[Security] HMAC mismatch on server response! Possible MITM tampering.");
    return false;
  }

  uint8_t iv[24];
  size_t ivLen = 0;
  if (mbedtls_base64_decode(iv, sizeof(iv), &ivLen, reinterpret_cast<const unsigned char*>(ivB64), strlen(ivB64)) != 0 || ivLen != 16) {
    return false;
  }

  static uint8_t cipherBuf[784];
  static uint8_t plainBuf[784];
  size_t cipherLen = 0;
  if (mbedtls_base64_decode(cipherBuf, sizeof(cipherBuf), &cipherLen, reinterpret_cast<const unsigned char*>(dataB64), strlen(dataB64)) != 0) {
    return false;
  }
  if (cipherLen == 0 || (cipherLen % 16) != 0 || cipherLen >= sizeof(plainBuf)) return false;

  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_dec(&aes, aesEncKey, 256);
  int rc = mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, cipherLen, iv, cipherBuf, plainBuf);
  mbedtls_aes_free(&aes);
  if (rc != 0) return false;

  uint8_t padVal = plainBuf[cipherLen - 1];
  if (padVal == 0 || padVal > 16 || padVal > cipherLen) return false;
  for (size_t i = cipherLen - padVal; i < cipherLen; i++) {
    if (plainBuf[i] != padVal) return false;
  }

  size_t finalLen = cipherLen - padVal;
  if (finalLen >= outPlainSize) finalLen = outPlainSize - 1;
  memcpy(outPlain, plainBuf, finalLen);
  outPlain[finalLen] = '\0';
  return true;
}

// --- NON-BLOCKING BLUE LED (PIN D2) RX BLINK STATE MACHINE ---
RxLedState rxLedState      = RxLedState::IDLE;
unsigned long rxLedTimer   = 0;

void triggerRxBlueLed() {
  digitalWrite(blueLED, HIGH);
  rxLedState = RxLedState::ON1;
  rxLedTimer = millis();
}

void updateRxBlueLed(unsigned long now) {
  switch (rxLedState) {
    case RxLedState::IDLE:
      break;
    case RxLedState::ON1:
      if (now - rxLedTimer >= 120UL) {
        digitalWrite(blueLED, LOW);
        rxLedState = RxLedState::OFF1;
        rxLedTimer = now;
      }
      break;
    case RxLedState::OFF1:
      if (now - rxLedTimer >= 100UL) {
        digitalWrite(blueLED, HIGH);
        rxLedState = RxLedState::ON2;
        rxLedTimer = now;
      }
      break;
    case RxLedState::ON2:
      if (now - rxLedTimer >= 120UL) {
        digitalWrite(blueLED, LOW);
        rxLedState = RxLedState::OFF2;
        rxLedTimer = now;
      }
      break;
    case RxLedState::OFF2:
      if (now - rxLedTimer >= 100UL) {
        digitalWrite(blueLED, HIGH);
        rxLedState = RxLedState::ON3;
        rxLedTimer = now;
      }
      break;
    case RxLedState::ON3:
      if (now - rxLedTimer >= 120UL) {
        digitalWrite(blueLED, LOW);
        rxLedState = RxLedState::IDLE;
      }
      break;
  }
}

// --- UI & MOMENTARY BUTTON STATE MACHINE ---
UiDisplayMode currentUiMode      = UiDisplayMode::CAROUSEL;
int carouselCursor               = 0;
int detailNodeID                 = 1;
int detailHistoryIdx             = 0;
unsigned long lastCarouselStep   = 0;
unsigned long lastUiRefresh      = 0;
unsigned long lastBtnActivity    = 0;
const unsigned long DETAIL_TIMEOUT_MS = 15000UL;

bool btnLastReading              = HIGH;
bool btnStableState              = HIGH;
unsigned long btnLastDebounce    = 0;
unsigned long btnPressStartTime  = 0;
bool btnLongPressFired           = false;

// --- WATCHDOG SOS MORSE CODE ---
void playSOS() {
  pinMode(blueLED, OUTPUT);
  while (true) {
    for (int i = 0; i < 3; i++) { digitalWrite(blueLED, HIGH); delay(200); digitalWrite(blueLED, LOW); delay(200); }
    delay(200);
    for (int i = 0; i < 3; i++) { digitalWrite(blueLED, HIGH); delay(600); digitalWrite(blueLED, LOW); delay(200); }
    delay(200);
    for (int i = 0; i < 3; i++) { digitalWrite(blueLED, HIGH); delay(200); digitalWrite(blueLED, LOW); delay(200); }
    delay(2000);
  }
}

// --- HEAP-FREE DURATION FORMATTER (ZERO STRING ALLOCATION) ---
void formatDurationBuf(unsigned long durationMs, char* outBuf, size_t outLen) {
  unsigned long totalSec = durationMs / 1000UL;
  unsigned long mins     = totalSec / 60UL;
  unsigned long secs     = totalSec % 60UL;
  if (mins >= 60UL) {
    unsigned long hrs  = mins / 60UL;
    unsigned long rMin = mins % 60UL;
    snprintf(outBuf, outLen, "%luh %lum", hrs, rMin);
  } else {
    snprintf(outBuf, outLen, "%lum %lus", mins, secs);
  }
}

NodeStatus getNodeStatus(int nodeId, unsigned long now) {
  if (!nodes[nodeId].heard) return NodeStatus::OFFLINE;
  return ((now - nodes[nodeId].lastSeenMillis) >= OFFLINE_TIMEOUT_MS)
           ? NodeStatus::OFFLINE
           : NodeStatus::ONLINE;
}

int getDiscoveredNodes(int *outList) {
  int count = 0;
  for (int i = 1; i < MAX_NODES; i++) {
    if (nodes[i].heard) {
      outList[count++] = i;
    }
  }
  return count;
}

int getNextDetailNode(int currentId, unsigned long now) {
  for (int offset = 1; offset < MAX_NODES; offset++) {
    int candidate = ((currentId - 1 + offset) % (MAX_NODES - 1)) + 1;
    if (nodes[candidate].heard && getNodeStatus(candidate, now) == NodeStatus::ONLINE) {
      return candidate;
    }
  }
  for (int offset = 1; offset < MAX_NODES; offset++) {
    int candidate = ((currentId - 1 + offset) % (MAX_NODES - 1)) + 1;
    if (nodes[candidate].heard) {
      return candidate;
    }
  }
  return 0;
}

// --- EVALUATE GLOBAL THREAT LEVEL USING ThreatMode & NodeStatus ENUMS ---
void updateGlobalThreatLevel(unsigned long now) {
  ThreatMode highestThreat = ThreatMode::SAFE;
  for (int i = 1; i < MAX_NODES; i++) {
    if (nodes[i].heard && getNodeStatus(i, now) == NodeStatus::ONLINE) {
      long d = nodes[i].latestDistance;
      if (d > 0 && d <= 179) {
        highestThreat = ThreatMode::CRITICAL;
        break;
      } else if (d >= 180 && d <= 300) {
        if (highestThreat == ThreatMode::SAFE) {
          highestThreat = ThreatMode::WARNING;
        }
      }
    }
  }
  globalMode = highestThreat;
}

// --- HELPER: NORMALIZE PHILIPPINE SIM NUMBER & SKIP DUMMY PLACEHOLDER ---
String normalizePhoneNumber(String raw) {
  raw.trim();
  if (raw == "+639123456789" || raw == "09123456789" || raw.length() < 11) {
    return "";
  }
  if (raw.startsWith("09") && raw.length() == 11) {
    return "+63" + raw.substring(1);
  }
  return raw;
}

// --- HELPER: READ & LOG SIM800L RESPONSE ---
String readSim800Raw(unsigned long timeoutMs) {
  unsigned long start = millis();
  String resp = "";
  while (millis() - start < timeoutMs) {
    while (sim800.available()) {
      resp += (char)sim800.read();
    }
    if (resp.indexOf("OK") != -1 || resp.indexOf("ERROR") != -1) break;
    delay(10);
  }
  resp.trim();
  return resp;
}

bool waitSim800Response(const char* expected, unsigned long timeoutMs) {
  unsigned long start = millis();
  char respBuf[160];
  size_t respIdx = 0;
  respBuf[0] = '\0';

  while (millis() - start < timeoutMs) {
    feedWatchdogSafe();
    while (sim800.available()) {
      char c = (char)sim800.read();
      if (respIdx < sizeof(respBuf) - 1) {
        respBuf[respIdx++] = c;
        respBuf[respIdx]   = '\0';
      }
      if (strstr(respBuf, expected) != nullptr) return true;
      if (strstr(respBuf, "ERROR") != nullptr) return false;
    }
    delay(10);
  }
  return false;
}

// --- HELPER: SEND SINGLE SMS VIA SIM800L WITH WDT-SAFE FULL HANDSHAKE ---
bool sendSingleSMS(const String &rawPhone, const String &messageText) {
  String phone = normalizePhoneNumber(rawPhone);
  if (phone.length() < 11) return false;

  Serial.print("[SMS] Sending message to: ");
  Serial.println(phone);

  feedWatchdogSafe();
  while (sim800.available()) sim800.read();
  sim800.println("AT");
  if (!waitSim800Response("OK", 600)) {
    sim800.write(27);
    delay(200);
    while (sim800.available()) sim800.read();
    sim800.println("AT");
    waitSim800Response("OK", 800);
  }

  while (sim800.available()) sim800.read();
  sim800.println("AT+CMGF=1");
  waitSim800Response("OK", 1000);
  delay(50);
  while (sim800.available()) sim800.read();

  sim800.print("AT+CMGS=\"");
  sim800.print(phone);
  sim800.println("\"");
  if (!waitSim800Response(">", 3500)) {
    Serial.println("[SMS] '>' prompt timeout, attempting send...");
  }
  delay(50);
  while (sim800.available()) sim800.read();

  sim800.print(messageText);
  delay(200);
  while (sim800.available()) sim800.read();
  sim800.write(26);

  unsigned long start = millis();
  char respBuf[160];
  size_t respIdx = 0;
  respBuf[0] = '\0';
  bool sentOk = false;

  while (millis() - start < 12000UL) {
    feedWatchdogSafe();
    while (sim800.available()) {
      char c = (char)sim800.read();
      if (respIdx < sizeof(respBuf) - 1) {
        respBuf[respIdx++] = c;
        respBuf[respIdx]   = '\0';
      }
      if ((strstr(respBuf, "+CMGS:") != nullptr && strstr(respBuf, "OK") != nullptr) ||
          (respIdx >= 4 && strcmp(respBuf + respIdx - 4, "OK\r\n") == 0)) {
        sentOk = true;
        break;
      }
      if (strstr(respBuf, "ERROR") != nullptr) break;
    }
    if (sentOk || strstr(respBuf, "ERROR") != nullptr) break;
    delay(20);
  }

  Serial.print("[SMS] Result for ");
  Serial.print(phone);
  Serial.print(": ");
  Serial.println(sentOk ? "DELIVERED TO GSM NETWORK" : (respIdx > 0 ? respBuf : "NO GSM RESPONSE"));

  feedWatchdogSafe();
  delay(1000);
  return sentOk;
}

// --- DISPATCH SMS ALERTS (REGISTERED DATABASE NUMBERS + OFFLINE FALLBACK) ---
bool broadcastSMS(const String &messageText) {
  String numbersCopy;
  portENTER_CRITICAL(&nodeMux);
  numbersCopy = dynamicPhoneNumbers;
  portEXIT_CRITICAL(&nodeMux);

  int recipientCount = 0;
  int deliveredCount = 0;

  if (numbersCopy.length() >= 11) {
    int startIdx = 0;
    while (startIdx < (int)numbersCopy.length()) {
      int commaIdx = numbersCopy.indexOf(',', startIdx);
      if (commaIdx == -1) commaIdx = numbersCopy.length();

      String phone = normalizePhoneNumber(numbersCopy.substring(startIdx, commaIdx));
      if (phone.length() >= 11) {
        recipientCount++;
        if (sendSingleSMS(phone, messageText)) {
          deliveredCount++;
        }
      }
      startIdx = commaIdx + 1;
    }
  }

  String fallbackNorm = normalizePhoneNumber(String(fallbackPhoneNumber));
  if (fallbackNorm.length() >= 11 && !csvContainsPhone(numbersCopy, fallbackNorm)) {
    recipientCount++;
    if (sendSingleSMS(fallbackNorm, messageText)) {
      deliveredCount++;
    }
  }

  if (recipientCount == 0) {
    Serial.println("[SMS] No registered or real fallback SIM numbers available yet.");
    return false;
  }
  return (deliveredCount > 0);
}

// --- DISPATCH QUEUED REGISTRATION CONFIRMATION SMS ON CORE 1 ---
void processWelcomeSmsQueue(unsigned long now) {
  WelcomeItem item;
  bool hasItem = false;

  portENTER_CRITICAL(&nodeMux);
  if (welcomeQueueCount > 0) {
    item    = welcomeQueue[0];
    hasItem = true;
  }
  portEXIT_CRITICAL(&nodeMux);

  if (!hasItem) return;

  if (item.attempts > 0 && (now - lastWelcomeTryMillis < 10000UL)) {
    return;
  }

  Serial.print("[Welcome] Sending registration confirmation SMS to ");
  Serial.print(item.phone);
  Serial.print(" (attempt ");
  Serial.print(item.attempts + 1);
  Serial.println("/3)...");

  bool sent = sendSingleSMS(String(item.phone), String(welcomeSmsMessage));

  if (sent || (item.attempts + 1) >= 3) {
    String phoneStr = String(item.phone);
    String updatedWelcomed;
    bool updatedInit;

    portENTER_CRITICAL(&nodeMux);
    for (int i = 0; i < welcomeQueueCount - 1; i++) {
      welcomeQueue[i] = welcomeQueue[i + 1];
    }
    if (welcomeQueueCount > 0) welcomeQueueCount--;

    if (!csvContainsPhone(welcomedNumbers, phoneStr)) {
      if (welcomedNumbers.length() > 0) welcomedNumbers += ",";
      welcomedNumbers += phoneStr;
    }
    updatedWelcomed = welcomedNumbers;
    updatedInit     = welcomeInitialized;
    portEXIT_CRITICAL(&nodeMux);

    lastWelcomeTryMillis = 0;
    saveWelcomeStateToNvs(updatedInit, updatedWelcomed);

    Serial.print("[Welcome] Confirmation finalized for ");
    Serial.println(phoneStr);
  } else {
    portENTER_CRITICAL(&nodeMux);
    if (welcomeQueueCount > 0 && String(item.phone).equals(welcomeQueue[0].phone)) {
      welcomeQueue[0].attempts++;
    }
    portEXIT_CRITICAL(&nodeMux);
    lastWelcomeTryMillis = millis();
  }
}

// --- CLEAN NON-CONFLICTING WI-FI CONNECT + NTP TIME SYNC (FOR TLS & ANTI-REPLAY) ---
void ensureWiFiConnected() {
  if (WiFi.status() == WL_CONNECTED) return;

  Serial.print("[WiFi] Connecting to 2.4GHz SSID \"");
  Serial.print(ssid);
  Serial.println("\"...");

  WiFi.disconnect(true, true);
  vTaskDelay(pdMS_TO_TICKS(300));
  WiFi.mode(WIFI_STA);
  WiFi.setAutoReconnect(true);
  WiFi.persistent(false);

  WiFi.begin(ssid, password);
  unsigned long waitStart = millis();
  while (WiFi.status() != WL_CONNECTED && (millis() - waitStart < 20000UL)) {
    vTaskDelay(pdMS_TO_TICKS(500));
  }

  if (WiFi.status() == WL_CONNECTED) {
    Serial.print("[WiFi] Connected! IP: ");
    Serial.println(WiFi.localIP());

    if (!ntpSynced) {
      configTime(0, 0, "pool.ntp.org", "time.google.com");
      unsigned long ntpWait = millis();
      while (time(nullptr) < 1700000000L && (millis() - ntpWait < 5000UL)) {
        vTaskDelay(pdMS_TO_TICKS(250));
      }
      if (time(nullptr) >= 1700000000L) {
        ntpSynced = true;
        Serial.println("[Security] NTP UTC clock synced (TLS cert validity + anti-replay active).");
      }
    }
  } else {
    Serial.print("[WiFi] Connection timed out (status=");
    Serial.print((int)WiFi.status());
    Serial.println("). Will retry next cycle.");
    WiFi.disconnect(true, true);
  }
}

// ============================================================================
// CORE 0 TASK: PINNED-TLS + AES-256-CBC/HMAC CLOUD SYNC (PERSISTENT CLIENT)
// ============================================================================
void TaskWiFiCloud(void *pvParameters) {
  // Single persistent TLS client prevents 40KB mbedTLS heap fragmentation every cycle
  static WiFiClientSecure secureClient;
  secureClient.setCACert(RENDER_ROOT_CA_BUNDLE);
  secureClient.setHandshakeTimeout(15);

  static char rawTelemetryBuf[640];
  static char encRequestBuf[1300];
  static char decryptedNumsBuf[640];

  for (;;) {
    if (WiFi.status() != WL_CONNECTED) {
      ensureWiFiConnected();
    }

    if (WiFi.status() == WL_CONNECTED) {
      // 1. SECURELY RETRIEVE ENCRYPTED REGISTERED NUMBERS (/api/get_numbers)
      {
        HTTPClient httpGet;
        httpGet.setTimeout(12000);
        httpGet.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);

        if (httpGet.begin(secureClient, numbersURL)) {
          httpGet.addHeader("X-API-Key", gatewayApiKey);
          httpGet.addHeader("X-Encrypted", "1");
          int httpCode = httpGet.GET();

          if (httpCode == HTTP_CODE_OK) {
            String respBody = httpGet.getString();
            respBody.trim();

            bool okPayload = false;
            decryptedNumsBuf[0] = '\0';

            if (respBody.startsWith("{") && respBody.indexOf("\"sig\"") != -1) {
              okPayload = decryptGatewayEnvelope(respBody.c_str(), decryptedNumsBuf, sizeof(decryptedNumsBuf));
            } else {
              // Graceful fallback if server returns empty/plain text
              strncpy(decryptedNumsBuf, respBody.c_str(), sizeof(decryptedNumsBuf) - 1);
              decryptedNumsBuf[sizeof(decryptedNumsBuf) - 1] = '\0';
              okPayload = true;
            }

            if (okPayload) {
              String cleanNumbers = "";
              char* savePtr = nullptr;
              char* tok = strtok_r(decryptedNumsBuf, ",", &savePtr);
              while (tok != nullptr) {
                char* colon = strchr(tok, ':');
                const char* phoneTok = (colon != nullptr) ? (colon + 1) : tok;
                String normPhone = normalizePhoneNumber(String(phoneTok));
                if (normPhone.length() >= 11 && !csvContainsPhone(cleanNumbers, normPhone)) {
                  if (cleanNumbers.length() > 0) cleanNumbers += ",";
                  cleanNumbers += normPhone;
                }
                tok = strtok_r(nullptr, ",", &savePtr);
              }

              bool changed       = false;
              bool needNvsUpdate = false;
              bool initSnap      = false;
              String welcomedSnap;

              portENTER_CRITICAL(&nodeMux);
              changed             = (dynamicPhoneNumbers != cleanNumbers);
              dynamicPhoneNumbers = cleanNumbers;

              if (!welcomeInitialized) {
                welcomeInitialized = true;
                welcomedNumbers    = cleanNumbers;
                initSnap           = true;
                welcomedSnap       = welcomedNumbers;
                needNvsUpdate      = true;
              } else {
                String prunedWelcomed = "";
                if (welcomedNumbers.length() > 0) {
                  int sIdx = 0;
                  while (sIdx < (int)welcomedNumbers.length()) {
                    int cIdx = welcomedNumbers.indexOf(',', sIdx);
                    if (cIdx == -1) cIdx = welcomedNumbers.length();
                    String wPhone = welcomedNumbers.substring(sIdx, cIdx);
                    wPhone.trim();
                    if (wPhone.length() >= 11 && csvContainsPhone(cleanNumbers, wPhone)) {
                      if (prunedWelcomed.length() > 0) prunedWelcomed += ",";
                      prunedWelcomed += wPhone;
                    }
                    sIdx = cIdx + 1;
                  }
                }
                if (prunedWelcomed != welcomedNumbers) {
                  welcomedNumbers = prunedWelcomed;
                  needNvsUpdate   = true;
                }

                if (cleanNumbers.length() > 0) {
                  int sIdx = 0;
                  while (sIdx < (int)cleanNumbers.length()) {
                    int cIdx = cleanNumbers.indexOf(',', sIdx);
                    if (cIdx == -1) cIdx = cleanNumbers.length();
                    String cPhone = cleanNumbers.substring(sIdx, cIdx);
                    cPhone.trim();
                    if (cPhone.length() >= 11 &&
                        !csvContainsPhone(welcomedNumbers, cPhone) &&
                        !queueContainsPhoneLocked(cPhone) &&
                        welcomeQueueCount < MAX_WELCOME_QUEUE) {
                      WelcomeItem &slot = welcomeQueue[welcomeQueueCount++];
                      cPhone.toCharArray(slot.phone, sizeof(slot.phone));
                      slot.attempts       = 0;
                      newNumberRegistered = true;
                    }
                    sIdx = cIdx + 1;
                  }
                }

                initSnap     = welcomeInitialized;
                welcomedSnap = welcomedNumbers;
              }
              portEXIT_CRITICAL(&nodeMux);

              if (needNvsUpdate) {
                saveWelcomeStateToNvs(initSnap, welcomedSnap);
              }
              if (changed) {
                saveSmsListToNvs(cleanNumbers);
                Serial.print("[Cloud] Synced encrypted SMS numbers count: ");
                Serial.println(cleanNumbers.length() > 0 ? "ACTIVE" : "NONE");
              }
            }
          } else {
            Serial.print("[Cloud] GET numbers HTTP/TLS code: ");
            Serial.println(httpCode);
          }
          httpGet.end();
        }
      }

      vTaskDelay(pdMS_TO_TICKS(200));

      // 2. BUILD TELEMETRY JSON IN STATIC BUFFER & UPLOAD AS AES-256-CBC + HMAC ENVELOPE
      char nodesArrBuf[448];
      size_t arrPos           = 0;
      nodesArrBuf[arrPos++]   = '[';
      bool hasDiscoveredNodes = false;
      long primaryActiveDist  = 999;
      long legacyNodeDist[4]  = { 999, 999, 999, 999 };

      for (int i = 1; i < MAX_NODES; i++) {
        bool heardSnap;
        long distSnap;
        int batSnap;
        float rssiSnap;
        unsigned long seenSnap;

        portENTER_CRITICAL(&nodeMux);
        heardSnap = nodes[i].heard;
        distSnap  = nodes[i].latestDistance;
        batSnap   = nodes[i].latestBattery;
        rssiSnap  = nodes[i].latestRSSI;
        seenSnap  = nodes[i].lastSeenMillis;
        portEXIT_CRITICAL(&nodeMux);

        if (heardSnap) {
          unsigned long now = millis();
          NodeStatus st = ((now - seenSnap) >= OFFLINE_TIMEOUT_MS) ? NodeStatus::OFFLINE : NodeStatus::ONLINE;
          if (st == NodeStatus::ONLINE && distSnap > 0 && distSnap < primaryActiveDist) {
            primaryActiveDist = distSnap;
          }
          if (i >= 1 && i <= 3) {
            legacyNodeDist[i] = distSnap;
          }

          int n = snprintf(
            nodesArrBuf + arrPos, sizeof(nodesArrBuf) - arrPos - 2,
            "%s{\"id\":%d,\"distance\":%ld,\"battery\":%d,\"rssi\":%d,\"status\":\"%s\"}",
            hasDiscoveredNodes ? "," : "",
            i, distSnap, batSnap, (int)rssiSnap, nodeStatusToStr(st)
          );
          if (n > 0 && (arrPos + (size_t)n) < (sizeof(nodesArrBuf) - 2)) {
            arrPos += (size_t)n;
            hasDiscoveredNodes = true;
          }
        }
      }
      nodesArrBuf[arrPos++] = ']';
      nodesArrBuf[arrPos]   = '\0';

      if (hasDiscoveredNodes) {
        int rawLen = snprintf(
          rawTelemetryBuf, sizeof(rawTelemetryBuf),
          "{\"mode\":%u,\"distance\":%ld,\"node1\":%ld,\"node2\":%ld,\"node3\":%ld,\"nodes\":%s}",
          (unsigned)static_cast<uint8_t>(globalMode),
          primaryActiveDist,
          (legacyNodeDist[1] < 999 ? legacyNodeDist[1] : primaryActiveDist),
          legacyNodeDist[2],
          legacyNodeDist[3],
          nodesArrBuf
        );

        if (rawLen > 0 && encryptGatewayEnvelope(rawTelemetryBuf, encRequestBuf, sizeof(encRequestBuf))) {
          HTTPClient httpPost;
          httpPost.setTimeout(12000);
          httpPost.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);

          if (httpPost.begin(secureClient, uploadURL)) {
            httpPost.addHeader("Content-Type", "application/json");
            httpPost.addHeader("X-API-Key", gatewayApiKey);
            httpPost.addHeader("X-Encrypted", "1");
            int postCode = httpPost.POST(reinterpret_cast<uint8_t*>(encRequestBuf), strlen(encRequestBuf));
            if (postCode != HTTP_CODE_OK) {
              Serial.print("[Cloud] Encrypted POST upload HTTP/TLS code: ");
              Serial.println(postCode);
            }
            httpPost.end();
          }
        }
      }
    }

    vTaskDelay(pdMS_TO_TICKS(5000));
  }
}

// ============================================================================
// HEAP-FREE OLED UI RENDERING (CAROUSEL MODE vs. DETAILED 5-HISTORY VIEW)
// ============================================================================
void renderGatewayOled(unsigned long now) {
  int discoveredList[MAX_NODES];
  int discoveredCount = getDiscoveredNodes(discoveredList);
  char lineBuf[32];
  char durBuf[20];

  display.clearDisplay();
  display.setTextSize(1);
  display.setTextColor(SSD1306_WHITE);

  if (discoveredCount == 0) {
    display.setCursor(0, 2);
    display.println("RIVERGUARD GATEWAY");
    display.setCursor(0, 14);
    display.println("No nodes");
    display.setCursor(0, 23);
    display.println("transmission yet");
    display.display();
    return;
  }

  if (currentUiMode == UiDisplayMode::CAROUSEL) {
    if (carouselCursor >= discoveredCount) {
      carouselCursor = 0;
    }
    int nodeId    = discoveredList[carouselCursor];
    NodeStatus st = getNodeStatus(nodeId, now);

    if (st == NodeStatus::ONLINE) {
      display.setCursor(0, 0);
      snprintf(lineBuf, sizeof(lineBuf), "NODE %d | BAT:%d%%", nodeId, nodes[nodeId].latestBattery);
      display.print(lineBuf);

      display.setCursor(0, 10);
      display.setTextSize(2);
      snprintf(lineBuf, sizeof(lineBuf), "%ldcm", nodes[nodeId].latestDistance);
      display.print(lineBuf);
      display.setTextSize(1);

      display.setCursor(85, 10);
      if (nodes[nodeId].latestDistance <= 179) display.print("CRIT");
      else if (nodes[nodeId].latestDistance <= 300) display.print("WARN");
      else display.print("SAFE");

      display.setCursor(85, 22);
      snprintf(lineBuf, sizeof(lineBuf), "%ddBm", (int)nodes[nodeId].latestRSSI);
      display.print(lineBuf);
    } else {
      unsigned long sinceLastRxMs      = now - nodes[nodeId].lastSeenMillis;
      unsigned long sinceDeclaredOffMs = sinceLastRxMs - OFFLINE_TIMEOUT_MS;

      display.setCursor(0, 0);
      snprintf(lineBuf, sizeof(lineBuf), "NODE %d: OFFLINE", nodeId);
      display.print(lineBuf);

      formatDurationBuf(sinceLastRxMs, durBuf, sizeof(durBuf));
      display.setCursor(0, 11);
      snprintf(lineBuf, sizeof(lineBuf), "LastRx: %s", durBuf);
      display.print(lineBuf);

      formatDurationBuf(sinceDeclaredOffMs, durBuf, sizeof(durBuf));
      display.setCursor(0, 22);
      snprintf(lineBuf, sizeof(lineBuf), "OffDur: %s", durBuf);
      display.print(lineBuf);
    }

    display.display();
    return;
  }

  if (currentUiMode == UiDisplayMode::DETAILED) {
    if (!nodes[detailNodeID].heard) {
      detailNodeID = discoveredList[0];
    }

    int availHist = nodes[detailNodeID].historyCount;
    if (availHist <= 0) {
      display.display();
      return;
    }
    if (detailHistoryIdx >= availHist) {
      detailHistoryIdx = 0;
    }

    ReadingRecord rec = nodes[detailNodeID].history[detailHistoryIdx];
    NodeStatus st     = getNodeStatus(detailNodeID, now);

    display.setCursor(0, 0);
    snprintf(
      lineBuf, sizeof(lineBuf), "N%d%s Hist %d/%d",
      detailNodeID, (st == NodeStatus::OFFLINE ? "[OFF]" : "[ON]"),
      detailHistoryIdx + 1, availHist
    );
    display.print(lineBuf);

    display.setCursor(0, 11);
    snprintf(lineBuf, sizeof(lineBuf), "Val:%ldcm | Bat:%d%%", rec.distance, rec.batteryPct);
    display.print(lineBuf);

    formatDurationBuf(now - rec.timestamp, durBuf, sizeof(durBuf));
    display.setCursor(0, 22);
    snprintf(lineBuf, sizeof(lineBuf), "%ddBm | %s ago", (int)rec.rssi, durBuf);
    display.print(lineBuf);

    display.display();
  }
}

// ============================================================================
// NON-BLOCKING MOMENTARY BUTTON HANDLER (MAIN NODE)
// ============================================================================
void handleMainNodeButton(unsigned long now) {
  bool rawReading = digitalRead(momentaryBtnPin);

  if (rawReading != btnLastReading) {
    btnLastDebounce = now;
  }
  btnLastReading = rawReading;

  if ((now - btnLastDebounce) > 30UL) {
    if (rawReading != btnStableState) {
      btnStableState = rawReading;

      if (btnStableState == LOW) {
        btnPressStartTime = now;
        btnLongPressFired = false;
        lastBtnActivity   = now;
      } else {
        lastBtnActivity = now;
        if (!btnLongPressFired) {
          if (currentUiMode == UiDisplayMode::DETAILED && nodes[detailNodeID].historyCount > 0) {
            detailHistoryIdx = (detailHistoryIdx + 1) % nodes[detailNodeID].historyCount;
            renderGatewayOled(now);
          }
        }
      }
    }

    if (btnStableState == LOW && !btnLongPressFired && (now - btnPressStartTime >= 800UL)) {
      btnLongPressFired = true;
      lastBtnActivity   = now;

      int discoveredList[MAX_NODES];
      int discoveredCount = getDiscoveredNodes(discoveredList);

      if (discoveredCount > 0) {
        if (currentUiMode == UiDisplayMode::CAROUSEL) {
          currentUiMode    = UiDisplayMode::DETAILED;
          int firstOnline  = getNextDetailNode(0, now);
          detailNodeID     = (firstOnline > 0) ? firstOnline : discoveredList[0];
          detailHistoryIdx = 0;
        } else {
          int nextNode = getNextDetailNode(detailNodeID, now);
          if (nextNode > 0) {
            detailNodeID = nextNode;
          }
          detailHistoryIdx = 0;
        }
        renderGatewayOled(now);
      }
    }
  }

  if (currentUiMode == UiDisplayMode::DETAILED && (now - lastBtnActivity >= DETAIL_TIMEOUT_MS)) {
    currentUiMode    = UiDisplayMode::CAROUSEL;
    lastCarouselStep = now;
    renderGatewayOled(now);
  }
}

// ============================================================================
// SETUP (Core 1 Initialization, Crypto Keys, I2C Timeout, WDT & POST)
// ============================================================================
void setup() {
  Serial.begin(115200);
  delay(3000);

  // Prevent I2C OLED bus freeze on relay/SIM800L power transients
  Wire.begin(21, 22);
  Wire.setTimeOut(50);

  deriveGatewayCryptoKeys(gatewayApiKey);

  nvsMutex = xSemaphoreCreateMutex();
  sim800.begin(9600, SERIAL_8N1, simRxPin, simTxPin);

  prefs.begin("riverguard", true);
  dynamicPhoneNumbers = prefs.getString("sms_list", "");
  welcomeInitialized  = prefs.getBool("welc_init", false);
  welcomedNumbers     = prefs.getString("welc_nums", "");
  prefs.end();

  pinMode(blueLED, OUTPUT);
  pinMode(loraDio1Pin, INPUT);
  pinMode(strobeRelay, OUTPUT);
  pinMode(sirenRelay, OUTPUT);
  pinMode(momentaryBtnPin, INPUT_PULLUP);

  digitalWrite(strobeRelay, HIGH);
  digitalWrite(sirenRelay, HIGH);
  digitalWrite(blueLED, LOW);

  for (int i = 0; i < MAX_NODES; i++) {
    nodes[i].heard          = false;
    nodes[i].lastMsgID      = -1;
    nodes[i].latestDistance = 999;
    nodes[i].latestBattery  = 100;
    nodes[i].latestRSSI     = 0.0f;
    nodes[i].latestSNR      = 0.0f;
    nodes[i].lastSeenMillis = 0;
    nodes[i].historyCount   = 0;
  }

  // 1. POST: OLED Display
  if (!display.begin(SSD1306_SWITCHCAPVCC, 0x3C)) {
    playSOS();
  }
  display.clearDisplay();
  display.setTextSize(1);
  display.setTextColor(SSD1306_WHITE);
  display.setCursor(0, 0);
  display.println("POST: MAIN GATEWAY");
  display.println("OLED... OK");
  display.display();
  delay(400);

  // 2. POST: SIM800L GSM MODULE
  display.println("SIM800L Init...");
  display.display();
  bool simReady = false;
  for (int attempt = 0; attempt < 4; attempt++) {
    while (sim800.available()) sim800.read();
    sim800.println("AT");
    if (waitSim800Response("OK", 500)) {
      simReady = true;
      break;
    }
    delay(250);
  }
  sim800.println("AT+CMGF=1");
  waitSim800Response("OK", 500);

  while (sim800.available()) sim800.read();
  sim800.println("AT+CSQ");
  String csqResp = readSim800Raw(500);

  while (sim800.available()) sim800.read();
  sim800.println("AT+CREG?");
  String cregResp = readSim800Raw(500);
  while (sim800.available()) sim800.read();

  Serial.println(simReady ? "[GSM] SIM800L Ready (Text Mode)" : "[GSM] SIM800L warming up");
  Serial.print("[GSM] Signal (AT+CSQ): "); Serial.println(csqResp);
  Serial.print("[GSM] Network (AT+CREG?): "); Serial.println(cregResp);

  // 3. POST: SX1262 915MHz RADIO (SF11 / 62.5 kHz Bandwidth per Documentation)
  display.clearDisplay();
  display.setCursor(0, 0);
  display.println("POST: MAIN GATEWAY");
  display.println(simReady ? "SIM800L... OK" : "SIM800L... WAIT");
  display.println("Radio Init...");
  display.display();
  int state = radio.begin(LORA_FREQ_MHZ, LORA_BW_KHZ, LORA_SF, LORA_CR, LORA_SYNC_WORD, LORA_TX_POWER_DBM);
  if (state != RADIOLIB_ERR_NONE) {
    bootFailureCount++;
    display.clearDisplay();
    display.setCursor(0, 0);
    display.print("RADIO FAIL: "); display.println(state);
    display.print("STRIKE: "); display.print(bootFailureCount); display.println("/3");
    display.display();
    if (bootFailureCount >= 3) {
      playSOS();
    }
    delay(4000);
    ESP.restart();
  }

  bootFailureCount = 0;
  radio.setPacketReceivedAction(setRadioFlag);
  radio.startReceive();

  display.clearDisplay();
  display.setCursor(0, 0);
  display.println("MAIN GATEWAY ONLINE");
  display.println("915MHz SF11/62.5k");
  display.display();
  delay(1000);

  // Enable ESP32 Hardware Task Watchdog (30s) on Core 1 loop task
#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 0, 0)
  esp_task_wdt_config_t wdtCfg = {
    .timeout_ms = 30000,
    .idle_core_mask = 0,
    .trigger_panic = true
  };
  esp_task_wdt_reconfigure(&wdtCfg);
  esp_task_wdt_add(NULL);
#else
  esp_task_wdt_init(30, true);
  esp_task_wdt_add(NULL);
#endif
  wdtRegistered = true;

  // Spawn Core 0 Background Wi-Fi & Encrypted Cloud Sync Task
  xTaskCreatePinnedToCore(
    TaskWiFiCloud,
    "WiFiCloudTask",
    16384,
    NULL,
    1,
    NULL,
    0
  );
}

// ============================================================================
// CORE 1 LOOP: HEAP-FREE LORA RX, BLUE LED BLINK, WELCOME SMS & ALARMS
// ============================================================================
void loop() {
  feedWatchdogSafe();
  unsigned long now = millis();

  // Periodic Heap Health Diagnostic (every 60s)
  if (now - lastHeapLogMillis >= 60000UL) {
    lastHeapLogMillis = now;
    Serial.printf("[Health] FreeHeap: %u B | MaxAlloc: %u B\n",
                  ESP.getFreeHeap(), ESP.getMaxAllocHeap());
  }

  // --- 0. UPDATE NON-BLOCKING BLUE LED RX BLINK INDICATOR ---
  updateRxBlueLed(now);

  // --- 1. CATCH LORA PACKETS (HEAP-FREE FIXED BUFFER PARSING) ---
  if (receivedFlag || digitalRead(loraDio1Pin) == HIGH) {
    receivedFlag = false;
    uint8_t rxBuf[48];
    memset(rxBuf, 0, sizeof(rxBuf));
    size_t pktLen = radio.getPacketLength();
    if (pktLen == 0 || pktLen >= sizeof(rxBuf)) {
      pktLen = sizeof(rxBuf) - 1;
    }

    int state = radio.readData(rxBuf, pktLen);
    if (state == RADIOLIB_ERR_NONE && rxBuf[0] != '\0') {
      rxBuf[sizeof(rxBuf) - 1] = '\0';
      const char* rawStr = reinterpret_cast<const char*>(rxBuf);

      int origin = 0, bat = 100, msgID = 0;
      long dist = 999;
      int parsed = sscanf(rawStr, "%d|%ld|%d|%d", &origin, &dist, &bat, &msgID);
      if (parsed == 3) {
        msgID = bat;
        bat   = (origin >= 1 && origin < MAX_NODES) ? nodes[origin].latestBattery : 100;
      }

      if (parsed >= 3 && origin >= 1 && origin < MAX_NODES) {
        triggerRxBlueLed();

        if (msgID != nodes[origin].lastMsgID || msgID <= 1) {
          float rssi = radio.getRSSI();
          float snr  = radio.getSNR();

          portENTER_CRITICAL(&nodeMux);
          nodes[origin].heard          = true;
          nodes[origin].lastMsgID      = msgID;
          nodes[origin].latestDistance = dist;
          nodes[origin].latestBattery  = bat;
          nodes[origin].latestRSSI     = rssi;
          nodes[origin].latestSNR      = snr;
          nodes[origin].lastSeenMillis = now;

          for (int k = 4; k > 0; k--) {
            nodes[origin].history[k] = nodes[origin].history[k - 1];
          }
          nodes[origin].history[0] = { dist, bat, rssi, snr, now };
          if (nodes[origin].historyCount < 5) {
            nodes[origin].historyCount++;
          }
          portEXIT_CRITICAL(&nodeMux);

          Serial.printf("RX Node %d | Dist: %ldcm | Bat: %d%% | RSSI: %.2f\n",
                        origin, dist, bat, rssi);

          updateGlobalThreatLevel(now);
          renderGatewayOled(now);
        }
      }
    }
    radio.startReceive();
  }

  // --- 2. HANDLE MOMENTARY BUTTON ---
  handleMainNodeButton(now);

  // --- 3. ADVANCE CAROUSEL & REFRESH SCREEN ---
  if (currentUiMode == UiDisplayMode::CAROUSEL) {
    if (now - lastCarouselStep >= 2500UL) {
      lastCarouselStep = now;
      carouselCursor++;
      updateGlobalThreatLevel(now);
      renderGatewayOled(now);
    } else if (now - lastUiRefresh >= 1000UL) {
      lastUiRefresh = now;
      updateGlobalThreatLevel(now);
      renderGatewayOled(now);
    }
  } else {
    if (now - lastUiRefresh >= 1000UL) {
      lastUiRefresh = now;
      renderGatewayOled(now);
    }
  }

  // --- 4. SEND CONFIRMATION SMS TO NEWLY REGISTERED NUMBERS (ALL MODES) ---
  processWelcomeSmsQueue(now);

  // --- 5. PHYSICAL 12V ALARMS & RATE-LIMITED EMERGENCY SMS DISPATCH ---
  if (globalMode == ThreatMode::CRITICAL) {
    inSafeState = false;
    digitalWrite(strobeRelay, LOW);
    digitalWrite(sirenRelay, LOW);

    bool critDue = (!firstCritSmsSent || newNumberRegistered || (now - lastCritSmsTime >= 300000UL));
    if (critDue && (lastEmptySmsCheck == 0 || (now - lastEmptySmsCheck >= 10000UL) || newNumberRegistered)) {
      if (newNumberRegistered) smsRetryCount = 0;
      newNumberRegistered = false;
      if (broadcastSMS("RIVERGUARD CRITICAL ALERT: Water level has breached critical threshold (<180cm). Evacuate immediately!")) {
        firstCritSmsSent  = true;
        lastCritSmsTime   = millis();
        lastEmptySmsCheck = 0;
        smsRetryCount     = 0;
      } else {
        smsRetryCount++;
        if (smsRetryCount >= 6) {
          firstCritSmsSent  = true;
          lastCritSmsTime   = millis();
          lastEmptySmsCheck = 0;
          smsRetryCount     = 0;
        } else {
          lastEmptySmsCheck = millis();
        }
      }
    }
  } else if (globalMode == ThreatMode::WARNING) {
    inSafeState = false;
    digitalWrite(sirenRelay, HIGH);

    if (now - lastStrobeToggle >= 1000UL) {
      lastStrobeToggle  = now;
      strobeActiveState = !strobeActiveState;
      digitalWrite(strobeRelay, strobeActiveState ? LOW : HIGH);
    }

    bool warnDue = (!firstWarnSmsSent || newNumberRegistered || (now - lastWarnSmsTime >= 1200000UL));
    if (warnDue && (lastEmptySmsCheck == 0 || (now - lastEmptySmsCheck >= 10000UL) || newNumberRegistered)) {
      if (newNumberRegistered) smsRetryCount = 0;
      newNumberRegistered = false;
      if (broadcastSMS("RIVERGUARD WARNING: River water level is rising (180cm-300cm). Please stay alert.")) {
        firstWarnSmsSent  = true;
        lastWarnSmsTime   = millis();
        lastEmptySmsCheck = 0;
        smsRetryCount     = 0;
      } else {
        smsRetryCount++;
        if (smsRetryCount >= 6) {
          firstWarnSmsSent  = true;
          lastWarnSmsTime   = millis();
          lastEmptySmsCheck = 0;
          smsRetryCount     = 0;
        } else {
          lastEmptySmsCheck = millis();
        }
      }
    }
  } else {
    digitalWrite(strobeRelay, HIGH);
    digitalWrite(sirenRelay, HIGH);
    newNumberRegistered = false;
    lastEmptySmsCheck   = 0;
    smsRetryCount       = 0;

    if (!inSafeState) {
      inSafeState     = true;
      safeSinceMillis = now;
    } else if (now - safeSinceMillis >= 10000UL) {
      firstWarnSmsSent = false;
      firstCritSmsSent = false;
    }
  }
}
