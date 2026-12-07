#include <SPI.h>
#include <RadioLib.h>
#include <Wire.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <esp_task_wdt.h>
#include <esp_idf_version.h>

// ============================================================================
// RIVERGUARD SOLDIER NODE — VERSION Fin04
// Changes from Fin03:
//   - Reverts LoRa radio parameters to documented SF11 / 62.5 kHz bandwidth
//     (915.0 MHz, BW 62.5 kHz, SF11, CR 4/7, Sync 0x12, 20 dBm) for maximum
//     terrain penetration.
//   - Eliminates heap fragmentation & OLED freeze crashes:
//       * Zero Arduino String allocations in loop(), LoRa RX/TX/relay, or OLED
//         rendering (fixed stack/static char buffers + snprintf).
//       * Adds I2C Wire.setTimeOut(50) to prevent OLED bus lockups during
//         MOSFET/LoRa current spikes.
//       * Adds ESP32 Hardware Task Watchdog (30s) for automatic recovery.
//   - Converts modes, statuses, and LED states to strongly-typed C++ enum class.
// ============================================================================

// ============================================================================
// >>> SET UNIQUE NODE ID FOR EACH SOLDIER NODE (1, 2, 3, etc.) <<<
// ============================================================================
const int NODE_ID = 1;

// --- STRONGLY-TYPED DOMAIN ENUMS ---
enum class ThreatMode : uint8_t {
  SAFE     = 1,
  WARNING  = 2,
  CRITICAL = 3
};

enum class LedIndicatorState : uint8_t {
  IDLE,
  SEND_HOLD,
  RELAY_ON1,
  RELAY_OFF1,
  RELAY_ON2,
  RELAY_OFF2
};

inline ThreatMode classifyDistanceMode(long distanceCm) {
  if (distanceCm > 0 && distanceCm <= 179) return ThreatMode::CRITICAL;
  if (distanceCm >= 180 && distanceCm <= 300) return ThreatMode::WARNING;
  return ThreatMode::SAFE;
}

// --- HARDWARE PIN ASSIGNMENTS ---
const int mosfetGatePin   = 32; // IRLZ44N Low-side switch for JSN-SR04T GND
const int trigPin         = 25; // JSN-SR04T Trigger (RX)
const int echoPin         = 13; // JSN-SR04T Echo (TX)
const int blueLED         = 2;  // Onboard ESP32 Blue LED (Send/Relay/SOS)
const int momentaryBtnPin = 15; // External Waterproof Momentary Button (D15 -> GND)
const int batteryAdcPin   = 34; // 100k/100k Voltage Divider Center Tap (ADC1)

// --- SX1262 915MHz WIRING (SOLDIER NODE: NSS=5, DIO1=33, RST=14, BUSY=Ignored) ---
const int LORA_NSS_PIN    = 5;
const int LORA_DIO1_PIN   = 33;
const int LORA_RST_PIN    = 14;
SX1262 radio = new Module(LORA_NSS_PIN, LORA_DIO1_PIN, LORA_RST_PIN, RADIOLIB_NC);

// --- DOCUMENTED LONG-RANGE LORA PARAMETERS (915 MHz, BW 62.5 kHz, SF11) ---
const float LORA_FREQ_MHZ      = 915.0f;
const float LORA_BW_KHZ        = 62.5f;
const uint8_t LORA_SF          = 11;
const uint8_t LORA_CR          = 7;
const uint8_t LORA_SYNC_WORD   = 0x12;
const int8_t LORA_TX_POWER_DBM = 20;

// --- OLED DISPLAY (Default I2C: SDA = 21, SCL = 22) ---
#define SCREEN_WIDTH 128
#define SCREEN_HEIGHT 32
Adafruit_SSD1306 display(SCREEN_WIDTH, SCREEN_HEIGHT, &Wire, -1);

// --- WATCHDOG COUNTER IN RTC MEMORY ---
RTC_DATA_ATTR int bootFailureCount = 0;

// --- THREAD-SAFE QUEUE & SHARED TELEMETRY ---
struct TelemetryPacket {
  long distance;
  int batteryPct;
  float batteryVolts;
};
QueueHandle_t sensorQueue;
portMUX_TYPE stateMux = portMUX_INITIALIZER_UNLOCKED;

volatile long currentDistanceCM   = 999;
volatile int currentBatteryPct    = 0;
volatile float currentBatteryVolt = 0.0f;
volatile int currentScanStep      = 0;

// Recent Relayed Packet Tracking
int lastRelayedOrigin             = 0;
long lastRelayedDist              = 0;
int lastRelayedBat                = 0;
unsigned long lastRelayedMillis   = 0;
float lastRelayedRSSI             = 0.0f;

// --- RADIO INTERRUPT & MESH VARIABLES (HEAP-FREE FIXED BUFFERS) ---
volatile bool receivedFlag        = false;
int myMsgCount                    = 0;
int lastSeenMsg[15]               = {0};

struct PendingRelay {
  bool active;
  char payload[48];
  unsigned long fireAtMillis;
};
PendingRelay relayBuffer = { false, {0}, 0 };

// --- NON-BLOCKING D2 LED STATE MACHINE ---
// Hold 1s (1000ms) for SENDING; Fast Blink Twice for RELAYING
LedIndicatorState ledState = LedIndicatorState::IDLE;
unsigned long ledTimer     = 0;

void triggerSendLed() {
  digitalWrite(blueLED, HIGH);
  ledState = LedIndicatorState::SEND_HOLD;
  ledTimer = millis();
}

void triggerRelayLed() {
  digitalWrite(blueLED, HIGH);
  ledState = LedIndicatorState::RELAY_ON1;
  ledTimer = millis();
}

void updateLedStateMachine(unsigned long now) {
  switch (ledState) {
    case LedIndicatorState::IDLE:
      break;
    case LedIndicatorState::SEND_HOLD:
      if (now - ledTimer >= 1000UL) {
        digitalWrite(blueLED, LOW);
        ledState = LedIndicatorState::IDLE;
      }
      break;
    case LedIndicatorState::RELAY_ON1:
      if (now - ledTimer >= 100UL) {
        digitalWrite(blueLED, LOW);
        ledState = LedIndicatorState::RELAY_OFF1;
        ledTimer = now;
      }
      break;
    case LedIndicatorState::RELAY_OFF1:
      if (now - ledTimer >= 100UL) {
        digitalWrite(blueLED, HIGH);
        ledState = LedIndicatorState::RELAY_ON2;
        ledTimer = now;
      }
      break;
    case LedIndicatorState::RELAY_ON2:
      if (now - ledTimer >= 100UL) {
        digitalWrite(blueLED, LOW);
        ledState = LedIndicatorState::RELAY_OFF2;
        ledTimer = now;
      }
      break;
    case LedIndicatorState::RELAY_OFF2:
      if (now - ledTimer >= 100UL) {
        digitalWrite(blueLED, LOW);
        ledState = LedIndicatorState::IDLE;
      }
      break;
  }
}

// --- MOMENTARY BUTTON ISR (10-SECOND WAKE) ---
volatile bool buttonWakeRequested = false;
volatile unsigned long lastBtnIsr = 0;
bool oledIsAwake                  = false;
unsigned long oledSleepTime       = 0;
unsigned long lastOledRefresh     = 0;

#if defined(ESP8266) || defined(ESP32)
  ICACHE_RAM_ATTR
#endif
void setRadioFlag(void) {
  receivedFlag = true;
}

void IRAM_ATTR handleButtonInterrupt(void) {
  unsigned long now = millis();
  if (now - lastBtnIsr > 250UL) {
    buttonWakeRequested = true;
    lastBtnIsr = now;
  }
}

// --- WATCHDOG SOS MORSE CODE FALLBACK ---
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

// --- PROVEN ULTRASONIC FIRING SEQUENCE ---
long getSingleReading() {
  digitalWrite(trigPin, LOW);
  delayMicroseconds(10);
  digitalWrite(trigPin, HIGH);
  delayMicroseconds(100);
  digitalWrite(trigPin, LOW);

  unsigned long timeoutStart = micros();
  bool timeout = false;
  while (digitalRead(echoPin) == LOW) {
    if (micros() - timeoutStart > 45000UL) {
      timeout = true;
      break;
    }
  }
  unsigned long echoStart = micros();
  while (digitalRead(echoPin) == HIGH && !timeout) {
    if (micros() - echoStart > 45000UL) {
      timeout = true;
      break;
    }
  }
  unsigned long echoEnd = micros();
  if (timeout || echoEnd <= echoStart) return 999;

  long cm = (echoEnd - echoStart) * 0.034f / 2.0f;
  return (cm < 20 || cm > 450) ? 999 : cm;
}

// --- HEAP-FREE SOLDIER OLED RENDERER (FIXED CHAR BUFFERS ONLY) ---
void renderSoldierOled() {
  long distSnap;
  int batPctSnap;
  float batVoltSnap;
  int scanStepSnap;

  portENTER_CRITICAL(&stateMux);
  distSnap     = currentDistanceCM;
  batPctSnap   = currentBatteryPct;
  batVoltSnap  = currentBatteryVolt;
  scanStepSnap = currentScanStep;
  portEXIT_CRITICAL(&stateMux);

  char lineBuf[32];
  display.clearDisplay();
  display.setTextSize(1);
  display.setTextColor(SSD1306_WHITE);

  // Line 1: Node ID + Battery Health (% and Voltage)
  display.setCursor(0, 0);
  snprintf(lineBuf, sizeof(lineBuf), "N%d BAT:%d%% (%.2fV)", NODE_ID, batPctSnap, batVoltSnap);
  display.print(lineBuf);

  // Line 2: Latest Local Sensor Reading (or active scan progress)
  display.setCursor(0, 11);
  if (distSnap == 999 && scanStepSnap > 0) {
    snprintf(lineBuf, sizeof(lineBuf), "SENS: Scan %d/5...", scanStepSnap);
  } else if (distSnap == 999) {
    snprintf(lineBuf, sizeof(lineBuf), "SENS: Out of Rng");
  } else {
    ThreatMode mode = classifyDistanceMode(distSnap);
    const char* tag = (mode == ThreatMode::CRITICAL) ? "[CRIT]" :
                      (mode == ThreatMode::WARNING)  ? "[WARN]" : "[SAFE]";
    snprintf(lineBuf, sizeof(lineBuf), "SENS: %ldcm %s", distSnap, tag);
  }
  display.print(lineBuf);

  // Line 3: Recent Relayed Transmission Details
  display.setCursor(0, 22);
  if (lastRelayedOrigin == 0) {
    display.print("RELAY: None yet");
  } else {
    unsigned long ageSec = (millis() - lastRelayedMillis) / 1000UL;
    snprintf(lineBuf, sizeof(lineBuf), "RLY N%d:%ldcm (%lus)", lastRelayedOrigin, lastRelayedDist, ageSec);
    display.print(lineBuf);
  }

  display.display();
}

// ============================================================================
// CORE 0 TASK: MOSFET POWER GATING, VALID-MEDIAN & CLEAN INCREMENTAL EMA
// ============================================================================
void TaskSensorMode(void *pvParameters) {
  float emaDistance          = 0.0f;
  const float alpha          = 0.25f;
  bool hasValidEma           = false;
  int consecutiveOutOfRange  = 0;

  for (;;) {
    // 1. Sample 18650 Battery Voltage while MOSFET is OFF
    long adcSum = 0;
    for (int i = 0; i < 20; i++) {
      adcSum += analogRead(batteryAdcPin);
      vTaskDelay(pdMS_TO_TICKS(2));
    }
    float rawAvg     = adcSum / 20.0f;
    float pinVoltage = (rawAvg / 4095.0f) * 3.3f * 1.05f;
    float battVolts  = pinVoltage * 2.0f;
    int battPct      = (int)(((battVolts - 3.30f) / (4.20f - 3.30f)) * 100.0f);
    battPct          = constrain(battPct, 0, 100);

    // 2. WAKE SENSOR: Restore pins and turn MOSFET ON
    pinMode(trigPin, OUTPUT);
    digitalWrite(trigPin, LOW);
    pinMode(echoPin, INPUT);
    digitalWrite(mosfetGatePin, HIGH);

    vTaskDelay(pdMS_TO_TICKS(2000));

    // 3. SAMPLING: Take 5 readings spaced 1000ms apart so JSN blinks 5 times
    long validReadings[5];
    int validCount = 0;

    for (int i = 0; i < 5; i++) {
      portENTER_CRITICAL(&stateMux);
      currentScanStep = i + 1;
      portEXIT_CRITICAL(&stateMux);

      long sample = getSingleReading();
      if (sample >= 20 && sample <= 450) {
        validReadings[validCount++] = sample;
      }
      vTaskDelay(pdMS_TO_TICKS(1000));
    }

    // 4. COMPLETE POWER-DOWN: Cut MOSFET and float Trig Pin to stop Phantom Power leak
    digitalWrite(mosfetGatePin, LOW);
    pinMode(trigPin, INPUT);
    pinMode(echoPin, INPUT);

    portENTER_CRITICAL(&stateMux);
    currentScanStep = 0;
    portEXIT_CRITICAL(&stateMux);

    // 5. Valid-Sample Median + Clean Incremental EMA (Never Poisoned by 999)
    long finalDistance = 999;

    if (validCount > 0) {
      consecutiveOutOfRange = 0;

      for (int i = 0; i < validCount - 1; i++) {
        for (int j = i + 1; j < validCount; j++) {
          if (validReadings[i] > validReadings[j]) {
            long t           = validReadings[i];
            validReadings[i] = validReadings[j];
            validReadings[j] = t;
          }
        }
      }
      long rawMedian = validReadings[validCount / 2];

      if (!hasValidEma) {
        emaDistance = (float)rawMedian;
        hasValidEma = true;
      } else {
        if (labs(rawMedian - lroundf(emaDistance)) > 1) {
          emaDistance = (rawMedian * alpha) + (emaDistance * (1.0f - alpha));
        }
      }
      finalDistance = lroundf(emaDistance);
    } else {
      consecutiveOutOfRange++;
      if (hasValidEma && consecutiveOutOfRange < 2) {
        finalDistance = lroundf(emaDistance);
      } else {
        hasValidEma   = false;
        finalDistance = 999;
      }
    }

    // 6. Update Shared State for Instant Button Inspection
    portENTER_CRITICAL(&stateMux);
    currentDistanceCM  = finalDistance;
    currentBatteryPct  = battPct;
    currentBatteryVolt = battVolts;
    portEXIT_CRITICAL(&stateMux);

    // 7. Send Packet to Core 1 for LoRa Transmission
    TelemetryPacket packet = { finalDistance, battPct, battVolts };
    xQueueSend(sensorQueue, &packet, pdMS_TO_TICKS(100));

    // 8. Adaptive Polling Sleep Interval Based on ThreatMode Enum
    ThreatMode pollMode = classifyDistanceMode(finalDistance);
    if (pollMode == ThreatMode::SAFE) {
      vTaskDelay(pdMS_TO_TICKS(120000)); // Mode 1 (Safe): 120s
    } else if (pollMode == ThreatMode::WARNING) {
      vTaskDelay(pdMS_TO_TICKS(30000));  // Mode 2 (Warning): 30s
    } else {
      vTaskDelay(pdMS_TO_TICKS(5000));   // Mode 3 (Critical): 5s
    }
  }
}

// ============================================================================
// SETUP (Core 1 Initialization, I2C Timeout, WDT & POST)
// ============================================================================
void setup() {
  Serial.begin(115200);
  delay(1500);

  // Prevent I2C OLED bus hang on power/EMI glitches
  Wire.begin(21, 22);
  Wire.setTimeOut(50);

  pinMode(blueLED, OUTPUT);
  digitalWrite(blueLED, LOW);

  pinMode(mosfetGatePin, OUTPUT);
  digitalWrite(mosfetGatePin, LOW);
  pinMode(trigPin, INPUT);
  pinMode(echoPin, INPUT);
  pinMode(batteryAdcPin, INPUT);
  pinMode(LORA_DIO1_PIN, INPUT);

  for (int i = 0; i < 15; i++) {
    lastSeenMsg[i] = -1;
  }

  pinMode(momentaryBtnPin, INPUT_PULLUP);
  attachInterrupt(digitalPinToInterrupt(momentaryBtnPin), handleButtonInterrupt, FALLING);

  randomSeed(analogRead(batteryAdcPin));

  // 1. POST: OLED Display
  if (!display.begin(SSD1306_SWITCHCAPVCC, 0x3C)) {
    playSOS();
  }
  display.ssd1306_command(SSD1306_DISPLAYON);
  display.clearDisplay();
  display.setTextSize(1);
  display.setTextColor(SSD1306_WHITE);
  display.setCursor(0, 0);
  display.print("POST SENTRY N"); display.println(NODE_ID);
  display.println("OLED... OK");
  display.display();
  delay(400);

  // 2. POST: SX1262 915MHz RADIO (SF11 / 62.5 kHz Bandwidth per Documentation)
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
      display.ssd1306_command(SSD1306_DISPLAYOFF);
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
  display.print("SENTRY NODE "); display.println(NODE_ID);
  display.println("915MHz SF11/62.5k");
  display.println("Taking 1st Reading...");
  display.display();

  oledIsAwake   = true;
  oledSleepTime = millis() + 10000UL;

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

  sensorQueue = xQueueCreate(5, sizeof(TelemetryPacket));
  xTaskCreatePinnedToCore(
    TaskSensorMode,
    "SensorTask",
    4096,
    NULL,
    1,
    NULL,
    0
  );
}

// ============================================================================
// CORE 1 LOOP: HEAP-FREE MESH LISTENING, RELAYING, LED INDICATORS & BUTTON UI
// ============================================================================
void loop() {
  esp_task_wdt_reset();
  unsigned long now = millis();

  // --- 1. UPDATE NON-BLOCKING D2 LED INDICATOR ---
  updateLedStateMachine(now);

  // --- 2. HANDLE MOMENTARY BUTTON WAKE & 10-SECOND OLED TIMEOUT ---
  if (buttonWakeRequested) {
    buttonWakeRequested = false;
    oledIsAwake         = true;
    oledSleepTime       = now + 10000UL;
    display.ssd1306_command(SSD1306_DISPLAYON);
    renderSoldierOled();
    lastOledRefresh     = now;
  }

  if (oledIsAwake) {
    if ((long)(now - oledSleepTime) >= 0) {
      oledIsAwake = false;
      display.clearDisplay();
      display.display();
      display.ssd1306_command(SSD1306_DISPLAYOFF);
    } else if (now - lastOledRefresh >= 250UL) {
      lastOledRefresh = now;
      renderSoldierOled();
    }
  }

  // --- 3. INTERCEPT INCOMING LORA PACKETS (ZERO DYNAMIC STRING ALLOCATION) ---
  if (receivedFlag || digitalRead(LORA_DIO1_PIN) == HIGH) {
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
        bat   = 100;
      }

      if (parsed >= 3 && origin > 0 && origin < 15 && origin != NODE_ID &&
          (msgID != lastSeenMsg[origin] || msgID <= 1)) {
        lastSeenMsg[origin] = msgID;

        lastRelayedOrigin = origin;
        lastRelayedDist   = dist;
        lastRelayedBat    = bat;
        lastRelayedMillis = now;
        lastRelayedRSSI   = radio.getRSSI();

        relayBuffer.active = true;
        strncpy(relayBuffer.payload, rawStr, sizeof(relayBuffer.payload) - 1);
        relayBuffer.payload[sizeof(relayBuffer.payload) - 1] = '\0';
        relayBuffer.fireAtMillis = now + random(30, 120);
      }
    }
    radio.startReceive();
  }

  // --- 4. EXECUTE SCHEDULED MESH RELAY (NON-BLOCKING BACKOFF) ---
  if (relayBuffer.active && ((long)(now - relayBuffer.fireAtMillis) >= 0)) {
    relayBuffer.active = false;
    triggerRelayLed();

    radio.clearPacketReceivedAction();
    radio.transmit(reinterpret_cast<uint8_t*>(relayBuffer.payload), strlen(relayBuffer.payload));
    radio.setPacketReceivedAction(setRadioFlag);
    radio.startReceive();

    if (oledIsAwake) {
      renderSoldierOled();
    }
  }

  // --- 5. DISPATCH LOCAL SENSOR TELEMETRY FROM CORE 0 (HEAP-FREE) ---
  if (!relayBuffer.active) {
    TelemetryPacket localData;
    if (xQueueReceive(sensorQueue, &localData, 0) == pdPASS) {
      myMsgCount++;
      char txBuf[48];
      int txLen = snprintf(
        txBuf, sizeof(txBuf), "%d|%ld|%d|%d",
        NODE_ID, localData.distance, localData.batteryPct, myMsgCount
      );

      if (txLen > 0) {
        triggerSendLed();

        radio.clearPacketReceivedAction();
        radio.transmit(reinterpret_cast<uint8_t*>(txBuf), (size_t)txLen);
        radio.setPacketReceivedAction(setRadioFlag);
        radio.startReceive();

        if (oledIsAwake) {
          renderSoldierOled();
        }
      }
    }
  }
}
