// C3 AdBlock — DNS sinkhole + web dashboard for the ESP32-C3 (no PSRAM).
//
// Blocklist = sorted 40-bit FNV-1a hashes in flash, binary-searched.
// A Bloom filter in RAM skips flash for ~93% of non-blocked queries.
// Async upstream forwarding handles multiple concurrent queries.
// TCP DNS support for truncated/DNSSEC fallback.
// Dashboard at http://c3adblock.local with Basic Auth + CSRF token.
//
// Improvements over the original:
//  - Async DNS forwarding (no more blocking on upstream replies)
//  - Bloom filter pre-filter in RAM
//  - AAAA sinkhole (blocked IPv6 queries answered with ::, not leaked)
//  - TCP DNS on port 53
//  - Dashboard auth (Basic Auth + header CSRF token + brute-force brake)
//  - Signed blocklist updates (ECDSA P-256, optional enforcement)
//  - Client table with LRU eviction
//  - Decoupled ban storage (independent of client table)
//  - Idle-gated remote blocklist fetch (deferred until DNS is quiet;
//    the download itself still blocks DNS — schedule off-peak)
//  - HTTPS with redirect-following for remote blocklist (no CA verification;
//    bad/empty feeds rejected, live list kept on failure)
//  - millis() wraparound-safe timing
//  - Blocklist v1 format with header validation (magic + version + hash_bytes)
//  - WiFiManager captive portal for first-boot WiFi config
//  - Optional DHCP server (hands out C3 as DNS for plug-and-play)
//  - ETag/Cache-Control for dashboard HTML
//  - Logging macros (silence with -DNDEBUG)
//  - Custom domains sorted + binary-searched
//  - 1232-byte DNS buffer (handles EDNS-sized responses)
//  - parseQuery with robust bounds checking
//  - No delay(1) in loop (removed throughput cap)
//  - Dead Dev.label field removed

#include <Arduino.h>
#include <WiFi.h>
#include <WiFiUdp.h>
#include <WiFiServer.h>
#include <LittleFS.h>
#include <ESPmDNS.h>
#include <WebServer.h>
#include <Update.h>
#include <HTTPClient.h>
#include <WiFiClientSecure.h>
#include <ArduinoOTA.h>
#include "lwip/etharp.h"
#include "lwip/netif.h"
#include "lwip/dns.h"
#include <esp_system.h>
#include <esp_attr.h>
#include <time.h>
#include <stdarg.h>
#include "mbedtls/sha256.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/bignum.h"
#include "mbedtls/version.h"
#include "secrets.h"
#include "dashboard_html.h"
#include "dashboard_gz.h"
#include "blocklist_pubkey.h"
#include "firmware_pubkey.h"
#include "esp_ota_ops.h"
#include "esp_task_wdt.h"
#include "lwip/sockets.h"
#include <errno.h>

// ---- config ----
// Upstream resolvers: Quad9 first; if it hasn't answered after
// UPSTREAM_RETRY_MS the same query is re-sent to Cloudflare, so one slow or
// lost packet no longer turns into a failed page load.
static const IPAddress UPSTREAM(9, 9, 9, 9);
static const IPAddress UPSTREAM2(1, 1, 1, 1);
static const uint16_t DNS_PORT = 53;
static const uint16_t DHCP_PORT = 67;
static const char* BLOCKLIST_PATH = "/blocklist.bin";
static const char* BLOCKLIST_SIG_PATH = "/blocklist.sig";  // DER ECDSA P-256 over the .bin
static const size_t MAX_SIG_SIZE = 256;
static const int HASH_BYTES = 5;
static const uint64_t HASH_MASK = (1ULL << (HASH_BYTES * 8)) - 1;
static const int DNS_BUF_SIZE = 1232;       // RFC 6891 max UDP DNS payload
static const int MAX_PENDING = 64;          // concurrent outstanding upstream queries
static const int PENDING_QMAX = 128;        // query bytes kept per slot for the fallback re-send
static const int MAX_CLIENTS = 96;
static const int MAX_CUSTOM = 200;
static const int MAX_PATTERNS = 32;       // custom entries containing '*'
static const int MAX_BAN = 32;
static const int MAX_DHCP_LEASES = 32;
static const uint32_t UPSTREAM_RETRY_MS = 700;     // no answer yet -> also ask UPSTREAM2
static const uint32_t UPSTREAM_RETRY2_MS = 2000;   // still nothing -> ask both again
static const uint32_t UPSTREAM_TIMEOUT_MS = 5000;  // only then give up on it
static const uint32_t HEAP_FLOOR = 24000;          // keep this much RAM free for Wi-Fi/TLS
static const uint32_t REMOTE_FETCH_IDLE_MS = 3000;  // only fetch when DNS idle this long
static const char* FIRMWARE_VERSION = "1.4.9";
// CI build number (GitHub run number), so every build of the same version is
// still "newer" for boards on the testing channel. 0 for local builds.
#ifndef FW_BUILD
#define FW_BUILD 0
#endif
static const String DASHBOARD_ETAG = String("c3adb-v") + FIRMWARE_VERSION;

// ---- WiFi TX power & thermal configuration ----
struct TxPowerOpt {
  const char* label;
  wifi_power_t power;
};
static const TxPowerOpt TX_POWER_TABLE[] = {
  { "2",    WIFI_POWER_2dBm },
  { "5",    WIFI_POWER_5dBm },
  { "8.5",  WIFI_POWER_8_5dBm },
  { "11",   WIFI_POWER_11dBm },
  { "13",   WIFI_POWER_13dBm },
  { "15",   WIFI_POWER_15dBm },
  { "17",   WIFI_POWER_17dBm },
  { "18.5", WIFI_POWER_18_5dBm },
  { "19.5", WIFI_POWER_19_5dBm }
};
static const int NUM_TX_POWER_OPTS = sizeof(TX_POWER_TABLE) / sizeof(TX_POWER_TABLE[0]);
static String txPowerSetting = "8.5";  // Default: 8.5 dBm (sweet spot for SuperMini thermals and stability)

static bool applyTxPower(const String& p) {
  for (int i = 0; i < NUM_TX_POWER_OPTS; i++) {
    if (p == TX_POWER_TABLE[i].label) {
      txPowerSetting = p;
      WiFi.setTxPower(TX_POWER_TABLE[i].power);
      return true;
    }
  }
  return false;
}
static void loadTxPowerCfg() {
  File f = LittleFS.open("/txpower.cfg", "r");
  if (!f) {
    applyTxPower("8.5");
    return;
  }
  String p = f.readStringUntil('\n'); p.trim();
  f.close();
  if (!applyTxPower(p)) {
    applyTxPower("8.5");
  }
}
static void saveTxPowerCfg() {
  File f = LittleFS.open("/txpower.cfg", "w");
  if (!f) return;
  f.println(txPowerSetting);
  f.close();
}

// ---- logging ----
#ifdef NDEBUG
#define LOG(...) ((void)0)
#define LOGN(...) ((void)0)
#else
#define LOG(...) Serial.printf(__VA_ARGS__)
#define LOGN(...) Serial.println(__VA_ARGS__)
#endif

// ---- health diagnostics ----
// Answers "why did a site fail to load?" from the dashboard (Health panel,
// /health.json). Everything lives in RAM except a tiny crash breadcrumb in
// RTC memory, which survives a crash/watchdog restart (not a power cut).
static const int DIAG_EVENTS = 40;
static const int DIAG_NAMES = 20;
static const uint32_t STALL_COUNT_MS = 300;   // DNS not serviced this long = a stall
static const uint32_t STALL_EVENT_MS = 1000;  // ...and this long also goes in the event log
struct DiagEvent { uint32_t up; time_t at; char msg[64]; };
struct DiagName { uint32_t up; time_t at; uint32_t ip; char name[52]; };
static DiagEvent diagEv[DIAG_EVENTS];
static int diagEvNext = 0, diagEvCount = 0;
static uint32_t diagEvTotal = 0;
static DiagName diagBlocked[DIAG_NAMES], diagFailed[DIAG_NAMES];
static int diagBlockedNext = 0, diagBlockedCount = 0, diagFailedNext = 0, diagFailedCount = 0;

static uint32_t dDroppedFull = 0;      // query dropped: slots AND waiting line full
static uint32_t dQueued = 0;           // query had to wait in line for a free slot
static uint32_t dTimeouts = 0;         // neither upstream answered in time
static uint32_t dRetried = 0;          // re-sent to the second upstream
static uint32_t dAnswered[2] = {0, 0}; // answers per upstream (Quad9, Cloudflare)
static uint32_t dLate = 0;             // answer arrived after we gave up
static uint32_t dRttSumMs = 0, dRttCount = 0, dRttMaxMs = 0;
static uint32_t dStalls = 0, dStallMaxMs = 0, dStallMaxUp = 0;
static const char* dStallMaxWhat = "";
static int dPendingPeak = 0;
static volatile uint32_t dWifiDrops = 0;
static volatile uint8_t dWifiLastReason = 0;
static volatile bool dWifiDropFlag = false;
static uint32_t dWifiDownSinceMs = 0;
static String dResetReason = "unknown", dLastUpdate = "none yet";

// Crash breadcrumb: what the board was doing when it last ran.
RTC_NOINIT_ATTR uint32_t rtcMagic;
RTC_NOINIT_ATTR uint32_t rtcUptimeS;
RTC_NOINIT_ATTR char rtcTask[24];
static const uint32_t RTC_MAGIC = 0xC3AD0132;

static const char* curTask = "starting";
static uint32_t lastServiceMs = 0;

static bool timeValid() { return time(nullptr) > 1700000000; }

static void diagLog(const char* fmt, ...) {
  DiagEvent& e = diagEv[diagEvNext];
  va_list ap; va_start(ap, fmt);
  vsnprintf(e.msg, sizeof(e.msg), fmt, ap);
  va_end(ap);
  e.up = millis() / 1000;
  e.at = timeValid() ? time(nullptr) : 0;
  diagEvNext = (diagEvNext + 1) % DIAG_EVENTS;
  if (diagEvCount < DIAG_EVENTS) diagEvCount++;
  diagEvTotal++;
  LOG("[health] %s\n", e.msg);
}

static void diagName(DiagName* ring, int& next, int& count, const char* name, uint32_t ip) {
  DiagName& n = ring[next];
  n.up = millis() / 1000;
  n.at = timeValid() ? time(nullptr) : 0;
  n.ip = ip;
  strncpy(n.name, name, sizeof(n.name) - 1);
  n.name[sizeof(n.name) - 1] = 0;
  next = (next + 1) % DIAG_NAMES;
  if (count < DIAG_NAMES) count++;
}
static void noteBlocked(const char* name, uint32_t ip) { diagName(diagBlocked, diagBlockedNext, diagBlockedCount, name, ip); }
static void noteFailed(const char* name, uint32_t ip) { diagName(diagFailed, diagFailedNext, diagFailedCount, name, ip); }

static void setTask(const char* t) {
  if (t == curTask) return;
  curTask = t;
  strncpy(rtcTask, t, sizeof(rtcTask) - 1);
  rtcTask[sizeof(rtcTask) - 1] = 0;
}

// Call whenever DNS gets serviced. A long gap since the previous call means
// queries sat unanswered (and some were dropped) while curTask ran.
static bool wdtOn = false;
static void serviceTick() {
  if (wdtOn) esp_task_wdt_reset();
  uint32_t now = millis();
  uint32_t gap = now - lastServiceMs;
  if (lastServiceMs && gap >= STALL_COUNT_MS) {
    dStalls++;
    if (gap > dStallMaxMs) { dStallMaxMs = gap; dStallMaxUp = now / 1000; dStallMaxWhat = curTask; }
    if (gap >= STALL_EVENT_MS) diagLog("DNS paused %.1f s (%s)", gap / 1000.0, curTask);
  }
  lastServiceMs = now;
}

static const char* resetReasonStr(esp_reset_reason_t r) {
  switch (r) {
    case ESP_RST_POWERON: return "power on";
    case ESP_RST_SW: return "software restart";
    case ESP_RST_PANIC: return "crash";
    case ESP_RST_INT_WDT: case ESP_RST_TASK_WDT: case ESP_RST_WDT: return "watchdog (froze)";
    case ESP_RST_BROWNOUT: return "brownout (weak power)";
    case ESP_RST_DEEPSLEEP: return "deep sleep";
    case ESP_RST_EXT: return "reset pin";
    default: return "other";
  }
}
static const char* wifiReasonStr(uint8_t r) {
  switch (r) {
    case 2: return "login expired (wrong password?)";
    case 6: case 7: return "router dropped us";
    case 4: case 200: return "signal too weak (beacon lost)";
    case 8: return "left network";
    case 15: case 204: return "wrong password / handshake";
    case 201: return "network not found";
    case 202: return "auth failed";
    case 203: return "association failed";
    default: return "other";
  }
}

// The event log lives in RAM, so a power cut or a hang used to erase it.
// It is copied to flash (/lastlog.txt) every 10 minutes when something new
// happened, and right before any restart the board decides on itself, then
// shown again after the next start. A few small writes a day: no wear concern.
static const int LASTLOG_KEEP = 15;
static void snapshotEvents(const char* why) {
  File f = LittleFS.open("/lastlog.txt", "w");
  if (!f) return;
  char when[24];
  time_t now = timeValid() ? time(nullptr) : 0;
  if (now) { struct tm t; localtime_r(&now, &t); strftime(when, sizeof(when), "%d %b %H:%M", &t); }
  else snprintf(when, sizeof(when), "%lu min up", (unsigned long)(millis() / 60000));
  f.printf("%s|%s, free RAM %u KB (lowest %u KB)\n", when, why,
           (unsigned)(ESP.getFreeHeap() / 1024), (unsigned)(ESP.getMinFreeHeap() / 1024));
  int n = diagEvCount < LASTLOG_KEEP ? diagEvCount : LASTLOG_KEEP;
  for (int k = n - 1; k >= 0; k--) {  // oldest first
    int i = (diagEvNext - 1 - k + DIAG_EVENTS) % DIAG_EVENTS;
    char t[24];
    if (diagEv[i].at) { struct tm tm; localtime_r(&diagEv[i].at, &tm); strftime(t, sizeof(t), "%d %b %H:%M:%S", &tm); }
    else snprintf(t, sizeof(t), "%lus up", (unsigned long)diagEv[i].up);
    f.printf("%s|%s\n", t, diagEv[i].msg);
  }
  f.close();
}
static void showPreviousLog() {
  File f = LittleFS.open("/lastlog.txt", "r");
  if (!f) return;
  String head = f.readStringUntil('\n'); head.trim();
  int bar = head.indexOf('|');
  diagLog("--- log saved %s (%s) ---", head.substring(0, bar).c_str(), head.substring(bar + 1).c_str());
  while (f.available()) {
    String l = f.readStringUntil('\n'); l.trim();
    if (!l.length()) continue;
    int b = l.indexOf('|');
    diagLog("[%s] %s", l.substring(0, b).c_str(), l.substring(b + 1).c_str());
  }
  f.close();
  diagLog("--- end of saved log ---");
}
static void restartWithLog(const char* why) {
  diagLog("Restarting: %s", why);
  snapshotEvents(why);
  delay(300);
  ESP.restart();
}

static void diagBoot() {
  showPreviousLog();
  esp_reset_reason_t r = esp_reset_reason();
  dResetReason = resetReasonStr(r);
  if (rtcMagic == RTC_MAGIC && r != ESP_RST_POWERON) {
    rtcTask[sizeof(rtcTask) - 1] = 0;
    diagLog("Restarted: %s, after %lu min up, while: %s", dResetReason.c_str(),
            (unsigned long)(rtcUptimeS / 60), rtcTask);
  } else {
    diagLog("Started: %s", dResetReason.c_str());
  }
  rtcMagic = RTC_MAGIC;
  rtcUptimeS = 0;
  // Write the breadcrumb directly: setTask() skips unchanged tasks, and
  // curTask already starts as "starting", so it would leave stale bytes.
  curTask = "starting";
  strncpy(rtcTask, curTask, sizeof(rtcTask) - 1);
  rtcTask[sizeof(rtcTask) - 1] = 0;
}

static void onWifiDisconnected(WiFiEvent_t, WiFiEventInfo_t info) {
  // Runs in the WiFi event task: only touch volatile counters here.
  dWifiDrops++;
  dWifiLastReason = info.wifi_sta_disconnected.reason;
  dWifiDropFlag = true;
}

// Keep the board's OWN lookups (blocklist download, NTP) off the router.
// The router's DNS points back at this board, so a lookup made while the
// board is busy waiting for it can never be answered.
static void pinOwnDns() {
  const ip_addr_t* cur = dns_getserver(0);
  if (cur && ip_addr_get_ip4_u32(cur) == (uint32_t)UPSTREAM) return;
  ip_addr_t d;
  IP_ADDR4(&d, UPSTREAM[0], UPSTREAM[1], UPSTREAM[2], UPSTREAM[3]);
  dns_setserver(0, &d);
  IP_ADDR4(&d, UPSTREAM2[0], UPSTREAM2[1], UPSTREAM2[2], UPSTREAM2[3]);
  dns_setserver(1, &d);
}

// Daily (or longer) updates wait for a 3-hour night window (default 2-5 AM,
// set on the dashboard) once the clock is set, instead of running 24 h
// after power-on (often mid-evening).
static bool inUpdateWindow();

// ---- forward declarations ----
extern bool fwAutoUpdate, fwBeta;
extern String fwStatus, fwAvailable;
WebServer web(80);
static const char* COLLECTED_HEADERS[] = {"Authorization", "If-None-Match", "Origin", "Referer", "X-CSRF-Token", "Accept-Encoding"};
String updateUrl, updateStatus = "never";
uint32_t updateIntervalH = 24, lastCheckMs = 0;
bool autoUpdate = true;      // off = list only changes by "Fetch now" or upload
static bool blockingOn = true;     // false = paused from the dashboard
static uint32_t resumeAt = 0;      // millis() to auto-resume; 0 = until Resume
int updateHour = 2;          // daily updates start in [updateHour, updateHour+3) local time
static uint32_t lastDnsActivityMs = 0;
bool dhcpEnabled = false;
static void saveDhcpCfg();
static void saveWifiCfg(const String& ssid, const String& pass);
static bool fetchBlocklist(String url);

// ---- hashing ----------
static uint64_t fnv64(const char* s, size_t n) {
  uint64_t h = 0xcbf29ce484222325ULL;
  for (size_t i = 0; i < n; i++) { h ^= (uint8_t)s[i]; h *= 0x100000001b3ULL; }
  return h;
}
static inline uint64_t fnv40(const char* s, size_t n) { return fnv64(s, n) & HASH_MASK; }

// ---- blocklist (flash hash table + RAM bloom filter) ----
static const uint8_t BL_MAGIC[4] = {'C','A','D','B'};
static const uint8_t BL_VERSION = 1;
static const int BL_HEADER_SIZE = 20;

File blocklist;
uint32_t numHashes = 0;
uint32_t hashTableOffset = 0;       // offset in file where sorted hashes begin

uint8_t* bloomFilter = nullptr;     // malloc'd RAM bloom filter
uint32_t bloomBits = 0;
static const size_t BLOOM_RAM_MAX = 65536;  // RAM for the Bloom filter (folded down to this)
uint8_t bloomK = 0;

// ---- bloom observability (feet on the ground) ----
// Per-suffix counters: every parent suffix does one bloom check.
// bloomMisses = filter said "definitely not in list" -> flash skipped.
// flashChecks = bloom said "maybe" -> flash binary search ran.
static uint32_t bloomChecks = 0;
static uint32_t bloomMisses = 0;
static uint32_t flashChecks = 0;
static float bloomFprTheory = 0;  // (1 - e^(-k*n/m))^k at load time

static float bloomTheoryFpr(uint32_t n, uint32_t m, uint8_t k) {
  if (n == 0 || m == 0 || k == 0) return 0;
  float x = (float)k * (float)n / (float)m;
  // 1 - e^-x, guarded (x small here so expf is safe)
  float p = 1.0f - expf(-x);
  if (p <= 0) return 0;
  return powf(p, (float)k);
}

static bool bloomMayContain(uint64_t h64) {
  if (!bloomFilter || bloomBits == 0 || bloomK == 0) return true; // fail open -> check flash
  uint32_t h1 = (uint32_t)(h64 & 0xFFFFFFFF);
  uint32_t h2 = (uint32_t)(h64 >> 32);
  if (h2 == 0) h2 = 0xFFFFFFFF;
  for (uint8_t i = 0; i < bloomK; i++) {
    uint32_t pos = (h1 + i * h2) % bloomBits;
    if (!(bloomFilter[pos >> 3] & (1 << (pos & 7)))) return false;
  }
  return true;
}

static bool inFlash(uint64_t h) {
  if (!blocklist || numHashes == 0) return false;
  int32_t lo = 0, hi = (int32_t)numHashes - 1;
  uint8_t b[HASH_BYTES];
  while (lo <= hi) {
    int32_t mid = (lo + hi) >> 1;
    if (!blocklist.seek(hashTableOffset + (uint32_t)mid * HASH_BYTES)) return false;
    if (blocklist.read(b, HASH_BYTES) != HASH_BYTES) return false;
    uint64_t v = 0;
    for (int k = 0; k < HASH_BYTES; k++) v |= (uint64_t)b[k] << (8 * k);
    if (v < h) lo = mid + 1;
    else if (v > h) hi = mid - 1;
    else return true;
  }
  return false;
}

// ---- custom domains (sorted for binary search) ----
String customDom[MAX_CUSTOM];
uint64_t customHash[MAX_CUSTOM];  // kept sorted
int numCustom = 0;

static void sortCustom() {
  for (int i = 1; i < numCustom; i++) {
    uint64_t h = customHash[i]; String d = customDom[i];
    int j = i - 1;
    while (j >= 0 && customHash[j] > h) { customHash[j+1] = customHash[j]; customDom[j+1] = customDom[j]; j--; }
    customHash[j+1] = h; customDom[j+1] = d;
  }
}
// Wildcard patterns: custom entries containing '*' (e.g. "ads.*", "*adserver*").
// Matched against the full queried domain; '*' matches any run of characters.
static int patternIdx[MAX_PATTERNS];
static int numPatterns = 0;
static void refreshPatterns() {
  numPatterns = 0;
  for (int i = 0; i < numCustom && numPatterns < MAX_PATTERNS; i++)
    if (customDom[i].indexOf('*') >= 0) patternIdx[numPatterns++] = i;
}
static bool globMatch(const char* p, const char* s) {
  const char* star = nullptr; const char* ss = s;
  while (*s) {
    if (*p == '*') { star = p++; ss = s; }
    else if (*p == *s) { p++; s++; }
    else if (star) { p = star + 1; s = ++ss; }
    else return false;
  }
  while (*p == '*') p++;
  return *p == 0;
}
static bool matchesPattern(const char* domain) {
  for (int i = 0; i < numPatterns; i++)
    if (globMatch(customDom[patternIdx[i]].c_str(), domain)) return true;
  return false;
}
static bool inCustom(uint64_t h) {
  int lo = 0, hi = numCustom - 1;
  while (lo <= hi) {
    int mid = (lo + hi) >> 1;
    if (customHash[mid] < h) lo = mid + 1;
    else if (customHash[mid] > h) hi = mid - 1;
    else return true;
  }
  return false;
}

// ---- isBlocked: check domain + parent suffixes, bloom-pre-filtered ----
// Walks parent suffixes: ads.x.example -> x.example -> example.
// Stops before the bare TLD (a block on "com" would break everything).
static bool isBlocked(const char* domain, size_t dlen) {
  const char* p = domain;
  size_t remaining = dlen;
  while (remaining > 0) {
    uint64_t h64 = fnv64(p, remaining);
    uint64_t h40 = h64 & HASH_MASK;
    bloomChecks++;
    bool checkFlash = bloomMayContain(h64);  // false = definitely not in list, skip flash
    if (checkFlash) flashChecks++;
    else bloomMisses++;
    // Custom domains are not in the on-disk bloom filter, so check them
    // independently (cheap RAM binary search). Gating them behind the bloom
    // made dashboard-added domains almost never match.
    if ((checkFlash && inFlash(h40)) || inCustom(h40)) return true;
    const char* dot = (const char*)memchr(p, '.', remaining);
    if (!dot) break;
    size_t consumed = (size_t)(dot - p) + 1;
    remaining -= consumed;
    p = dot + 1;
    if (!memchr(p, '.', remaining)) break;  // don't test bare TLD
  }
  return numPatterns > 0 && matchesPattern(domain);
}

// ---- persistence: custom domains ----
static void loadCustom() {
  numCustom = 0;
  File f = LittleFS.open("/custom.txt", "r");
  if (!f) return;
  while (f.available() && numCustom < MAX_CUSTOM) {
    String l = f.readStringUntil('\n'); l.trim(); l.toLowerCase();
    if (l.length() && (l.indexOf('.') > 0 || l.indexOf('*') >= 0)) {
      customDom[numCustom] = l;
      customHash[numCustom] = fnv40(l.c_str(), l.length());
      numCustom++;
    }
  }
  f.close();
  sortCustom();
  refreshPatterns();
}
static void saveCustom() {
  File f = LittleFS.open("/custom.txt", "w");
  if (!f) return;
  for (int i = 0; i < numCustom; i++) f.println(customDom[i]);
  f.close();
}
static bool addCustom(String d) {
  d.trim(); d.toLowerCase();
  if (d.startsWith("www.")) d = d.substring(4);
  bool isPattern = d.indexOf('*') >= 0;
  if (!d.length() || numCustom >= MAX_CUSTOM) return false;
  if (!isPattern && d.indexOf('.') < 0) return false;
  // Patterns need some literal text, so "*" / "**" can't block everything.
  if (isPattern) { String lit = d; lit.replace("*", ""); lit.replace(".", ""); if (lit.length() < 3) return false; }
  if (isPattern && numPatterns >= MAX_PATTERNS) return false;
  for (int i = 0; i < numCustom; i++) if (customDom[i] == d) return false;
  customDom[numCustom] = d;
  customHash[numCustom] = fnv40(d.c_str(), d.length());
  numCustom++;
  sortCustom();
  refreshPatterns();
  saveCustom();
  return true;
}
static void removeCustom(String d) {
  d.toLowerCase();
  if (d.startsWith("www.")) d = d.substring(4);
  for (int i = 0; i < numCustom; i++) if (customDom[i] == d) {
    for (int j = i; j < numCustom - 1; j++) { customDom[j] = customDom[j+1]; customHash[j] = customHash[j+1]; }
    numCustom--;
    refreshPatterns();
    saveCustom();
    return;
  }
}

// ---- banned IPs (decoupled from client table) ----
uint32_t bannedIP[MAX_BAN]; int numBanned = 0;
static bool isBannedIP(uint32_t ip) { for (int i = 0; i < numBanned; i++) if (bannedIP[i] == ip) return true; return false; }
static bool addBannedIP(uint32_t ip) {
  if (isBannedIP(ip)) return false;
  if (numBanned >= MAX_BAN) return false;
  bannedIP[numBanned++] = ip;
  return true;
}
static bool removeBannedIP(uint32_t ip) {
  for (int i = 0; i < numBanned; i++) if (bannedIP[i] == ip) {
    for (int j = i; j < numBanned - 1; j++) bannedIP[j] = bannedIP[j+1];
    numBanned--;
    return true;
  }
  return false;
}
static void loadBanned() {
  numBanned = 0;
  File f = LittleFS.open("/banned.txt", "r");
  if (!f) return;
  while (f.available() && numBanned < MAX_BAN) {
    String l = f.readStringUntil('\n'); l.trim();
    IPAddress ip;
    if (l.length() && ip.fromString(l)) bannedIP[numBanned++] = (uint32_t)ip;
  }
  f.close();
}
static void saveBanned() {
  File f = LittleFS.open("/banned.txt", "w");
  if (!f) return;
  for (int i = 0; i < numBanned; i++) { IPAddress ip(bannedIP[i]); f.println(ip.toString()); }
  f.close();
}

// ---- client table (with LRU eviction) ----
struct Dev { uint32_t ip; uint8_t mac[6]; uint32_t blocked, allowed, lastSeen; bool banned; };
Dev clients[MAX_CLIENTS]; int numClients = 0;
uint32_t totalBlocked = 0, totalAllowed = 0;

static void getMac(uint32_t ip, uint8_t* mac) {
  memset(mac, 0, 6);
  ip4_addr_t ipa; ipa.addr = ip;
  struct eth_addr* eth = nullptr; const ip4_addr_t* ipret = nullptr;
  for (struct netif* nif = netif_list; nif; nif = nif->next)
    if (etharp_find_addr(nif, &ipa, &eth, &ipret) >= 0 && eth) { memcpy(mac, eth->addr, 6); return; }
}
static Dev* getClient(uint32_t ip) {
  for (int i = 0; i < numClients; i++)
    if (clients[i].ip == ip) { clients[i].lastSeen = millis(); return &clients[i]; }
  int slot = numClients;
  if (numClients >= MAX_CLIENTS) {
    // Evict stalest client
    int oldest = 0;
    for (int i = 1; i < numClients; i++)
      if (clients[i].lastSeen < clients[oldest].lastSeen) oldest = i;
    slot = oldest;
  } else {
    numClients++;
  }
  Dev* c = &clients[slot];
  c->ip = ip; c->blocked = c->allowed = 0; c->lastSeen = millis();
  c->banned = isBannedIP(ip);
  getMac(ip, c->mac);
  return c;
}

// ---- DNS parsing (robust bounds checking) ----
static size_t parseQuery(const uint8_t* pkt, int len, char* out, uint16_t* qtype, int* qend) {
  if (len < 13) return 0;
  int i = 12; size_t o = 0;
  while (i < len) {
    uint8_t l = pkt[i++];
    if (l == 0) break;
    if (l & 0xC0) return 0;  // compression pointer — invalid in a query
    if (o + l + 1 >= 250 || i + l > len) return 0;
    if (o) out[o++] = '.';
    for (uint8_t k = 0; k < l; k++) out[o++] = tolower(pkt[i++]);
  }
  out[o] = 0;
  if (i + 4 > len) return 0;  // need qtype(2) + qclass(2)
  *qtype = (pkt[i] << 8) | pkt[i + 1];
  *qend = i + 4;
  // strip leading www.
  if (o > 4 && strncmp(out, "www.", 4) == 0) { memmove(out, out + 4, o - 3); o -= 4; }
  return o;
}

// ---- DNS blocking (A -> 0.0.0.0, AAAA -> ::) ----
static int buildBlocked(uint8_t* pkt, int qend, uint16_t qtype) {
  // flags: response, recursion available; ANCOUNT=1 for A/AAAA, 0 otherwise
  pkt[2] = 0x81; pkt[3] = 0x80;
  pkt[6] = 0; pkt[7] = (qtype == 1 || qtype == 28) ? 1 : 0;
  pkt[8] = 0; pkt[9] = 0; pkt[10] = 0; pkt[11] = 0;  // NSCOUNT=ARCOUNT=0 (no EDNS in reply)
  if (qtype == 1) {
    // A record: 0.0.0.0, TTL 300
    const uint8_t ans[] = {0xC0,0x0C, 0,1, 0,1, 0,0,1,0x2C, 0,4, 0,0,0,0};
    memcpy(pkt + qend, ans, sizeof(ans));
    return qend + sizeof(ans);
  }
  if (qtype == 28) {
    // AAAA record: ::, TTL 300
    const uint8_t ans[] = {0xC0,0x0C, 0,28, 0,1, 0,0,1,0x2C, 0,16, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
    memcpy(pkt + qend, ans, sizeof(ans));
    return qend + sizeof(ans);
  }
  return qend;  // other qtypes: no answer (NXDOMAIN-ish)
}

// ---- CNAME uncloaking ----
// An allowed name can be an alias (CNAME) for a known ad/tracker host
// (e.g. ads.site.com -> tracker.adnetwork.net). After the upstream answers,
// walk the answer section; if any CNAME target is on the blocklist, replace
// the reply with the normal sinkhole answer. Toggle from the dashboard.
static bool cnameCheck = true;
static uint32_t cnameBlocked = 0;

// Reads a (possibly compressed) DNS name at *off. Returns false on malformed
// input. If out is non-null, writes the lowercase dotted name (no trailing dot).
static bool readDnsName(const uint8_t* pkt, int len, int* off, char* out, size_t outSz) {
  int i = *off, jumps = 0; bool jumped = false; size_t o = 0;
  while (true) {
    if (i >= len) return false;
    uint8_t l = pkt[i];
    if (l == 0) { if (!jumped) *off = i + 1; break; }
    if ((l & 0xC0) == 0xC0) {
      if (i + 1 >= len || ++jumps > 16) return false;
      int ptr = ((l & 0x3F) << 8) | pkt[i + 1];
      if (!jumped) *off = i + 2;
      jumped = true; i = ptr; continue;
    }
    if (l & 0xC0) return false;
    i++;
    if (i + l > len) return false;
    if (out) {
      if (o + l + 2 >= outSz) return false;
      if (o) out[o++] = '.';
      for (uint8_t k = 0; k < l; k++) out[o++] = tolower(pkt[i + k]);
    }
    i += l;
  }
  if (out) out[o] = 0;
  return true;
}

// True if any CNAME target in the reply's answer section is blocked.
static bool replyHasBlockedCname(const uint8_t* pkt, int len) {
  if (!cnameCheck || !numHashes || len < 12) return false;
  int qd = (pkt[4] << 8) | pkt[5];
  int an = (pkt[6] << 8) | pkt[7];
  int off = 12;
  for (int q = 0; q < qd; q++) {
    if (!readDnsName(pkt, len, &off, nullptr, 0)) return false;
    off += 4;
  }
  char name[256];
  for (int a = 0; a < an && a < 16; a++) {
    if (!readDnsName(pkt, len, &off, nullptr, 0)) return false;
    if (off + 10 > len) return false;
    uint16_t type = (pkt[off] << 8) | pkt[off + 1];
    uint16_t rdlen = (pkt[off + 8] << 8) | pkt[off + 9];
    off += 10;
    if (off + rdlen > len) return false;
    if (type == 5) {  // CNAME
      int r = off;
      if (readDnsName(pkt, len, &r, name, sizeof(name))) {
        size_t nl = strlen(name);
        if (nl && isBlocked(name, nl)) return true;
      }
    }
    off += rdlen;
  }
  return false;
}

// If the reply cloaks a blocked CNAME, rewrite it in place as a sinkhole
// answer. Returns the new length (or the original length if untouched).
static bool blockingPaused();
static int sinkholeCnameReply(uint8_t* pkt, int len) {
  if (blockingPaused()) return len;
  if (!replyHasBlockedCname(pkt, len)) return len;
  char domain[256]; uint16_t qtype = 0; int qend = len;
  if (!parseQuery(pkt, len, domain, &qtype, &qend)) return len;
  pkt[5] = 1;  // QDCOUNT=1 (we only keep the first question)
  pkt[4] = 0;
  cnameBlocked++;
  noteBlocked(domain, 0);  // ip 0 = blocked by the CNAME check
  LOG("[cname] blocked cloaked alias for %s\n", domain);
  return buildBlocked(pkt, qend, qtype);
}

// ---- async DNS forwarding ----
WiFiUDP dnsServer;     // listens on :53 for client queries
WiFiUDP upstream;      // ephemeral port for upstream queries/replies
WiFiUDP tcpUpstream;   // separate socket for TCP DNS forwarding

struct Pending {
  uint32_t clientIP;
  uint16_t clientPort;
  uint16_t originalID;
  uint16_t upID;        // random ID we used upstream (checked on reply)
  uint32_t sentMs;
  bool active;
  uint8_t stage;         // 0 sent to the first server, 1 also the other, 2 both again
  uint8_t first;         // index into UPS[] asked first
  bool probe;            // asked both servers at once
  uint16_t qlen;        // 0 if the query was too big to keep for a re-send
  uint8_t q[PENDING_QMAX];
  char name[48];        // for the Health panel when it fails
};
Pending pending[MAX_PENDING];
int pendingCount = 0;

// When every slot is busy, a lookup waits in this line and is sent as soon
// as a slot frees up (usually a few ms later). Nothing is turned away: the
// line grows in RAM as needed and only stops at HEAP_FLOOR, which on a home
// network would take hundreds of stuck lookups at once.
struct WaitNode { WaitNode* next; uint32_t clientIP; uint16_t clientPort; uint16_t qlen; uint8_t q[1]; };
static WaitNode *waitFirst = nullptr, *waitLast = nullptr;
static int waitCount = 0, dWaitPeak = 0;

// Which resolver to ask first is picked by measured speed: some ISPs reach
// Quad9 slowly (hundreds of ms), others Cloudflare. Smoothed answer times
// are kept per server and the faster one goes first; every 32nd lookup
// asks both at once so the other server's time stays current.
static const IPAddress UPS[2] = { UPSTREAM, UPSTREAM2 };
static const char* UPS_NAME[2] = { "Quad9", "Cloudflare" };
static int upFirst = 0;
static uint32_t upEwmaMs[2] = { 150, 150 };
static uint32_t upSent = 0;
static void upNote(int srv, uint32_t ms) {
  upEwmaMs[srv] = (upEwmaMs[srv] * 7 + ms) / 8;
  int other = 1 - upFirst;
  if (upEwmaMs[other] * 10 < upEwmaMs[upFirst] * 7) {  // >30% faster: switch
    upFirst = other;
    diagLog("Asking %s first now (%lu ms vs %s %lu ms)", UPS_NAME[upFirst],
            (unsigned long)upEwmaMs[upFirst], UPS_NAME[1 - upFirst], (unsigned long)upEwmaMs[1 - upFirst]);
  }
}

// Network self-test state (see netSelfTest()).
static uint32_t lastUpAnswerMs = 0;
static uint16_t netTestId = 0;
static bool netTestWaiting = false;
static uint8_t netFails = 0;
static bool simBlackhole = false;  // recovery test: pretend nothing answers

static int findFreeSlot() {
  for (int i = 0; i < MAX_PENDING; i++) if (!pending[i].active) return i;
  return -1;
}
static uint16_t newUpstreamId() {
  // Random, and unique among queries still waiting, so a late answer to an
  // old query can never be handed to a newer one (the old fixed slot-number
  // IDs could do that) and IDs can't be guessed by a spoofer.
  for (;;) {
    uint16_t id = (uint16_t)esp_random();
    bool used = false;
    for (int i = 0; i < MAX_PENDING; i++)
      if (pending[i].active && pending[i].upID == id) { used = true; break; }
    if (!used) return id;
  }
}
static void expirePending() {
  uint32_t now = millis();
  for (int i = 0; i < MAX_PENDING; i++) {
    Pending& p = pending[i];
    if (!p.active) continue;
    uint32_t age = now - p.sentMs;
    if (p.stage == 0 && p.qlen && age >= UPSTREAM_RETRY_MS) {
      p.stage = 1;
      dRetried++;
      upstream.beginPacket(UPS[1 - p.first], 53);
      upstream.write(p.q, p.qlen);
      upstream.endPacket();
    } else if (p.stage == 1 && age >= UPSTREAM_RETRY2_MS) {
      p.stage = 2;
      dRetried++;
      for (int k = 0; k < 2; k++) {
        upstream.beginPacket(UPS[k], 53);
        upstream.write(p.q, p.qlen);
        upstream.endPacket();
      }
    }
    if (age > UPSTREAM_TIMEOUT_MS) {
      p.active = false;
      pendingCount--;
      dTimeouts++;
      noteFailed(p.name, p.clientIP);
      if (dTimeouts == 1 || dTimeouts % 50 == 0)
        diagLog("No answer from Quad9 or Cloudflare for %s (%lu so far)", p.name, (unsigned long)dTimeouts);
    }
  }
}
static bool pollUpstream(uint8_t* buf, int bufSize) {
  int sz = upstream.parsePacket();
  if (sz <= 0) return false;
  IPAddress from = upstream.remoteIP();
  int rlen = upstream.read(buf, bufSize);
  if (rlen < 12) return true;
  int srv = (from == UPSTREAM) ? 0 : (from == UPSTREAM2) ? 1 : -1;
  if (srv < 0) return true;  // not from a resolver we asked
  uint16_t replyID = (buf[0] << 8) | buf[1];
  int slot = -1;
  for (int i = 0; i < MAX_PENDING; i++)
    if (pending[i].active && pending[i].upID == replyID) { slot = i; break; }
  if (slot < 0) {
    if (netTestWaiting && replyID == netTestId) {  // our self-test probe
      netTestWaiting = false; lastUpAnswerMs = millis();
      return true;
    }
    dLate++;  // too late, or the other server already answered
    return true;
  }
  lastUpAnswerMs = millis();
  Pending& p = pending[slot];
  uint32_t rtt = millis() - p.sentMs;
  dRttSumMs += rtt; dRttCount++;
  if (rtt > dRttMaxMs) dRttMaxMs = rtt;
  dAnswered[srv]++;
  if (srv == p.first) {
    upNote(srv, rtt);
  } else {
    // The other server won: it was asked at 0 (probe) or at the retry mark,
    // and the first one hadn't answered in rtt ms (a lower bound for it).
    uint32_t askedAt = (p.stage >= 1 && rtt >= UPSTREAM_RETRY_MS && !p.probe) ? UPSTREAM_RETRY_MS : 0;
    upNote(srv, rtt > askedAt ? rtt - askedAt : 1);
    upNote(p.first, rtt);
  }
  // CNAME uncloaking: sinkhole replies that alias a blocked host.
  int newLen = sinkholeCnameReply(buf, rlen);
  if (newLen != rlen) { totalBlocked++; if (totalAllowed) totalAllowed--; rlen = newLen; }
  // Restore original query ID
  buf[0] = (p.originalID >> 8) & 0xFF;
  buf[1] = p.originalID & 0xFF;
  dnsServer.beginPacket(p.clientIP, p.clientPort);
  dnsServer.write(buf, rlen);
  dnsServer.endPacket();
  p.active = false;
  pendingCount--;
  return true;
}

static void sendUpstream(int slot, uint8_t* buf, int qlen, uint32_t cip, uint16_t cport, const char* name) {
  Pending& p = pending[slot];
  p.originalID = (buf[0] << 8) | buf[1];
  p.upID = newUpstreamId();
  buf[0] = p.upID >> 8;
  buf[1] = p.upID & 0xFF;
  p.clientIP = cip;
  p.clientPort = cport;
  p.sentMs = millis();
  p.stage = 0;
  p.qlen = (qlen <= PENDING_QMAX) ? qlen : 0;
  if (p.qlen) memcpy(p.q, buf, qlen);
  strncpy(p.name, name, sizeof(p.name) - 1);
  p.name[sizeof(p.name) - 1] = 0;
  p.active = true;
  pendingCount++;
  if (pendingCount > dPendingPeak) dPendingPeak = pendingCount;
  p.first = upFirst;
  p.probe = (upSent++ % 32) == 0;
  upstream.beginPacket(UPS[p.first], 53);
  upstream.write(buf, qlen);
  upstream.endPacket();
  if (p.probe) {
    p.stage = 1;  // the other server is already asked
    upstream.beginPacket(UPS[1 - p.first], 53);
    upstream.write(buf, qlen);
    upstream.endPacket();
  }
}
// Move queued lookups into slots as they free up, oldest first. A lookup is
// always sent, however long it waited: if the device already asked again,
// the extra answer is simply ignored by it.
static void drainWaitQueue() {
  while (waitFirst) {
    int slot = findFreeSlot();
    if (slot < 0) return;
    WaitNode* w = waitFirst;
    waitFirst = w->next;
    if (!waitFirst) waitLast = nullptr;
    waitCount--;
    char domain[256]; uint16_t qtype = 0; int qend = w->qlen;
    size_t dl = parseQuery(w->q, w->qlen, domain, &qtype, &qend);
    sendUpstream(slot, w->q, w->qlen, w->clientIP, w->clientPort, dl ? domain : "?");
    free(w);
  }
}

static uint8_t dnsBuf[DNS_BUF_SIZE];

static bool handleDns() {
  int sz = dnsServer.parsePacket();
  if (sz <= 0) return false;
  lastDnsActivityMs = millis();
  IPAddress cip = dnsServer.remoteIP();
  uint16_t cport = dnsServer.remotePort();
  int qlen = dnsServer.read(dnsBuf, sizeof(dnsBuf));
  if (qlen < 13) return true;

  char domain[256]; uint16_t qtype = 0; int qend = qlen;
  size_t dl = parseQuery(dnsBuf, qlen, domain, &qtype, &qend);

  Dev* c = getClient((uint32_t)cip);
  bool ban = c && c->banned;
  bool blocked = ban || (blockingOn && dl && isBlocked(domain, dl));

  if (blocked) {
    int rlen = buildBlocked(dnsBuf, qend, qtype);
    totalBlocked++;
    if (c) c->blocked++;
    if (dl) noteBlocked(domain, (uint32_t)cip);
    dnsServer.beginPacket(cip, cport);
    dnsServer.write(dnsBuf, rlen);
    dnsServer.endPacket();
  } else {
    int slot = findFreeSlot();
    if (slot < 0) {
      // Every slot is waiting on the internet: queue it, don't drop it.
      WaitNode* w = nullptr;
      if (ESP.getFreeHeap() > HEAP_FLOOR + sizeof(WaitNode) + qlen)
        w = (WaitNode*)malloc(sizeof(WaitNode) + qlen);
      if (w) {
        w->next = nullptr; w->clientIP = (uint32_t)cip; w->clientPort = cport; w->qlen = qlen;
        memcpy(w->q, dnsBuf, qlen);
        if (waitLast) waitLast->next = w; else waitFirst = w;
        waitLast = w;
        waitCount++;
        dQueued++;
        if (waitCount > dWaitPeak) dWaitPeak = waitCount;
      } else {
        // Only when RAM is nearly gone. Logged so it can't hide.
        dDroppedFull++;
        diagLog("Out of RAM: %d lookups waiting, dropped %s", MAX_PENDING + waitCount, dl ? domain : "?");
        if (dl) noteFailed(domain, (uint32_t)cip);
      }
    } else {
      sendUpstream(slot, dnsBuf, qlen, (uint32_t)cip, cport, dl ? domain : "?");
    }
    totalAllowed++;
    if (c) c->allowed++;
  }
  return true;
}

// Answer everything that is already waiting, not one packet per loop: the
// network stack only queues a handful of UDP packets per socket, and a page
// like YouTube fires dozens of lookups at once. Packets that don't fit in
// that queue are silently lost.
static void dnsPump() {
  serviceTick();
  for (int i = 0; i < 24 && pollUpstream(dnsBuf, DNS_BUF_SIZE); i++) {}
  for (int i = 0; i < 24 && handleDns(); i++) {
    if (i % 4 == 3) pollUpstream(dnsBuf, DNS_BUF_SIZE);
  }
  for (int i = 0; i < 24 && pollUpstream(dnsBuf, DNS_BUF_SIZE); i++) {}
  expirePending();
  drainWaitQueue();
}

// ---- TCP DNS (one query per connection) ----
WiFiServer tcpDnsServer(DNS_PORT);
WiFiClient tcpDnsClient;
static uint8_t tcpBuf[DNS_BUF_SIZE];

static int forwardUpstreamSync(uint8_t* pkt, int qlen) {
  uint16_t origID = (pkt[0] << 8) | pkt[1];
  uint16_t upID = (uint16_t)esp_random();
  pkt[0] = upID >> 8; pkt[1] = upID & 0xFF;  // own socket, so no clash with UDP slots
  int tfirst = upFirst;
  tcpUpstream.beginPacket(UPS[tfirst], 53);
  tcpUpstream.write(pkt, qlen);
  tcpUpstream.endPacket();
  static uint8_t qcopy[DNS_BUF_SIZE];
  memcpy(qcopy, pkt, qlen);
  int tries = 1;
  uint32_t t0 = millis();
  while (millis() - t0 < UPSTREAM_TIMEOUT_MS) {
    int sz = tcpUpstream.parsePacket();
    if (sz > 0) {
      IPAddress from = tcpUpstream.remoteIP();
      int n = tcpUpstream.read(pkt, DNS_BUF_SIZE);
      if (n >= 12 && (from == UPSTREAM || from == UPSTREAM2) &&
          ((pkt[0] << 8) | pkt[1]) == upID) {
        dAnswered[from == UPSTREAM ? 0 : 1]++;
        int m = sinkholeCnameReply(pkt, n);
        if (m != n) { totalBlocked++; if (totalAllowed) totalAllowed--; n = m; }
        pkt[0] = (origID >> 8) & 0xFF; pkt[1] = origID & 0xFF;
        return n;
      }
      continue;  // stray or late packet: keep waiting for ours
    }
    uint32_t age = millis() - t0;
    if ((tries == 1 && age >= UPSTREAM_RETRY_MS) || (tries == 2 && age >= UPSTREAM_RETRY2_MS)) {
      dRetried++;
      for (int k = (tries == 1 ? 1 : 0); k < 2; k++) {
        tcpUpstream.beginPacket(UPS[tries == 1 ? 1 - tfirst : k], 53);
        tcpUpstream.write(qcopy, qlen);
        tcpUpstream.endPacket();
      }
      tries++;
    }
    // Keep UDP DNS alive while waiting instead of stalling the whole server.
    dnsPump();
    delay(1);
  }
  dTimeouts++;
  pkt[0] = (origID >> 8) & 0xFF; pkt[1] = origID & 0xFF;
  return 0;
}

static bool handleTcpDns() {
  if (!tcpDnsClient || !tcpDnsClient.connected()) {
    tcpDnsClient = tcpDnsServer.accept();
    if (!tcpDnsClient) return false;
  }
  if (!tcpDnsClient.connected()) return false;
  if (tcpDnsClient.available() < 2) return false;

  uint8_t lenBuf[2];
  tcpDnsClient.read(lenBuf, 2);
  uint16_t msgLen = (lenBuf[0] << 8) | lenBuf[1];
  if (msgLen > DNS_BUF_SIZE) { tcpDnsClient.stop(); return true; }

  int total = 0;
  uint32_t t0 = millis();
  while (total < msgLen && tcpDnsClient.connected()) {
    if (tcpDnsClient.available()) {
      int n = tcpDnsClient.read(tcpBuf + total, msgLen - total);
      if (n <= 0) break;
      total += n;
    } else {
      if (millis() - t0 > UPSTREAM_TIMEOUT_MS) break;
      // Don't stall UDP DNS while waiting for slow TCP sender.
      dnsPump();
      delay(1);
    }
  }
  if (total < msgLen) { tcpDnsClient.stop(); return true; }

  char domain[256]; uint16_t qtype = 0; int qend = total;
  size_t dl = parseQuery(tcpBuf, total, domain, &qtype, &qend);
  Dev* c = getClient((uint32_t)tcpDnsClient.remoteIP());
  bool ban = c && c->banned;
  bool blocked = ban || (blockingOn && dl && isBlocked(domain, dl));

  int rlen;
  if (blocked) {
    rlen = buildBlocked(tcpBuf, qend, qtype);
    totalBlocked++; if (c) c->blocked++;
    if (dl) noteBlocked(domain, (uint32_t)tcpDnsClient.remoteIP());
  } else {
    rlen = forwardUpstreamSync(tcpBuf, total);
    totalAllowed++; if (c) c->allowed++;
    if (rlen == 0 && dl) noteFailed(domain, (uint32_t)tcpDnsClient.remoteIP());
  }

  if (rlen > 0) {
    uint8_t lenOut[2] = { (uint8_t)(rlen >> 8), (uint8_t)(rlen & 0xFF) };
    tcpDnsClient.write(lenOut, 2);
    tcpDnsClient.write(tcpBuf, rlen);
  }
  tcpDnsClient.stop();
  return true;
}

// ---- DHCP server (optional, disabled by default) ----
WiFiUDP dhcpSock;

struct DhcpLease { uint8_t mac[6]; uint32_t ip; uint32_t expires; bool active; };
DhcpLease dhcpLeases[MAX_DHCP_LEASES];

static uint32_t dhcpPoolStart = 0;
static uint32_t dhcpPoolEnd = 0;

// Pool addresses are kept in big-endian (network-order) integer form to match
// the manual >>24 shifts used when building DHCP packets.
static inline uint32_t ipToBE(const IPAddress& ip) {
  return ((uint32_t)ip[0] << 24) | ((uint32_t)ip[1] << 16) | ((uint32_t)ip[2] << 8) | ip[3];
}

static void initDhcpPool() {
  IPAddress local = WiFi.localIP();
  // Pool: same /24 as our own address, .100 ... .200.
  // Octet-based (no htonl tricks) so it can't spill into another subnet when
  // the base address is high (e.g. .250 + 100 must NOT become x.x+1.x).
  uint32_t net = ipToBE(local) & 0xFFFFFF00UL;
  if (net == 0) net = (192UL << 24) | (168UL << 16) | (1UL << 8);  // fallback 192.168.1.x
  dhcpPoolStart = net | 100;
  dhcpPoolEnd = net | 200;
}

static inline bool dhcpExpired(uint32_t now, uint32_t expires) {
  return (int32_t)(now - expires) >= 0;  // wraparound-safe
}

static uint32_t findDhcpLease(const uint8_t* mac) {
  uint32_t now = millis();
  for (int i = 0; i < MAX_DHCP_LEASES; i++) {
    if (dhcpLeases[i].active && memcmp(dhcpLeases[i].mac, mac, 6) == 0) {
      if (dhcpExpired(now, dhcpLeases[i].expires)) {
        dhcpLeases[i].active = false;  // reclaim stale lease
        return 0;
      }
      return dhcpLeases[i].ip;
    }
  }
  return 0;
}
static uint32_t assignDhcpIP(const uint8_t* mac) {
  // Existing (unexpired) lease?
  uint32_t existing = findDhcpLease(mac);
  if (existing) return existing;
  uint32_t now = millis();
  uint32_t selfBE = ipToBE(WiFi.localIP());
  uint32_t gwBE = ipToBE(WiFi.gatewayIP());
  // Find free IP in pool (skip our own IP, the gateway, and .0/.255)
  for (uint32_t candidate = dhcpPoolStart; candidate <= dhcpPoolEnd; candidate++) {
    uint8_t last = candidate & 0xFF;
    if (last == 0 || last == 255) continue;
    if (candidate == selfBE || candidate == gwBE) continue;
    bool taken = false;
    for (int i = 0; i < MAX_DHCP_LEASES; i++) {
      if (dhcpLeases[i].active) {
        if (dhcpExpired(now, dhcpLeases[i].expires)) dhcpLeases[i].active = false;
        else if (dhcpLeases[i].ip == candidate) { taken = true; break; }
      }
    }
    if (!taken) {
      // Find free lease slot
      for (int i = 0; i < MAX_DHCP_LEASES; i++) {
        if (!dhcpLeases[i].active) {
          memcpy(dhcpLeases[i].mac, mac, 6);
          dhcpLeases[i].ip = candidate;
          dhcpLeases[i].expires = now + 86400000UL;  // 24h
          dhcpLeases[i].active = true;
          return candidate;
        }
      }
    }
  }
  return 0;
}

static bool handleDhcp() {
  int sz = dhcpSock.parsePacket();
  if (sz <= 0) return false;
  uint8_t dhcp[548];
  int len = dhcpSock.read(dhcp, sizeof(dhcp));
  if (len < 240) return true;
  if (dhcp[0] != 1) return true;  // BOOTREQUEST
  uint32_t xid = (dhcp[4] << 24) | (dhcp[5] << 16) | (dhcp[6] << 8) | dhcp[7];
  uint8_t* mac = dhcp + 28;
  // Magic cookie at offset 236
  if (dhcp[236] != 0x63 || dhcp[237] != 0x82 || dhcp[238] != 0x53 || dhcp[239] != 0x63) return true;

  uint8_t msgType = 0;
  int oi = 240;
  while (oi < len && dhcp[oi] != 0xFF) {
    uint8_t opt = dhcp[oi++];
    if (opt == 0) continue;
    if (oi >= len) break;
    uint8_t optLen = dhcp[oi++];
    if (oi + optLen > len) break;  // truncated option — stop parsing
    if (opt == 53 && optLen == 1) msgType = dhcp[oi];
    oi += optLen;
  }
  if (msgType != 1 && msgType != 3) return true;  // only DISCOVER and REQUEST

  uint32_t clientIP = assignDhcpIP(mac);
  if (clientIP == 0) return true;

  // Build response
  memset(dhcp, 0, 240);
  dhcp[0] = 2;  // BOOTREPLY
  dhcp[1] = 1;  // Ethernet
  dhcp[2] = 6;  // HLEN
  dhcp[4] = (xid >> 24) & 0xFF; dhcp[5] = (xid >> 16) & 0xFF;
  dhcp[6] = (xid >> 8) & 0xFF; dhcp[7] = xid & 0xFF;
  dhcp[10] = 0x80;  // broadcast flag
  // YIADDR (offset 16) = client IP (big-endian)
  dhcp[16] = (clientIP >> 24) & 0xFF; dhcp[17] = (clientIP >> 16) & 0xFF;
  dhcp[18] = (clientIP >> 8) & 0xFF; dhcp[19] = clientIP & 0xFF;
  // SIADDR (offset 20) = our IP
  IPAddress ourIP = WiFi.localIP();
  dhcp[20] = ourIP[0]; dhcp[21] = ourIP[1]; dhcp[22] = ourIP[2]; dhcp[23] = ourIP[3];
  // CHADDR (offset 28) = client MAC
  memcpy(dhcp + 28, mac, 6);
  // Magic cookie
  dhcp[236] = 0x63; dhcp[237] = 0x82; dhcp[238] = 0x53; dhcp[239] = 0x63;

  int o = 240;
  dhcp[o++] = 53; dhcp[o++] = 1; dhcp[o++] = (msgType == 1) ? 2 : 5;  // OFFER or ACK
  dhcp[o++] = 54; dhcp[o++] = 4; dhcp[o++] = ourIP[0]; dhcp[o++] = ourIP[1]; dhcp[o++] = ourIP[2]; dhcp[o++] = ourIP[3];
  IPAddress mask = WiFi.subnetMask();
  dhcp[o++] = 1; dhcp[o++] = 4; dhcp[o++] = mask[0]; dhcp[o++] = mask[1]; dhcp[o++] = mask[2]; dhcp[o++] = mask[3];
  IPAddress gw = WiFi.gatewayIP();
  dhcp[o++] = 3; dhcp[o++] = 4; dhcp[o++] = gw[0]; dhcp[o++] = gw[1]; dhcp[o++] = gw[2]; dhcp[o++] = gw[3];
  // DNS = our IP (so clients use the C3 for DNS)
  dhcp[o++] = 6; dhcp[o++] = 4; dhcp[o++] = ourIP[0]; dhcp[o++] = ourIP[1]; dhcp[o++] = ourIP[2]; dhcp[o++] = ourIP[3];
  // Lease time = 24h (big-endian)
  dhcp[o++] = 51; dhcp[o++] = 4; dhcp[o++] = 0; dhcp[o++] = 0; dhcp[o++] = 0x51; dhcp[o++] = 0x80;
  dhcp[o++] = 0xFF;  // end

  // DISCOVER/REQUEST come FROM 0.0.0.0 (client has no address yet), so a
  // unicast reply to remoteIP would go nowhere. Broadcast the OFFER/ACK.
  dhcpSock.beginPacket(IPAddress(255, 255, 255, 255), 68);
  dhcpSock.write(dhcp, o);
  dhcpSock.endPacket();
  return true;
}

// ---- auth (Basic Auth + CSRF token) ----
String authPassword;
String authToken;

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static String b64encode(const String& s) {
  String o;
  const uint8_t* in = (const uint8_t*)s.c_str();
  int len = s.length();
  for (int i = 0; i < len; i += 3) {
    uint32_t n = (uint32_t)in[i] << 16;
    if (i + 1 < len) n |= (uint32_t)in[i+1] << 8;
    if (i + 2 < len) n |= in[i+2];
    o += B64[(n >> 18) & 0x3F];
    o += B64[(n >> 12) & 0x3F];
    o += (i + 1 < len) ? B64[(n >> 6) & 0x3F] : '=';
    o += (i + 2 < len) ? B64[n & 0x3F] : '=';
  }
  return o;
}
static void genToken();
static void genRandomPassword() {
  const char chars[] = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789";
  authPassword = "";
  for (int i = 0; i < 10; i++)
    authPassword += chars[esp_random() % (sizeof(chars) - 1)];
  genToken();
}
static void genToken() {
  // 64-bit CSRF token (16 hex chars). Regenerated every boot so a token
  // leaked via browser history/logs is useless after a reboot.
  uint32_t a = esp_random(), b = esp_random();
  char t[17];
  snprintf(t, sizeof(t), "%08x%08x", (unsigned)a, (unsigned)b);
  authToken = String(t);
}
static void loadAuth() {
  File f = LittleFS.open("/auth.cfg", "r");
  if (f) {
    authPassword = f.readStringUntil('\n'); authPassword.trim();
    authToken = f.readStringUntil('\n'); authToken.trim();
    f.close();
  }
  if (authPassword.length() == 0) {
    genRandomPassword();  // sets password + token
  } else {
    genToken();           // keep the password, rotate the token every boot
  }
  {
    File fo = LittleFS.open("/auth.cfg", "w");
    if (fo) { fo.println(authPassword); fo.println(authToken); fo.close(); }
  }
}
static bool checkAuth() {
  String expected = "Basic " + b64encode("admin:" + authPassword);
  return web.header("Authorization") == expected;
}
static bool checkToken() {
  // Header-only on purpose: a query-string token leaks into browser history,
  // server logs and Referer headers. All dashboard JS sends X-CSRF-Token.
  return web.header("X-CSRF-Token") == authToken;
}
static uint8_t authFails = 0;
static uint32_t lastAuthFailMs = 0;
static void requireAuth() {
  // Tiny brute-force brake: 5 bad password attempts within 60 s -> 429 for a
  // while. Browsers resend cached Basic credentials automatically, so legit
  // polling doesn't trip this — only wrong-password guesses do.
  uint32_t now = millis();
  if ((now - lastAuthFailMs) > 60000UL) authFails = 0;
  lastAuthFailMs = now;
  if (authFails >= 5) {
    web.sendHeader("Retry-After", "30");
    web.send(429, "text/plain", "too many auth failures — retry later");
    return;
  }
  authFails++;
  web.sendHeader("WWW-Authenticate", "Basic realm=\"C3 AdBlock\"");
  web.send(401, "text/plain", "auth required");
}

// ---- web server ----

static String macStr(const uint8_t* m) {
  char s[18]; snprintf(s, sizeof(s), "%02x:%02x:%02x:%02x:%02x:%02x", m[0],m[1],m[2],m[3],m[4],m[5]);
  return String(s);
}
static String jesc(const String& s) {
  String o;
  for (char ch : s) { if (ch == '"' || ch == '\\') o += '\\'; o += ch; }
  return o;
}

static void handleRoot() {
  if (!checkAuth()) { requireAuth(); return; }
  if (web.header("If-None-Match") == DASHBOARD_ETAG) { web.send(304); return; }
  web.sendHeader("Cache-Control", "max-age=3600");
  web.sendHeader("ETag", DASHBOARD_ETAG);
  // Compressed page: a quarter of the bytes, so each dashboard load holds
  // far less memory while it is being sent (parallel loads nearly ran the
  // board out of RAM).
  if (web.header("Accept-Encoding").indexOf("gzip") >= 0) {
    web.sendHeader("Content-Encoding", "gzip");
    web.send_P(200, "text/html", (const char*)PAGE_GZ, PAGE_GZ_LEN);
  } else {
    web.send_P(200, "text/html", PAGE);
  }
}

// ---- blocklist signature state (verified in the signature section below) ----
static bool blSigned = false;       // live blocklist verified against BL_PUBKEY?
static bool requireSigned = false;  // when true, unsigned replacements are rejected
static String swapStatus = "not run";
static void loadSigReq();
static void saveSigReq();
static bool verifyBlocklistSig(const char* binPath, const char* sigPath);

static void handleStats() {
  if (!checkAuth()) { requireAuth(); return; }
  uint32_t up = millis() / 1000;
  char ut[24];
  snprintf(ut, sizeof(ut), "%lud %luh %lum", up/86400, (up%86400)/3600, (up%3600)/60);
  String bloomStr = bloomFilter ? (String(bloomBits / 8 / 1024) + " KB") : String("off");
  // Measured bloom pass rate (suffix level): flashChecks / bloomChecks.
  // Per-query flash probability is higher (~1-(1-p)^s for s suffixes).
  float bloomPass = bloomChecks ? (float)flashChecks / (float)bloomChecks : 0;
  // Filesystem usage: the blocklist swap stages "/blocklist.new" alongside
  // the live file, so peak use is ~2x the list size. Expose it so a full
  // FS fails with an honest message instead of a guru meditation.
  size_t fsTotal = LittleFS.totalBytes();
  size_t fsUsed = LittleFS.usedBytes();

  String j = "{\"version\":\"" + String(FIRMWARE_VERSION) + "\",\"build\":" + String(FW_BUILD) +
             ",\"fwchan\":\"" + (fwBeta ? "beta" : "stable") + "\"" +
             ",\"single_app\":" +
#ifdef SINGLE_APP
             "true"
#else
             "false"
#endif
             + ",\"ip\":\"" + WiFi.localIP().toString() + "\",\"blocked\":" + totalBlocked +
             ",\"allowed\":" + totalAllowed + ",\"domains\":" + numHashes +
             ",\"fstotal\":" + fsTotal + ",\"fsused\":" + fsUsed +
             ",\"rssi\":" + WiFi.RSSI() + ",\"temp\":" + String(temperatureRead(), 1) +
             ",\"heap\":" + ESP.getFreeHeap() + ",\"uptime\":\"" + ut + "\"" +
             ",\"bloom\":\"" + jesc(bloomStr) + "\",\"bloomChecks\":" + bloomChecks +
             ",\"bloomMisses\":" + bloomMisses + ",\"flashChecks\":" + flashChecks +
             ",\"bloomPass\":" + String(bloomPass, 4) +
             ",\"bloomFprTheory\":" + String(bloomFprTheory, 4) +
             ",\"pending\":" + pendingCount +
             ",\"dhcp\":" + (dhcpEnabled ? "true" : "false") +
             ",\"wifi\":\"" + jesc(WiFi.SSID()) + "\"" +
             ",\"token\":\"" + jesc(authToken) + "\"" +
             ",\"upurl\":\"" + jesc(updateUrl) + "\",\"upiv\":" + updateIntervalH +
             ",\"upauto\":" + (autoUpdate ? "true" : "false") + ",\"uphour\":" + updateHour +
             ",\"fwauto\":" + (fwAutoUpdate ? "true" : "false") +
             ",\"blocking\":" + (blockingOn ? "true" : "false") +
             ",\"resumeIn\":" + (uint32_t)(!blockingOn && resumeAt ? (resumeAt - millis()) / 1000 : 0) +
             ",\"fwstat\":\"" + jesc(fwStatus) + "\",\"fwavail\":\"" + jesc(fwAvailable) + "\"" +
             ",\"upstat\":\"" + jesc(updateStatus) + "\"" +
             ",\"txpower\":\"" + txPowerSetting + "\"" +
             ",\"blsig\":\"" + (blSigned ? "signed" : "unverified") + "\"" +
             ",\"sigreq\":" + (requireSigned ? "true" : "false") +
             ",\"cname\":" + (cnameCheck ? "true" : "false") +
             ",\"cnameblocked\":" + cnameBlocked +
             ",\"patterns\":" + numPatterns +
             ",\"keyid\":\"" + BL_KEY_ID + "\"" +
             ",\"clients\":[";
  web.setContentLength(CONTENT_LENGTH_UNKNOWN);
  web.send(200, "application/json", "");
  web.sendContent(j);
  j = "";
  for (int i = 0; i < numClients; i++) {
    Dev& c = clients[i]; IPAddress ip(c.ip);
    j += (i ? "," : "");
    j += "{\"ip\":\"" + ip.toString() + "\",\"mac\":\"" + macStr(c.mac) +
         "\",\"blocked\":" + c.blocked + ",\"allowed\":" + c.allowed +
         ",\"banned\":" + (c.banned ? "true" : "false") + "}";
    if (j.length() > 1200) { web.sendContent(j); j = ""; }
  }
  j += "],\"custom\":[";
  for (int i = 0; i < numCustom; i++) {
    j += (i ? "," : ""); j += "\"" + jesc(customDom[i]) + "\"";
    if (j.length() > 1200) { web.sendContent(j); j = ""; }
  }
  j += "]}";
  web.sendContent(j);
  web.sendContent("");
}

static String fmtWhen(uint32_t up, time_t at) {
  char b[24];
  if (at) {
    struct tm t; localtime_r(&at, &t);
    strftime(b, sizeof(b), "%d %b %H:%M:%S", &t);
  } else {
    snprintf(b, sizeof(b), "%luh%02lum%02lus up", (unsigned long)(up / 3600),
             (unsigned long)(up % 3600 / 60), (unsigned long)(up % 60));
  }
  return String(b);
}
static String diagNamesJson(DiagName* ring, int next, int count) {
  String j = "[";
  for (int k = 0; k < count; k++) {
    int i = (next - 1 - k + DIAG_NAMES) % DIAG_NAMES;  // newest first
    IPAddress ip(ring[i].ip);
    j += (k ? "," : "");
    j += "{\"t\":\"" + fmtWhen(ring[i].up, ring[i].at) + "\",\"d\":\"" + jesc(ring[i].name) +
         "\",\"ip\":\"" + (ring[i].ip ? ip.toString() : String("cname")) + "\"}";
  }
  return j + "]";
}
static void handleHealth() {
  if (!checkAuth()) { requireAuth(); return; }
  uint32_t nowS = millis() / 1000;
  String nowStr = timeValid() ? fmtWhen(nowS, time(nullptr)) : String("clock not set");
  String j = "{\"now\":\"" + nowStr + "\",\"upS\":" + nowS +
             ",\"reset\":\"" + jesc(dResetReason) + "\"" +
             ",\"rssi\":" + WiFi.RSSI() +
             ",\"wifiDrops\":" + dWifiDrops +
             ",\"wifiReason\":\"" + (dWifiDrops ? String(wifiReasonStr(dWifiLastReason)) + " (" + dWifiLastReason + ")" : String("")) + "\"" +
             ",\"queries\":" + (totalAllowed + totalBlocked) +
             ",\"answered\":[" + dAnswered[0] + "," + dAnswered[1] + "]" +
             ",\"retried\":" + dRetried + ",\"timeouts\":" + dTimeouts +
             ",\"droppedFull\":" + dDroppedFull + ",\"queued\":" + dQueued + ",\"waitPeak\":" + dWaitPeak + ",\"waiting\":" + waitCount + ",\"late\":" + dLate +
             ",\"rttAvg\":" + (dRttCount ? dRttSumMs / dRttCount : 0) + ",\"rttMax\":" + dRttMaxMs +
             ",\"upFirst\":\"" + UPS_NAME[upFirst] + "\",\"upMs\":[" + upEwmaMs[0] + "," + upEwmaMs[1] + "]" +
             ",\"pending\":" + pendingCount + ",\"pendingPeak\":" + dPendingPeak + ",\"pendingMax\":" + MAX_PENDING +
             ",\"stalls\":" + dStalls + ",\"stallMax\":" + dStallMaxMs +
             ",\"stallWhat\":\"" + jesc(dStallMaxWhat) + "\",\"stallAt\":\"" +
             (dStallMaxMs ? fmtWhen(dStallMaxUp, timeValid() ? time(nullptr) - (nowS - dStallMaxUp) : 0) : String("")) + "\"" +
             ",\"heap\":" + ESP.getFreeHeap() + ",\"heapMin\":" + ESP.getMinFreeHeap() +
             ",\"temp\":" + String(temperatureRead(), 1) +
             ",\"lastUpdate\":\"" + jesc(dLastUpdate) + "\"" +
             ",\"events\":[";
  // Sent in pieces: one big String (and its copies while concatenating)
  // could take 10+ KB of a heap that is already tight.
  web.setContentLength(CONTENT_LENGTH_UNKNOWN);
  web.send(200, "application/json", "");
  web.sendContent(j);
  for (int k = 0; k < diagEvCount; k++) {
    int i = (diagEvNext - 1 - k + DIAG_EVENTS) % DIAG_EVENTS;
    web.sendContent(String(k ? "," : "") + "{\"t\":\"" + fmtWhen(diagEv[i].up, diagEv[i].at) +
                    "\",\"m\":\"" + jesc(diagEv[i].msg) + "\"}");
  }
  web.sendContent("],\"failed\":" + diagNamesJson(diagFailed, diagFailedNext, diagFailedCount));
  web.sendContent(",\"blockedRecent\":" + diagNamesJson(diagBlocked, diagBlockedNext, diagBlockedCount) + "}");
  web.sendContent("");
}
static void handleHealthReset() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  dDroppedFull = dTimeouts = dRetried = dLate = dQueued = 0;
  dWaitPeak = waitCount;
  dAnswered[0] = dAnswered[1] = 0;
  dRttSumMs = dRttCount = dRttMaxMs = 0;
  dStalls = dStallMaxMs = 0; dStallMaxWhat = "";
  dPendingPeak = pendingCount;
  dWifiDrops = 0;
  diagEvCount = diagEvNext = 0;
  diagFailedCount = diagFailedNext = diagBlockedCount = diagBlockedNext = 0;
  diagLog("Health counters cleared");
  web.send(200, "text/plain", "ok");
}

static bool blockingPaused() { return !blockingOn; }
static void handlePause() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  long secs = web.hasArg("s") ? web.arg("s").toInt() : 0;
  blockingOn = false;
  resumeAt = secs > 0 ? millis() + (uint32_t)secs * 1000UL : 0;
  if (secs > 0) diagLog("Blocking paused for %ld min", secs / 60);
  else diagLog("Blocking paused until Resume");
  web.send(200, "text/plain", "paused");
}
static void handleResume() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  blockingOn = true; resumeAt = 0;
  diagLog("Blocking resumed");
  web.send(200, "text/plain", "resumed");
}

static void handleBan() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  IPAddress ip;
  if (ip.fromString(web.arg("ip"))) {
    uint32_t ipraw = (uint32_t)ip;
    bool nowBanned;
    if (isBannedIP(ipraw)) { removeBannedIP(ipraw); nowBanned = false; }
    else { addBannedIP(ipraw); nowBanned = true; }
    saveBanned();
    // Reflect in the live client table if present, but don't create a new
    // entry just to ban an unseen IP (that would waste client slots).
    for (int i = 0; i < numClients; i++)
      if (clients[i].ip == ipraw) { clients[i].banned = nowBanned; break; }
  }
  web.send(200, "text/plain", "ok");
}

static void handleAddBlock() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  addCustom(web.arg("d"));
  web.send(200, "text/plain", "ok");
}
static void handleUnblock() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  removeCustom(web.arg("d"));
  web.send(200, "text/plain", "ok");
}

static void handleDhcpToggle() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  dhcpEnabled = !dhcpEnabled;
  saveDhcpCfg();
  if (dhcpEnabled) {
    initDhcpPool();
    dhcpSock.begin(DHCP_PORT);
    web.send(200, "text/plain", "DHCP enabled — disable your router's DHCP!");
  } else {
    dhcpSock.stop();
    web.send(200, "text/plain", "DHCP disabled");
  }
}

static void handleSetWifi() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  if (web.method() != HTTP_POST) { web.send(405, "text/plain", "use POST"); return; }
  String ssid = web.arg("ssid");
  String pass = web.arg("pass");
  if (ssid.length() == 0) { web.send(400, "text/plain", "missing ssid"); return; }
  saveWifiCfg(ssid, pass);
  web.send(200, "text/plain", "saved — rebooting...");
  delay(500);
  ESP.restart();
}

static void loadCnameCfg() {
  File f = LittleFS.open("/cname.cfg", "r");
  if (!f) return;  // default ON
  String v = f.readStringUntil('\n'); v.trim();
  cnameCheck = (v != "0");
  f.close();
}
static void handleCnameToggle() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  cnameCheck = !cnameCheck;
  File f = LittleFS.open("/cname.cfg", "w");
  if (f) { f.println(cnameCheck ? "1" : "0"); f.close(); }
  web.send(200, "text/plain", cnameCheck ? "CNAME checking ON" : "CNAME checking OFF");
}

static void handleSigRequire() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  requireSigned = !requireSigned;
  saveSigReq();
  web.send(200, "text/plain", requireSigned ? "signature required" : "signatures optional");
}

// ---- blocklist swap (shared by upload + remote fetch) ----
static void loadBloomFromBlocklist(File& f) {
  if (bloomFilter) { free(bloomFilter); bloomFilter = nullptr; }
  bloomBits = 0; bloomK = 0;
  numHashes = 0;
  hashTableOffset = BL_HEADER_SIZE;
  if (!f) return;
  uint8_t hdr[BL_HEADER_SIZE];
  f.seek(0);
  if (f.read(hdr, BL_HEADER_SIZE) != BL_HEADER_SIZE) return;
  if (memcmp(hdr, BL_MAGIC, 4) != 0) { LOGN("[bl] bad magic"); return; }
  if (hdr[4] != BL_VERSION) { LOGN("[bl] wrong version"); return; }
  if (hdr[5] != HASH_BYTES) { LOGN("[bl] wrong hash_bytes"); return; }
  uint32_t nh = hdr[6] | (hdr[7] << 8) | (hdr[8] << 16) | (hdr[9] << 24);
  uint32_t bb = hdr[10] | (hdr[11] << 8) | (hdr[12] << 16) | (hdr[13] << 24);
  uint8_t k = hdr[14];
  size_t bloomBytes = (bb + 7) / 8;
  // Sanity-check sizes against the actual file before trusting the header.
  size_t fsz = f.size();
  if (fsz < BL_HEADER_SIZE + bloomBytes + (size_t)nh * HASH_BYTES) {
    LOGN("[bl] truncated file — ignoring");
    return;
  }
  numHashes = nh;
  bloomBits = bb;
  bloomK = k;
  hashTableOffset = BL_HEADER_SIZE + bloomBytes;
  // New list -> reset runtime counters and refresh theory estimate.
  bloomChecks = 0; bloomMisses = 0; flashChecks = 0;
  bloomFprTheory = bloomTheoryFpr(numHashes, bloomBits, bloomK);
  if (bloomBits > 0 && bloomK > 0) {
    // Fold the on-disk filter to at most BLOOM_RAM_MAX bytes: OR the halves
    // together and look positions up modulo the smaller size. Exact for an
    // even bit count (a position mod bits, mod bits/2, = position mod
    // bits/2); costs some more false "maybe" answers, i.e. a few extra flash
    // reads, and frees 64 KB of the C3's RAM (28 KB was all it had spare).
    uint32_t fold = 1;
    while ((bloomBytes / fold) > BLOOM_RAM_MAX && (bb % (fold * 16)) == 0) fold *= 2;
    size_t ramBytes = bloomBytes / fold;
    bloomFilter = (uint8_t*)malloc(ramBytes);
    bool ok = bloomFilter && f.read(bloomFilter, ramBytes) == ramBytes;
    for (uint32_t part = 1; ok && part < fold; part++) {
      uint8_t chunk[256];
      for (size_t off = 0; ok && off < ramBytes; off += sizeof(chunk)) {
        size_t n = min(sizeof(chunk), ramBytes - off);
        if (f.read(chunk, n) != n) { ok = false; break; }
        for (size_t i = 0; i < n; i++) bloomFilter[off + i] |= chunk[i];
      }
    }
    if (bloomFilter && ok) {
      bloomBits = bb / fold;
      bloomFprTheory = bloomTheoryFpr(numHashes, bloomBits, bloomK);
      if (fold > 1) LOG("[bl] bloom folded %ux: %u KB in RAM\n", (unsigned)fold, (unsigned)(ramBytes / 1024));
    } else if (bloomFilter) {
        LOGN("[bl] bloom short read — running without bloom");
        free(bloomFilter); bloomFilter = nullptr;
        bloomBits = 0; bloomK = 0;
    } else {
      LOGN("[bl] bloom malloc failed — running without bloom (lookups still correct)");
      bloomBits = 0; bloomK = 0;
    }
    // NOTE: hashTableOffset always skips the on-disk bloom bytes,
    // even when the RAM bloom is absent, so inFlash() stays aligned.
  }
}

// ---- blocklist signature (ECDSA P-256, DER) ----
// (blSigned / requireSigned / swapStatus + load/save/verify prototypes live
// above handleStats; definitions of load/save/verify follow here.)

static void loadSigReq() {
  File f = LittleFS.open("/sigreq.cfg", "r");
  if (!f) return;
  String v = f.readStringUntil('\n'); v.trim();
  requireSigned = (v == "1");
  f.close();
}
static void saveSigReq() {
  File f = LittleFS.open("/sigreq.cfg", "w");
  if (!f) return;
  f.println(requireSigned ? "1" : "0");
  f.close();
}

// Stream SHA-256 over a LittleFS file (never loads the whole 700 KB into RAM).
// mbedtls 2.x uses *_ret (int), 3.x uses non-_ret (int); the old non-_ret
// void wrappers exist only on 2.x. Branch on the version number.
static bool sha256File(const char* path, uint8_t out[32]) {
  File f = LittleFS.open(path, "r");
  if (!f) return false;
  static uint8_t chunk[2048];
  mbedtls_sha256_context ctx;
  mbedtls_sha256_init(&ctx);
#if MBEDTLS_VERSION_NUMBER >= 0x03000000
  bool ok = (mbedtls_sha256_starts(&ctx, 0) == 0);
  while (ok && f.available()) {
    size_t n = f.read(chunk, sizeof(chunk));
    if (n == 0) break;
    if (mbedtls_sha256_update(&ctx, chunk, n) != 0) ok = false;
  }
  if (ok && mbedtls_sha256_finish(&ctx, out) != 0) ok = false;
#else
  bool ok = (mbedtls_sha256_starts_ret(&ctx, 0) == 0);
  while (ok && f.available()) {
    size_t n = f.read(chunk, sizeof(chunk));
    if (n == 0) break;
    if (mbedtls_sha256_update_ret(&ctx, chunk, n) != 0) ok = false;
  }
  if (ok && mbedtls_sha256_finish_ret(&ctx, out) != 0) ok = false;
#endif
  mbedtls_sha256_free(&ctx);
  f.close();
  return ok;
}

// Minimal DER ECDSA-signature parser (SEQUENCE { INTEGER r, INTEGER s }).
// Avoids mbedtls_ecdsa_context internals, which became opaque in mbedtls 3.x.
static bool parseDerSig(const uint8_t* sig, size_t slen, mbedtls_mpi* r, mbedtls_mpi* s) {
  if (slen < 8 || sig[0] != 0x30) return false;
  size_t pos = 1;
  size_t seqLen = sig[pos++];
  if (seqLen & 0x80) {
    size_t nLen = seqLen & 0x7f;
    if (nLen == 0 || nLen > 2 || pos + nLen > slen) return false;
    seqLen = 0;
    for (size_t i = 0; i < nLen; i++) seqLen = (seqLen << 8) | sig[pos++];
  }
  if (pos + seqLen != slen) return false;
  if (pos >= slen || sig[pos++] != 0x02) return false;
  if (pos >= slen) return false;
  size_t rLen = sig[pos++];
  if (rLen == 0 || pos + rLen > slen) return false;
  const uint8_t* rBuf = sig + pos;
  pos += rLen;
  if (pos >= slen || sig[pos++] != 0x02) return false;
  if (pos >= slen) return false;
  size_t sLen = sig[pos++];
  if (sLen == 0 || pos + sLen > slen) return false;
  const uint8_t* sBuf = sig + pos;
  pos += sLen;
  if (pos != slen) return false;
  if (mbedtls_mpi_read_binary(r, rBuf, rLen) != 0) return false;
  if (mbedtls_mpi_read_binary(s, sBuf, sLen) != 0) return false;
  return true;
}

// ECDSA P-256 check of a SHA-256 digest against a DER signature.
static bool ecdsaVerifyHash(const uint8_t hash[32], const uint8_t* sig, size_t slen,
                            const uint8_t* pub, size_t publen) {
  mbedtls_ecp_group grp;
  mbedtls_ecp_point Q;
  mbedtls_mpi r, s;
  mbedtls_ecp_group_init(&grp);
  mbedtls_ecp_point_init(&Q);
  mbedtls_mpi_init(&r);
  mbedtls_mpi_init(&s);
  bool ok = false;
  if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) == 0 &&
      mbedtls_ecp_point_read_binary(&grp, &Q, pub, publen) == 0 &&
      mbedtls_ecp_check_pubkey(&grp, &Q) == 0 &&
      parseDerSig(sig, slen, &r, &s) &&
      mbedtls_ecdsa_verify(&grp, hash, 32, &Q, &r, &s) == 0) {
    ok = true;
  }
  mbedtls_ecp_group_free(&grp);
  mbedtls_ecp_point_free(&Q);
  mbedtls_mpi_free(&r);
  mbedtls_mpi_free(&s);
  return ok;
}

static bool verifyBlocklistSig(const char* binPath, const char* sigPath) {
  File sf = LittleFS.open(sigPath, "r");
  if (!sf) return false;
  size_t slen = sf.size();
  if (slen == 0 || slen > MAX_SIG_SIZE) { sf.close(); return false; }
  uint8_t sig[MAX_SIG_SIZE];
  size_t n = sf.read(sig, slen);
  sf.close();
  if (n != slen) return false;
  uint8_t hash[32];
  if (!sha256File(binPath, hash)) return false;
  return ecdsaVerifyHash(hash, sig, slen, BL_PUBKEY, sizeof(BL_PUBKEY));
}

static void reopenBlocklist() {
  if (blocklist) blocklist.close();
  blocklist = LittleFS.open(BLOCKLIST_PATH, "r");
  loadBloomFromBlocklist(blocklist);
  blSigned = blocklist && LittleFS.exists(BLOCKLIST_SIG_PATH) &&
             verifyBlocklistSig(BLOCKLIST_PATH, BLOCKLIST_SIG_PATH);
  if (blocklist) LOG("[bl] %lu domains, bloom %lu bits k=%u, theory FPR %.2f%%, %s\n",
                     (unsigned long)numHashes, (unsigned long)bloomBits, (unsigned)bloomK,
                     (double)(bloomFprTheory * 100.0f), blSigned ? "signed" : "unverified");
}
static bool swapInPlace = false;  // old list was removed to make room
static void beginBlocklistSwap(size_t incoming = 0) {
  // Keep serving the live blocklist while the replacement downloads/uploads.
  // Only the staging files "/blocklist.new" (+ optional ".new.sig") are
  // touched here; the live files are replaced atomically in
  // commitNewBlocklist() after validation.
  LittleFS.remove("/blocklist.new");
  LittleFS.remove("/blocklist.new.sig");
  swapInPlace = false;
  // The OTA layout's filesystem holds one copy of a big list, not two. When
  // the new list can't fit next to the old one, remove the old one first:
  // blocking pauses for the download (custom domains still work), and a
  // failed update is retried every minute until a list is back.
  size_t live = blocklist ? blocklist.size() : 0;
  size_t need = (incoming > live ? incoming : live) + 32768;
  size_t freeB = LittleFS.totalBytes() - LittleFS.usedBytes();
  if (live && freeB < need) {
    blocklist.close();
    loadBloomFromBlocklist(blocklist);  // closed file: clears bloom + counts
    LittleFS.remove(BLOCKLIST_PATH);
    LittleFS.remove(BLOCKLIST_SIG_PATH);
    blSigned = false;
    swapInPlace = true;
    diagLog("Old blocklist removed to make room; blocking paused until the new one is in");
  }
}
static bool commitNewBlocklist() {
  File f = LittleFS.open("/blocklist.new", "r");
  size_t sz = f ? f.size() : 0;
  if (f) f.close();
  // Validate: must have header with correct magic + version + hash_bytes,
  // exact expected size, and at least one hash (reject empty/corrupt feeds
  // that would silently disable blocking).
  bool ok = false;
  swapStatus = "bad data";
  if (sz >= BL_HEADER_SIZE) {
    File chk = LittleFS.open("/blocklist.new", "r");
    uint8_t hdr[BL_HEADER_SIZE];
    if (chk.read(hdr, BL_HEADER_SIZE) == BL_HEADER_SIZE) {
      if (memcmp(hdr, BL_MAGIC, 4) == 0 && hdr[4] == BL_VERSION && hdr[5] == HASH_BYTES) {
        uint32_t nh = hdr[6] | (hdr[7] << 8) | (hdr[8] << 16) | (hdr[9] << 24);
        uint32_t bb = hdr[10] | (hdr[11] << 8) | (hdr[12] << 16) | (hdr[13] << 24);
        size_t expected = BL_HEADER_SIZE + (bb + 7) / 8 + (size_t)nh * HASH_BYTES;
        if (sz == expected && nh > 0) {
          // Every hash must be larger than the one before it, or binary
          // search would silently miss domains. Stream through the table.
          size_t tableOff = BL_HEADER_SIZE + (bb + 7) / 8;
          chk.seek(tableOff);
          static uint8_t sb[1280];  // 256 hashes per read
          uint64_t prev = 0; bool first = true, sorted = true;
          uint32_t seen = 0;
          while (seen < nh && sorted) {
            size_t want = min((size_t)(nh - seen) * HASH_BYTES, sizeof(sb));
            size_t n = chk.read(sb, want);
            if (n != want) { sorted = false; break; }
            for (size_t i = 0; i < n; i += HASH_BYTES) {
              uint64_t v = 0;
              for (int b = HASH_BYTES - 1; b >= 0; b--) v = (v << 8) | sb[i + b];
              if (!first && v <= prev) { sorted = false; break; }
              prev = v; first = false; seen++;
            }
            dnsPump();
          }
          if (sorted) ok = true;
          else { LOGN("[bl] not a sorted blocklist — rejecting"); swapStatus = "not a sorted blocklist"; }
        }
        else if (nh == 0) { LOGN("[bl] rejecting empty blocklist"); swapStatus = "empty blocklist"; }
        else {
          // Short write: almost always a full LittleFS (the swap stages
          // "/blocklist.new" next to the live file, so peak use is ~2x).
          LOG("[bl] truncated: got %u of %u bytes (FS %u/%u used)\n",
              (unsigned)sz, (unsigned)expected,
              (unsigned)LittleFS.usedBytes(), (unsigned)LittleFS.totalBytes());
          swapStatus = "truncated upload (" + String((unsigned)sz) + " of " +
                       String((unsigned)expected) + " bytes) — filesystem full? " +
                       "the live list + replacement need ~2x the list size free; " +
                       "use a smaller list or flash via USB (uploadfs)";
        }
      } else {
        LOGN("[bl] bad header");
      }
    }
    chk.close();
  }
  bool stagedSig = LittleFS.exists("/blocklist.new.sig");
  bool sigOk = false;
  if (ok) {
    if (stagedSig) {
      sigOk = verifyBlocklistSig("/blocklist.new", "/blocklist.new.sig");
      if (!sigOk) {
        LOGN("[bl] BAD signature — rejecting replacement");
        swapStatus = "bad signature";
        ok = false;
      }
    } else if (requireSigned) {
      LOGN("[bl] signature required but missing — rejecting replacement");
      swapStatus = "signature required";
      ok = false;
    }
  }
  if (ok) {
    if (blocklist) blocklist.close();
    LittleFS.remove(BLOCKLIST_PATH);
    LittleFS.rename("/blocklist.new", BLOCKLIST_PATH);
    if (stagedSig) {
      LittleFS.remove(BLOCKLIST_SIG_PATH);
      LittleFS.rename("/blocklist.new.sig", BLOCKLIST_SIG_PATH);
    } else {
      LittleFS.remove(BLOCKLIST_SIG_PATH);  // don't let a stale sig imply trust
    }
    blSigned = stagedSig && sigOk;
    swapStatus = blSigned ? ("ok: " + String(numHashes) + " domains, signed (" + BL_KEY_ID + ")")
                          : ("ok: " + String(numHashes) + " domains, UNVERIFIED");
    reopenBlocklist();  // reloads hashes + re-verifies, sets blSigned authoritatively
    swapStatus = "ok: " + String(numHashes) + " domains, " + (blSigned ? "signed" : "UNVERIFIED");
  } else {
    LittleFS.remove("/blocklist.new");
    LittleFS.remove("/blocklist.new.sig");
    // Live blocklist was never touched — keep serving it. Reopen only if
    // somehow left closed (e.g. first boot with no live file, or the old
    // list was removed to make room: then auto-update retries every minute).
    if (!blocklist) reopenBlocklist();
    if (swapInPlace) diagLog("New blocklist rejected (%s); no list until a retry works", swapStatus.c_str());
  }
  return ok;
}

// ---- OTA blocklist update (browser upload: .bin + optional .sig) ----
static bool upOk = false;
static bool upGotBin = false;
static bool upWriteErr = false;  // LittleFS write failed mid-upload (FS full)
static File upFile;
static bool upIsSig = false;
static void handleUploadDone() {
  bool doCommit = upGotBin;
  upGotBin = false;  // consumed — a later request without a .bin must not commit
  if (upWriteErr) {
    upWriteErr = false;
    LittleFS.remove("/blocklist.new");
    LittleFS.remove("/blocklist.new.sig");
    LOGN("[ota] write error — filesystem full?");
    web.send(500, "text/plain",
             "rejected: filesystem full — the live list + replacement need "
             "~2x the list size free; use a smaller list or flash via USB (uploadfs)");
    return;
  }
  upWriteErr = false;
  if (!doCommit) {
    LittleFS.remove("/blocklist.new.sig");
    web.send(upOk ? 200 : 400, "text/plain",
             upOk ? "ok" : "rejected: upload the blocklist .bin (optional .sig alongside)");
    return;
  }
  upOk = commitNewBlocklist();
  LOG("[ota] %s -> %lu domains\n", upOk ? "OK" : "REJECTED", (unsigned long)numHashes);
  web.send(upOk ? 200 : 500, "text/plain",
           upOk ? ("ok: " + swapStatus) : ("rejected: " + swapStatus));
}
static void handleUpload() {
  HTTPUpload& u = web.upload();
  // Auth is checked on every stage (headers persist for the whole request),
  // but a response is only sent on START — answering mid-stream corrupts uploads.
  if (!checkAuth()) { if (u.status == UPLOAD_FILE_START) requireAuth(); return; }
  if (!checkToken()) { if (u.status == UPLOAD_FILE_START) web.send(403, "text/plain", "bad token"); return; }
  switch (u.status) {
    case UPLOAD_FILE_START:
      upOk = false;
      upWriteErr = false;
      upIsSig = u.filename.endsWith(".sig");
      if (upFile) upFile.close();
      if (upIsSig) {
        upFile = LittleFS.open("/blocklist.new.sig", "w");
      } else {
        beginBlocklistSwap();  // fresh request: drop any previous staging
        upGotBin = true;
        upFile = LittleFS.open("/blocklist.new", "w");
      }
      LOG("[ota] receiving %s\n", u.filename.c_str());
      break;
    case UPLOAD_FILE_WRITE:
      if (upFile && upFile.write(u.buf, u.currentSize) != u.currentSize) {
        upWriteErr = true;  // FS full mid-upload; commit is refused in Done
        LOGN("[ota] write failed — filesystem full?");
      }
      break;
    case UPLOAD_FILE_END:
      if (upFile) upFile.close();
      // Commit happens in handleUploadDone (after ALL files of the request).
      LOG("[ota] got %s (%u bytes)\n", upIsSig ? "sig" : "bin", u.totalSize);
      break;
    case UPLOAD_FILE_ABORTED:
      if (upFile) upFile.close();
      // Live blocklist was never touched — just drop the partial staging files.
      LittleFS.remove("/blocklist.new");
      LittleFS.remove("/blocklist.new.sig");
      upGotBin = false;
      LOGN("[ota] aborted");
      break;
  }
}

// ---- remote blocklist auto-update ----

// Daily-rebuilt list (HaGeZi Pro + HaGeZi DoH + lists/extra-block.txt, minus
// lists/allow.txt) published as the "blocklist" release asset of this fork by
// .github/workflows/blocklist-daily.yml. A build that would block anything in
// lists/must-work.txt is never published, so the live list stays as-is.
static const char* DEFAULT_UPDATE_URL = "https://github.com/Lakkanna/9M2PJU-ESP32-C3-AdBlocker/releases/download/blocklist/blocklist.bin";

static void normalizeUpdateUrl(String &u) {
  u.trim();
  // Dashboard placeholder shows a bare host/path; a missing scheme would
  // otherwise be fetched as plain HTTP on port 80. GitHub Pages only serves
  // HTTPS properly, so assume https when no scheme is present.
  if (u.length() && u.indexOf("://") < 0) u = "https://" + u;
}
static void loadUpdateCfg() {
  File f = LittleFS.open("/update.cfg", "r");
  if (!f) {
    updateUrl = DEFAULT_UPDATE_URL;
    return;
  }
  updateUrl = f.readStringUntil('\n'); updateUrl.trim();
  String iv = f.readStringUntil('\n'); iv.trim();
  if (iv.length()) updateIntervalH = iv.toInt();
  String au = f.readStringUntil('\n'); au.trim();
  if (au.length()) autoUpdate = au != "0";
  String hr = f.readStringUntil('\n'); hr.trim();
  if (hr.length()) updateHour = constrain(hr.toInt(), 0, 23);
  f.close();
  if (!updateUrl.length()) updateUrl = DEFAULT_UPDATE_URL;
  normalizeUpdateUrl(updateUrl);
  if (updateIntervalH < 1) updateIntervalH = 1;
}
static void saveUpdateCfg() {
  File f = LittleFS.open("/update.cfg", "w");
  if (!f) return;
  f.println(updateUrl); f.println(updateIntervalH);
  f.println(autoUpdate ? 1 : 0); f.println(updateHour); f.close();
}
static String httpErrStr(int code) {
  if (code > 0) return String(code);
  String s = HTTPClient::errorToString(code);
  if (s.length()) return String(code) + " (" + s + ")";
  return String(code);
}
// Open network sockets vs the stack's limit. Every server, UDP port and
// download holds one; when they run out, a new connection fails at once
// with a "Generic error" that looks like a TLS problem.
static int socketsInUse(int* maxOut = nullptr) {
#ifdef CONFIG_LWIP_MAX_SOCKETS
  const int maxS = CONFIG_LWIP_MAX_SOCKETS;
#else
  const int maxS = 10;
#endif
  int used = 0;
  for (int i = 0; i < maxS; i++)
    if (lwip_fcntl(LWIP_SOCKET_OFFSET + i, F_GETFL, 0) >= 0) used++;
  if (maxOut) *maxOut = maxS;
  return used;
}
static String netDiag() {
  int maxS = 0, used = socketsInUse(&maxS);
  return "wifi:" + String(WiFi.status() == WL_CONNECTED ? "up" : "down") +
         " rssi:" + String(WiFi.RSSI()) + " heap:" + String(ESP.getFreeHeap() / 1024) + "k" +
         " sock:" + String(used) + "/" + String(maxS);
}
// Plain TCP connect (no TLS) to tell "can't reach it at all" from "TLS
// failed": reports the time taken and the error number.
static String tcpProbe(const IPAddress& ip, uint16_t port) {
  WiFiClient t;
  uint32_t t0 = millis();
  errno = 0;
  bool ok = t.connect(ip, port, 5000);
  int e = errno;
  uint32_t ms = millis() - t0;
  t.stop();
  if (ok) return ip.toString() + ":" + String(port) + " tcp ok " + String(ms) + "ms";
  return ip.toString() + ":" + String(port) + " tcp FAIL errno " + String(e) + " (" + String(strerror(e)) +
         ") " + String(ms) + "ms";
}
// Why did a connection to host fail? DNS, then TCP to it, then TCP to a
// control address, plus socket use. Goes into the status text and Health.
static String connectDiag(const String& host) {
  IPAddress ip;
  String d = host + ": ";
  if (WiFi.hostByName(host.c_str(), ip) != 1) d += "DNS FAIL";
  else d += tcpProbe(ip, 443);
  d += " | " + tcpProbe(IPAddress(1, 1, 1, 1), 443) + " | " + netDiag();
  return d;
}
static String urlHost(const String& url) {
  int se = url.indexOf("://");
  String h = url.substring(se >= 0 ? se + 3 : 0);
  int sl = h.indexOf('/'); if (sl > 0) h = h.substring(0, sl);
  int co = h.indexOf(':'); if (co > 0) h = h.substring(0, co);
  return h;
}
// Append ".sig" to a blocklist URL without corrupting any ?query/#fragment.
// (GitHub release redirects land on signed release-assets URLs like
// ".../uuid?sp=r&sig=...&jwt=..." — appending ".sig" to THAT would just
// 404. The signature lives next to the original URL, e.g.
// ".../releases/latest/download/blocklist.bin.sig".)
static String sigUrlFor(const String& base) {
  String s = base;
  s.trim();
  int q = s.indexOf('?');
  if (q >= 0) s = s.substring(0, q);
  int h = s.indexOf('#');
  if (h >= 0) s = s.substring(0, h);
  if (!s.endsWith(".sig")) s += ".sig";
  return s;
}
// raw.githubusercontent.com only serves files committed to git (e.g.
// StevenBlack hosts). Release assets are NOT there — that host 404s for
// any /releases/... path. Catch it early with a helpful message instead
// of a bare "HTTP 404".
static bool isRawReleaseUrl(const String& u) {
  return u.indexOf("raw.githubusercontent.com") >= 0 && u.indexOf("/releases/") >= 0;
}
// Resolve a Location header against the request URL (RFC 9110 10.2.2).
static String resolveRedirect(const String& base, String loc) {
  loc.trim();
  if (loc.startsWith("//")) {
    int schemeEnd = base.indexOf("://");
    String scheme = (schemeEnd > 0) ? base.substring(0, schemeEnd) : "https";
    return scheme + ":" + loc;
  }
  if (loc.startsWith("/")) {
    int slashIdx = base.indexOf('/', base.indexOf("://") + 3);
    if (slashIdx > 0) return base.substring(0, slashIdx) + loc;
    return base + loc;
  }
  if (loc.indexOf("://") > 0) return loc;  // absolute URL
  // Relative reference ("other.bin" / "blocklist.bin.sig"): resolve against
  // the request path, ignoring any ?query on the base URL.
  String nosq = base;
  int q = nosq.indexOf('?');
  if (q >= 0) nosq = nosq.substring(0, q);
  int hh = nosq.indexOf('#');
  if (hh >= 0) nosq = nosq.substring(0, hh);
  int lastSlash = nosq.lastIndexOf('/');
  if (lastSlash > nosq.indexOf("://") + 2)
    return nosq.substring(0, lastSlash + 1) + loc;
  return nosq + "/" + loc;
}
static String fwUserAgent() {
  return String("C3AdBlock/") + FIRMWARE_VERSION + " ESP32HTTPClient";
}
// Writes the download to flash and keeps answering DNS between chunks, so
// the daily blocklist update no longer takes the whole network down for the
// 10-30 s the download needs.
class DnsPumpingFile : public Stream {
 public:
  explicit DnsPumpingFile(File& f) : f_(f) {}
  size_t write(uint8_t b) override { size_t n = f_.write(b); tick(); return n; }
  size_t write(const uint8_t* buf, size_t len) override { size_t n = f_.write(buf, len); tick(); return n; }
  int available() override { return 0; }
  int read() override { return -1; }
  int peek() override { return -1; }
  void flush() override { f_.flush(); }
 private:
  void tick() { dnsPump(); }
  File& f_;
};

static bool fetchBlocklistImpl(String url);
// A TLS handshake needs ~45 KB of free RAM in one piece; with the 128 KB
// Bloom filter loaded the board only has ~28 KB. The Bloom filter is just a
// speed-up (lookups stay correct without it, they read flash instead), so
// it is released for the download and loaded again afterwards.
static bool socketsPaused = false;
static void releaseBloomForTls() {
  if (bloomFilter) { free(bloomFilter); bloomFilter = nullptr; }
  // Free two sockets for the download: DNS-over-TCP (rare; devices fall
  // back to UDP) and the network-flashing listener. Restored afterwards.
  if (!socketsPaused) {
    socketsPaused = true;
    tcpDnsServer.stop();
#ifndef SINGLE_APP
    ArduinoOTA.end();
#endif
  }
}
static void restoreSockets() {
  if (!socketsPaused) return;
  socketsPaused = false;
  tcpDnsServer.begin();
#ifndef SINGLE_APP
  ArduinoOTA.begin();
#endif
}
static void restoreBloom() {
  restoreSockets();
  if (blocklist && !bloomFilter) {
    loadBloomFromBlocklist(blocklist);
    if (!bloomFilter) diagLog("Bloom filter couldn't be reloaded (RAM); lookups use flash until restart");
  }
}

static bool fetchBlocklist(String url) {
  const char* prevTask = curTask;
  setTask("blocklist update");
  uint32_t t0 = millis();
  pinOwnDns();
  releaseBloomForTls();
  bool ok = fetchBlocklistImpl(url);
  restoreBloom();
  serviceTick();
  float secs = (millis() - t0) / 1000.0;
  dLastUpdate = (ok ? "ok in " : "failed after ") + String(secs, 1) + " s: " + updateStatus;
  if (dLastUpdate.length() > 120) dLastUpdate = dLastUpdate.substring(0, 120);
  diagLog("Blocklist update %s (%.0f s)", ok ? "ok" : "failed", secs);
  setTask(prevTask);
  return ok;
}
static bool fetchBlocklistImpl(String url) {
  url.trim();
  if (!url.length()) url = DEFAULT_UPDATE_URL;
  normalizeUpdateUrl(url);
  if (WiFi.status() != WL_CONNECTED) {
    updateStatus = "wifi not connected [" + netDiag() + "]";
    LOG("[remote] %s\n", updateStatus.c_str());
    return false;
  }
  String requestedUrl = url;
  if (isRawReleaseUrl(requestedUrl)) {
    updateStatus = "raw.githubusercontent.com can't serve release assets (HTTP 404) — use "
                   "https://github.com/9M2PJU/9M2PJU-ESP32-C3-AdBlocker/releases/latest/download/blocklist.bin "
                   "or the GitHub Pages URL [" + netDiag() + "]";
    LOG("[remote] %s\n", updateStatus.c_str());
    return false;
  }
  String currentUrl = requestedUrl;
  const int maxHops = 6;  // github latest -> versioned -> release-assets = 2 hops; keep headroom
  static const char* headerKeys[] = {"Location"};

  for (int hop = 0; hop < maxHops; hop++) {
    LOG("[remote] hop %d GET %s [%s]\n", hop, currentUrl.c_str(), netDiag().c_str());
    // Fast DNS pre-check so a resolver loop shows up as "DNS failed"
    // instead of a cryptic HTTP -1.
    {
      int schemeEnd = currentUrl.indexOf("://");
      String host = currentUrl.substring(schemeEnd >= 0 ? schemeEnd + 3 : 0);
      int slash = host.indexOf('/');
      if (slash > 0) host = host.substring(0, slash);
      int colon = host.indexOf(':');
      if (colon > 0) host = host.substring(0, colon);
      IPAddress resolved;
      if (host.length() && WiFi.hostByName(host.c_str(), resolved) != 1) {
        updateStatus = "DNS failed for " + host + " [" + netDiag() + "]";
        LOG("[remote] %s\n", updateStatus.c_str());
        return false;
      }
      LOG("[remote] %s -> %s\n", host.c_str(), resolved.toString().c_str());
    }
    WiFiClientSecure cs;
    // NOTE: no CA verification (setInsecure). The C3 has no system clock/DST
    // root store for full chain validation without NTP + bundled roots, so a
    // LAN MITM could serve a well-formed-but-wrong blocklist. Mitigations:
    // commitNewBlocklist() rejects bad magic/size and empty lists, and the
    // live list is kept on any failure. For high assurance, upload
    // blocklist.bin manually via the dashboard instead of remote pull.
    cs.setInsecure();
    cs.setHandshakeTimeout(30);  // default is 120 s — don't stall DNS that long
    WiFiClient cl;
    HTTPClient http;
    http.setTimeout(60000);  // 700 KB over slow WiFi + LittleFS writes needs >25 s
    http.setConnectTimeout(15000);  // fail fast instead of stalling DNS on a dead peer
    http.setReuse(false);    // free the socket immediately (redirect + .sig hops)
    http.setFollowRedirects(HTTPC_DISABLE_FOLLOW_REDIRECTS);
    http.collectHeaders(headerKeys, 1);
    http.setUserAgent(fwUserAgent());

    bool https = currentUrl.startsWith("https");
    // Two attempts per hop: the C3's first TLS handshake often fails
    // transiently (weak RSSI, Fastly RST, low-heap handshake alloc), while
    // the second one on a warm radio succeeds. http.begin/end cycles on the
    // same client object are supported, so just re-run it after a pause.
    int code = -1;
    char tlsErr[96] = {0};
    int tlsCode = 0;
    for (int attempt = 0; attempt < 2; attempt++) {
      if (attempt > 0) {
        cs.stop(); cl.stop();
        delay(1500);
        LOG("[remote] hop %d retry (%s)\n", hop, netDiag().c_str());
      }
      if (!(https ? http.begin(cs, currentUrl) : http.begin(cl, currentUrl))) {
        http.end();
        if (attempt == 0) continue;  // retry once before giving up
        updateStatus = "begin failed [" + netDiag() + "]"; return false;
      }
      code = http.GET();
      if (code >= 0) break;
      if (https) tlsCode = cs.lastError(tlsErr, sizeof(tlsErr));
      LOG("[remote] hop %d attempt %d failed: HTTP %s%s%s [%s] (heap %u)\n",
          hop, attempt, httpErrStr(code).c_str(),
          tlsCode ? " tls: " : "", tlsCode ? tlsErr : "",
          netDiag().c_str(), (unsigned)ESP.getFreeHeap());
      http.end();
    }
    if (code < 0) {
      String detail = "HTTP " + httpErrStr(code);
      if (tlsCode && tlsErr[0]) detail += " tls:" + String(tlsErr);
      detail += " at hop " + String(hop) + " [" + connectDiag(urlHost(currentUrl)) + "]";
      updateStatus = detail;
      diagLog("Download failed: %.56s", detail.c_str());
      LOG("[remote] %s\n", updateStatus.c_str());
      return false;
    }
    if (code == HTTP_CODE_MOVED_PERMANENTLY || code == HTTP_CODE_FOUND ||
        code == HTTP_CODE_SEE_OTHER || code == HTTP_CODE_TEMPORARY_REDIRECT || code == 308) {
      String loc = http.header("Location");
      http.end();
      if (!loc.length()) {
        updateStatus = "redirect with no Location";
        LOG("[remote] %s\n", updateStatus.c_str());
        return false;
      }
      currentUrl = resolveRedirect(currentUrl, loc);
      LOG("[remote] redirect -> %s\n", currentUrl.c_str());
      continue;
    }

    if (code != HTTP_CODE_OK) {
      http.end();
      String hint;
      if (code == 404 && currentUrl.indexOf("raw.githubusercontent.com") >= 0)
        hint = " (raw.githubusercontent.com only serves git files, not release assets)";
      updateStatus = "HTTP " + httpErrStr(code) + hint + " [" + netDiag() + "]";
      LOG("[remote] %s\n", updateStatus.c_str());
      return false;
    }

    beginBlocklistSwap(http.getSize() > 0 ? (size_t)http.getSize() : 0);
    File f = LittleFS.open("/blocklist.new", "w");
    if (!f) { http.end(); updateStatus = "fs open failed"; return false; }
    DnsPumpingFile pf(f);
    int written = http.writeToStream(&pf);
    f.close();
    // Best-effort companion signature. The .sig lives next to the ORIGINAL
    // URL (e.g. .../releases/latest/download/blocklist.bin.sig, which itself
    // 302s to a signed release-assets URL) — NOT next to the final redirected
    // bin URL, which already carries ?sp=r&sig=...&jwt=... query params that
    // would be corrupted by a naive + ".sig". Follow redirects for the .sig
    // too; absent on servers that don't publish one (requireSigned decides).
    String binUrl = currentUrl;
    http.end();
    if (written < 0) {
      updateStatus = "stream write failed (" + String(written) + ")";
      LOG("[remote] %s\n", updateStatus.c_str());
      LittleFS.remove("/blocklist.new");
      return false;
    }
    {
      // Candidates in order: signature next to the user-entered URL, then
      // next to the final bin URL (covers direct links that already went
      // through a redirect, e.g. a versioned /releases/download/vX/ URL).
      String candidates[2] = { sigUrlFor(requestedUrl), sigUrlFor(binUrl) };
      for (int ci = 0; ci < 2; ci++) {
        if (ci == 1 && candidates[1] == candidates[0]) break;  // same URL, don't refetch
        String sigUrl = candidates[ci];
        LOG("[remote] sig try %s\n", sigUrl.c_str());
        for (int shop = 0; shop < 5; shop++) {
          WiFiClientSecure cs2;
          cs2.setInsecure();  // same trust model as above; ECDSA verify is the real gate
          cs2.setHandshakeTimeout(20);
          WiFiClient cl2;
          HTTPClient sigHttp;
          sigHttp.setTimeout(30000);
          sigHttp.setConnectTimeout(15000);
          sigHttp.setReuse(false);
          sigHttp.setFollowRedirects(HTTPC_DISABLE_FOLLOW_REDIRECTS);
          sigHttp.collectHeaders(headerKeys, 1);
          sigHttp.setUserAgent(fwUserAgent());
          bool isHttps = sigUrl.startsWith("https");
          if (!(isHttps ? sigHttp.begin(cs2, sigUrl) : sigHttp.begin(cl2, sigUrl))) break;
          int scode = sigHttp.GET();
          if (scode == HTTP_CODE_MOVED_PERMANENTLY || scode == HTTP_CODE_FOUND ||
              scode == HTTP_CODE_SEE_OTHER || scode == HTTP_CODE_TEMPORARY_REDIRECT || scode == 308) {
            String sloc = sigHttp.header("Location");
            sigHttp.end();
            if (!sloc.length()) break;
            sigUrl = resolveRedirect(sigUrl, sloc);
            continue;
          }
          if (scode == HTTP_CODE_OK) {
            File sf = LittleFS.open("/blocklist.new.sig", "w");
            if (sf) {
              sigHttp.writeToStream(&sf);
              sf.close();
              File chk = LittleFS.open("/blocklist.new.sig", "r");
              size_t csz = chk ? chk.size() : 0;
              if (chk) chk.close();
              if (csz == 0)
                LittleFS.remove("/blocklist.new.sig");
              else
                LOG("[remote] got sig (%u bytes)\n", (unsigned)csz);
            }
          }
          sigHttp.end();
          break;  // non-redirect response: stop following this candidate
        }
        if (LittleFS.exists("/blocklist.new.sig")) break;  // got one, stop
      }
    }
    bool ok = commitNewBlocklist();
    updateStatus = ok ? swapStatus : ("rejected: " + swapStatus);
    LOG("[remote] %s\n", updateStatus.c_str());
    return ok;
  }

  updateStatus = "too many redirects";
  LOG("[remote] %s\n", updateStatus.c_str());
  return false;
}

// ---- firmware OTA ----
static void handleFwUpdateDone() {
#ifdef SINGLE_APP
  web.send(400, "text/plain", "firmware OTA unavailable in this single-app build (no rollback slot) — flash over USB: esptool.py write_flash or the web flasher");
  return;
#endif
  bool ok = !Update.hasError();
  String msg = ok ? "ok, rebooting" : ("firmware update failed (error " + String(Update.getError()) + ")");
  web.send(ok ? 200 : 500, "text/plain", msg);
  if (ok) restartWithLog("firmware uploaded from the dashboard");
}
static void handleFwUpload() {
  HTTPUpload& u = web.upload();
  // Upload endpoints previously had NO CSRF check (Basic Auth alone does not
  // stop CSRF: the browser attaches cached credentials to a cross-origin form
  // post). The token now travels in the X-CSRF-Token header, which a
  // cross-origin page cannot set without a passing CORS preflight.
  if (!checkAuth()) { if (u.status == UPLOAD_FILE_START) requireAuth(); return; }
  if (!checkToken()) { if (u.status == UPLOAD_FILE_START) web.send(403, "text/plain", "bad token"); return; }
#ifdef SINGLE_APP
  // Single-app layout has no OTA app slot: Update would overwrite the running
  // image with no rollback. Refuse early instead of bricking the device.
  if (u.status == UPLOAD_FILE_START) {
    LOGN("[fw-ota] refused: single-app build — flash firmware over USB (esptool / web flasher)");
    web.send(400, "text/plain", "firmware OTA unavailable in this single-app build (no rollback slot) — flash over USB: esptool.py write_flash or the web flasher");
  }
  return;
#endif
  if (u.status == UPLOAD_FILE_START) {
    LOG("[fw-ota] %s\n", u.filename.c_str());
    if (!Update.begin(UPDATE_SIZE_UNKNOWN)) Update.printError(Serial);
  } else if (u.status == UPLOAD_FILE_WRITE) {
    if (Update.write(u.buf, u.currentSize) != u.currentSize) Update.printError(Serial);
  } else if (u.status == UPLOAD_FILE_END) {
    if (Update.end(true)) LOG("[fw-ota] %u bytes OK\n", u.totalSize);
    else Update.printError(Serial);
  } else if (u.status == UPLOAD_FILE_ABORTED) {
    Update.abort(); LOGN("[fw-ota] aborted");
  }
}

// ---- firmware updates over Wi-Fi (OTA layout only) ----
// CI publishes firmware.json + firmware.bin + firmware.bin.sig on the
// "firmware" release. Each night (same window as the blocklist) the board
// reads firmware.json; if the version is newer it downloads the firmware
// into the idle slot, checks the ECDSA signature (FW_PUBKEY), switches to it
// and restarts. The new firmware is on trial until it has Wi-Fi and has
// answered lookups for 2 minutes; if it can't (no Wi-Fi, keeps crashing),
// the board switches back to the previous firmware and skips that version.
// Releases on GitHub:
//   firmware-beta  every build of main ("Testing" channel)
//   firmware       what everyone runs ("Stable", the default); set by the
//                  "Release to everyone" workflow, which copies the tested
//                  testing build here unchanged
//   firmware-prev  the stable version before that ("Roll back" button)
static const char* FW_REL_BASE = "https://github.com/Lakkanna/9M2PJU-ESP32-C3-AdBlocker/releases/download/";
bool fwBeta = false;
static String fwRelOverride;  // set only for a rollback
static String fwRel() {
  if (fwRelOverride.length()) return String(FW_REL_BASE) + fwRelOverride;
  return String(FW_REL_BASE) + (fwBeta ? "firmware-beta/" : "firmware/");
}
bool fwAutoUpdate = true;
String fwStatus = "not checked yet", fwAvailable = "";
static uint32_t lastFwCheckMs = 0;
static bool fwTrial = false;
static uint32_t fwTrialStartMs = 0;

static void loadFwCfg() {
  File f = LittleFS.open("/fwupd.cfg", "r");
  if (!f) return;
  String v = f.readStringUntil('\n'); v.trim();
  fwAutoUpdate = v != "0";
  String ch = f.readStringUntil('\n'); ch.trim();
  fwBeta = ch == "beta";
  f.close();
}
static void saveFwCfg() {
  File f = LittleFS.open("/fwupd.cfg", "w");
  if (!f) return;
  f.println(fwAutoUpdate ? "1" : "0");
  f.println(fwBeta ? "beta" : "stable");
  f.close();
}
// "1.3.10" > "1.3.9"
static int cmpVersion(const String& a, const String& b) {
  int ia = 0, ib = 0;
  for (int part = 0; part < 4; part++) {
    long va = 0, vb = 0;
    while (ia < (int)a.length() && isdigit(a[ia])) va = va * 10 + (a[ia++] - '0');
    while (ib < (int)b.length() && isdigit(b[ib])) vb = vb * 10 + (b[ib++] - '0');
    if (va != vb) return va < vb ? -1 : 1;
    if (ia < (int)a.length()) ia++;
    if (ib < (int)b.length()) ib++;
  }
  return 0;
}
static String jsonField(const String& j, const char* key) {
  String k = String("\"") + key + "\"";
  int i = j.indexOf(k);
  if (i < 0) return "";
  i = j.indexOf(':', i + k.length());
  if (i < 0) return "";
  i++;
  while (i < (int)j.length() && (j[i] == ' ' || j[i] == '"')) i++;
  int e = i;
  while (e < (int)j.length() && j[e] != '"' && j[e] != ',' && j[e] != '}' && j[e] != '\n') e++;
  return j.substring(i, e);
}

#ifndef SINGLE_APP
// GET following GitHub's redirects. On 200 the connection is left open.
static String fwNetDetail;
static int fwGet(HTTPClient& http, WiFiClientSecure& cs, String url) {
  fwNetDetail = "";
  static const char* hk[] = {"Location"};
  for (int hop = 0; hop < 6; hop++) {
    cs.stop();
    cs.setInsecure();  // the ECDSA signature is the real check
    cs.setHandshakeTimeout(30);
    http.setTimeout(30000);
    http.setConnectTimeout(15000);
    http.setReuse(false);
    http.setFollowRedirects(HTTPC_DISABLE_FOLLOW_REDIRECTS);
    http.collectHeaders(hk, 1);
    http.setUserAgent(fwUserAgent());
    // The C3's first TLS handshake often fails once and then works: up to 3
    // tries per hop (same as the blocklist download does).
    int code = -1;
    for (int attempt = 0; attempt < 3; attempt++) {
      if (attempt) {
        http.end(); cs.stop();
        for (int w = 0; w < 150; w++) { dnsPump(); delay(10); }
        cs.setInsecure(); cs.setHandshakeTimeout(30);
      }
      if (!http.begin(cs, url)) { code = -100; continue; }
      code = http.GET();
      if (code >= 0) break;
      char e[64] = {0};
      cs.lastError(e, sizeof(e));
      LOG("[fw] hop %d try %d: HTTP %d %s (heap %u)\n", hop, attempt + 1, code, e, (unsigned)ESP.getFreeHeap());
    }
    if (code < 0) {
      http.end();
      fwNetDetail = "hop " + String(hop) + " [" + connectDiag(urlHost(url)) + "]";
      LOG("[fw] %s\n", fwNetDetail.c_str());
      return code;
    }
    if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
      String loc = http.header("Location");
      http.end();
      if (!loc.length()) return code;
      url = resolveRedirect(url, loc);
      continue;
    }
    if (code != 200) http.end();
    return code;
  }
  return -101;
}
static bool fwGetSmall(const String& url, String& out, uint8_t* bin = nullptr, size_t* binLen = nullptr, size_t maxLen = 1024) {
  WiFiClientSecure cs; HTTPClient http;
  int code = fwGet(http, cs, url);
  if (code != 200) {
    fwStatus = "download failed: HTTP " + httpErrStr(code) + (fwNetDetail.length() ? " " + fwNetDetail : String(""));
    return false;
  }
  WiFiClient* st = http.getStreamPtr();
  size_t got = 0;
  uint32_t t0 = millis();
  uint8_t tmp[256];
  while (http.connected() && millis() - t0 < 15000 && got < maxLen) {
    int av = st->available();
    if (av <= 0) { if (http.getSize() > 0 && (int)got >= http.getSize()) break; delay(2); dnsPump(); continue; }
    int n = st->readBytes(tmp, min((size_t)av, min(sizeof(tmp), maxLen - got)));
    if (n <= 0) break;
    if (bin) memcpy(bin + got, tmp, n);
    else for (int i = 0; i < n; i++) out += (char)tmp[i];
    got += n;
  }
  http.end();
  if (binLen) *binLen = got;
  return got > 0;
}

static void fwRollback(const char* why) {
  const esp_partition_t* next = esp_ota_get_next_update_partition(nullptr);
  String ver = String(FIRMWARE_VERSION) + "+" + String(FW_BUILD);
  File f = LittleFS.open("/fwbad.cfg", "w");
  if (f) { f.println(ver); f.close(); }
  LittleFS.remove("/fwtrial.cfg");
  LOG("[fw] rolling back (%s)\n", why);
  if (next) esp_ota_set_boot_partition(next);
  diagLog("Switching back to the previous firmware: %s", why);
  snapshotEvents(why);
  delay(200);
  ESP.restart();
}

// Called early in setup(): count boots of a firmware that is still on trial.
static void fwTrialBoot() {
  File f = LittleFS.open("/fwtrial.cfg", "r");
  if (!f) return;
  String from = f.readStringUntil('\n'); from.trim();
  int boots = f.readStringUntil('\n').toInt();
  f.close();
  boots++;
  if (boots > 3) fwRollback("restarted 3 times on new firmware");
  f = LittleFS.open("/fwtrial.cfg", "w");
  if (f) { f.println(from); f.println(boots); f.close(); }
  fwTrial = true;
  fwTrialStartMs = millis();
  diagLog("New firmware v%s build %d on trial (boot %d), came from v%s", FIRMWARE_VERSION, FW_BUILD, boots, from.c_str());
}
static void fwTrialTick() {
  if (!fwTrial) return;
  uint32_t age = millis() - fwTrialStartMs;
  // Working = on Wi-Fi for 2 min and the internet answered at least once:
  // a device's lookup, or the board's own self-test probe (so a board that
  // nobody uses yet, e.g. router DNS not pointed at it, still confirms).
  if (WiFi.status() == WL_CONNECTED && age > 120000UL &&
      ((dAnswered[0] + dAnswered[1]) > 0 || lastUpAnswerMs != 0)) {
    LittleFS.remove("/fwtrial.cfg");
    fwTrial = false;
    diagLog("Firmware v%s build %d confirmed working", FIRMWARE_VERSION, FW_BUILD);
  } else if (age > 600000UL && WiFi.status() != WL_CONNECTED) {
    fwRollback("no Wi-Fi for 10 minutes on new firmware");
  }
}

// Returns true only when a new firmware was installed (the caller restarts).
static bool fwCheckAndInstall(bool force, bool allowOlder = false) {
  if (WiFi.status() != WL_CONNECTED) { fwStatus = "no Wi-Fi"; return false; }
  const char* prevTask = curTask;
  setTask("firmware check");
  pinOwnDns();
  releaseBloomForTls();
  bool installed = false;
  String info;
  do {
    if (!fwGetSmall(fwRel() + "firmware.json", info)) break;
    String ver = jsonField(info, "version");
    long size = jsonField(info, "size").toInt();
    if (!ver.length() || size <= 0) { fwStatus = "bad firmware.json"; break; }
    long build = jsonField(info, "build").toInt();
    fwAvailable = ver + (build ? " build " + String(build) : String("")) + (fwBeta ? " (testing)" : "");
    int cv = cmpVersion(ver, FIRMWARE_VERSION);
    // "force" in firmware.json = a rollback published for everyone: install
    // it even though it is older, as long as it differs from this one.
    bool older = cv < 0 || (cv == 0 && build < FW_BUILD);
    bool same = cv == 0 && build == FW_BUILD;
    bool takeOlder = allowOlder || jsonField(info, "force") == "true";
    if (same || (older && !takeOlder)) {
      fwStatus = "up to date (v" + String(FIRMWARE_VERSION) + " build " + String(FW_BUILD) + ")";
      break;
    }
    ver = ver + "+" + String(build);
    File bf = LittleFS.open("/fwbad.cfg", "r");
    String bad = bf ? bf.readStringUntil('\n') : String(""); if (bf) bf.close(); bad.trim();
    if (!force && bad == ver) { fwStatus = "v" + ver + " skipped (it failed before)"; break; }
    const esp_partition_t* slot = esp_ota_get_next_update_partition(nullptr);
    if (!slot || (size_t)size > slot->size) { fwStatus = "v" + ver + " too big for this layout"; break; }

    // Signature first: it's tiny, and without a good one we stop here.
    uint8_t sig[MAX_SIG_SIZE]; size_t slen = 0; String dummy;
    if (!fwGetSmall(fwRel() + "firmware.bin.sig", dummy, sig, &slen, MAX_SIG_SIZE)) break;

    WiFiClientSecure cs; HTTPClient http;
    int code = fwGet(http, cs, fwRel() + "firmware.bin");
    if (code != 200) { fwStatus = "firmware download failed: HTTP " + httpErrStr(code); break; }
    if (http.getSize() != size) { http.end(); fwStatus = "size mismatch (release still uploading?)"; break; }
    if (!Update.begin(size)) { http.end(); fwStatus = "can't start update (error " + String(Update.getError()) + ")"; break; }
    diagLog("Downloading firmware v%s (%ld KB)", ver.c_str(), size / 1024);
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
#if MBEDTLS_VERSION_NUMBER >= 0x03000000
    mbedtls_sha256_starts(&ctx, 0);
#else
    mbedtls_sha256_starts_ret(&ctx, 0);
#endif
    WiFiClient* st = http.getStreamPtr();
    static uint8_t buf[2048];
    long got = 0;
    uint32_t last = millis();
    bool wrErr = false;
    while (got < size && http.connected()) {
      int av = st->available();
      if (av <= 0) {
        if (millis() - last > 20000) break;
        dnsPump();
        delay(1);
        continue;
      }
      int n = st->readBytes(buf, min((size_t)av, sizeof(buf)));
      if (n <= 0) break;
      if (Update.write(buf, n) != (size_t)n) { wrErr = true; break; }
#if MBEDTLS_VERSION_NUMBER >= 0x03000000
      mbedtls_sha256_update(&ctx, buf, n);
#else
      mbedtls_sha256_update_ret(&ctx, buf, n);
#endif
      got += n;
      last = millis();
      dnsPump();  // keep answering lookups during the download
    }
    http.end();
    uint8_t hash[32];
#if MBEDTLS_VERSION_NUMBER >= 0x03000000
    mbedtls_sha256_finish(&ctx, hash);
#else
    mbedtls_sha256_finish_ret(&ctx, hash);
#endif
    mbedtls_sha256_free(&ctx);
    if (wrErr || got != size) { Update.abort(); fwStatus = "download cut off at " + String(got / 1024) + " KB"; break; }
    if (!ecdsaVerifyHash(hash, sig, slen, FW_PUBKEY, sizeof(FW_PUBKEY))) {
      Update.abort();
      fwStatus = "v" + ver + " REJECTED: bad signature";
      diagLog("Firmware v%s rejected: bad signature", ver.c_str());
      break;
    }
    if (!Update.end(true)) { fwStatus = "install failed (error " + String(Update.getError()) + ")"; break; }
    const esp_partition_t* running = esp_ota_get_running_partition();
    File tf = LittleFS.open("/fwtrial.cfg", "w");
    if (tf) { tf.println(String(FIRMWARE_VERSION) + "+" + String(FW_BUILD)); tf.println(0); tf.close(); (void)running; }
    LittleFS.remove("/fwbad.cfg");
    fwStatus = "installed v" + ver + ", restarting";
    diagLog("Firmware v%s installed, restarting", ver.c_str());
    installed = true;
  } while (false);
  if (!installed) { diagLog("Firmware check: %s", fwStatus.c_str()); restoreBloom(); }
  serviceTick();
  setTask(prevTask);
  return installed;
}
#else
static void fwTrialBoot() {}
static void fwTrialTick() {}
static bool fwCheckAndInstall(bool, bool = false) { fwStatus = "this board needs a USB flash for firmware updates"; return false; }
#endif

static void handleFwCheck() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  bool ok = fwCheckAndInstall(true);
  web.send(200, "text/plain", fwStatus);
  if (ok) { delay(200); restartWithLog("firmware update installed (Check now)"); }
}
// Install the previous stable version (firmware-prev), even though older.
static void handleFwRollback() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  fwRelOverride = "firmware-prev/";
  bool ok = fwCheckAndInstall(true, true);
  fwRelOverride = "";
  if (ok) diagLog("Rolled back to the previous version on request");
  web.send(200, "text/plain", ok ? fwStatus : "rollback: " + fwStatus);
  if (ok) { delay(200); restartWithLog("rolled back to the previous version"); }
}
// Recovery tests, so the self-healing can be proven on the real board:
//   hang       main loop stops -> watchdog restart in ~2 min
//   oom        RAM filled until < 6 KB free -> low-memory restart in ~30 s
//   blackhole  pretend the internet and router are silent -> Wi-Fi
//              reconnect after ~1 min, restart ~1 min later
// Each one leaves a saved log that shows up after the restart.
static void handleSelfTest() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  String k = web.arg("kind");
  if (k == "hang") {
    diagLog("Recovery test: freezing the main loop (watchdog should restart in ~2 min)");
    snapshotEvents("recovery test: hang");
    web.send(200, "text/plain", "freezing now; the board should restart by itself within about 2 minutes");
    delay(200);
    setTask("recovery test: hang");
    for (;;) { delay(1000); }  // no DNS, no watchdog feeding
  } else if (k == "oom") {
    diagLog("Recovery test: filling RAM (low-memory restart in ~30 s)");
    web.send(200, "text/plain", "filling RAM; the board should restart by itself within about a minute");
    delay(200);
    while (ESP.getFreeHeap() > 6144) { if (!malloc(512)) break; }  // leaked on purpose
  } else if (k == "blackhole") {
    simBlackhole = true;
    lastUpAnswerMs = 0;
    diagLog("Recovery test: pretending nothing answers (reconnect ~1 min, restart ~2-3 min)");
    web.send(200, "text/plain", "simulating a dead network; expect a Wi-Fi reconnect in about 1 minute and a restart about a minute later");
  } else {
    web.send(400, "text/plain", "kind must be hang, oom or blackhole");
  }
}

static void handleFwChannel() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  fwBeta = web.arg("c") == "beta";
  saveFwCfg();
  diagLog("Firmware channel: %s", fwBeta ? "testing (beta)" : "stable");
  web.send(200, "text/plain", fwBeta ? "Testing channel: this board gets every new build" : "Stable channel: only released versions");
}
static void handleFwAuto() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  fwAutoUpdate = !fwAutoUpdate;
  saveFwCfg();
  diagLog("Firmware auto-update %s", fwAutoUpdate ? "on" : "off");
  web.send(200, "text/plain", fwAutoUpdate ? "Firmware auto-update ON" : "Firmware auto-update OFF");
}

// ---- WiFi config (WiFiManager captive portal) ----
static bool loadWifiCfg(String& ssid, String& pass) {
  File f = LittleFS.open("/wifi.cfg", "r");
  if (!f) return false;
  ssid = f.readStringUntil('\n'); ssid.trim();
  pass = f.readStringUntil('\n'); pass.trim();
  f.close();
  return ssid.length() > 0;
}
static void saveWifiCfg(const String& ssid, const String& pass) {
  File f = LittleFS.open("/wifi.cfg", "w");
  if (!f) return;
  f.println(ssid); f.println(pass); f.close();
}

static uint8_t lastConnectReason = 0;
// Network seen, but it refused us: almost always a wrong password.
static bool reasonIsAuthFail(uint8_t r) { return r == 2 || r == 15 || r == 202 || r == 204; }

static bool connectWiFi() {
  String ssid, pass;
  bool hasCfg = loadWifiCfg(ssid, pass);

  // Try saved config first, then secrets.h
  const char* trySsid = nullptr;
  const char* tryPass = nullptr;
  if (hasCfg) { trySsid = ssid.c_str(); tryPass = pass.c_str(); }
  else if (String(WIFI_SSID) != "YOUR_WIFI_SSID") { trySsid = WIFI_SSID; tryPass = WIFI_PASS; }

  if (!trySsid) return false;

  // Clean (re)associate: leftover state from a stale association causes the
  // "CCMP replay detected" storms and endless connect-failed loops seen on
  // TP-Link routers after they reboot or rekey (fix from upstream v1.2.x).
  WiFi.persistent(false);
  WiFi.setAutoReconnect(true);
  WiFi.setHostname("c3adblock");
  WiFi.disconnect(false, true);
  delay(100);
  WiFi.mode(WIFI_STA);
  // Radio always on (no modem sleep). With MIN_MODEM the radio napped
  // between router beacons, so every lookup waited for the next beacon and
  // the router had to hold packets for us; a burst of lookups (YouTube,
  // Google pages fire dozens at once) could overflow that and be lost.
  // Costs a few degrees of idle temperature, which the C3 handles fine.
  WiFi.setSleep(WIFI_PS_NONE);
  WiFi.begin(trySsid, tryPass);
  applyTxPower(txPowerSetting);
  WiFi.setSleep(WIFI_PS_NONE);  // begin() can reset it on some cores
  LOG("WiFi: connecting to %s", trySsid);
  uint32_t t0 = millis();
  while (WiFi.status() != WL_CONNECTED && (millis() - t0) < 15000) {
    delay(300); Serial.print(".");
  }
  if (WiFi.status() == WL_CONNECTED) {
    applyTxPower(txPowerSetting);
    pinOwnDns();
    LOGN("\nWiFi up: " + WiFi.localIP().toString());
    return true;
  }
  lastConnectReason = dWifiLastReason;  // before our own disconnect overwrites it
  LOG("\nWiFi connect failed: %s (reason %u)\n", wifiReasonStr(lastConnectReason), (unsigned)lastConnectReason);
  WiFi.disconnect();
  return false;
}

// ---- captive portal ----
static WiFiUDP captiveDns;

static void handleCaptiveDns() {
  int sz = captiveDns.parsePacket();
  if (sz <= 0) return;
  IPAddress cip = captiveDns.remoteIP();
  uint16_t cport = captiveDns.remotePort();
  int qlen = captiveDns.read(dnsBuf, sizeof(dnsBuf));
  if (qlen < 13) return;
  // Respond to all A queries with 192.168.4.1
  dnsBuf[2] = 0x81; dnsBuf[3] = 0x80;
  dnsBuf[6] = 0; dnsBuf[7] = 1;
  dnsBuf[8] = 0; dnsBuf[9] = 0; dnsBuf[10] = 0; dnsBuf[11] = 0;
  char domain[256]; uint16_t qtype; int qend;
  parseQuery(dnsBuf, qlen, domain, &qtype, &qend);
  if (qtype == 1) {
    uint8_t ans[] = {0xC0,0x0C, 0,1, 0,1, 0,0,0,60, 0,4, 192,168,4,1};
    memcpy(dnsBuf + qend, ans, sizeof(ans));
    captiveDns.beginPacket(cip, cport);
    captiveDns.write(dnsBuf, qend + sizeof(ans));
    captiveDns.endPacket();
  } else if (qtype == 28) {
    // AAAA: portal is IPv4-only — send NODATA (NOERROR, no answers) so
    // clients fail over to IPv4 immediately instead of timing out.
    captiveDns.beginPacket(cip, cport);
    captiveDns.write(dnsBuf, qend);
    captiveDns.endPacket();
  }
}

static bool hasSavedWifi() {
  String ss, pp;
  return loadWifiCfg(ss, pp) || String(WIFI_SSID) != "YOUR_WIFI_SSID";
}

// HTML escaping for the setup page (scanned network names are untrusted).
static String htmlEscape(const String& in) {
  String o;
  o.reserve(in.length());
  for (unsigned i = 0; i < in.length(); i++) {
    char ch = in[i];
    switch (ch) {
      case '&': o += "&amp;"; break;
      case '<': o += "&lt;"; break;
      case '>': o += "&gt;"; break;
      case '"': o += "&quot;"; break;
      case '\'': o += "&#39;"; break;
      default: o += ch;
    }
  }
  return o;
}
static String portalOpts;
static String portalPage() {
  String html = FPSTR(PORTAL_HTML);
  html.replace("<!--OPTS-->", portalOpts);
  return html;
}

static void runCaptivePortal() {
  // If a network is already saved (e.g. after a power cut the board booted
  // before the router's WiFi was up), keep trying it in the background while
  // the setup AP is offered. As soon as the saved network is back and nobody
  // is using the setup page, reboot into normal ad-blocking mode.
  String bgSsid, bgPass;
  bool bgRetry = loadWifiCfg(bgSsid, bgPass);
  if (!bgRetry && String(WIFI_SSID) != "YOUR_WIFI_SSID") { bgSsid = WIFI_SSID; bgPass = WIFI_PASS; bgRetry = true; }
  // Stop the station side from searching on its own. A station that is
  // looking for a missing network hops across channels nonstop, which keeps
  // knocking the setup AP off the air so phones can't join it. Background
  // retries below are short, spaced out, and skipped while a phone is on.
  setTask("setup portal");
  // List nearby networks so the name can be picked instead of typed (phones
  // like to autofill the wrong thing into a free-text box).
  WiFi.mode(WIFI_STA);
  delay(200);
  int nets = 0;
  for (int attempt = 1; attempt <= 3 && nets <= 0; attempt++) {
    if (attempt > 1) delay(700);
    nets = WiFi.scanNetworks();
    LOG("[setup] scan %d/3: %d networks\n", attempt, nets);
  }
  portalOpts = "";
  for (int i = 0; i < nets && i < 20; i++) {
    String sn = WiFi.SSID(i);
    if (!sn.length() || portalOpts.indexOf(">" + htmlEscape(sn) + "<") >= 0) continue;  // hidden / duplicate
    portalOpts += "<option value=\"" + htmlEscape(sn) + "\">" + htmlEscape(sn) + "</option>";
  }
  WiFi.scanDelete();
  WiFi.setAutoReconnect(false);
  WiFi.disconnect();
  WiFi.mode(bgRetry ? WIFI_AP_STA : WIFI_AP);
  WiFi.softAP("C3AdBlock-Setup");
  applyTxPower(txPowerSetting);
  LOGN("\n[captive] AP: C3AdBlock-Setup — connect and open http://192.168.4.1");
  captiveDns.begin(53);
  web.on("/", []() { web.send(200, "text/html", portalPage()); });
  auto portalRedirect = []() { web.sendHeader("Location", "http://192.168.4.1/", true); web.send(302, "text/plain", ""); };
  web.on("/generate_204", []() { web.send(204); });  // Android
  web.on("/connecttest.txt", portalRedirect);        // Windows
  web.on("/redirect", portalRedirect);               // Windows
  web.on("/ncsi.txt", portalRedirect);               // Windows
  web.on("/hotspot-detect.html", portalRedirect);    // iOS / macOS
  web.on("/library/test/success.html", portalRedirect);  // iOS
  web.onNotFound([]() { web.send(200, "text/html", portalPage()); });
  web.on("/save-wifi", HTTP_POST, []() {
    String ssid = web.arg("ssid"); ssid.trim();   // typed name wins
    if (!ssid.length()) ssid = web.arg("pick");   // otherwise the picked one
    String pass = web.arg("pass");
    if (ssid.length() == 0) { web.send(400, "text/html", "<h1>Missing Wi-Fi name</h1><p><a href=/>Back</a></p>"); return; }
    saveWifiCfg(ssid, pass);
    web.send(200, "text/html", "<meta name=viewport content='width=device-width,initial-scale=1'><h1>Saved! Restarting...</h1><p>Joining <b>" + htmlEscape(ssid) +
             "</b>. Switch your phone back to your Wi-Fi, then open <b>c3adblock.local</b>. If the name was wrong, the setup network comes back in about 4 minutes.</p>");
    delay(1500);
    ESP.restart();
  });
  web.begin();

  // Background retry of the saved network: one 12 s attempt every 60 s,
  // only while no phone is connected to the setup AP. Between attempts the
  // station is idle, so the AP stays on its channel and phones can join.
  const uint32_t RETRY_GAP_MS = 60000UL, RETRY_WINDOW_MS = 12000UL;
  uint32_t lastTry = millis();
  bool trying = false;
  uint32_t tryStart = 0;
  while (true) {
    web.handleClient();
    handleCaptiveDns();
    if (bgRetry) {
      int phones = WiFi.softAPgetStationNum();
      if (!trying) {
        if (phones == 0 && millis() - lastTry > RETRY_GAP_MS) {
          LOG("[captive] retrying saved WiFi \"%s\"...\n", bgSsid.c_str());
          WiFi.begin(bgSsid.c_str(), bgPass.c_str());
          trying = true;
          tryStart = millis();
        }
      } else if (WiFi.status() == WL_CONNECTED) {
        if (phones == 0) {
          LOGN("[captive] saved WiFi is back — rebooting into normal mode");
          delay(500);
          ESP.restart();
        }
      } else if (phones > 0 || millis() - tryStart > RETRY_WINDOW_MS) {
        // Not found (or a phone just joined): stop searching so the AP is stable.
        WiFi.disconnect();
        trying = false;
        lastTry = millis();
        if (phones == 0) LOGN("[captive] saved WiFi not found; setup network stays up");
      }
    }
    delay(2);
  }
}

// ---- DHCP config persistence ----
static void loadDhcpCfg() {
  File f = LittleFS.open("/dhcp.cfg", "r");
  if (!f) return;
  String v = f.readStringUntil('\n'); v.trim();
  dhcpEnabled = (v == "1");
  f.close();
}
static void saveDhcpCfg() {
  File f = LittleFS.open("/dhcp.cfg", "w");
  if (!f) return;
  f.println(dhcpEnabled ? "1" : "0");
  f.close();
}

// ---- setup / loop ----
void setup() {
  Serial.begin(115200);
  delay(300);
  LOGN("\n[c3-adblock] booting");

  if (!LittleFS.begin(true)) LOGN("LittleFS FAILED");
  diagBoot();
  WiFi.onEvent(onWifiDisconnected, ARDUINO_EVENT_WIFI_STA_DISCONNECTED);
  loadFwCfg();
  LOG("[c3-adblock] v%s build %d, %s channel\n", FIRMWARE_VERSION, FW_BUILD, fwBeta ? "testing" : "stable");
  diagLog("Running v%s build %d (%s channel)", FIRMWARE_VERSION, FW_BUILD, fwBeta ? "testing" : "stable");
  fwTrialBoot();  // may switch back to the previous firmware and restart

  // Hold BOOT (GPIO9) while plugging in: forget Wi-Fi, go straight to setup.
  pinMode(9, INPUT_PULLUP);
  if (digitalRead(9) == LOW) {
    delay(60);
    if (digitalRead(9) == LOW) {
      LittleFS.remove("/wifi.cfg");
      diagLog("BOOT held at power-on: forgot Wi-Fi");
    }
  }

  loadAuth();
  loadCustom();
  loadBanned();
  loadUpdateCfg();
  loadDhcpCfg();
  loadTxPowerCfg();
  loadSigReq();
  loadCnameCfg();
  reopenBlocklist();
  LOG("[cfg] custom:%d banned:%d auth:%s txpower:%s\n", numCustom, numBanned, authPassword.c_str(), txPowerSetting.c_str());
  LOGN("[cfg] dashboard password: " + authPassword);

  if (!connectWiFi()) {
    // A wrong password shows up as an auth failure: two of those and the
    // setup network opens (~30 s). "Network not found" usually means the
    // router is still starting after a power cut: 3 more tries (~1 min),
    // then the setup network, which keeps retrying the saved Wi-Fi every
    // minute and switches back by itself as soon as it's there.
    if (hasSavedWifi()) {
      int authFails = reasonIsAuthFail(lastConnectReason) ? 1 : 0;
      for (int i = 0; i < 3 && WiFi.status() != WL_CONNECTED && authFails < 2; i++) {
        LOG("[wifi] retry %d/3 in 5 s\n", i + 1);
        delay(5000);
        if (!connectWiFi() && reasonIsAuthFail(lastConnectReason)) authFails++;
      }
      if (WiFi.status() != WL_CONNECTED)
        diagLog("Couldn't join saved Wi-Fi (%s), opening setup network", wifiReasonStr(lastConnectReason));
    }
    if (WiFi.status() != WL_CONNECTED) {
#ifndef SINGLE_APP
      if (fwTrial) fwRollback("no Wi-Fi on new firmware");
#endif
      runCaptivePortal();  // blocks forever (reboots on save or when WiFi returns)
      return;
    }
  }

  // Wall-clock time for the Health log and the night-time update window.
  // India Standard Time; the board works the same without it.
  configTzTime("IST-5:30", "pool.ntp.org", "time.google.com");
  diagLog("Wi-Fi up: %s, signal %d dBm", WiFi.localIP().toString().c_str(), (int)WiFi.RSSI());

  if (MDNS.begin("c3adblock")) {
    MDNS.addService("http", "tcp", 80);
    LOGN("dashboard: http://c3adblock.local");
  }

  dnsServer.begin(DNS_PORT);
  upstream.begin(0);
  tcpUpstream.begin(0);
  tcpDnsServer.begin();
  web.collectHeaders(COLLECTED_HEADERS, sizeof(COLLECTED_HEADERS) / sizeof(char*));
  web.on("/", handleRoot);
  web.on("/stats.json", handleStats);
  web.on("/health.json", handleHealth);
  web.on("/healthreset", handleHealthReset);
  web.on("/fwcheck", handleFwCheck);
  web.on("/fwauto", handleFwAuto);
  web.on("/fwchannel", handleFwChannel);
  web.on("/fwrollback", handleFwRollback);
  web.on("/selftest", handleSelfTest);
  web.on("/pause", handlePause);
  web.on("/resume", handleResume);
  web.on("/ban", handleBan);
  web.on("/addblock", handleAddBlock);
  web.on("/unblock", handleUnblock);
  web.on("/upload", HTTP_POST, handleUploadDone, handleUpload);
  web.on("/update", HTTP_POST, handleFwUpdateDone, handleFwUpload);
  web.on("/fetchnow", []() {
    if (!checkAuth()) { requireAuth(); return; }
    if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
    fetchBlocklist(updateUrl);
    web.send(200, "text/plain", updateStatus);
  });
  web.on("/setupdate", []() {
    if (!checkAuth()) { requireAuth(); return; }
    if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
    if (web.hasArg("u")) { updateUrl = web.arg("u"); normalizeUpdateUrl(updateUrl); }
    if (web.hasArg("h")) { updateIntervalH = web.arg("h").toInt(); if (updateIntervalH < 1) updateIntervalH = 1; }
    if (web.hasArg("a")) autoUpdate = web.arg("a") != "0";
    if (web.hasArg("hr")) updateHour = constrain(web.arg("hr").toInt(), 0, 23);
    diagLog("Auto-update %s, every %lu h, from %02d:00", autoUpdate ? "on" : "off",
            (unsigned long)updateIntervalH, updateHour);
    saveUpdateCfg();
    web.send(200, "text/plain", "ok");
  });
  web.on("/settxpower", []() {
    if (!checkAuth()) { requireAuth(); return; }
    if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
    if (web.hasArg("p")) {
      String p = web.arg("p");
      if (applyTxPower(p)) {
        saveTxPowerCfg();
        web.send(200, "text/plain", "ok");
        return;
      }
    }
    web.send(400, "text/plain", "invalid power level");
  });
  web.on("/dhcp", handleDhcpToggle);
  web.on("/setwifi", HTTP_POST, handleSetWifi);
  web.on("/sigrequire", handleSigRequire);
  web.on("/cname", handleCnameToggle);
  web.begin();

  ArduinoOTA.setHostname("c3adblock");
#ifdef SINGLE_APP
  LOGN("single-app build: network firmware OTA disabled (flash over USB)");
#else
  // Network flashing (espota) needs the dashboard password, so nobody else
  // on the Wi-Fi can push firmware to the board.
  ArduinoOTA.setPassword(authPassword.c_str());
  // Our own mDNS (c3adblock.local + http service) is set up above; keep
  // ArduinoOTA away from it so pausing OTA for downloads can't tear it down.
  ArduinoOTA.setMdnsEnabled(false);
  ArduinoOTA.begin();
#endif

  if (dhcpEnabled) {
    initDhcpPool();
    dhcpSock.begin(DHCP_PORT);
    LOGN("DHCP server enabled on :67");
  }

  LOGN("DNS :53 (UDP+TCP) + dashboard :80 + OTA up");
  setTask("running");
  lastServiceMs = millis();
  // Watchdog: if the main loop stops being serviced for 2 minutes (a hang),
  // the chip restarts and the next start logs what it was doing then.
#if ESP_IDF_VERSION_MAJOR < 5
  esp_task_wdt_init(120, true);
  if (esp_task_wdt_add(NULL) == ESP_OK) wdtOn = true;
#endif
  // The clean (re)associate at boot fires one disconnect event: not a drop.
  dWifiDrops = 0; dWifiDropFlag = false; dWifiDownSinceMs = 0;
}

// Re-bind everything tied to the Wi-Fi interface after it comes back:
// UDP sockets and mDNS can stop receiving across an outage even after the
// link reports connected again (fix from upstream).
static void rebindNetServices() {
  dnsServer.stop();
  upstream.stop();
  tcpUpstream.stop();
  if (tcpDnsClient) tcpDnsClient.stop();
  dnsServer.begin(DNS_PORT);
  upstream.begin(0);
  tcpUpstream.begin(0);
  tcpDnsServer.begin();
  if (dhcpEnabled) { dhcpSock.stop(); initDhcpPool(); dhcpSock.begin(DHCP_PORT); }
  MDNS.end();
  if (MDNS.begin("c3adblock")) MDNS.addService("http", "tcp", 80);
  pinOwnDns();
  // Upstream replies to the old socket are gone: let those lookups be
  // answered by the device's own retry instead of waiting out the timeout.
  for (int i = 0; i < MAX_PENDING; i++) pending[i].active = false;
  pendingCount = 0;
}

// Wi-Fi can end up "connected" on the board while the router no longer
// passes its traffic: lookups stop being answered, every site fails, and the
// offline restart never fires. When no upstream answer arrived for 30 s,
// probe both resolvers for example.com every 30 s. After two silent probes
// (~1 min) check whether the router itself still answers:
//   router answers  -> the internet line is down, not the board: wait
//                      (restarting wouldn't help), log it once
//   router silent   -> the board's Wi-Fi is wedged: reconnect; still silent
//                      two probes later (~1 min more) -> restart
// So a wedged board is back within about 2-3 minutes.
static bool routerReachable() {
  if (simBlackhole) return false;
  IPAddress gw = WiFi.gatewayIP();
  if (gw == IPAddress(0, 0, 0, 0)) return false;
  WiFiClient t;
  errno = 0;
  bool ok = t.connect(gw, 80, 2000);  // the router's own web page
  int e = errno;
  t.stop();
  // A refused connection still proves the router answered (some routers
  // keep port 80 closed); only silence means the link is gone.
  return ok || e == ECONNREFUSED || e == ECONNRESET;
}
static void netSelfTest() {
  static uint32_t lastNetTestMs = 0;
  static bool ispDownLogged = false;
  uint32_t now = millis();
  if (now - lastNetTestMs < 30000UL) return;
  lastNetTestMs = now;
  if (WiFi.status() != WL_CONNECTED) return;  // the offline restart covers this
  if (!simBlackhole && now - lastUpAnswerMs < 30000UL) {  // real lookups are being answered
    if (netFails >= 2) diagLog("Self-test: internet answers again");
    netFails = 0; netTestWaiting = false; ispDownLogged = false;
    return;
  }
  if (netTestWaiting) {
    netTestWaiting = false;
    netFails++;
    if (netFails >= 2) {
      setTask("network check");
      bool router = routerReachable();
      serviceTick();
      setTask("running");
      if (router) {
        if (!ispDownLogged) { diagLog("Self-test: router answers but the internet doesn't (internet line down?)"); ispDownLogged = true; }
        netFails = 2;  // keep watching, no action
      } else if (netFails == 2) {
        diagLog("Self-test: router not reachable, reconnecting Wi-Fi");
        setTask("Wi-Fi self-heal");
        WiFi.disconnect();
        delay(200);
        connectWiFi();
        rebindNetServices();
        serviceTick();
        setTask("running");
      } else if (netFails >= 4) {
        restartWithLog("router not reachable after a Wi-Fi reconnect (self-test)");
      }
    }
  }
  uint8_t q[29] = {0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
                   7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1};
  netTestId = newUpstreamId();
  q[0] = netTestId >> 8; q[1] = netTestId & 0xFF;
  for (int k = 0; k < 2 && !simBlackhole; k++) {
    upstream.beginPacket(UPS[k], 53);
    upstream.write(q, sizeof(q));
    upstream.endPacket();
  }
  netTestWaiting = true;
}

static bool inNightWindow() {
  if (!timeValid()) return true;
  time_t t = time(nullptr);
  struct tm lt; localtime_r(&t, &lt);
  return (lt.tm_hour - updateHour + 24) % 24 < 3;
}
static bool inUpdateWindow() {
  if (numHashes == 0 || updateIntervalH < 24 || !timeValid()) return true;
  time_t t = time(nullptr);
  struct tm lt; localtime_r(&t, &lt);
  int h = (lt.tm_hour - updateHour + 24) % 24;
  return h < 3;
}

void loop() {
#ifndef SINGLE_APP
  ArduinoOTA.handle();
#endif
  setTask("dashboard");
  web.handleClient();
  serviceTick();
  setTask("running");
  bool busy = false;
  int pendBefore = pendingCount;
  uint32_t qBefore = totalAllowed + totalBlocked;
  dnsPump();
  if (pendingCount != pendBefore || totalAllowed + totalBlocked != qBefore) busy = true;
  setTask("TCP DNS");
  if (handleTcpDns()) busy = true;
  setTask("running");
  if (dhcpEnabled && handleDhcp()) busy = true;

  static uint32_t lastSecMs = 0;
  if (millis() - lastSecMs >= 1000) {
    lastSecMs = millis();
    rtcUptimeS = millis() / 1000;
    fwTrialTick();
    netSelfTest();
    // Out of memory, the Wi-Fi stack and sockets start failing quietly (the
    // board looks alive but answers nothing). Under 8 KB free for 30 s in a
    // row: save the log and restart. Short dips (downloads) are ignored.
    static uint32_t lowMemSince = 0;
    if (ESP.getFreeHeap() < 8192) {
      if (!lowMemSince) { lowMemSince = millis(); diagLog("Free RAM low: %u bytes", (unsigned)ESP.getFreeHeap()); }
      else if (millis() - lowMemSince > 30000UL) restartWithLog("free RAM under 8 KB for 30 s");
    } else {
      lowMemSince = 0;
    }
    static uint32_t lastSnapMs = 0, lastSnapTotal = 0;
    if (millis() - lastSnapMs >= 600000UL && diagEvTotal != lastSnapTotal) {
      lastSnapMs = millis(); lastSnapTotal = diagEvTotal;
      snapshotEvents("periodic");
    }
    if (!blockingOn && resumeAt && (int32_t)(millis() - resumeAt) >= 0) {
      blockingOn = true; resumeAt = 0;
      diagLog("Blocking resumed (pause ended)");
    }
    // Hold BOOT for 5 s while running: forget Wi-Fi and open the setup
    // network (for moving the board to another Wi-Fi or fixing a typo).
    static uint8_t bootHeldS = 0;
    if (digitalRead(9) == LOW) {
      if (++bootHeldS >= 5) {
        LittleFS.remove("/wifi.cfg");
        restartWithLog("BOOT held 5 s: forgot Wi-Fi");
      }
    } else {
      bootHeldS = 0;
    }
    static uint32_t lastDnsPinMs = 0;
    if (WiFi.status() == WL_CONNECTED && millis() - lastDnsPinMs >= 60000UL) {
      lastDnsPinMs = millis();
      pinOwnDns();  // a DHCP renewal can put the router's DNS back
    }
  }

  // Wi-Fi drops are counted in the event callback; log them here.
  if (dWifiDropFlag) {
    dWifiDropFlag = false;
    if (!dWifiDownSinceMs) dWifiDownSinceMs = millis();
    diagLog("Wi-Fi lost: %s (reason %u), signal was %d dBm", wifiReasonStr(dWifiLastReason),
            (unsigned)dWifiLastReason, (int)WiFi.RSSI());
  }
  if (dWifiDownSinceMs && WiFi.status() == WL_CONNECTED && WiFi.localIP() != IPAddress(0, 0, 0, 0)) {
    diagLog("Wi-Fi back after %lu s", (unsigned long)((millis() - dWifiDownSinceMs) / 1000));
    dWifiDownSinceMs = 0;
    rebindNetServices();  // sockets + mDNS go deaf across an outage
  }
  // A radio that stays offline ~2 min is usually wedged (a rebooting router
  // is back within that time, and the core reconnects on its own before).
  {
    static uint32_t offlineSince = 0;
    if (WiFi.status() == WL_CONNECTED) offlineSince = 0;
    else if (!offlineSince) offlineSince = millis();
    else if (millis() - offlineSince > 120000UL) {
      restartWithLog("no Wi-Fi for 2 min, recovering the radio");
    }
  }

  // Reconnect WiFi if the AP/router rebooted (connectWiFi() only ran at boot).
  // Throttled so a down network doesn't busy-loop; DNS is broken while
  // offline anyway, so a blocking 15 s retry here is acceptable.
  if (WiFi.status() != WL_CONNECTED) {
    static uint32_t lastRetryMs = 0;
    uint32_t nowW = millis();
    if (nowW - lastRetryMs >= 10000UL) {
      lastRetryMs = nowW;
      busy = true;
      setTask("Wi-Fi reconnect");
      if (connectWiFi() && dhcpEnabled) initDhcpPool();  // IP may have changed
      serviceTick();
      setTask("running");
    }
  }

  // Track DNS activity for idle-gated remote fetch (set in handleDns/pollUpstream)
  if (pendingCount > 0) lastDnsActivityMs = millis();

  // Idle-gated remote blocklist auto-update (only when DNS has been quiet).
  // NOTE: the fetch itself still blocks DNS for several seconds while the
  // HTTPS download runs — gating only defers the start. Schedule off-peak.
  // An empty blocklist retries every 60 s so a fresh device self-heals.
  if (autoUpdate && updateUrl.length()) {
    uint32_t now = millis();
    uint32_t intervalMs = (numHashes == 0) ? 60000UL : updateIntervalH * 3600000UL;
    if (lastCheckMs == 0) {
      // Boot: fetch soon when empty, otherwise wait a full interval.
      lastCheckMs = (numHashes == 0) ? (now - intervalMs) : now;
    } else if ((now - lastCheckMs) >= intervalMs &&
               (now - lastDnsActivityMs) >= REMOTE_FETCH_IDLE_MS &&
               inUpdateWindow()) {
      lastCheckMs = now;
      fetchBlocklist(updateUrl);
    }
  }

#ifndef SINGLE_APP
  // Nightly firmware check (after the blocklist, same window). Without a
  // clock: 15 min after boot, then every 20 h.
  if (fwAutoUpdate && !fwTrial && WiFi.status() == WL_CONNECTED) {
    uint32_t now = millis();
    bool due = lastFwCheckMs == 0 ? now > 900000UL : (now - lastFwCheckMs) >= 20UL * 3600000UL;
    if (due && inNightWindow() && (now - lastDnsActivityMs) >= REMOTE_FETCH_IDLE_MS) {
      lastFwCheckMs = now;
      if (fwCheckAndInstall(false)) restartWithLog("nightly firmware update installed");
    }
  }
#endif

  // Yield CPU to FreeRTOS idle task when there is no active traffic.
  // This allows the RISC-V core to enter the low-power WFI sleep state.
  // Combined with WIFI_PS_MIN_MODEM (see connectWiFi) this is the main idle
  // cooler; TX power alone only affects TX bursts.
  if (!busy) {
    delay(1);
  }
}
