/*
  Pico W hardware password manager  (v2)
  ---------------------------------------------------------------
  Board : Raspberry Pi Pico W (Earle Philhower "arduino-pico" core)
  Libs  : U8g2 (Library Manager). EEPROM, Keyboard and BearSSL ship with the core.
  Wiring: OLED  VCC->3V3, GND->GND, SDA->GP4, SCK->GP5
          Buttons (other leg to GND): UP=GP10, DOWN=GP11, SELECT=GP12

  First boot : set a 4-digit PIN (twice).
  Profile screen (one profile per screen):
    UP / DOWN   = previous / next profile (hold to scroll fast)
    SELECT tap  = type the password
    SELECT hold = type username, Tab, password (no Enter)
  PIN entry: UP/DOWN change digit, SELECT tap = next digit,
             SELECT hold = delete last digit.
  If the screen is dimmed or off, the first button press only wakes it.

  Adding profiles: with ENABLE_SERIAL_ADMIN 1, open the Serial Monitor
  (115200, "Newline") while unlocked and type: add / list / del N
  Set ENABLE_SERIAL_ADMIN to 0 and re-upload once you are done.
*/

#include <Wire.h>
#include <EEPROM.h>
#include <Keyboard.h>
#include <U8g2lib.h>
#include <bearssl/bearssl.h>

// ======================= configuration =======================
#define ENABLE_SERIAL_ADMIN 1   // 1 = Serial Monitor can add/list/delete profiles
#define RELOCK_AFTER_TYPING 0   // 1 = lock (wipe key from RAM) right after every typing
#define OLED_ADDR           0x3C

static const uint8_t  PIN_UP = 10, PIN_DOWN = 11, PIN_SELECT = 12;  // change to 14/15/16 if you rewire
static const uint8_t  PIN_LEN         = 4;
static const uint8_t  MAX_TRIES       = 5;
static const uint32_t PBKDF2_ITERS    = 4096;
static const uint32_t IDLE_LOCK_MS    = 30000;   // auto-lock after this much inactivity
static const uint32_t LONG_PRESS_MS   = 750;
static const uint32_t DEBOUNCE_MS     = 25;
static const uint32_t REPEAT_DELAY_MS = 500;     // hold UP/DOWN this long, then auto-repeat
static const uint32_t REPEAT_MS       = 150;

// OLED burn-in protection
static const uint32_t DIM_AFTER_MS    = 10000;   // dim after 10 s without a button press
static const uint32_t BLANK_AFTER_MS  = 60000;   // screen off after 60 s
static const uint8_t  CONTRAST_FULL   = 200;
static const uint8_t  CONTRAST_DIM    = 8;

#define MAX_ACCOUNTS 20
#define LABEL_LEN    16          // stored in clear, also used as GCM AAD
#define USER_LEN     32          // up to 31 chars
#define PASS_LEN     48          // up to 47 chars
#define CRED_LEN     (USER_LEN + PASS_LEN)
#define EEPROM_SIZE  4096
#define VAULT_MAGIC  0x50574D31UL  // "PWM1"

// ======================= types =======================
struct Record {
  char    label[LABEL_LEN];
  uint8_t iv[12];
  uint8_t ct[CRED_LEN];      // AES-256-GCM(username[32] | password[48])
  uint8_t tag[16];
};

struct Vault {
  uint32_t magic;
  uint8_t  count;
  uint8_t  failed;           // wrong-PIN counter, committed BEFORE each check
  uint8_t  pad[2];
  uint8_t  salt[16];
  uint8_t  cIv[12];
  uint8_t  cCt[16];          // encrypted "VAULT_VERIFY_OK!"
  uint8_t  cTag[16];
  Record   rec[MAX_ACCOUNTS];
};

enum Event { EV_NONE, EV_UP, EV_DOWN, EV_SEL, EV_SEL_LONG };
enum { DISP_FULL = 0, DISP_DIM = 1, DISP_OFF = 2 };

struct Btn {
  uint8_t  pin;
  bool     stable;
  bool     lastRaw;
  bool     longFired;
  bool     ignore;           // press that only woke the screen
  uint32_t lastChange;
  uint32_t pressedAt;
  uint32_t lastRepeat;
};

static_assert(sizeof(Vault) <= EEPROM_SIZE, "Vault does not fit in EEPROM area");

// ======================= globals =======================
U8G2_SH1106_128X64_NONAME_F_HW_I2C u8g2(U8G2_R0, U8X8_PIN_NONE);

static Vault    vault;
static uint8_t  sessionKey[32];
static bool     unlocked = false;
static uint32_t lastActivity = 0;     // any button edge or serial command
static uint8_t  dispState = DISP_FULL;
static int      sel = 0;
static bool     dirty = true;
static uint32_t lastDrawSec = 0xFFFFFFFFUL;

static char     detailUser[USER_LEN]; // username of the profile on screen (plain text)
static int      detailIdx = -1;

static Btn btns[3] = {
  {PIN_UP,     false, false, false, false, 0, 0, 0},
  {PIN_DOWN,   false, false, false, false, 0, 0, 0},
  {PIN_SELECT, false, false, false, false, 0, 0, 0},
};

static const char CANARY[17] = "VAULT_VERIFY_OK!";   // 16 bytes + NUL

// ======================= helpers =======================
static void secureZero(void *p, size_t n) {
  volatile uint8_t *v = (volatile uint8_t *)p;
  while (n--) *v++ = 0;
  __asm volatile("" ::: "memory");
}

static void randomBytes(uint8_t *out, size_t n) {
  for (size_t i = 0; i < n; i += 4) {
    uint32_t r = rp2040.hwrand32();
    size_t c = (n - i < 4) ? (n - i) : 4;
    memcpy(out + i, &r, c);
  }
}

static bool vaultValid() { return vault.magic == VAULT_MAGIC; }

static void saveVault() {
  EEPROM.put(0, vault);
  EEPROM.commit();
}

// ======================= crypto =======================
// PBKDF2-HMAC-SHA256, single 32-byte output block, built on BearSSL's HMAC.
static void deriveKey(const char *pin, const uint8_t salt[16], uint8_t out[32]) {
  br_hmac_key_context kc;
  br_hmac_context hc;
  uint8_t u[32], t[32];

  br_hmac_key_init(&kc, &br_sha256_vtable, pin, strlen(pin));

  // U1 = HMAC(P, salt || INT_32_BE(1))
  const uint8_t one[4] = {0, 0, 0, 1};
  br_hmac_init(&hc, &kc, 0);
  br_hmac_update(&hc, salt, 16);
  br_hmac_update(&hc, one, 4);
  br_hmac_out(&hc, u);
  memcpy(t, u, 32);

  for (uint32_t i = 1; i < PBKDF2_ITERS; i++) {
    br_hmac_init(&hc, &kc, 0);
    br_hmac_update(&hc, u, 32);
    br_hmac_out(&hc, u);
    for (int j = 0; j < 32; j++) t[j] ^= u[j];
  }

  memcpy(out, t, 32);
  secureZero(u, sizeof u);
  secureZero(t, sizeof t);
  secureZero(&kc, sizeof kc);
  secureZero(&hc, sizeof hc);
}

// AES-256-GCM, 96-bit IV, 128-bit tag. Encrypts data in place.
static void gcmEncrypt(const uint8_t key[32], const uint8_t iv[12],
                       const uint8_t *aad, size_t aadLen,
                       uint8_t *data, size_t len, uint8_t tag[16]) {
  br_aes_ct_ctr_keys bc;
  br_gcm_context gc;
  br_aes_ct_ctr_init(&bc, key, 32);
  br_gcm_init(&gc, &bc.vtable, br_ghash_ctmul32);
  br_gcm_reset(&gc, iv, 12);
  if (aadLen) br_gcm_aad_inject(&gc, aad, aadLen);
  br_gcm_flip(&gc);
  br_gcm_run(&gc, 1, data, len);
  br_gcm_get_tag(&gc, tag);
  secureZero(&bc, sizeof bc);
  secureZero(&gc, sizeof gc);
}

// Decrypts in place, then checks the tag. On failure the buffer is zeroed.
static bool gcmDecrypt(const uint8_t key[32], const uint8_t iv[12],
                       const uint8_t *aad, size_t aadLen,
                       uint8_t *data, size_t len, const uint8_t tag[16]) {
  br_aes_ct_ctr_keys bc;
  br_gcm_context gc;
  br_aes_ct_ctr_init(&bc, key, 32);
  br_gcm_init(&gc, &bc.vtable, br_ghash_ctmul32);
  br_gcm_reset(&gc, iv, 12);
  if (aadLen) br_gcm_aad_inject(&gc, aad, aadLen);
  br_gcm_flip(&gc);
  br_gcm_run(&gc, 0, data, len);
  bool ok = (br_gcm_check_tag(&gc, tag) == 1);
  secureZero(&bc, sizeof bc);
  secureZero(&gc, sizeof gc);
  if (!ok) secureZero(data, len);
  return ok;
}

// ======================= buttons =======================
// A press while the screen is dimmed/off only wakes it (the press is ignored).
static Event pollButtons() {
  uint32_t now = millis();
  Event ev = EV_NONE;
  for (int i = 0; i < 3; i++) {
    Btn &b = btns[i];
    bool raw = (digitalRead(b.pin) == LOW);
    if (raw != b.lastRaw) { b.lastRaw = raw; b.lastChange = now; }

    if ((now - b.lastChange) >= DEBOUNCE_MS && raw != b.stable) {
      b.stable = raw;
      lastActivity = now;
      if (raw) {
        b.ignore = (dispState != DISP_FULL);
        b.pressedAt = now;
        b.lastRepeat = now;
        b.longFired = false;
        if (!b.ignore) {
          if (i == 0) ev = EV_UP;
          else if (i == 1) ev = EV_DOWN;
        }
      } else if (i == 2 && !b.longFired && !b.ignore) {
        ev = EV_SEL;                       // short tap, fires on release
      }
    }

    if (b.stable && !b.ignore) {
      if (i == 2) {
        if (!b.longFired && (now - b.pressedAt) >= LONG_PRESS_MS) {
          b.longFired = true;
          lastActivity = now;
          ev = EV_SEL_LONG;                // long press, fires at threshold
        }
      } else if ((now - b.pressedAt) >= REPEAT_DELAY_MS &&
                 (now - b.lastRepeat) >= REPEAT_MS) {
        b.lastRepeat = now;
        lastActivity = now;
        ev = (i == 0) ? EV_UP : EV_DOWN;   // hold to scroll
      }
    }
  }
  return ev;
}

// ======================= display =======================
// Dim after DIM_AFTER_MS, switch off after BLANK_AFTER_MS, wake on any button.
static void serviceDisplay() {
  uint32_t idle = millis() - lastActivity;
  uint8_t want = (idle >= BLANK_AFTER_MS) ? DISP_OFF
               : (idle >= DIM_AFTER_MS)   ? DISP_DIM : DISP_FULL;
  if (want == dispState) return;
  if (want == DISP_FULL) {
    u8g2.setPowerSave(0);
    u8g2.setContrast(CONTRAST_FULL);
    dirty = true;
  } else if (want == DISP_DIM) {
    u8g2.setPowerSave(0);
    u8g2.setContrast(CONTRAST_DIM);
  } else {
    u8g2.setPowerSave(1);
  }
  dispState = want;
}

static void drawStatus(const char *a, const char *b = nullptr) {
  u8g2.clearBuffer();
  u8g2.setFont(u8g2_font_7x13B_tr);
  u8g2.drawStr((128 - u8g2.getStrWidth(a)) / 2, b ? 28 : 38, a);
  if (b) {
    u8g2.setFont(u8g2_font_6x10_tr);
    u8g2.drawStr((128 - u8g2.getStrWidth(b)) / 2, 46, b);
  }
  u8g2.sendBuffer();
}

static void showMsg(const char *a, const char *b, uint32_t ms) {
  drawStatus(a, b);
  delay(ms);
}

static void drawPin(const char *title, int tries, int pos, int cur) {
  u8g2.clearBuffer();
  u8g2.setFont(u8g2_font_6x10_tr);
  u8g2.drawStr(0, 10, title);
  if (tries >= 0) {
    char b[16];
    snprintf(b, sizeof b, "Tries: %d/%d", tries, MAX_TRIES);
    u8g2.drawStr(128 - u8g2.getStrWidth(b), 10, b);
  }
  const int gap = 4;
  const int bw = (120 - (PIN_LEN - 1) * gap) / PIN_LEN;
  const int x0 = (128 - (PIN_LEN * bw + (PIN_LEN - 1) * gap)) / 2;
  const int y = 20, h = 28;
  u8g2.setFont(u8g2_font_10x20_tr);
  for (int i = 0; i < PIN_LEN; i++) {
    int x = x0 + i * (bw + gap);
    int tx = x + (bw - 10) / 2;
    if (i < pos) {
      u8g2.drawFrame(x, y, bw, h);
      u8g2.drawStr(tx, y + 22, "*");
    } else if (i == pos) {
      u8g2.drawBox(x, y, bw, h);
      u8g2.setDrawColor(0);
      char d[2] = {(char)('0' + cur), 0};
      u8g2.drawStr(tx, y + 20, d);
      u8g2.setDrawColor(1);
    } else {
      u8g2.drawFrame(x, y, bw, h);
    }
  }
  u8g2.setFont(u8g2_font_6x10_tr);
  u8g2.drawStr(4, 62, "UP/DWN:digit SEL:next");
  u8g2.sendBuffer();
}

// Idle countdown: seconds left at the top right and a shrinking bar at the bottom.
static void drawCountdown() {
  uint32_t idle = millis() - lastActivity;
  if (idle > IDLE_LOCK_MS) idle = IDLE_LOCK_MS;
  uint32_t left = IDLE_LOCK_MS - idle;
  char t[8];
  snprintf(t, sizeof t, "%us", (unsigned)((left + 999) / 1000));
  u8g2.setFont(u8g2_font_6x10_tr);
  u8g2.drawStr(128 - u8g2.getStrWidth(t), 9, t);
  u8g2.drawBox(0, 63, (int)((128UL * left) / IDLE_LOCK_MS), 1);
}

static void clearDetail() {
  secureZero(detailUser, sizeof detailUser);
  detailIdx = -1;
}

// Decrypt the record to show its username. The password is NOT kept in RAM.
static void loadDetail(int idx) {
  clearDetail();
  if (idx < 0 || idx >= vault.count) return;
  const Record &r = vault.rec[idx];
  uint8_t buf[CRED_LEN];
  memcpy(buf, r.ct, CRED_LEN);
  if (gcmDecrypt(sessionKey, r.iv, (const uint8_t *)r.label, LABEL_LEN,
                 buf, CRED_LEN, r.tag)) {
    memcpy(detailUser, buf, USER_LEN);
    detailUser[USER_LEN - 1] = 0;
  } else {
    strcpy(detailUser, "!AUTH FAILED!");
  }
  secureZero(buf, sizeof buf);
  detailIdx = idx;
}

// One dedicated screen per profile.
static void drawProfile() {
  u8g2.clearBuffer();
  u8g2.setFont(u8g2_font_6x10_tr);

  if (vault.count == 0) {
    u8g2.drawStr(0, 9, "Vault");
    u8g2.drawHLine(0, 12, 128);
    u8g2.drawStr(0, 30, "No profiles yet.");
#if ENABLE_SERIAL_ADMIN
    u8g2.drawStr(0, 44, "Serial: add");
#endif
    drawCountdown();
    u8g2.sendBuffer();
    return;
  }

  const Record &r = vault.rec[sel];
  u8g2.drawStr(0, 9, r.label);
  u8g2.drawHLine(0, 12, 128);

  u8g2.drawStr(0, 23, "Username");
  char idx[12];
  snprintf(idx, sizeof idx, "%d/%d", sel + 1, vault.count);
  u8g2.drawStr(128 - u8g2.getStrWidth(idx), 23, idx);

  // username in plain text (smaller font / truncated if long)
  size_t ul = strlen(detailUser);
  char shown[26];
  if (ul <= 25) {
    strcpy(shown, detailUser);
  } else {
    memcpy(shown, detailUser, 24);
    shown[24] = '>';
    shown[25] = 0;
  }
  u8g2.setFont(ul <= 21 ? u8g2_font_6x10_tr : u8g2_font_5x8_tr);
  u8g2.drawStr(0, 34, shown);

  // password: only a preview of the ENCRYPTED bytes is shown
  u8g2.setFont(u8g2_font_6x10_tr);
  u8g2.drawStr(0, 46, "Password (encrypted)");
  const uint8_t *c = r.ct + USER_LEN;
  char hx[16];
  snprintf(hx, sizeof hx, "%02X%02X%02X%02X%02X...", c[0], c[1], c[2], c[3], c[4]);
  u8g2.drawStr(0, 57, hx);

  drawCountdown();
  u8g2.sendBuffer();
}

// ======================= PIN entry =======================
static void enterPin(const char *title, int tries, char *out) {
  uint8_t pos = 0, cur = 0;
  drawPin(title, tries, pos, cur);
  while (pos < PIN_LEN) {
    Event e = pollButtons();
    serviceDisplay();
    bool redraw = true;
    switch (e) {
      case EV_UP:       cur = (cur + 1) % 10; break;
      case EV_DOWN:     cur = (cur + 9) % 10; break;
      case EV_SEL:      out[pos++] = (char)('0' + cur); cur = 0; break;
      case EV_SEL_LONG: if (pos > 0) { pos--; out[pos] = 0; } cur = 0; break;
      default:          redraw = false; break;
    }
    if (redraw) drawPin(title, tries, pos, cur);
    delay(2);
  }
  out[PIN_LEN] = 0;
}

// ======================= vault lifecycle =======================
static void wipeVault() {
  randomBytes((uint8_t *)&vault, sizeof vault);   // overwrite with noise
  vault.magic = 0;
  saveVault();
  secureZero(&vault, sizeof vault);
  secureZero(sessionKey, sizeof sessionKey);
  clearDetail();
  unlocked = false;
  showMsg("VAULT WIPED", "Too many wrong PINs", 2500);
}

static void lockVault(const char *reason) {
  secureZero(sessionKey, sizeof sessionKey);
  clearDetail();
  unlocked = false;
  sel = 0;
  dirty = true;
  showMsg("Locked", reason, 800);
}

static void runSetup() {
  char p1[PIN_LEN + 1] = {0}, p2[PIN_LEN + 1] = {0};
  enterPin("Set new PIN", -1, p1);
  enterPin("Confirm PIN", -1, p2);
  if (memcmp(p1, p2, PIN_LEN) != 0) {
    secureZero(p1, sizeof p1); secureZero(p2, sizeof p2);
    showMsg("PINs differ", "Try again", 1500);
    return;
  }

  memset(&vault, 0, sizeof vault);
  vault.magic = VAULT_MAGIC;
  randomBytes(vault.salt, 16);

  drawStatus("Deriving Key...");
  deriveKey(p1, vault.salt, sessionKey);

  randomBytes(vault.cIv, 12);
  memcpy(vault.cCt, CANARY, 16);
  gcmEncrypt(sessionKey, vault.cIv, nullptr, 0, vault.cCt, 16, vault.cTag);

  vault.count = 0;
  vault.failed = 0;
  saveVault();

  secureZero(p1, sizeof p1); secureZero(p2, sizeof p2);
  unlocked = true;
  lastActivity = millis();
  dirty = true;
  showMsg("PIN set", "Vault ready", 1200);
}

static void runUnlock() {
  char pin[PIN_LEN + 1] = {0};
  int remaining = (int)MAX_TRIES - (int)vault.failed;
  enterPin("Enter PIN", remaining, pin);

  // Count the attempt in flash BEFORE checking, so pulling the cable can't undo it.
  vault.failed++;
  saveVault();

  drawStatus("Deriving Key...");
  uint8_t key[32];
  deriveKey(pin, vault.salt, key);
  secureZero(pin, sizeof pin);

  uint8_t can[16];
  memcpy(can, vault.cCt, 16);
  bool ok = gcmDecrypt(key, vault.cIv, nullptr, 0, can, 16, vault.cTag) &&
            memcmp(can, CANARY, 16) == 0;
  secureZero(can, sizeof can);

  if (ok) {
    memcpy(sessionKey, key, 32);
    vault.failed = 0;
    saveVault();
    unlocked = true;
    lastActivity = millis();
    dirty = true;
    lastDrawSec = 0xFFFFFFFFUL;
  } else if (vault.failed >= MAX_TRIES) {
    wipeVault();
  } else {
    char b[20];
    snprintf(b, sizeof b, "%d tries left", MAX_TRIES - vault.failed);
    showMsg("Wrong PIN", b, 1500);
  }
  secureZero(key, sizeof key);
}

// ======================= typing =======================
static void typeAccount(int idx, bool full) {
  if (idx < 0 || idx >= vault.count) return;
  const Record &r = vault.rec[idx];

  uint8_t buf[CRED_LEN];
  memcpy(buf, r.ct, CRED_LEN);
  if (!gcmDecrypt(sessionKey, r.iv, (const uint8_t *)r.label, LABEL_LEN,
                  buf, CRED_LEN, r.tag)) {
    secureZero(buf, sizeof buf);
    showMsg("AUTH FAILED", "Record tampered", 2000);
    return;
  }
  buf[USER_LEN - 1] = 0;
  buf[CRED_LEN - 1] = 0;
  const char *user = (const char *)buf;
  const char *pass = (const char *)buf + USER_LEN;

  drawStatus("Typing...", r.label);
  delay(250);
  if (full) {
    Keyboard.print(user);
    delay(50);
    Keyboard.write(KEY_TAB);
    delay(50);
    Keyboard.print(pass);          // no Enter
  } else {
    Keyboard.print(pass);
  }

  secureZero(buf, sizeof buf);
  lastActivity = millis();
#if RELOCK_AFTER_TYPING
  lockVault("Done");
#endif
}

// ======================= serial admin =======================
#if ENABLE_SERIAL_ADMIN
static bool readLine(const char *prompt, char *out, size_t maxLen) {
  Serial.print(prompt);
  size_t n = 0;
  uint32_t t0 = millis();
  while (millis() - t0 < 60000) {
    while (Serial.available()) {
      int c = Serial.read();
      if (c == '\r' || c == '\n') {
        if (n > 0) { out[n] = 0; Serial.println(); return true; }
      } else if (n < maxLen - 1) {
        out[n++] = (char)c;
      }
    }
    delay(5);
  }
  out[0] = 0;
  return false;
}

static void adminList() {
  if (vault.count == 0) { Serial.println("(empty)"); return; }
  for (int i = 0; i < vault.count; i++) {
    Serial.print(i + 1); Serial.print(": "); Serial.println(vault.rec[i].label);
  }
}

static void adminAdd() {
  if (vault.count >= MAX_ACCOUNTS) { Serial.println("Vault full."); return; }
  char label[LABEL_LEN] = {0}, user[USER_LEN] = {0}, pass[PASS_LEN] = {0};
  if (!readLine("Label (max 15): ", label, sizeof label) ||
      !readLine("Username (max 31): ", user, sizeof user) ||
      !readLine("Password (max 47): ", pass, sizeof pass)) {
    Serial.println("Cancelled.");
    secureZero(user, sizeof user); secureZero(pass, sizeof pass);
    return;
  }

  Record &r = vault.rec[vault.count];
  memset(&r, 0, sizeof r);
  strncpy(r.label, label, LABEL_LEN - 1);

  uint8_t buf[CRED_LEN];
  memset(buf, 0, sizeof buf);
  strncpy((char *)buf, user, USER_LEN - 1);
  strncpy((char *)buf + USER_LEN, pass, PASS_LEN - 1);

  randomBytes(r.iv, 12);                       // fresh IV for every encryption
  gcmEncrypt(sessionKey, r.iv, (const uint8_t *)r.label, LABEL_LEN,
             buf, CRED_LEN, r.tag);
  memcpy(r.ct, buf, CRED_LEN);

  vault.count++;
  saveVault();
  secureZero(buf, sizeof buf);
  secureZero(user, sizeof user);
  secureZero(pass, sizeof pass);
  dirty = true;
  Serial.println("Saved.");
}

static void adminDel(int n) {
  if (n < 1 || n > vault.count) { Serial.println("Bad number."); return; }
  for (int i = n - 1; i < vault.count - 1; i++) vault.rec[i] = vault.rec[i + 1];
  memset(&vault.rec[vault.count - 1], 0, sizeof(Record));
  vault.count--;
  if (sel >= vault.count) sel = vault.count ? vault.count - 1 : 0;
  clearDetail();
  saveVault();
  dirty = true;
  Serial.println("Deleted.");
}

static void pollAdmin() {
  static char cmd[24];
  static uint8_t cn = 0;
  while (Serial.available()) {
    int c = Serial.read();
    lastActivity = millis();
    if (c == '\r' || c == '\n') {
      if (cn) {
        cmd[cn] = 0; cn = 0;
        if (!strcmp(cmd, "add")) adminAdd();
        else if (!strcmp(cmd, "list")) adminList();
        else if (!strncmp(cmd, "del ", 4)) adminDel(atoi(cmd + 4));
        else Serial.println("Commands: add | list | del N");
      }
    } else if (cn < sizeof cmd - 1) {
      cmd[cn++] = (char)c;
    }
  }
}
#endif

// ======================= main =======================
static void runMenu() {
  Event e = pollButtons();

  if (vault.count > 0) {
    switch (e) {
      case EV_UP:       sel = (sel + vault.count - 1) % vault.count; dirty = true; break;
      case EV_DOWN:     sel = (sel + 1) % vault.count; dirty = true; break;
      case EV_SEL:      typeAccount(sel, false); dirty = true; break;
      case EV_SEL_LONG: typeAccount(sel, true);  dirty = true; break;
      default: break;
    }
  }

#if ENABLE_SERIAL_ADMIN
  if (unlocked) pollAdmin();
#endif

  if (!unlocked) return;                       // typeAccount may have re-locked

  serviceDisplay();

  uint32_t idle = millis() - lastActivity;
  if (idle > IDLE_LOCK_MS) {
    lockVault("Idle timeout");
    return;
  }

  uint32_t secs = (IDLE_LOCK_MS - idle + 999) / 1000;
  if (dirty || secs != lastDrawSec) {
    if (vault.count > 0 && detailIdx != sel) loadDetail(sel);
    drawProfile();
    dirty = false;
    lastDrawSec = secs;
  }
}

void setup() {
  pinMode(PIN_UP, INPUT_PULLUP);
  pinMode(PIN_DOWN, INPUT_PULLUP);
  pinMode(PIN_SELECT, INPUT_PULLUP);

  Wire.setSDA(4);
  Wire.setSCL(5);
  u8g2.setI2CAddress(OLED_ADDR << 1);
  u8g2.begin();
  u8g2.setContrast(CONTRAST_FULL);
  lastActivity = millis();

  EEPROM.begin(EEPROM_SIZE);
  EEPROM.get(0, vault);
  if (vaultValid() && vault.count > MAX_ACCOUNTS) vault.count = 0;

  Keyboard.begin();
#if ENABLE_SERIAL_ADMIN
  Serial.begin(115200);
#endif

  // Power was cut during the last allowed attempt: honour the counter.
  if (vaultValid() && vault.failed >= MAX_TRIES) wipeVault();
}

void loop() {
  if (!vaultValid()) { runSetup(); return; }
  if (!unlocked)     { runUnlock(); return; }
  runMenu();
}