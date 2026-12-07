# Pico W Hardware Password Manager

A secure, offline hardware password manager built on the Raspberry Pi Pico W with OLED display and physical buttons. Store up to 20 encrypted credentials and auto-type them into any application with the press of a button.

![Version](https://img.shields.io/badge/version-3.0-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-Raspberry%20Pi%20Pico%20W-red)

## 🔒 Features

### Security
- **AES-256-GCM encryption** with 128-bit authentication tags
- **PBKDF2-HMAC-SHA256** key derivation (4096 iterations)
- **4-digit PIN protection** with 5 attempts before automatic vault wipe
- **Hardware random number generator** for cryptographic operations
- **Auto-lock** after 30 seconds of inactivity
- **Secure memory wiping** - credentials never persist in RAM
- **No network connectivity** - completely offline operation

### Usability
- **OLED display** showing profile list and details
- **Three-button interface** - simple navigation
- **Favorite profiles** - star important accounts for quick access
- **Two typing modes**:
  - Password only
  - Username + Tab + Password (for login forms)
- **Confirmation prompts** - prevent accidental typing or deletion
- **Screen dimming** - OLED burn-in protection with auto-dim and blank
- **USB HID keyboard emulation** - works with any OS

## 🛠️ Hardware Requirements

### Components

| Component | Specification | Purpose |
|-----------|--------------|---------|
| **Raspberry Pi Pico W** | RP2040 microcontroller | Main board with crypto hardware |
| **OLED Display** | 128x64 SH1106/SSD1306, I2C | User interface |
| **Push Buttons** | 3× momentary tactile switches | Navigation (UP, DOWN, SELECT) |
| **Resistors** | 3× 10kΩ (optional - internal pull-ups used) | Button pull-ups |
| **Breadboard/Prototype Board** | - | Assembly |
| **USB Cable** | Micro-USB | Power and programming |

### Wiring Diagram

```
Raspberry Pi Pico W
┌─────────────────────┐
│                     │
│  GP4  ──────────────┼──── SDA ──┐
│  GP5  ──────────────┼──── SCL   │   OLED Display
│  3V3  ──────────────┼──── VCC   │   SH1106 128x64
│  GND  ──────────────┼──── GND   │   I2C Address: 0x3C
│                     │            │
│  GP10 ──────────────┼──── UP    ─┘
│  GP11 ──────────────┼──── DOWN
│  GP12 ──────────────┼──── SELECT
│                     │       │
│  GND  ──────────────┼───────┴──── Button Common (GND)
│                     │
└─────────────────────┘
```

**Button Wiring**: Each button connects one pin to GND (internal pull-up resistors are enabled in software).

## 📦 Installation

### Prerequisites

1. **Arduino IDE** (1.8.x or 2.x)
2. **Raspberry Pi Pico/RP2040 Board Support**:
   - Add to Board Manager URLs: `https://github.com/earlephilhower/arduino-pico/releases/download/global/package_rp2040_index.json`
   - Install **"Raspberry Pi Pico/RP2040"** by Earle F. Philhower, III

3. **Required Libraries** (via Library Manager):
   - **U8g2** by oliver (OLED graphics)
   - `Keyboard`, `EEPROM`, and `BearSSL` are included with the Pico core

### Setup Steps

1. **Clone or download** this repository
2. **Open** `pico_password_manager.ino` in Arduino IDE
3. **Select Board**: `Tools > Board > Raspberry Pi Pico W`
4. **Configure USB Stack**: `Tools > USB Stack > Adafruit TinyUSB`
5. **Select Port**: `Tools > Port > (your Pico's COM port)`
6. **Upload** the sketch

### First Boot

1. Connect the Pico W via USB
2. The OLED will prompt you to **set a 4-digit PIN** (enter twice to confirm)
3. Use UP/DOWN to change digits, SELECT to move to next digit
4. After PIN is set, the vault is ready

## 🎮 Usage

### Navigation Controls

#### Main Menu (Profile List)
| Button | Action | Description |
|--------|--------|-------------|
| **UP** | Previous profile | Hold to scroll quickly |
| **DOWN** | Next profile | Hold to scroll quickly |
| **SELECT (tap)** | Open profile | View profile details |
| **SELECT (hold)** | Toggle favorite | Add/remove ⭐ star |

#### Profile View
| Button | Action | Description |
|--------|--------|-------------|
| **SELECT (tap)** | Type password | Types password only |
| **SELECT (hold)** | Type username + password | Types username, Tab, then password |
| **UP** | Delete profile | Requires confirmation |
| **DOWN** | Back to list | Return to main menu |

### Status Indicators

- **Top-right corner**: Countdown timer showing seconds until auto-lock
- **Bottom bar**: Visual progress bar of time remaining
- **⭐ Star icon**: Marks favorite profiles (pinned to top of list)

### Adding Profiles

Profiles are added via **Serial Monitor** (must be unlocked):

1. Open Arduino IDE Serial Monitor (115200 baud, "Newline" line ending)
2. Type commands:
   - `add` - Add a new profile (interactive prompts)
   - `list` - Show all profiles
   - `del N` - Delete profile number N

**Example:**
```
add
Label (max 15): GitHub
Username (max 31): myusername@email.com
Password (max 47): MySecurePassword123!
Saved.
```

> ⚠️ **Security Note**: Set `ENABLE_SERIAL_ADMIN` to `0` and re-upload once you've added all profiles to disable serial access.

## ⚙️ Configuration

Edit these constants at the top of the sketch:

```cpp
#define ENABLE_SERIAL_ADMIN   1   // 0 = disable serial commands (recommended after setup)
#define RELOCK_AFTER_TYPING   0   // 1 = lock immediately after typing credentials
#define CONFIRM_BEFORE_TYPING 1   // 1 = show confirmation screen before typing

// Timing (milliseconds)
static const uint32_t IDLE_LOCK_MS    = 30000;  // Auto-lock timeout
static const uint32_t CONFIRM_TIMEOUT_MS = 6000; // Typing confirmation timeout
static const uint32_t DIM_AFTER_MS    = 30000;  // Screen dim delay
static const uint32_t BLANK_AFTER_MS  = 60000;  // Screen blank delay

// Security
static const uint8_t  PIN_LEN         = 4;      // PIN digits
static const uint8_t  MAX_TRIES       = 5;      // Wrong PIN attempts before wipe
static const uint32_t PBKDF2_ITERS    = 4096;   // Key derivation iterations

// Storage
#define MAX_ACCOUNTS 20    // Maximum number of profiles
#define LABEL_LEN    16    // Profile label length (15 chars + null)
#define USER_LEN     32    // Username length (31 chars + null)
#define PASS_LEN     48    // Password length (47 chars + null)
```

## 🔐 Security Architecture

### Encryption

- **Master Key**: Derived from PIN using PBKDF2-HMAC-SHA256 with random 128-bit salt
- **Credential Encryption**: AES-256-GCM with unique 96-bit IV per record
- **Authentication**: 128-bit GCM tags prevent tampering
- **AAD (Additional Authenticated Data)**: Profile labels are used as AAD to bind encryption to profile identity

### Storage

All data is stored in EEPROM (flash emulation):
- Vault structure with salt and encrypted verification canary
- Up to 20 encrypted credential records
- Failed attempt counter (committed BEFORE PIN check to prevent power-cycle attacks)
- Favorite profile bitmask (not encrypted - only for UI sorting)

### PIN Protection

1. Enter wrong PIN → counter increments and saves to EEPROM
2. After 5 failed attempts → vault is wiped with random data
3. Power-cycling during PIN entry doesn't reset the counter

### Limitations

- **Physical access**: Anyone with physical access can reflash the Pico and read raw EEPROM (encrypted data only)
- **Side-channel attacks**: Not protected against timing attacks or power analysis
- **Brute force**: 4-digit PIN = 10,000 combinations. Upgrade to 6-digit for better security.
- **EEPROM wear**: ~100,000 write cycles limit (consider wear leveling for heavy use)

## 🐛 Troubleshooting

### OLED not displaying
- Check I2C address (default: 0x3C, some use 0x3D)
- Verify wiring: SDA→GP4, SCL→GP5
- Ensure OLED is 128x64 SH1106 or SSD1306

### Buttons not responding
- Check pull-up resistors or ensure internal pull-ups are working
- Verify button connections to GP10, GP11, GP12
- Press firmly - tactile switches need good contact

### Keyboard not typing
- Confirm **USB Stack** is set to `Adafruit TinyUSB` in Arduino IDE
- Some BIOS/UEFI environments don't recognize USB HID early in boot
- Try unplugging and replugging the Pico

### Vault locked out
- If you forget your PIN or exceed 5 attempts, the vault wipes automatically
- **There is no recovery** - this is by design for security
- Re-upload the sketch to start fresh with a new PIN

### Serial commands not working
- Ensure `ENABLE_SERIAL_ADMIN` is `1`
- Vault must be unlocked first
- Use 115200 baud with "Newline" line ending

## 🚀 Future Improvements

Potential features for future versions:
- TOTP/2FA token generation
- Backup and restore via encrypted export
- Wear leveling for EEPROM longevity
- Multiple vault support with separate PINs
- WiFi time sync for TOTP (without compromising offline security)
- Status LED indicators
- Longer password support (64+ characters)

See [Issues](../../issues) for feature requests and known bugs.

## 📄 License

MIT License - feel free to modify and distribute.

## 🙏 Acknowledgments

- **BearSSL** - Lightweight crypto library
- **U8g2** - Excellent OLED graphics library
- **Earle F. Philhower, III** - Arduino Pico core maintainer

## ⚠️ Disclaimer

This is an educational/hobbyist project. While it implements industry-standard encryption, it has not undergone professional security auditing. Use at your own risk for non-critical accounts. For high-security needs, consider commercially audited solutions like YubiKey or hardware security modules.

---

**Built with ❤️ and paranoia**

*Last updated: December 2026*
