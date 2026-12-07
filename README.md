# Pico W Password Manager

A hardware password manager that stores your passwords securely and types them for you. Built with a Raspberry Pi Pico W, an OLED screen, and three buttons.

## What It Does

- Stores up to 20 passwords encrypted on the device
- Types passwords into your computer automatically (like a keyboard)
- Protected by a 4-digit PIN
- Works offline (no WiFi or internet needed)
- Auto-locks after 30 seconds

## Features

- **Secure storage** - All passwords encrypted (AES-256)
- **PIN protected** - 4-digit PIN, 5 tries before everything wipes
- **Auto-type** - Types password, or username + password
- **Favorites** - Star your most-used accounts
- **Screen saver** - Dims and turns off to protect the OLED
- **Works everywhere** - Acts like a USB keyboard

## What You Need

### Parts List

- **Raspberry Pi Pico W** - the main board
- **OLED Display** - 128x64, I2C (SH1106 or SSD1306)
- **3 Push Buttons** - any momentary tactile switches
- **Breadboard** - for assembly
- **USB Cable** - micro-USB for power and programming
- **Jumper Wires** - to connect everything

### Wiring

**OLED to Pico:**
- VCC → 3.3V
- GND → GND
- SDA → GP4
- SCL → GP5

**Buttons to Pico:**
- UP button → GP10 and GND
- DOWN button → GP11 and GND
- SELECT button → GP12 and GND

That's it! Each button just connects the GPIO pin to ground when pressed.

## Setup

### 1. Install Arduino IDE

Download from [arduino.cc](https://www.arduino.cc/en/software)

### 2. Add Pico Board Support

In Arduino IDE:
- Go to `File > Preferences`
- In "Additional Board Manager URLs", add:
  ```
  https://github.com/earlephilhower/arduino-pico/releases/download/global/package_rp2040_index.json
  ```
- Go to `Tools > Board > Boards Manager`
- Search "pico" and install **"Raspberry Pi Pico/RP2040"**

### 3. Install U8g2 Library

- Go to `Tools > Manage Libraries`
- Search "U8g2" and install it

### 4. Upload the Code

1. Download `pico_password_manager.ino` from this repo
2. Open it in Arduino IDE
3. Select: `Tools > Board > Raspberry Pi Pico W`
4. Select: `Tools > USB Stack > Adafruit TinyUSB`
5. Plug in your Pico and select its port in `Tools > Port`
6. Click Upload

### 5. First Time Setup

1. The screen will ask you to set a 4-digit PIN
2. Use UP/DOWN buttons to change numbers, SELECT to confirm each digit
3. Enter the same PIN twice
4. Done! Now add your passwords.

## How to Use

### Adding Passwords

1. Unlock the device with your PIN
2. Open Arduino IDE Serial Monitor (set to 115200 baud)
3. Type `add` and press Enter
4. Enter the label (like "Gmail"), username, and password
5. Repeat for all accounts

**Commands:**
- `add` - Add new account
- `list` - Show all accounts
- `del 3` - Delete account #3

**Example:**
```
add
Label (max 15): GitHub
Username (max 31): myemail@gmail.com
Password (max 47): MySecurePassword123
Saved.
```

> **Important:** After adding all passwords, change `ENABLE_SERIAL_ADMIN` to `0` in the code and re-upload for security.

### Using the Buttons

**On the main list:**
- UP/DOWN = scroll through passwords
- SELECT tap = open that account
- SELECT hold = mark as favorite (adds a ★)

**On an account screen:**
- SELECT tap = type password only
- SELECT hold = type username, then Tab, then password
- UP = delete this account
- DOWN = go back to list

The screen shows a countdown timer (top right) before it auto-locks.

## Customization

You can change these settings at the top of the code:

```cpp
#define ENABLE_SERIAL_ADMIN   1   // Set to 0 after adding passwords (more secure)
#define RELOCK_AFTER_TYPING   0   // Set to 1 to lock right after typing
#define CONFIRM_BEFORE_TYPING 1   // Set to 0 to skip "are you sure?" prompt

// Timing (in milliseconds)
IDLE_LOCK_MS    = 30000   // Auto-lock after 30 seconds
DIM_AFTER_MS    = 30000   // Dim screen after 30 seconds
BLANK_AFTER_MS  = 60000   // Turn off screen after 60 seconds

// Security
PIN_LEN    = 4      // Length of PIN
MAX_TRIES  = 5      // Wrong attempts before wiping everything
MAX_ACCOUNTS = 20   // Maximum passwords you can store
```

## Security Notes

**What keeps your passwords safe:**
- All passwords encrypted with AES-256 (military-grade encryption)
- Encrypted data stored in the Pico's flash memory
- Wrong PIN 5 times = everything gets wiped automatically
- No WiFi or internet means no one can hack it remotely

**Limitations to know about:**
- If someone steals the device, they have 5 tries to guess your PIN
- 4-digit PIN = 10,000 possible combinations (consider making it 6 digits if you want more security)
- If you forget your PIN, there's no way to recover your passwords
- The Pico's flash memory has about 100,000 write cycles before it wears out

## Troubleshooting

**Screen is blank**
- Check wiring (especially SDA and SCL)
- Make sure OLED is a 128x64 I2C display
- Try changing `OLED_ADDR` from `0x3C` to `0x3D` in the code

**Buttons don't work**
- Check connections to GP10, GP11, GP12
- Make sure buttons connect to GND when pressed

**It won't type passwords**
- In Arduino IDE, check `Tools > USB Stack` is set to `Adafruit TinyUSB`
- Try unplugging and plugging back in

**Locked out / forgot PIN**
- There's no way to recover it (security feature)
- You'll need to re-upload the code and start over
- Your old passwords are gone forever

**Serial Monitor not working**
- Make sure `ENABLE_SERIAL_ADMIN` is set to `1`
- Set baud rate to 115200
- Device must be unlocked first

## Ideas for Future Versions

- 2FA / TOTP code generator
- Backup and restore function
- Support for more than 20 passwords
- Longer password support
- Status LED (green = unlocked, red = locked)
- Buzzer for button feedback

## License

MIT License - do whatever you want with this code.

## Disclaimer

This is a hobby project. It uses strong encryption, but hasn't been professionally audited. Use it for everyday accounts, but maybe not for your bank or crypto wallet. For maximum security, consider a commercial solution like YubiKey.

---

Built with ❤️ for privacy
