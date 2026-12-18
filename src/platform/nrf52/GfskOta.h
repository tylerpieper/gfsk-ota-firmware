#pragma once

#include "configuration.h"
#include <cstdint>

#ifdef ARCH_NRF52

static constexpr uint32_t GDFU_AUTH_MAGIC = 0x47444655u; // "GDFU"
static constexpr uint8_t GDFU_AUTH_VERSION = 1u;
static constexpr uint8_t GDFU_AUTH_FLAG_PIN_HASH = 0x01u;
static constexpr uint8_t GDFU_RF_MODE_NARROW = 0u; // 250 kHz / 80 kbps
static constexpr uint8_t GDFU_RF_MODE_WIDE = 1u;   // 500 kHz / 250 kbps
static constexpr uint32_t GDFU_HANDOFF_ADDR = 0x20007FC0UL;

struct __attribute__((packed, aligned(4))) GdfuAuthRecord {
    uint32_t magic;
    uint8_t version;
    uint8_t flags;
    uint8_t max_tx_dbm;
    uint8_t rf_mode;
    uint32_t freq_hz;
    uint8_t auth_key[16];
    uint8_t expected_sha256[32];
    uint16_t crc16;
    uint16_t pad;
};
static_assert(sizeof(GdfuAuthRecord) == 64, "GdfuAuthRecord must be 64 bytes");

// Scan nRF52840 bootloader flash (0xF4000..0xFD800) for "GDFU-RF:" marker.
bool nrf52HasGfskBootloader();

// Low 32 bits of BLE MAC matching bootloader's GFSK target_id.
uint32_t nrf52GfskTargetId();

// Derive 16-byte HMAC key bound to running firmware hash and device X25519 private key.
bool nrf52DeriveGfskAuthKey(const uint8_t privKey[32], uint8_t outKey[16]);

// Resolve & validate frequency (Hz), bandwidth (250 or 500 kHz), and regional TX power cap.
bool nrf52ResolveGfskRfParams(uint32_t reqFreqHz, uint32_t reqBwKhz, uint32_t &outFreqHz, uint32_t &outBwKhz,
                              uint8_t &outMaxTxDbm);

// Stage auth record in static RAM and arm deferred entry into GFSK OTA bootloader.
void nrf52ScheduleGfskOta(const GdfuAuthRecord &rec, uint32_t delayMs);

// Execute quiesce -> NOINIT+0x40 copy -> GPREGRET=0xA8 -> reset. Never returns.
[[noreturn]] void nrf52EnterGfskOta();

#endif
