#include "configuration.h"

#ifdef ARCH_NRF52

#include "GfskOta.h"

#include "DisplayFormatters.h"
#include "MeshRadio.h"
#include "RadioInterface.h"
#include "UptimeClock.h"
#include "main.h"

#include <SHA256.h>
#include <Throttle.h>
#include <cmath>
#include <cstring>

#include "nrf.h"
#include "nrf_sdm.h"
#include "nrf_soc.h"

extern void nrf52FlashQuiesce();

extern "C" {
extern const uint8_t __isr_vector[];
extern const uint8_t __etext[];
}

namespace
{

constexpr uint32_t BL_FLASH_START = 0x000F4000UL;
constexpr uint32_t BL_FLASH_END = 0x000FD800UL;
constexpr const char BL_MARKER_PREFIX[] = "GDFU-RF:";
constexpr size_t BL_MARKER_LEN = 8;

GdfuAuthRecord s_stagedRecord{};
bool s_stagedValid = false;

uint16_t crc16Ccitt(const uint8_t *data, size_t length)
{
    uint16_t crc = 0xFFFFu;
    while (length--) {
        uint8_t x = static_cast<uint8_t>(crc >> 8) ^ *data++;
        x ^= x >> 4;
        crc = static_cast<uint16_t>((crc << 8) ^ (static_cast<uint16_t>(x) << 12) ^ (static_cast<uint16_t>(x) << 5) ^
                                    static_cast<uint16_t>(x));
    }
    return crc;
}

bool freqFitsBand(uint32_t freqHz, uint32_t bwKhz, uint32_t startHz, uint32_t endHz)
{
    uint32_t const halfHz = bwKhz * 500u;
    if (freqHz + 1000u < startHz + halfHz)
        return false;
    if (freqHz + halfHz > endHz + 1000u)
        return false;
    return true;
}

uint32_t freqDiffHz(uint32_t a, uint32_t b)
{
    return (a > b) ? (a - b) : (b - a);
}

} // namespace

uint32_t enterGfskOtaAtMsec = 0;

bool nrf52HasGfskBootloader()
{
    const auto *bl = reinterpret_cast<const uint8_t *>(BL_FLASH_START);
    constexpr size_t blSize = BL_FLASH_END - BL_FLASH_START;
    for (size_t i = 0; i + BL_MARKER_LEN <= blSize; ++i) {
        if (memcmp(bl + i, BL_MARKER_PREFIX, BL_MARKER_LEN) == 0) {
            return true;
        }
    }
    return false;
}

uint32_t nrf52GfskTargetId()
{
    uint32_t const lo = NRF_FICR->DEVICEADDR[0];
    return (lo == 0u) ? 0x01020304u : lo;
}

bool nrf52DeriveGfskAuthKey(const uint8_t privKey[32], uint8_t outKey[16])
{
    uintptr_t const start = reinterpret_cast<uintptr_t>(__isr_vector);
    uintptr_t const end = reinterpret_cast<uintptr_t>(__etext);
    if (!privKey || !outKey || end <= start) {
        return false;
    }

    SHA256 sha;
    sha.reset();
    sha.update(__isr_vector, static_cast<size_t>(end - start));
    uint8_t fwHash[32]{};
    sha.finalize(fwHash, sizeof(fwHash));

    uint8_t hmac[32]{};
    sha.resetHMAC(privKey, 32);
    sha.update("MT-GDFU-v1", 10);
    sha.update(fwHash, sizeof(fwHash));
    sha.finalizeHMAC(privKey, 32, hmac, sizeof(hmac));
    memcpy(outKey, hmac, 16);
    return true;
}

bool nrf52ResolveGfskRfParams(uint32_t reqFreqHz, uint32_t reqBwKhz, uint32_t &outFreqHz, uint32_t &outBwKhz,
                              uint8_t &outMaxTxDbm)
{
    if (!myRegion || myRegion->code == meshtastic_Config_LoRaConfig_RegionCode_UNSET || myRegion->wideLora ||
        myRegion->freqStart <= 0.0f || myRegion->freqEnd <= myRegion->freqStart) {
        return false;
    }

    uint32_t const startHz = static_cast<uint32_t>(llround(static_cast<double>(myRegion->freqStart) * 1000000.0));
    uint32_t const endHz = static_cast<uint32_t>(llround(static_cast<double>(myRegion->freqEnd) * 1000000.0));
    if (startHz < 150000000u || endHz > 960000000u) {
        return false;
    }

    float const activeMHz = RadioInterface::active ? RadioInterface::active->getFreq() : 0.0f;
    uint32_t const activeHz = (activeMHz > 0.0f) ? static_cast<uint32_t>(llround(static_cast<double>(activeMHz) * 1000000.0)) : 0u;

    if (reqFreqHz != 0u) {
        uint32_t const bw = (reqBwKhz == 0u) ? 250u : reqBwKhz;
        if ((bw != 250u && bw != 500u) || !freqFitsBand(reqFreqHz, bw, startHz, endHz)) {
            return false;
        }
        outFreqHz = reqFreqHz;
        outBwKhz = bw;
    } else {
        if (reqBwKhz != 0u && reqBwKhz != 250u && reqBwKhz != 500u) {
            return false;
        }

        bool foundTurbo = false;
        if (reqBwKhz == 0u || reqBwKhz == 500u) {
            static const meshtastic_Config_LoRaConfig_ModemPreset kTurboPresets[] = {
                meshtastic_Config_LoRaConfig_ModemPreset_LONG_TURBO,
                meshtastic_Config_LoRaConfig_ModemPreset_MEDIUM_TURBO,
                meshtastic_Config_LoRaConfig_ModemPreset_SHORT_TURBO,
            };
            float const bwMHz = 0.5f;
            float const slotWidthMHz = myRegion->profile->spacing + (myRegion->profile->padding * 2.0f) + bwMHz;
            for (auto preset : kTurboPresets) {
                if (!myRegion->supportsPreset(preset)) {
                    continue;
                }
                meshtastic_Config_LoRaConfig probe = config.lora;
                probe.region = myRegion->code;
                probe.use_preset = true;
                probe.channel_num = 0;
                probe.modem_preset = preset;
                const char *presetName = DisplayFormatters::getModemPresetDisplayName(preset, false, true);
                uint32_t const slot = RadioInterface::resolveFrequencySlot(probe, presetName);
                if (slot == 0u) {
                    continue;
                }
                float const candMHz =
                    myRegion->freqStart + (bwMHz * 0.5f) + myRegion->profile->padding + (static_cast<float>(slot - 1u) * slotWidthMHz);
                uint32_t const candHz = static_cast<uint32_t>(llround(static_cast<double>(candMHz) * 1000000.0));
                if (freqFitsBand(candHz, 500u, startHz, endHz) && (activeHz == 0u || freqDiffHz(candHz, activeHz) >= 500000u)) {
                    outFreqHz = candHz;
                    outBwKhz = 500u;
                    foundTurbo = true;
                    break;
                }
            }
        }

        if (!foundTurbo) {
            uint32_t const fallbackHz = (activeHz != 0u) ? activeHz : (startHz + (endHz - startHz) / 2u);
            uint32_t const fallbackBw = (reqBwKhz == 500u && freqFitsBand(fallbackHz, 500u, startHz, endHz)) ? 500u : 250u;
            if (!freqFitsBand(fallbackHz, fallbackBw, startHz, endHz)) {
                return false;
            }
            outFreqHz = fallbackHz;
            outBwKhz = fallbackBw;
        }
    }

    uint8_t lim = (myRegion->powerLimit > 0u) ? myRegion->powerLimit : 22u;
    if (lim > 22u) {
        lim = 22u;
    }
    outMaxTxDbm = lim;
    return true;
}

void nrf52ScheduleGfskOta(const GdfuAuthRecord &rec, uint32_t delayMs)
{
    s_stagedRecord = rec;
    s_stagedRecord.magic = GDFU_AUTH_MAGIC;
    s_stagedRecord.version = GDFU_AUTH_VERSION;
    s_stagedRecord.pad = 0u;
    s_stagedRecord.crc16 = crc16Ccitt(reinterpret_cast<const uint8_t *>(&s_stagedRecord), 60u);
    s_stagedValid = true;
    enterGfskOtaAtMsec = Time::timerEndsAtMillis(delayMs);
}

[[noreturn]] void nrf52EnterGfskOta()
{
    nrf52FlashQuiesce();

    GdfuAuthRecord stackRec{};
    if (s_stagedValid) {
        stackRec = s_stagedRecord;
        stackRec.crc16 = crc16Ccitt(reinterpret_cast<const uint8_t *>(&stackRec), 60u);
    }

    // SoftDevice SVC calls fault under PRIMASK=1, so write GPREGRET before __disable_irq().
    constexpr uint32_t DFU_MAGIC_OTA_RESET = 0xA8u;
    uint8_t sdEnabled = 0;
    if (sd_softdevice_is_enabled(&sdEnabled) == NRF_SUCCESS && sdEnabled) {
        sd_power_gpregret_clr(0, 0xFF);
        sd_power_gpregret_set(0, DFU_MAGIC_OTA_RESET);
    } else {
        NRF_POWER->GPREGRET = DFU_MAGIC_OTA_RESET;
    }

    __disable_irq();
    if (s_stagedValid) {
        memcpy(reinterpret_cast<void *>(GDFU_HANDOFF_ADDR), &stackRec, sizeof(stackRec));
    }
    NVIC_SystemReset();
    while (true) {
    }
}

#endif
