/* ykpiv_min.h -- the slice of Yubico's libykpiv (yubico-piv-tool, BSD-2-Clause)
 * that Samson calls. Samson dlopen()s libykpiv.so.2 at run time, the same way
 * it loads libykcs11, so building needs no -devel package. Names, values and
 * layouts are copied from ykpiv.h 2.x; the ABI has been stable since 1.x.
 */
#pragma once
#include <stddef.h>
#include <stdint.h>

extern "C" {

typedef struct ykpiv_state ykpiv_state;

enum {
    YKPIV_OK = 0,
    YKPIV_MEMORY_ERROR = -1,
    YKPIV_PCSC_ERROR = -2,
    YKPIV_SIZE_ERROR = -3,
    YKPIV_APPLET_ERROR = -4,
    YKPIV_AUTHENTICATION_ERROR = -5,
    YKPIV_RANDOMNESS_ERROR = -6,
    YKPIV_GENERIC_ERROR = -7,
    YKPIV_KEY_ERROR = -8,
    YKPIV_PARSE_ERROR = -9,
    YKPIV_WRONG_PIN = -10,
    YKPIV_INVALID_OBJECT = -11,
    YKPIV_ALGORITHM_ERROR = -12,
    YKPIV_PIN_LOCKED = -13,
    YKPIV_ARGUMENT_ERROR = -14,
    YKPIV_RANGE_ERROR = -15,
    YKPIV_NOT_SUPPORTED = -16,
};

/* ykpiv_mgm and ykpiv_config CHANGED SHAPE in 2.3.0 (AES management keys):
 *   <= 2.2: ykpiv_mgm = { uint8_t data[24]; }                       (packed)
 *   >= 2.3: ykpiv_mgm = { size_t len; uint8_t data[32]; }           (packed)
 *   ykpiv_config: puk_blocked, puk_noblock, uint32 pin_last_changed, int
 *   mgm_type, then the key (24 bytes; or size_t len + 32 bytes from 2.3).
 * s008: Scott's Fedora library wrote the big shape into Samson's small one
 * and crashed. Samson never declares either struct: it passes oversized
 * zeroed buffers and reads the fields by the library's version
 * (ykpiv_check_version("2.3.0")). mgm_type sits at offset 6 in both. */
#define YKPIV_MGM_BUF       64
#define YKPIV_CONFIG_BUF    128
#define YKPIV_CONFIG_MGM_TYPE_OFFSET 6

#define YKPIV_CONFIG_MGM_PROTECTED 2

#define YKPIV_ALGO_3DES      0x03
#define YKPIV_ALGO_AES128    0x08
#define YKPIV_ALGO_AES192    0x0a
#define YKPIV_ALGO_AES256    0x0c
#define YKPIV_ALGO_ECCP256   0x11
#define YKPIV_KEY_KEYMGM     0x9d
#define YKPIV_KEY_CARDMGM    0x9b
#define YKPIV_KEY_PIN        0x80   /* metadata only */
#define YKPIV_KEY_PUK        0x81   /* metadata only */
#define YKPIV_KEY_RETIRED20  0x95
#define YKPIV_PINPOLICY_ONCE     2
#define YKPIV_TOUCHPOLICY_CACHED 3
#define YKPIV_CERTINFO_UNCOMPRESSED 0

typedef int    (*ykpiv_init_fn)(ykpiv_state**, int verbose);
typedef int    (*ykpiv_done_fn)(ykpiv_state*);
typedef int    (*ykpiv_list_readers_fn)(ykpiv_state*, char* readers, size_t* len);
typedef int    (*ykpiv_connect_fn)(ykpiv_state*, const char* wanted);
typedef int    (*ykpiv_disconnect_fn)(ykpiv_state*);
typedef int    (*ykpiv_get_serial_fn)(ykpiv_state*, uint32_t* serial);
typedef int    (*ykpiv_get_version_fn)(ykpiv_state*, char* version, size_t len);
typedef int    (*ykpiv_get_metadata_fn)(ykpiv_state*, unsigned char key, unsigned char* data, size_t* len);
typedef int    (*ykpiv_util_get_config_fn)(ykpiv_state*, void* config);
typedef int    (*ykpiv_verify_select_fn)(ykpiv_state*, const char* pin, size_t pin_len, int* tries, bool force_select);
typedef int    (*ykpiv_change_pin_fn)(ykpiv_state*, const char* cur, size_t cur_len, const char* nw, size_t new_len, int* tries);
typedef int    (*ykpiv_change_puk_fn)(ykpiv_state*, const char* cur, size_t cur_len, const char* nw, size_t new_len, int* tries);
typedef int    (*ykpiv_authenticate_fn)(ykpiv_state*, const unsigned char* key);
typedef int    (*ykpiv_set_mgmkey_fn)(ykpiv_state*, const unsigned char* new_key);
typedef int    (*ykpiv_util_get_protected_mgm_fn)(ykpiv_state*, void* mgm);
typedef int    (*ykpiv_util_set_protected_mgm_fn)(ykpiv_state*, void* mgm);
typedef int    (*ykpiv_authenticate2_fn)(ykpiv_state*, const unsigned char* key, size_t len);   /* 2.3+ */
typedef const char* (*ykpiv_check_version_fn)(const char* req_version);
typedef int    (*ykpiv_util_generate_key_fn)(ykpiv_state*, uint8_t slot, uint8_t algorithm, uint8_t pin_policy,
                                             uint8_t touch_policy, uint8_t** modulus, size_t* modulus_len,
                                             uint8_t** exp, size_t* exp_len, uint8_t** point, size_t* point_len);
typedef int    (*ykpiv_util_write_cert_fn)(ykpiv_state*, uint8_t slot, uint8_t* data, size_t len, uint8_t certinfo);
typedef int    (*ykpiv_util_free_fn)(ykpiv_state*, void* data);
typedef int    (*ykpiv_sign_data_fn)(ykpiv_state*, const unsigned char* in, size_t in_len,
                                     unsigned char* out, size_t* out_len, unsigned char algorithm, unsigned char key);
typedef int    (*ykpiv_decipher_data_fn)(ykpiv_state*, const unsigned char* in, size_t in_len,
                                         unsigned char* out, size_t* out_len, unsigned char algorithm, unsigned char key);
typedef const char* (*ykpiv_strerror_fn)(int err);

}  /* extern "C" */
