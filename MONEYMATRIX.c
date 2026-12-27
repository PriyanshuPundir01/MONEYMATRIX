#ifdef _WIN32
#define _CRT_RAND_S
#else
#define _POSIX_C_SOURCE 200809L
#endif

#include <ctype.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <conio.h>
#include <windows.h>
#else
#include <unistd.h>
#endif

#define MAX_ACCOUNTS 100
#define MAX_STRING_LEN 50
#define ADHAAR_LEN 12
#define MOBILE_LEN 10
#define ACCOUNT_FILE "accounts.txt"
#define TRANSACTION_FILE "transactions.txt"
#define ENV_FILE ".env"
#define MAX_LOGIN_ATTEMPTS 3
#define LOCKOUT_PENALTY_SEC 3
#define PBKDF2_ITERATIONS 65536
#define SALT_BYTES 16

#define COLOR_DEFAULT 15
#define COLOR_GREEN 10
#define COLOR_RED 12
#define COLOR_YELLOW 14
#define COLOR_CYAN 11
#define COLOR_MAGENTA 13

typedef struct {
    long long account_number;
    char first_name[MAX_STRING_LEN];
    char last_name[MAX_STRING_LEN];
    char father_name[MAX_STRING_LEN];
    char mother_name[MAX_STRING_LEN];
    char aadhar_number[ADHAAR_LEN + 1];
    char mobile_number[MOBILE_LEN + 1];
    char email[MAX_STRING_LEN];
    int dob_day, dob_month, dob_year;
    char address[MAX_STRING_LEN];
    char account_type[MAX_STRING_LEN];
    char username[MAX_STRING_LEN];
    char password_hashed[128];
    double balance;
    bool is_active;
} Account;

typedef struct {
    long long transaction_id;
    char type[20];
    double amount;
    char date_time[MAX_STRING_LEN];
    long long source_account_number;
    long long target_account_number;
} Transaction;

typedef struct BSTNode {
    long long account_number;
    int account_index;
    struct BSTNode *left;
    struct BSTNode *right;
} BSTNode;

typedef struct {
    uint8_t data[64];
    uint32_t datalen;
    uint64_t bitlen;
    uint32_t state[8];
} SHA256_CTX;

Account accounts[MAX_ACCOUNTS];
int num_accounts = 0;
BSTNode *AccountBST_root = NULL;
static int authenticated_account_index = -1;
static bool is_admin_authenticated = false;

#define ROTRIGHT(a, b) (((a) >> (b)) | ((a) << (32 - (b))))
#define CH(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x) (ROTRIGHT(x, 2) ^ ROTRIGHT(x, 13) ^ ROTRIGHT(x, 22))
#define EP1(x) (ROTRIGHT(x, 6) ^ ROTRIGHT(x, 11) ^ ROTRIGHT(x, 25))
#define SIG0(x) (ROTRIGHT(x, 7) ^ ROTRIGHT(x, 18) ^ ((x) >> 3))
#define SIG1(x) (ROTRIGHT(x, 17) ^ ROTRIGHT(x, 19) ^ ((x) >> 10))

static const uint32_t K_SHA256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static void secureZeroMemory(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

static bool secureRandomBytes(uint8_t *buf, size_t len) {
#ifdef _WIN32
    size_t i = 0;
    while (i < len) {
        unsigned int r = 0;
        if (rand_s(&r) != 0) return false;
        for (size_t b = 0; b < sizeof(r) && i < len; b++) {
            buf[i++] = (uint8_t)((r >> (b * 8)) & 0xFF);
        }
    }
    return true;
#else
    FILE *urand = fopen("/dev/urandom", "rb");
    if (!urand) return false;
    size_t n = fread(buf, 1, len, urand);
    fclose(urand);
    return n == len;
#endif
}

static void sha256_transform(SHA256_CTX *ctx, const uint8_t data[]) {
    uint32_t a, b, c, d, e, f, g, h, i, j, t1, t2, m[64];
    for (i = 0, j = 0; i < 16; ++i, j += 4)
        m[i] = ((uint32_t)data[j] << 24) | ((uint32_t)data[j + 1] << 16) |
               ((uint32_t)data[j + 2] << 8) | ((uint32_t)data[j + 3]);
    for (; i < 64; ++i)
        m[i] = SIG1(m[i - 2]) + m[i - 7] + SIG0(m[i - 15]) + m[i - 16];
    a = ctx->state[0]; b = ctx->state[1]; c = ctx->state[2]; d = ctx->state[3];
    e = ctx->state[4]; f = ctx->state[5]; g = ctx->state[6]; h = ctx->state[7];
    for (i = 0; i < 64; ++i) {
        t1 = h + EP1(e) + CH(e, f, g) + K_SHA256[i] + m[i];
        t2 = EP0(a) + MAJ(a, b, c);
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(SHA256_CTX *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667; ctx->state[1] = 0xbb67ae85;
    ctx->state[2] = 0x3c6ef372; ctx->state[3] = 0xa54ff53a;
    ctx->state[4] = 0x510e527f; ctx->state[5] = 0x9b05688c;
    ctx->state[6] = 0x1f83d9ab; ctx->state[7] = 0x5be0cd19;
}

static void sha256_update(SHA256_CTX *ctx, const uint8_t data[], size_t len) {
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

static void sha256_final(SHA256_CTX *ctx, uint8_t hash[32]) {
    uint32_t i = ctx->datalen;
    if (ctx->datalen < 56) {
        ctx->data[i++] = 0x80;
        while (i < 56) ctx->data[i++] = 0x00;
    } else {
        ctx->data[i++] = 0x80;
        while (i < 64) ctx->data[i++] = 0x00;
        sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }
    ctx->bitlen += (uint64_t)ctx->datalen * 8;
    for (int b = 0; b < 8; b++) {
        ctx->data[63 - b] = (uint8_t)(ctx->bitlen >> (b * 8));
    }
    sha256_transform(ctx, ctx->data);
    for (i = 0; i < 4; ++i) {
        for (int s = 0; s < 8; s++) {
            hash[i + s * 4] = (uint8_t)((ctx->state[s] >> (24 - i * 8)) & 0xff);
        }
    }
    secureZeroMemory(ctx, sizeof(*ctx));
}

static void hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len, uint8_t out[32]) {
    uint8_t k_pad[64];
    uint8_t tk[32];
    SHA256_CTX ctx;
    if (key_len > 64) {
        sha256_init(&ctx);
        sha256_update(&ctx, key, key_len);
        sha256_final(&ctx, tk);
        key = tk;
        key_len = 32;
    }
    memset(k_pad, 0x36, 64);
    for (size_t i = 0; i < key_len; i++) k_pad[i] ^= key[i];
    sha256_init(&ctx);
    sha256_update(&ctx, k_pad, 64);
    sha256_update(&ctx, data, data_len);
    sha256_final(&ctx, out);

    memset(k_pad, 0x5c, 64);
    for (size_t i = 0; i < key_len; i++) k_pad[i] ^= key[i];
    sha256_init(&ctx);
    sha256_update(&ctx, k_pad, 64);
    sha256_update(&ctx, out, 32);
    sha256_final(&ctx, out);

    secureZeroMemory(k_pad, sizeof(k_pad));
    secureZeroMemory(tk, sizeof(tk));
}

static void pbkdf2_hmac_sha256(const char *pass, const uint8_t *salt, size_t salt_len, uint32_t iterations, uint8_t dk[32]) {
    uint8_t u[32], t[32], block[128];
    if (salt_len + 4 > sizeof(block)) return;
    memcpy(block, salt, salt_len);
    block[salt_len] = 0;
    block[salt_len + 1] = 0;
    block[salt_len + 2] = 0;
    block[salt_len + 3] = 1;

    size_t pass_len = strlen(pass);
    hmac_sha256((const uint8_t *)pass, pass_len, block, salt_len + 4, u);
    memcpy(t, u, 32);
    for (uint32_t i = 1; i < iterations; i++) {
        hmac_sha256((const uint8_t *)pass, pass_len, u, 32, u);
        for (int j = 0; j < 32; j++) t[j] ^= u[j];
    }
    memcpy(dk, t, 32);
    secureZeroMemory(u, sizeof(u));
    secureZeroMemory(t, sizeof(t));
    secureZeroMemory(block, sizeof(block));
}

static void bytesToHex(const uint8_t *in, size_t len, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = hex[(in[i] >> 4) & 0x0F];
        out[i * 2 + 1] = hex[in[i] & 0x0F];
    }
    out[len * 2] = '\0';
}

static bool hexToBytes(const char *hex, uint8_t *out, size_t expected_bytes) {
    if (!hex || strlen(hex) != expected_bytes * 2) return false;
    for (size_t i = 0; i < expected_bytes; i++) {
        unsigned int byte_val = 0;
        if (sscanf(hex + i * 2, "%2x", &byte_val) != 1) return false;
        out[i] = (uint8_t)byte_val;
    }
    return true;
}

static void sha256_hash_string(const char *str, char *output_hex) {
    SHA256_CTX ctx;
    uint8_t hash[32];
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)str, strlen(str));
    sha256_final(&ctx, hash);
    bytesToHex(hash, 32, output_hex);
    secureZeroMemory(hash, sizeof(hash));
}

static unsigned long legacyDJB2(const char *str) {
    unsigned long hash = 5381;
    int c;
    while ((c = (unsigned char)*str++)) hash = ((hash << 5) + hash) + (unsigned long)c;
    return hash;
}

static char* trimSpaces(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) s[--len] = '\0';
    return s;
}

static bool isValidEnvKey(const char *key) {
    if (!key || !*key) return false;
    for (const char *p = key; *p; p++) {
        if (!isalnum((unsigned char)*p) && *p != '_') return false;
    }
    return true;
}

static void loadEnvFile(const char *filepath) {
    FILE *file = fopen(filepath, "r");
    if (!file) return;
    char line[512];
    while (fgets(line, sizeof(line), file)) {
        if (strchr(line, '\n') == NULL && !feof(file)) {
            int c;
            while ((c = fgetc(file)) != '\n' && c != EOF);
            continue;
        }
        line[strcspn(line, "\r\n")] = '\0';
        char *trimmed = trimSpaces(line);
        if (trimmed[0] == '#' || trimmed[0] == '\0') continue;
        char *eq = strchr(trimmed, '=');
        if (!eq) continue;
        *eq = '\0';
        char *key = trimSpaces(trimmed);
        char *val = trimSpaces(eq + 1);
        size_t vlen = strlen(val);
        if (vlen >= 2 && ((val[0] == '"' && val[vlen - 1] == '"') || (val[0] == '\'' && val[vlen - 1] == '\''))) {
            val[vlen - 1] = '\0';
            val++;
        }
        if (isValidEnvKey(key)) {
#ifdef _WIN32
            _putenv_s(key, val);
#else
            setenv(key, val, 1);
#endif
        }
    }
    secureZeroMemory(line, sizeof(line));
    fclose(file);
}

static bool validateRequiredEnv(void) {
    const char *admin_user = getenv("MONEYMATRIX_ADMIN_USER");
    const char *admin_pass = getenv("MONEYMATRIX_ADMIN_PASS");
    const char *secret_key = getenv("MONEYMATRIX_SECRET_KEY");
    if (!admin_user || !*admin_user || !admin_pass || !*admin_pass || !secret_key || strlen(secret_key) < 8) {
        printf("Configuration Error: Required environment variables are missing or invalid.\n");
        printf("Ensure MONEYMATRIX_ADMIN_USER, MONEYMATRIX_ADMIN_PASS, and MONEYMATRIX_SECRET_KEY (min 8 chars) are set in %s.\n", ENV_FILE);
        return false;
    }
    return true;
}

static const char* getAdminUsername(void) {
    return getenv("MONEYMATRIX_ADMIN_USER");
}

static const char* getAdminPassword(void) {
    return getenv("MONEYMATRIX_ADMIN_PASS");
}

static const char* getSecretSalt(void) {
    return getenv("MONEYMATRIX_SECRET_KEY");
}

static int constantTimeCompare(const char *a, const char *b) {
    if (!a || !b) return 0;
    size_t len_a = strlen(a);
    size_t len_b = strlen(b);
    volatile unsigned char result = (len_a == len_b) ? 0 : 1;
    size_t max_len = len_a > len_b ? len_a : len_b;
    for (size_t i = 0; i < max_len; i++) {
        unsigned char ca = (i < len_a) ? (unsigned char)a[i] : 0;
        unsigned char cb = (i < len_b) ? (unsigned char)b[i] : 0;
        result |= (unsigned char)(ca ^ cb);
    }
    return result == 0;
}

static void secureSleep(int seconds) {
#ifdef _WIN32
    Sleep((DWORD)seconds * 1000U);
#else
    sleep((unsigned int)seconds);
#endif
}

static void clearInputBuffer(void) {
    int c;
    while ((c = getchar()) != '\n' && c != EOF);
}

static void sanitizeInput(char *str, size_t max_len) {
    if (!str || max_len == 0) return;
    str[strcspn(str, "\r\n")] = '\0';
    size_t len = strlen(str);
    size_t write_idx = 0;
    for (size_t i = 0; i < len && write_idx < max_len - 1; i++) {
        unsigned char c = (unsigned char)str[i];
        if (c == '|' || c < 32 || c > 126) continue;
        str[write_idx++] = (char)c;
    }
    str[write_idx] = '\0';
    while (write_idx > 0 && isspace((unsigned char)str[write_idx - 1])) {
        str[--write_idx] = '\0';
    }
    size_t start = 0;
    while (str[start] && isspace((unsigned char)str[start])) start++;
    if (start > 0) {
        memmove(str, str + start, strlen(str + start) + 1);
    }
}

static bool readSanitizedLine(char *buf, size_t size) {
    if (!buf || size == 0) return false;
    if (fgets(buf, (int)size, stdin) == NULL) {
        buf[0] = '\0';
        return false;
    }
    if (strchr(buf, '\n') == NULL) {
        clearInputBuffer();
    }
    sanitizeInput(buf, size);
    return true;
}

static int splitPipeTokens(char *line, char *tokens[], int max_tokens) {
    int count = 0;
    char *p = line;
    tokens[count++] = p;
    while (*p) {
        if (*p == '|') {
            *p = '\0';
            if (count < max_tokens) tokens[count++] = p + 1;
        }
        p++;
    }
    return count;
}

static bool isValidDigits(const char *str, size_t expected_len) {
    if (!str || strlen(str) != expected_len) return false;
    for (size_t i = 0; i < expected_len; i++) {
        if (!isdigit((unsigned char)str[i])) return false;
    }
    return true;
}

static bool isValidEmail(const char *email) {
    if (!email || strlen(email) < 5) return false;
    const char *at = strchr(email, '@');
    if (!at || at == email) return false;
    const char *dot = strrchr(at, '.');
    return dot && dot != at + 1 && *(dot + 1) != '\0';
}

static void hashAndStore(char *dest, size_t dest_size, const char *password) {
    uint8_t salt[SALT_BYTES];
    uint8_t dk[32];
    char salt_hex[SALT_BYTES * 2 + 1];
    char dk_hex[65];
    char combined[MAX_STRING_LEN + 256];
    const char *pepper = getSecretSalt();

    if (!secureRandomBytes(salt, sizeof(salt))) {
        srand((unsigned int)time(NULL));
        for (size_t i = 0; i < sizeof(salt); i++) salt[i] = (uint8_t)(rand() & 0xFF);
    }
    snprintf(combined, sizeof(combined), "%s%s", password, pepper ? pepper : "");
    pbkdf2_hmac_sha256(combined, salt, sizeof(salt), PBKDF2_ITERATIONS, dk);
    bytesToHex(salt, sizeof(salt), salt_hex);
    bytesToHex(dk, sizeof(dk), dk_hex);
    snprintf(dest, dest_size, "pbkdf2$%s$%s", salt_hex, dk_hex);

    secureZeroMemory(salt, sizeof(salt));
    secureZeroMemory(dk, sizeof(dk));
    secureZeroMemory(combined, sizeof(combined));
}

static bool verifyPassword(const char *stored_hash, const char *raw_password, Account *acc_to_migrate, bool *migrated) {
    if (migrated) *migrated = false;
    if (!stored_hash || !*stored_hash || !raw_password || !*raw_password) return false;

    char combined[MAX_STRING_LEN + 256];
    const char *pepper = getSecretSalt();
    snprintf(combined, sizeof(combined), "%s%s", raw_password, pepper ? pepper : "");

    if (strncmp(stored_hash, "pbkdf2$", 7) == 0) {
        const char *salt_start = stored_hash + 7;
        const char *sep = strchr(salt_start, '$');
        if (!sep || (size_t)(sep - salt_start) != SALT_BYTES * 2) {
            secureZeroMemory(combined, sizeof(combined));
            return false;
        }
        char salt_hex[SALT_BYTES * 2 + 1];
        memcpy(salt_hex, salt_start, SALT_BYTES * 2);
        salt_hex[SALT_BYTES * 2] = '\0';
        uint8_t salt[SALT_BYTES], dk[32];
        char dk_hex[65];
        if (!hexToBytes(salt_hex, salt, SALT_BYTES)) {
            secureZeroMemory(combined, sizeof(combined));
            return false;
        }
        pbkdf2_hmac_sha256(combined, salt, sizeof(salt), PBKDF2_ITERATIONS, dk);
        bytesToHex(dk, sizeof(dk), dk_hex);
        bool match = constantTimeCompare(sep + 1, dk_hex);
        secureZeroMemory(salt, sizeof(salt));
        secureZeroMemory(dk, sizeof(dk));
        secureZeroMemory(combined, sizeof(combined));
        return match;
    }

    if (strlen(stored_hash) == 64) {
        char candidate_hash[65];
        sha256_hash_string(combined, candidate_hash);
        bool match = constantTimeCompare(stored_hash, candidate_hash);
        secureZeroMemory(candidate_hash, sizeof(candidate_hash));
        secureZeroMemory(combined, sizeof(combined));
        if (match && acc_to_migrate) {
            hashAndStore(acc_to_migrate->password_hashed, sizeof(acc_to_migrate->password_hashed), raw_password);
            if (migrated) *migrated = true;
        }
        return match;
    }

    unsigned long legacy_h = legacyDJB2(combined);
    char legacy_hex[32];
    snprintf(legacy_hex, sizeof(legacy_hex), "%lx", legacy_h);
    bool match = constantTimeCompare(stored_hash, legacy_hex);
    secureZeroMemory(combined, sizeof(combined));
    if (match && acc_to_migrate) {
        hashAndStore(acc_to_migrate->password_hashed, sizeof(acc_to_migrate->password_hashed), raw_password);
        if (migrated) *migrated = true;
    }
    return match;
}

static void gotoxy(int x, int y) {
#ifdef _WIN32
    COORD c;
    c.X = (SHORT)x;
    c.Y = (SHORT)y;
    SetConsoleCursorPosition(GetStdHandle(STD_OUTPUT_HANDLE), c);
#else
    (void)x;
    (void)y;
#endif
}

static void setcolor(int color) {
#ifdef _WIN32
    SetConsoleTextAttribute(GetStdHandle(STD_OUTPUT_HANDLE), (WORD)color);
#else
    (void)color;
#endif
}

static void clearScreen(void) {
#ifdef _WIN32
    HANDLE hConsole = GetStdHandle(STD_OUTPUT_HANDLE);
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    if (GetConsoleScreenBufferInfo(hConsole, &csbi)) {
        DWORD cellCount = (DWORD)csbi.dwSize.X * (DWORD)csbi.dwSize.Y;
        COORD homeCoords = {0, 0};
        DWORD count = 0;
        FillConsoleOutputCharacterA(hConsole, ' ', cellCount, homeCoords, &count);
        FillConsoleOutputAttribute(hConsole, csbi.wAttributes, cellCount, homeCoords, &count);
        SetConsoleCursorPosition(hConsole, homeCoords);
    }
#else
    printf("\033[2J\033[H");
    fflush(stdout);
#endif
}

static void printCentered(const char *text, int width, char border_char, int color) {
    setcolor(color);
    int text_len = (int)strlen(text);
    int effective_width = (width == 0) ? (text_len + 4) : width;

    if (text_len >= effective_width) {
        printf("%s\n", text);
        setcolor(COLOR_DEFAULT);
        return;
    }

    int padding_left = (effective_width - text_len) / 2;
    int padding_right = effective_width - text_len - padding_left;

    if (border_char != '\0') {
        for (int i = 0; i < effective_width; i++) printf("%c", border_char);
        printf("\n");
    }
    for (int i = 0; i < padding_left; i++) printf(" ");
    printf("%s", text);
    for (int i = 0; i < padding_right; i++) printf(" ");
    printf("\n");
    if (border_char != '\0') {
        for (int i = 0; i < effective_width; i++) printf("%c", border_char);
        printf("\n");
    }
    setcolor(COLOR_DEFAULT);
}

static void printBorder(int width, char border_char, int color) {
    setcolor(color);
    for (int i = 0; i < width; i++) printf("%c", border_char);
    printf("\n");
    setcolor(COLOR_DEFAULT);
}

static void pauseExecution(void) {
    setcolor(COLOR_CYAN);
    gotoxy(25, 23);
    printf("Press any key to continue...");
    fflush(stdout);
#ifdef _WIN32
    _getch();
#else
    getchar();
#endif
    gotoxy(0, 24);
    printf("\n");
    setcolor(COLOR_DEFAULT);
}

static bool getMaskedInput(char *buffer, int max_len) {
    int i = 0;
    while (i < max_len - 1) {
#ifdef _WIN32
        int ch = _getch();
        if (ch == EOF) {
            buffer[0] = '\0';
            return false;
        }
#else
        int ch = getchar();
        if (ch == EOF) {
            buffer[0] = '\0';
            return false;
        }
#endif
        if (ch == 13 || ch == 10) break;
        if (ch == 8 || ch == 127) {
            if (i > 0) {
                i--;
                printf("\b \b");
            }
        } else if (ch >= 32 && ch <= 126) {
            buffer[i++] = (char)ch;
            printf("*");
        }
    }
    buffer[i] = '\0';
    printf("\n");
    return true;
}

static bool readPositiveAmount(const char *prompt, const char *invalid_msg, double *out_amount) {
    printf("%s", prompt);
    if (scanf("%lf", out_amount) != 1 || *out_amount <= 0 || !isfinite(*out_amount)) {
        setcolor(COLOR_RED);
        printf("%s\n", invalid_msg);
        setcolor(COLOR_DEFAULT);
        clearInputBuffer();
        return false;
    }
    clearInputBuffer();
    return true;
}

static bool readValidatedPassword(const char *initial_prompt, char *out_pass, size_t max_len) {
    printf("%s", initial_prompt);
    if (!getMaskedInput(out_pass, (int)max_len)) return false;
    sanitizeInput(out_pass, max_len);
    while (strlen(out_pass) < 4) {
        setcolor(COLOR_RED);
        printf("Password too short (minimum 4 characters). Re-enter: ");
        setcolor(COLOR_DEFAULT);
        if (!getMaskedInput(out_pass, (int)max_len)) return false;
        sanitizeInput(out_pass, max_len);
    }
    return true;
}

static void enforceRateLimit(int *failed_attempts, int *lockout_level, const char *prefix) {
    if (*failed_attempts >= MAX_LOGIN_ATTEMPTS) {
        int penalty = LOCKOUT_PENALTY_SEC * (1 << (*lockout_level < 4 ? *lockout_level : 4));
        setcolor(COLOR_RED);
        printf("\n%sToo many failed attempts. Security cooldown active (%ds)...\n", prefix, penalty);
        setcolor(COLOR_DEFAULT);
        secureSleep(penalty);
        *failed_attempts = 0;
        (*lockout_level)++;
    }
}

static void toLowerCase(char *str) {
    for (int i = 0; str[i]; i++) str[i] = (char)tolower((unsigned char)str[i]);
}

static void maskSensitiveData(char *masked_str, size_t masked_size, const char *original_str, int visible_chars_start, int visible_chars_end, char mask_char) {
    if (!masked_str || masked_size == 0) return;
    int len = (int)strlen(original_str);
    if (len == 0) {
        masked_str[0] = '\0';
        return;
    }
    if (visible_chars_start < 0) visible_chars_start = 0;
    if (visible_chars_end < 0) visible_chars_end = 0;
    if (visible_chars_start + visible_chars_end >= len) {
        snprintf(masked_str, masked_size, "%s", original_str);
        return;
    }

    size_t j = 0;
    for (int i = 0; i < visible_chars_start && j + 1 < masked_size; i++) masked_str[j++] = original_str[i];
    for (int i = visible_chars_start; i < len - visible_chars_end && j + 1 < masked_size; i++) masked_str[j++] = mask_char;
    for (int i = len - visible_chars_end; i < len && j + 1 < masked_size; i++) masked_str[j++] = original_str[i];
    masked_str[j] = '\0';
}

static BSTNode* createBSTNode(long long acc_num, int acc_idx) {
    BSTNode *newNode = (BSTNode *)malloc(sizeof(BSTNode));
    if (newNode == NULL) {
        setcolor(COLOR_RED);
        printf("Memory allocation failed for BST node.\n");
        setcolor(COLOR_DEFAULT);
        exit(EXIT_FAILURE);
    }
    newNode->account_number = acc_num;
    newNode->account_index = acc_idx;
    newNode->left = NULL;
    newNode->right = NULL;
    return newNode;
}

static BSTNode* insertAccountIntoBST(BSTNode *root, long long acc_num, int acc_idx) {
    if (root == NULL) return createBSTNode(acc_num, acc_idx);
    if (acc_num < root->account_number) root->left = insertAccountIntoBST(root->left, acc_num, acc_idx);
    else if (acc_num > root->account_number) root->right = insertAccountIntoBST(root->right, acc_num, acc_idx);
    return root;
}

static int searchAccountInBST(BSTNode *root, long long acc_num) {
    if (root == NULL) return -1;
    if (acc_num == root->account_number) {
        return accounts[root->account_index].is_active ? root->account_index : -1;
    }
    if (acc_num < root->account_number) return searchAccountInBST(root->left, acc_num);
    return searchAccountInBST(root->right, acc_num);
}

static void freeBST(BSTNode *root) {
    if (root != NULL) {
        freeBST(root->left);
        freeBST(root->right);
        free(root);
    }
}

static int findAccountIndex(long long acc_num) {
    return searchAccountInBST(AccountBST_root, acc_num);
}

static int findAccountIndexByUsername(const char *username_input) {
    char temp_input[MAX_STRING_LEN];
    char temp_stored[MAX_STRING_LEN];
    snprintf(temp_input, sizeof(temp_input), "%s", username_input);
    toLowerCase(temp_input);

    for (int i = 0; i < num_accounts; i++) {
        if (accounts[i].is_active) {
            snprintf(temp_stored, sizeof(temp_stored), "%s", accounts[i].username);
            toLowerCase(temp_stored);
            if (strcmp(temp_stored, temp_input) == 0) return i;
        }
    }
    return -1;
}

static long long generateAccountNumber(void) {
    long long acc_num;
    do {
        uint64_t r = 0;
        if (!secureRandomBytes((uint8_t *)&r, sizeof(r))) {
            r = (uint64_t)rand() * (uint64_t)rand();
        }
        acc_num = (long long)(r % 9000000000ULL + 1000000000ULL);
    } while (searchAccountInBST(AccountBST_root, acc_num) != -1);
    return acc_num;
}

static long long generateTransactionId(void) {
    uint16_t r = 0;
    if (!secureRandomBytes((uint8_t *)&r, sizeof(r))) {
        r = (uint16_t)(rand() % 1000);
    }
    return (long long)time(NULL) * 1000 + (long long)(r % 1000);
}

static void generateTimestamp(char *out, size_t out_size) {
    time_t now = time(NULL);
    struct tm *t = localtime(&now);
    if (!t) {
        snprintf(out, out_size, "1970-01-01 00:00:00");
        return;
    }
    strftime(out, out_size, "%Y-%m-%d %H:%M:%S", t);
}

static void loadAccounts(void) {
    FILE *file = fopen(ACCOUNT_FILE, "r");
    if (file == NULL) {
        num_accounts = 0;
        return;
    }

    num_accounts = 0;
    char line[1024];
    while (fgets(line, sizeof(line), file) != NULL && num_accounts < MAX_ACCOUNTS) {
        line[strcspn(line, "\r\n")] = '\0';
        if (line[0] == '\0') continue;

        char copy[1024];
        snprintf(copy, sizeof(copy), "%s", line);

        char *tokens[32];
        int token_count = splitPipeTokens(copy, tokens, 32);
        if (token_count < 14) continue;

        Account *acc = &accounts[num_accounts];
        memset(acc, 0, sizeof(Account));

        acc->account_number = atoll(tokens[0]);
        snprintf(acc->first_name, sizeof(acc->first_name), "%s", tokens[1]);
        snprintf(acc->last_name, sizeof(acc->last_name), "%s", tokens[2]);
        snprintf(acc->father_name, sizeof(acc->father_name), "%s", tokens[3]);
        snprintf(acc->mother_name, sizeof(acc->mother_name), "%s", tokens[4]);
        snprintf(acc->aadhar_number, sizeof(acc->aadhar_number), "%s", tokens[5]);
        snprintf(acc->mobile_number, sizeof(acc->mobile_number), "%s", tokens[6]);
        snprintf(acc->email, sizeof(acc->email), "%s", tokens[7]);

        int dob_d = 1, dob_m = 1, dob_y = 2000;
        sscanf(tokens[8], "%d-%d-%d", &dob_d, &dob_m, &dob_y);
        acc->dob_day = dob_d;
        acc->dob_month = dob_m;
        acc->dob_year = dob_y;

        snprintf(acc->address, sizeof(acc->address), "%s", tokens[9]);
        snprintf(acc->account_type, sizeof(acc->account_type), "%s", tokens[10]);
        snprintf(acc->username, sizeof(acc->username), "%s", tokens[11]);

        if (token_count == 15) {
            snprintf(acc->password_hashed, sizeof(acc->password_hashed), "%s", tokens[12]);
            acc->balance = atof(tokens[13]);
            acc->is_active = (atoi(tokens[14]) != 0);
        } else if (token_count >= 16) {
            if (tokens[12][0] != '\0' && tokens[13][0] != '\0' && strchr(tokens[12], '.') == NULL) {
                snprintf(acc->password_hashed, sizeof(acc->password_hashed), "%s%s", tokens[12], tokens[13]);
            } else if (tokens[12][0] != '\0' && strchr(tokens[12], '.') == NULL) {
                snprintf(acc->password_hashed, sizeof(acc->password_hashed), "%s", tokens[12]);
            }
            acc->balance = atof(tokens[14]);
            acc->is_active = (atoi(tokens[15]) != 0);
        }

        if (!isfinite(acc->balance) || acc->balance < 0) acc->balance = 0.0;

        sanitizeInput(acc->first_name, MAX_STRING_LEN);
        sanitizeInput(acc->last_name, MAX_STRING_LEN);
        sanitizeInput(acc->father_name, MAX_STRING_LEN);
        sanitizeInput(acc->mother_name, MAX_STRING_LEN);
        sanitizeInput(acc->email, MAX_STRING_LEN);
        sanitizeInput(acc->address, MAX_STRING_LEN);
        sanitizeInput(acc->account_type, MAX_STRING_LEN);
        sanitizeInput(acc->username, MAX_STRING_LEN);

        if (acc->is_active) {
            AccountBST_root = insertAccountIntoBST(AccountBST_root, acc->account_number, num_accounts);
        }
        num_accounts++;
    }
    fclose(file);
}

static void saveAccounts(void) {
    const char *tmp_filename = "accounts.tmp";
    FILE *file = fopen(tmp_filename, "w");
    if (file == NULL) {
        setcolor(COLOR_RED);
        printf("Error opening temporary file for secure saving.\n");
        setcolor(COLOR_DEFAULT);
        return;
    }

    bool write_ok = true;
    for (int i = 0; i < num_accounts; i++) {
        Account *acc = &accounts[i];
        if (fprintf(file, "%lld|%s|%s|%s|%s|%s|%s|%s|%02d-%02d-%04d|%s|%s|%s|%s|%.2lf|%d\n",
                    acc->account_number,
                    acc->first_name, acc->last_name,
                    acc->father_name, acc->mother_name,
                    acc->aadhar_number, acc->mobile_number,
                    acc->email,
                    acc->dob_day, acc->dob_month, acc->dob_year,
                    acc->address, acc->account_type,
                    acc->username, acc->password_hashed,
                    acc->balance, acc->is_active ? 1 : 0) < 0) {
            write_ok = false;
            break;
        }
    }
    if (fflush(file) != 0) write_ok = false;
    if (fclose(file) != 0) write_ok = false;

    if (!write_ok) {
        remove(tmp_filename);
        setcolor(COLOR_RED);
        printf("Error writing account database.\n");
        setcolor(COLOR_DEFAULT);
        return;
    }

#ifdef _WIN32
    if (!MoveFileExA(tmp_filename, ACCOUNT_FILE, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        setcolor(COLOR_RED);
        printf("Atomic database update failed.\n");
        setcolor(COLOR_DEFAULT);
    }
#else
    if (rename(tmp_filename, ACCOUNT_FILE) != 0) {
        setcolor(COLOR_RED);
        printf("Atomic database update failed.\n");
        setcolor(COLOR_DEFAULT);
    }
#endif
}

static void saveTransaction(Transaction t) {
    FILE *file = fopen(TRANSACTION_FILE, "a");
    if (file == NULL) {
        setcolor(COLOR_RED);
        printf("Error opening transaction file for saving.\n");
        setcolor(COLOR_DEFAULT);
        return;
    }
    fprintf(file, "%lld|%s|%.2lf|%s|%lld|%lld\n",
            t.transaction_id, t.type, t.amount, t.date_time,
            t.source_account_number, t.target_account_number);
    fflush(file);
    fclose(file);
}

static void displayMainMenu(void) {
    setcolor(COLOR_YELLOW);
    gotoxy(0, 0); printCentered("WELCOME TO MONEYMATRIX", 0, '=', COLOR_YELLOW);
    setcolor(COLOR_CYAN);
    gotoxy(0, 3); printCentered("DEVELOPER: PRIYANSHU PUNDIR", 0, '-', COLOR_CYAN);
    gotoxy(0, 6); printf("\n");
    setcolor(COLOR_GREEN);
    gotoxy(0, 7); printCentered("Main Menu", 0, '*', COLOR_GREEN);
    setcolor(COLOR_DEFAULT);
    gotoxy(25, 10); printf("1... CREATE NEW ACCOUNT");
    gotoxy(25, 11); printf("2... SIGN In as USER");
    gotoxy(25, 12); printf("3... ADMIN LOGIN");
    gotoxy(25, 13); printf("4... Exit");
    gotoxy(25, 14); printBorder(30, '-', COLOR_DEFAULT);
    gotoxy(25, 16);
}

static void exitSystem(void) {
    authenticated_account_index = -1;
    is_admin_authenticated = false;
    clearScreen();
    setcolor(COLOR_YELLOW);
    gotoxy(0, 5);
    printCentered("Thank You for Using MONEYMATRIX!", 0, '*', COLOR_YELLOW);
    setcolor(COLOR_GREEN);
    gotoxy(0, 8);
    printCentered("Goodbye!", 0, ' ', COLOR_GREEN);
    setcolor(COLOR_DEFAULT);
    gotoxy(0, 10);
    printf("\n\n");
    freeBST(AccountBST_root);
    exit(0);
}

static void createUserAccount(void) {
    if (num_accounts >= MAX_ACCOUNTS) {
        setcolor(COLOR_RED);
        gotoxy(0, 4);
        printf("\nMaximum number of accounts reached. Cannot create new account.\n");
        setcolor(COLOR_DEFAULT);
        return;
    }

    Account new_account;
    memset(&new_account, 0, sizeof(Account));

    setcolor(COLOR_YELLOW);
    gotoxy(0, 0);
    printCentered("Create New Account", 0, '=', COLOR_YELLOW);
    setcolor(COLOR_DEFAULT);
    printf("\n");

    printf("Enter First Name: ");
    if (!readSanitizedLine(new_account.first_name, MAX_STRING_LEN)) return;

    printf("Enter Last Name: ");
    if (!readSanitizedLine(new_account.last_name, MAX_STRING_LEN)) return;

    printf("Enter Father's Full Name: ");
    if (!readSanitizedLine(new_account.father_name, MAX_STRING_LEN)) return;

    printf("Enter Mother's Full Name: ");
    if (!readSanitizedLine(new_account.mother_name, MAX_STRING_LEN)) return;

    char aadhar_raw[ADHAAR_LEN + 16];
    printf("Enter Aadhar Card Number (12 digits): ");
    if (!readSanitizedLine(aadhar_raw, sizeof(aadhar_raw))) return;
    while (!isValidDigits(aadhar_raw, ADHAAR_LEN)) {
        setcolor(COLOR_RED);
        printf("Invalid Aadhar. Must be exactly %d digits. Re-enter: ", ADHAAR_LEN);
        setcolor(COLOR_DEFAULT);
        if (!readSanitizedLine(aadhar_raw, sizeof(aadhar_raw))) return;
    }
    snprintf(new_account.aadhar_number, sizeof(new_account.aadhar_number), "%s", aadhar_raw);

    char mobile_raw[MOBILE_LEN + 16];
    printf("Enter Mobile Number (10 digits): ");
    if (!readSanitizedLine(mobile_raw, sizeof(mobile_raw))) return;
    while (!isValidDigits(mobile_raw, MOBILE_LEN)) {
        setcolor(COLOR_RED);
        printf("Invalid Mobile. Must be exactly %d digits. Re-enter: ", MOBILE_LEN);
        setcolor(COLOR_DEFAULT);
        if (!readSanitizedLine(mobile_raw, sizeof(mobile_raw))) return;
    }
    snprintf(new_account.mobile_number, sizeof(new_account.mobile_number), "%s", mobile_raw);

    printf("Enter Email Address: ");
    if (!readSanitizedLine(new_account.email, MAX_STRING_LEN)) return;
    while (!isValidEmail(new_account.email)) {
        setcolor(COLOR_RED);
        printf("Invalid Email format (must contain @ and valid domain). Re-enter: ");
        setcolor(COLOR_DEFAULT);
        if (!readSanitizedLine(new_account.email, MAX_STRING_LEN)) return;
    }

    printf("Enter Date of Birth (DD MM YYYY): ");
    if (scanf("%d %d %d", &new_account.dob_day, &new_account.dob_month, &new_account.dob_year) != 3 ||
        new_account.dob_day < 1 || new_account.dob_day > 31 ||
        new_account.dob_month < 1 || new_account.dob_month > 12 ||
        new_account.dob_year < 1900 || new_account.dob_year > 2026) {
        setcolor(COLOR_RED);
        printf("Invalid DOB format or range. Please use DD MM YYYY and a realistic year.\n");
        setcolor(COLOR_DEFAULT);
        clearInputBuffer();
        return;
    }
    clearInputBuffer();

    printf("Enter Address: ");
    if (!readSanitizedLine(new_account.address, MAX_STRING_LEN)) return;

    printf("Enter Account Type (e.g., Savings, Current): ");
    if (!readSanitizedLine(new_account.account_type, MAX_STRING_LEN)) return;

    printf("Choose a Username: ");
    if (!readSanitizedLine(new_account.username, MAX_STRING_LEN)) return;
    while (strlen(new_account.username) < 3 || findAccountIndexByUsername(new_account.username) != -1) {
        setcolor(COLOR_RED);
        if (strlen(new_account.username) < 3)
            printf("Username too short (min 3 chars). Re-enter: ");
        else
            printf("Username already taken. Please choose another: ");
        setcolor(COLOR_DEFAULT);
        if (!readSanitizedLine(new_account.username, MAX_STRING_LEN)) return;
    }

    char password_raw[MAX_STRING_LEN];
    char pass_prompt[64];
    snprintf(pass_prompt, sizeof(pass_prompt), "Create Password (max %d chars): ", MAX_STRING_LEN - 1);
    if (!readValidatedPassword(pass_prompt, password_raw, MAX_STRING_LEN)) return;
    hashAndStore(new_account.password_hashed, sizeof(new_account.password_hashed), password_raw);
    secureZeroMemory(password_raw, sizeof(password_raw));

    printf("Enter initial deposit amount: ");
    if (scanf("%lf", &new_account.balance) != 1 || new_account.balance < 0 || !isfinite(new_account.balance)) {
        setcolor(COLOR_RED);
        printf("Invalid amount. Initial deposit must be a valid non-negative number.\n");
        setcolor(COLOR_DEFAULT);
        clearInputBuffer();
        return;
    }
    clearInputBuffer();

    new_account.is_active = true;
    new_account.account_number = generateAccountNumber();

    accounts[num_accounts] = new_account;
    AccountBST_root = insertAccountIntoBST(AccountBST_root, new_account.account_number, num_accounts);
    num_accounts++;
    saveAccounts();

    setcolor(COLOR_GREEN);
    printf("\nAccount created successfully!\n");
    printf("Your Account Number: %lld\n", new_account.account_number);
    setcolor(COLOR_YELLOW);
    printf("Please remember your Account Number and Password for login.\n");
    setcolor(COLOR_DEFAULT);
}

static bool isAuthorizedUser(int account_index) {
    return authenticated_account_index == account_index &&
           account_index >= 0 && account_index < num_accounts &&
           accounts[account_index].is_active;
}

static void depositMoney(int account_index) {
    if (!isAuthorizedUser(account_index)) return;
    double amount;
    setcolor(COLOR_YELLOW);
    gotoxy(0, 0);
    printCentered("Deposit Money", 0, '=', COLOR_YELLOW);
    setcolor(COLOR_DEFAULT);
    printf("\n");

    printf("Account Holder: %s %s\n", accounts[account_index].first_name, accounts[account_index].last_name);
    printf("Current Balance: %.2lf\n", accounts[account_index].balance);
    if (!readPositiveAmount("Enter amount to deposit: ", "Invalid amount. Deposit amount must be a finite positive number.", &amount)) return;
    if (!isfinite(accounts[account_index].balance + amount)) {
        setcolor(COLOR_RED);
        printf("Invalid amount. Deposit amount exceeds maximum balance.\n");
        setcolor(COLOR_DEFAULT);
        return;
    }

    accounts[account_index].balance += amount;
    saveAccounts();

    Transaction t;
    t.transaction_id = generateTransactionId();
    snprintf(t.type, sizeof(t.type), "Deposit");
    t.amount = amount;
    generateTimestamp(t.date_time, sizeof(t.date_time));
    t.source_account_number = 0;
    t.target_account_number = accounts[account_index].account_number;
    saveTransaction(t);

    setcolor(COLOR_GREEN);
    printf("\nDeposit successful. New balance: %.2lf\n", accounts[account_index].balance);
    setcolor(COLOR_DEFAULT);
}

static void withdrawMoney(int account_index) {
    if (!isAuthorizedUser(account_index)) return;
    double amount;
    setcolor(COLOR_YELLOW);
    gotoxy(0, 0);
    printCentered("Withdraw Money", 0, '=', COLOR_YELLOW);
    setcolor(COLOR_DEFAULT);
    printf("\n");

    printf("Account Holder: %s %s\n", accounts[account_index].first_name, accounts[account_index].last_name);
    printf("Current Balance: %.2lf\n", accounts[account_index].balance);
    if (!readPositiveAmount("Enter amount to withdraw: ", "Invalid amount. Withdraw amount must be a finite positive number.", &amount)) return;

    if (accounts[account_index].balance >= amount) {
        accounts[account_index].balance -= amount;
        saveAccounts();
        Transaction t;
        t.transaction_id = generateTransactionId();
        snprintf(t.type, sizeof(t.type), "Withdrawal");
        t.amount = amount;
        generateTimestamp(t.date_time, sizeof(t.date_time));
        t.source_account_number = accounts[account_index].account_number;
        t.target_account_number = 0;
        saveTransaction(t);
        setcolor(COLOR_GREEN);
        printf("\nWithdrawal successful. New balance: %.2lf\n", accounts[account_index].balance);
        setcolor(COLOR_DEFAULT);
    } else {
        setcolor(COLOR_RED);
        printf("\nInsufficient balance. Current balance: %.2lf\n", accounts[account_index].balance);
        setcolor(COLOR_DEFAULT);
    }
}

static void transferMoney(int source_account_index) {
    if (!isAuthorizedUser(source_account_index)) return;
    long long target_acc_num;
    double amount;
    setcolor(COLOR_YELLOW);
    gotoxy(0, 0);
    printCentered("Transfer Money", 0, '=', COLOR_YELLOW);
    setcolor(COLOR_DEFAULT);
    printf("\n");

    printf("Your Current Balance: %.2lf\n", accounts[source_account_index].balance);
    printf("Enter target Account Number: ");
    if (scanf("%lld", &target_acc_num) != 1) {
        setcolor(COLOR_RED);
        printf("Invalid Account Number format.\n");
        setcolor(COLOR_DEFAULT);
        clearInputBuffer();
        return;
    }
    clearInputBuffer();

    if (accounts[source_account_index].account_number == target_acc_num) {
        setcolor(COLOR_RED);
        printf("\nCannot transfer money to the same account.\n");
        setcolor(COLOR_DEFAULT);
        return;
    }

    int target_index = findAccountIndex(target_acc_num);
    if (target_index == -1 || !accounts[target_index].is_active) {
        setcolor(COLOR_RED);
        printf("\nTarget account not found or is inactive.\n");
        setcolor(COLOR_DEFAULT);
        return;
    }

    if (!readPositiveAmount("Enter amount to transfer: ", "Invalid amount. Transfer amount must be a finite positive number.", &amount)) return;
    if (!isfinite(accounts[target_index].balance + amount)) {
        setcolor(COLOR_RED);
        printf("Invalid amount. Transfer amount exceeds target balance capacity.\n");
        setcolor(COLOR_DEFAULT);
        return;
    }

    if (accounts[source_account_index].balance >= amount) {
        accounts[source_account_index].balance -= amount;
        accounts[target_index].balance += amount;
        saveAccounts();

        Transaction t;
        t.transaction_id = generateTransactionId();
        snprintf(t.type, sizeof(t.type), "Transfer");
        t.amount = amount;
        generateTimestamp(t.date_time, sizeof(t.date_time));
        t.source_account_number = accounts[source_account_index].account_number;
        t.target_account_number = accounts[target_index].account_number;
        saveTransaction(t);

        setcolor(COLOR_GREEN);
        printf("\nTransfer successful. %.2lf transferred to account %lld (%s %s).\n",
               amount, target_acc_num, accounts[target_index].first_name, accounts[target_index].last_name);
        printf("Your new balance: %.2lf\n", accounts[source_account_index].balance);
        setcolor(COLOR_DEFAULT);
    } else {
        setcolor(COLOR_RED);
        printf("\nInsufficient balance for transfer. Your balance: %.2lf\n", accounts[source_account_index].balance);
        setcolor(COLOR_DEFAULT);
    }
}

static void checkBalance(int account_index) {
    if (!isAuthorizedUser(account_index)) return;
    setcolor(COLOR_YELLOW);
    gotoxy(0, 0);
    printCentered("Check Balance", 0, '=', COLOR_YELLOW);
    setcolor(COLOR_DEFAULT);
    printf("\n");
    setcolor(COLOR_CYAN);
    printf("Account Holder: %s %s\n", accounts[account_index].first_name, accounts[account_index].last_name);
    printf("Account Type: %s\n", accounts[account_index].account_type);
    printf("Account Number: %lld\n", accounts[account_index].account_number);
    setcolor(COLOR_GREEN);
    printf("Current Balance: %.2lf\n", accounts[account_index].balance);
    setcolor(COLOR_DEFAULT);
}

static void showTransactions(int account_index) {
    if (!isAuthorizedUser(account_index)) return;
    long long account_num = accounts[account_index].account_number;
    setcolor(COLOR_YELLOW);
    gotoxy(0, 0);
    printCentered("Transaction History", 0, '=', COLOR_YELLOW);
    setcolor(COLOR_DEFAULT);
    printf("\n");

    FILE *file = fopen(TRANSACTION_FILE, "r");
    if (file == NULL) {
        setcolor(COLOR_RED);
        printf("No transaction history available.\n");
        setcolor(COLOR_DEFAULT);
        return;
    }

    Transaction t;
    char line[512];
    bool found_transactions = false;
    int current_y = 6;

    setcolor(COLOR_CYAN);
    gotoxy(5, current_y++);
    printf("%-15s %-12s %-10s %-20s %-15s %-15s\n", "Trans ID", "Type", "Amount", "Date/Time", "Source Acc", "Target Acc");
    gotoxy(5, current_y++);
    printBorder(88, '-', COLOR_CYAN);
    setcolor(COLOR_DEFAULT);

    while (fgets(line, sizeof(line), file) != NULL) {
        line[strcspn(line, "\r\n")] = '\0';
        char copy[512];
        snprintf(copy, sizeof(copy), "%s", line);

        char *tokens[10];
        int count = splitPipeTokens(copy, tokens, 10);

        if (count >= 6) {
            t.transaction_id = atoll(tokens[0]);
            snprintf(t.type, sizeof(t.type), "%s", tokens[1]);
            t.amount = atof(tokens[2]);
            snprintf(t.date_time, sizeof(t.date_time), "%s", tokens[3]);
            t.source_account_number = atoll(tokens[4]);
            t.target_account_number = atoll(tokens[5]);

            if (t.source_account_number == account_num || t.target_account_number == account_num) {
                found_transactions = true;
                gotoxy(5, current_y++);
                printf("%-15lld %-12s %-10.2lf %-20s %-15lld %-15lld\n",
                       t.transaction_id, t.type, t.amount, t.date_time,
                       t.source_account_number, t.target_account_number);
            }
        }
    }
    fclose(file);

    if (!found_transactions) {
        setcolor(COLOR_YELLOW);
        gotoxy(25, current_y++);
        printf("No transactions found for this account.\n");
        setcolor(COLOR_DEFAULT);
    }
    gotoxy(5, current_y++);
    printBorder(88, '-', COLOR_CYAN);
}

static void showUserDetails(int account_index) {
    if (!isAuthorizedUser(account_index)) return;
    Account *acc = &accounts[account_index];
    char masked_aadhar[ADHAAR_LEN + 1];
    char masked_mobile[MOBILE_LEN + 1];
    char masked_email[MAX_STRING_LEN];

    setcolor(COLOR_YELLOW);
    gotoxy(0, 0);
    printCentered("Your Account Details", 0, '=', COLOR_YELLOW);
    setcolor(COLOR_DEFAULT);
    printf("\n");

    maskSensitiveData(masked_aadhar, sizeof(masked_aadhar), acc->aadhar_number, 0, 4, '*');
    maskSensitiveData(masked_mobile, sizeof(masked_mobile), acc->mobile_number, 0, 4, '*');
    maskSensitiveData(masked_email, sizeof(masked_email), acc->email, 0, 14, '*');

    setcolor(COLOR_CYAN);
    printf("Account Holder: %s %s\n", acc->first_name, acc->last_name);
    printf("Username: %s\n", acc->username);
    printf("Account Number: %lld\n", acc->account_number);
    printf("Father's Name: %s\n", acc->father_name);
    printf("Mother's Name: %s\n", acc->mother_name);
    printf("Aadhar Card Number: %s\n", masked_aadhar);
    printf("Mobile Number: %s\n", masked_mobile);
    printf("Email Address: %s\n", masked_email);
    printf("Date of Birth: %02d-%02d-%04d\n", acc->dob_day, acc->dob_month, acc->dob_year);
    printf("Address: %s\n", acc->address);
    printf("Account Type: %s\n", acc->account_type);
    setcolor(COLOR_DEFAULT);
}

static void userDashboard(int account_index) {
    int choice;
    while (isAuthorizedUser(account_index)) {
        clearScreen();
        setcolor(COLOR_GREEN);
        gotoxy(0, 0);
        printCentered("User Dashboard", 0, '=', COLOR_GREEN);
        setcolor(COLOR_YELLOW);
        gotoxy(0, 3);
        printf("Account Holder: %s %s | Acc No: %lld | Balance: %.2lf\n\n",
               accounts[account_index].first_name, accounts[account_index].last_name,
               accounts[account_index].account_number, accounts[account_index].balance);
        setcolor(COLOR_DEFAULT);

        printf("1. Deposit Money\n");
        printf("2. Withdraw Money\n");
        printf("3. Transfer Money\n");
        printf("4. Check Balance\n");
        printf("5. Show Transactions\n");
        printf("6. Show User Details\n");
        printf("7. Logout\n");
        printf("8. Exit Application\n");
        printBorder(25, '-', COLOR_DEFAULT);
        printf("Enter your choice: ");
        if (scanf("%d", &choice) != 1) {
            setcolor(COLOR_RED);
            printf("\nInvalid input. Please enter a number.\n");
            setcolor(COLOR_DEFAULT);
            clearInputBuffer();
            pauseExecution();
            continue;
        }
        clearInputBuffer();

        switch (choice) {
            case 1: clearScreen(); depositMoney(account_index); pauseExecution(); break;
            case 2: clearScreen(); withdrawMoney(account_index); pauseExecution(); break;
            case 3: clearScreen(); transferMoney(account_index); pauseExecution(); break;
            case 4: clearScreen(); checkBalance(account_index); pauseExecution(); break;
            case 5: clearScreen(); showTransactions(account_index); pauseExecution(); break;
            case 6: clearScreen(); showUserDetails(account_index); pauseExecution(); break;
            case 7:
                authenticated_account_index = -1;
                setcolor(COLOR_YELLOW);
                printf("\nLogging out...\n");
                setcolor(COLOR_DEFAULT);
                return;
            case 8: exitSystem(); break;
            default:
                setcolor(COLOR_RED);
                printf("\nInvalid choice. Please try again.\n");
                setcolor(COLOR_DEFAULT);
                pauseExecution();
                break;
        }
    }
}

static void userLogin(void) {
    static int failed_attempts = 0;
    static int lockout_level = 0;
    enforceRateLimit(&failed_attempts, &lockout_level, "Rate limit triggered: ");

    long long acc_num;
    char username_input[MAX_STRING_LEN];
    char password_raw[MAX_STRING_LEN];
    int login_choice;
    int index = -1;

    setcolor(COLOR_YELLOW);
    gotoxy(0, 0);
    printCentered("User Login", 0, '=', COLOR_YELLOW);
    setcolor(COLOR_DEFAULT);
    printf("\n");

    printf("Login using:\n");
    printf("1. Account Number\n");
    printf("2. Username\n");
    printf("Enter your choice (1 or 2): ");
    if (scanf("%d", &login_choice) != 1) {
        setcolor(COLOR_RED);
        printf("Invalid input. Please enter 1 or 2.\n");
        setcolor(COLOR_DEFAULT);
        clearInputBuffer();
        return;
    }
    clearInputBuffer();

    if (login_choice == 1) {
        printf("Enter Account Number: ");
        if (scanf("%lld", &acc_num) != 1) {
            setcolor(COLOR_RED);
            printf("Invalid Account Number format.\n");
            setcolor(COLOR_DEFAULT);
            clearInputBuffer();
            return;
        }
        clearInputBuffer();
        index = findAccountIndex(acc_num);
    } else if (login_choice == 2) {
        printf("Enter Username: ");
        if (!readSanitizedLine(username_input, MAX_STRING_LEN)) return;
        index = findAccountIndexByUsername(username_input);
    } else {
        setcolor(COLOR_RED);
        printf("Invalid login choice. Please enter 1 or 2.\n");
        setcolor(COLOR_DEFAULT);
        return;
    }

    printf("Enter Password: ");
    if (!getMaskedInput(password_raw, MAX_STRING_LEN)) return;
    sanitizeInput(password_raw, MAX_STRING_LEN);

    bool migrated = false;
    bool valid = (index != -1 && accounts[index].is_active &&
                  verifyPassword(accounts[index].password_hashed, password_raw, &accounts[index], &migrated));
    secureZeroMemory(password_raw, sizeof(password_raw));

    if (valid) {
        failed_attempts = 0;
        lockout_level = 0;
        if (migrated) saveAccounts();
        authenticated_account_index = index;
        setcolor(COLOR_GREEN);
        printf("\nLogin successful! Welcome, %s %s.\n", accounts[index].first_name, accounts[index].last_name);
        setcolor(COLOR_DEFAULT);
        pauseExecution();
        userDashboard(index);
        authenticated_account_index = -1;
    } else {
        failed_attempts++;
        setcolor(COLOR_RED);
        printf("\nInvalid credentials or account inactive. (Attempts remaining: %d)\n",
               MAX_LOGIN_ATTEMPTS - failed_attempts > 0 ? MAX_LOGIN_ATTEMPTS - failed_attempts : 0);
        setcolor(COLOR_DEFAULT);
    }
}

static void viewAllAccountsAdmin(void) {
    if (!is_admin_authenticated) return;
    setcolor(COLOR_MAGENTA);
    gotoxy(0, 0);
    printCentered("All Active User Accounts", 0, '=', COLOR_MAGENTA);
    setcolor(COLOR_DEFAULT);
    printf("\n");
    if (num_accounts == 0) {
        setcolor(COLOR_YELLOW);
        printf("No accounts registered yet.\n");
        setcolor(COLOR_DEFAULT);
        return;
    }

    bool found_active = false;
    int current_y = 6;

    setcolor(COLOR_CYAN);
    gotoxy(5, current_y++);
    printf("%-15s %-25s %-10s %-15s %s\n", "Account No.", "Name", "Balance", "Type", "Status");
    gotoxy(5, current_y++);
    printBorder(80, '-', COLOR_CYAN);
    setcolor(COLOR_DEFAULT);

    for (int i = 0; i < num_accounts; i++) {
        if (accounts[i].is_active) {
            found_active = true;
            gotoxy(5, current_y++);
            printf("%-15lld %-25s %-10.2lf %-15s %s\n",
                   accounts[i].account_number,
                   accounts[i].first_name,
                   accounts[i].balance,
                   accounts[i].account_type,
                   "Active");
        }
    }
    if (!found_active) {
        setcolor(COLOR_YELLOW);
        gotoxy(25, current_y++);
        printf("No active accounts found.\n");
        setcolor(COLOR_DEFAULT);
    }
    gotoxy(5, current_y++);
    printBorder(80, '-', COLOR_CYAN);
}

static void deleteUserAccountAdmin(void) {
    if (!is_admin_authenticated) return;
    long long acc_num_to_delete;
    setcolor(COLOR_MAGENTA);
    gotoxy(0, 0);
    printCentered("Delete User Account", 0, '=', COLOR_MAGENTA);
    setcolor(COLOR_DEFAULT);
    printf("\n");

    printf("Enter Account Number to delete: ");
    if (scanf("%lld", &acc_num_to_delete) != 1) {
        setcolor(COLOR_RED);
        printf("Invalid Account Number format.\n");
        setcolor(COLOR_DEFAULT);
        clearInputBuffer();
        return;
    }
    clearInputBuffer();

    int index_to_delete = findAccountIndex(acc_num_to_delete);
    if (index_to_delete != -1) {
        char confirm_char;
        setcolor(COLOR_YELLOW);
        printf("Are you sure you want to delete account %lld (Holder: %s %s)? (y/n): ",
               accounts[index_to_delete].account_number,
               accounts[index_to_delete].first_name,
               accounts[index_to_delete].last_name);
        setcolor(COLOR_DEFAULT);
        if (scanf(" %c", &confirm_char) != 1) {
            setcolor(COLOR_RED);
            printf("Invalid input.\n");
            setcolor(COLOR_DEFAULT);
            clearInputBuffer();
            return;
        }
        clearInputBuffer();

        if (tolower((unsigned char)confirm_char) == 'y') {
            accounts[index_to_delete].is_active = false;
            saveAccounts();
            setcolor(COLOR_GREEN);
            printf("\nAccount %lld deleted (marked inactive) successfully.\n", acc_num_to_delete);
            setcolor(COLOR_DEFAULT);
        } else {
            setcolor(COLOR_YELLOW);
            printf("\nAccount deletion cancelled.\n");
            setcolor(COLOR_DEFAULT);
        }
    } else {
        setcolor(COLOR_RED);
        printf("\nAccount %lld not found or already inactive.\n", acc_num_to_delete);
        setcolor(COLOR_DEFAULT);
    }
}

static void resetUserPasswordAdmin(void) {
    if (!is_admin_authenticated) return;
    long long acc_num_to_reset;
    setcolor(COLOR_MAGENTA);
    gotoxy(0, 0);
    printCentered("Reset User Password", 0, '=', COLOR_MAGENTA);
    setcolor(COLOR_DEFAULT);
    printf("\n");

    printf("Enter Account Number whose password you want to reset: ");
    if (scanf("%lld", &acc_num_to_reset) != 1) {
        setcolor(COLOR_RED);
        printf("Invalid Account Number format.\n");
        setcolor(COLOR_DEFAULT);
        clearInputBuffer();
        return;
    }
    clearInputBuffer();

    int index_to_reset = findAccountIndex(acc_num_to_reset);
    if (index_to_reset != -1) {
        char new_password_raw[MAX_STRING_LEN];
        char pass_prompt[64];
        setcolor(COLOR_YELLOW);
        printf("Account found: %s %s (Account %lld).\n",
               accounts[index_to_reset].first_name, accounts[index_to_reset].last_name, acc_num_to_reset);
        setcolor(COLOR_DEFAULT);
        snprintf(pass_prompt, sizeof(pass_prompt), "Enter new password (max %d chars): ", MAX_STRING_LEN - 1);
        if (!readValidatedPassword(pass_prompt, new_password_raw, MAX_STRING_LEN)) return;
        hashAndStore(accounts[index_to_reset].password_hashed, sizeof(accounts[index_to_reset].password_hashed), new_password_raw);
        secureZeroMemory(new_password_raw, sizeof(new_password_raw));
        saveAccounts();
        setcolor(COLOR_GREEN);
        printf("\nPassword for account %lld reset successfully.\n", acc_num_to_reset);
        setcolor(COLOR_DEFAULT);
    } else {
        setcolor(COLOR_RED);
        printf("\nAccount %lld not found or is inactive.\n", acc_num_to_reset);
        setcolor(COLOR_DEFAULT);
    }
}

static void adminDashboard(void) {
    int choice;
    while (is_admin_authenticated) {
        clearScreen();
        setcolor(COLOR_MAGENTA);
        gotoxy(0, 0);
        printCentered("Admin Dashboard", 0, '=', COLOR_MAGENTA);
        setcolor(COLOR_DEFAULT);
        printf("\n");

        printf("1. View All User Accounts\n");
        printf("2. Delete User Account\n");
        printf("3. Reset User Password\n");
        printf("4. Logout\n");
        printf("5. Exit Application\n");
        printBorder(28, '-', COLOR_DEFAULT);
        printf("Enter your choice: ");
        if (scanf("%d", &choice) != 1) {
            setcolor(COLOR_RED);
            printf("\nInvalid input. Please enter a number.\n");
            setcolor(COLOR_DEFAULT);
            clearInputBuffer();
            pauseExecution();
            continue;
        }
        clearInputBuffer();

        switch (choice) {
            case 1: clearScreen(); viewAllAccountsAdmin(); pauseExecution(); break;
            case 2: clearScreen(); deleteUserAccountAdmin(); pauseExecution(); break;
            case 3: clearScreen(); resetUserPasswordAdmin(); pauseExecution(); break;
            case 4:
                is_admin_authenticated = false;
                setcolor(COLOR_YELLOW);
                printf("\nLogging out from Admin...\n");
                setcolor(COLOR_DEFAULT);
                return;
            case 5: exitSystem(); break;
            default:
                setcolor(COLOR_RED);
                printf("\nInvalid choice. Please try again.\n");
                setcolor(COLOR_DEFAULT);
                pauseExecution();
                break;
        }
    }
}

static void adminLogin(void) {
    static int admin_failed_attempts = 0;
    static int admin_lockout_level = 0;
    enforceRateLimit(&admin_failed_attempts, &admin_lockout_level, "Admin rate limit triggered: ");

    char username_input[MAX_STRING_LEN];
    char password_input[MAX_STRING_LEN];

    setcolor(COLOR_YELLOW);
    gotoxy(0, 0);
    printCentered("Admin Login", 0, '=', COLOR_YELLOW);
    setcolor(COLOR_DEFAULT);
    printf("\n");

    printf("Enter Admin Username: ");
    if (!readSanitizedLine(username_input, MAX_STRING_LEN)) return;

    printf("Enter Admin Password: ");
    if (!getMaskedInput(password_input, MAX_STRING_LEN)) return;
    sanitizeInput(password_input, MAX_STRING_LEN);

    const char *expected_user = getAdminUsername();
    const char *expected_pass = getAdminPassword();
    if (!expected_user || !expected_pass) {
        secureZeroMemory(password_input, sizeof(password_input));
        setcolor(COLOR_RED);
        printf("\nSecurity Warning: Admin credentials are not configured.\n");
        printf("Please set MONEYMATRIX_ADMIN_USER and MONEYMATRIX_ADMIN_PASS in your private .env file.\n");
        setcolor(COLOR_DEFAULT);
        return;
    }

    bool user_match = constantTimeCompare(username_input, expected_user);
    bool pass_match = constantTimeCompare(password_input, expected_pass);
    secureZeroMemory(password_input, sizeof(password_input));

    if (user_match && pass_match) {
        admin_failed_attempts = 0;
        admin_lockout_level = 0;
        is_admin_authenticated = true;
        setcolor(COLOR_GREEN);
        printf("\nAdmin login successful!\n");
        setcolor(COLOR_DEFAULT);
        pauseExecution();
        adminDashboard();
        is_admin_authenticated = false;
    } else {
        admin_failed_attempts++;
        setcolor(COLOR_RED);
        printf("\nInvalid Admin credentials. (Attempts remaining: %d)\n",
               MAX_LOGIN_ATTEMPTS - admin_failed_attempts > 0 ? MAX_LOGIN_ATTEMPTS - admin_failed_attempts : 0);
        setcolor(COLOR_DEFAULT);
    }
}

int main(void) {
    loadEnvFile(ENV_FILE);
    if (!validateRequiredEnv()) {
        return EXIT_FAILURE;
    }
    loadAccounts();

    int choice = 0;
    do {
        clearScreen();
        displayMainMenu();
        setcolor(COLOR_DEFAULT);
        gotoxy(25, 16);
        printf("Enter your choice: ");
        if (scanf("%d", &choice) != 1) {
            setcolor(COLOR_RED);
            gotoxy(25, 17);
            printf("Invalid input. Please enter a number.\n");
            clearInputBuffer();
            pauseExecution();
            continue;
        }
        clearInputBuffer();
        switch (choice) {
            case 1: clearScreen(); createUserAccount(); pauseExecution(); break;
            case 2: clearScreen(); userLogin(); pauseExecution(); break;
            case 3: clearScreen(); adminLogin(); pauseExecution(); break;
            case 4: exitSystem(); break;
            default:
                setcolor(COLOR_RED);
                gotoxy(25, 17);
                printf("Invalid choice. Please try again.\n");
                pauseExecution();
                break;
        }
    } while (choice != 4);
    return 0;
}
