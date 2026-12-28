/*
 * Fixture generator for tests/spiffs.rs: drives the reference SPIFFS
 * implementation (pellepl/spiffs as vendored by igrr/mkspiffs) over a RAM
 * "flash" through rewrites, appends, in-place patches, deletes, renames and
 * garbage collection, so the image is full of deleted and relocated pages.
 * Built with -DSPIFFS_OBJ_META_LEN=4; the metadata holds a modification
 * time the way ESP-IDF's VFS layer stores it.
 *
 * usage: spiffs_churn <churn.img> <cut.img>
 *
 * The second image is taken after flash writes start failing in the middle
 * of further rewrites (a power cut).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "spiffs.h"

#define FLASH_SIZE (64 * 1024)
#define PAGE 256
#define BLOCK 4096

static u8_t flash[FLASH_SIZE];
static long budget = -1; /* flash writes left before the power cut; -1 = unlimited */

static s32_t hal_read(u32_t addr, u32_t size, u8_t *dst) {
    memcpy(dst, flash + addr, size);
    return SPIFFS_OK;
}

static s32_t hal_write(u32_t addr, u32_t size, u8_t *src) {
    if (budget == 0)
        return SPIFFS_ERR_INTERNAL;
    if (budget > 0)
        budget--;
    for (u32_t i = 0; i < size; i++)
        flash[addr + i] &= src[i]; /* NOR flash: bits only clear */
    return SPIFFS_OK;
}

static s32_t hal_erase(u32_t addr, u32_t size) {
    if (budget == 0)
        return SPIFFS_ERR_INTERNAL;
    memset(flash + addr, 0xff, size);
    return SPIFFS_OK;
}

static spiffs fs;
static u8_t work[PAGE * 2];
static u8_t fds[32 * 8];
static u8_t cache[(PAGE + 32) * 4];

static s32_t mount(void) {
    spiffs_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.phys_size = FLASH_SIZE;
    cfg.phys_addr = 0;
    cfg.phys_erase_block = BLOCK;
    cfg.log_block_size = BLOCK;
    cfg.log_page_size = PAGE;
    cfg.hal_read_f = hal_read;
    cfg.hal_write_f = hal_write;
    cfg.hal_erase_f = hal_erase;
    return SPIFFS_mount(&fs, &cfg, work, fds, sizeof fds, cache, sizeof cache, 0);
}

static void die(const char *what) {
    fprintf(stderr, "%s failed: %d\n", what, (int)SPIFFS_errno(&fs));
    exit(1);
}

/* Byte `i` of the test pattern with the given seed. */
static u8_t pat(unsigned seed, unsigned i) {
    return (u8_t)(i * 7 + seed * 31 + (i >> 8));
}

static int put(const char *name, unsigned seed, unsigned len, int strict) {
    static u8_t buf[8192];
    for (unsigned i = 0; i < len; i++)
        buf[i] = pat(seed, i);
    spiffs_file f = SPIFFS_open(&fs, name, SPIFFS_CREAT | SPIFFS_TRUNC | SPIFFS_RDWR, 0);
    if (f < 0) {
        if (strict)
            die("open");
        return -1;
    }
    if (SPIFFS_write(&fs, f, buf, len) != (s32_t)len) {
        if (strict)
            die("write");
        SPIFFS_close(&fs, f);
        return -1;
    }
    if (SPIFFS_close(&fs, f) < 0) {
        if (strict)
            die("close");
        return -1;
    }
    return 0;
}

static void set_mtime(const char *name, u32_t t) {
    u8_t meta[SPIFFS_OBJ_META_LEN];
    memset(meta, 0xff, sizeof meta);
    memcpy(meta, &t, sizeof t);
    if (SPIFFS_update_meta(&fs, name, meta) < 0)
        die("update_meta");
}

static void dump(const char *path) {
    FILE *out = fopen(path, "wb");
    if (!out || fwrite(flash, 1, sizeof flash, out) != sizeof flash || fclose(out)) {
        perror(path);
        exit(1);
    }
}

int main(int argc, char **argv) {
    if (argc != 3)
        return 2;
    memset(flash, 0xff, sizeof flash);
    mount();
    SPIFFS_unmount(&fs);
    if (SPIFFS_format(&fs) < 0)
        die("format");
    if (mount() < 0)
        die("mount");

    put("/keep.txt", 1, 9, 1);
    put("/over.bin", 2, 2000, 1);
    put("/over.bin", 3, 1500, 1);
    for (int i = 0; i < 40; i++) {
        char line[16];
        spiffs_file f = SPIFFS_open(&fs, "/app.log", SPIFFS_CREAT | SPIFFS_APPEND | SPIFFS_RDWR, 0);
        if (f < 0)
            die("open app.log");
        snprintf(line, sizeof line, "line %03d\n", i);
        if (SPIFFS_write(&fs, f, line, 9) != 9)
            die("append");
        SPIFFS_close(&fs, f);
    }
    put("/gone.txt", 4, 700, 1);
    if (SPIFFS_remove(&fs, "/gone.txt") < 0)
        die("remove");
    put("/old.name", 5, 600, 1);
    if (SPIFFS_rename(&fs, "/old.name", "/dir/new.name") < 0)
        die("rename");
    /* Far more data than the flash holds: forces garbage collection. */
    for (unsigned i = 0; i < 60; i++)
        put("/churn.bin", 100 + i, 3000, 1);
    put("/patch.bin", 6, 1000, 1);
    spiffs_file f = SPIFFS_open(&fs, "/patch.bin", SPIFFS_RDWR, 0);
    if (f < 0 || SPIFFS_lseek(&fs, f, 300, SPIFFS_SEEK_SET) < 0 ||
        SPIFFS_write(&fs, f, "PATCHED", 7) != 7 || SPIFFS_close(&fs, f) < 0)
        die("patch");
    set_mtime("/keep.txt", 1700000001u);
    set_mtime("/over.bin", 1700000002u);
    set_mtime("/app.log", 1700000003u);
    set_mtime("/dir/new.name", 1700000004u);
    set_mtime("/churn.bin", 1700000005u);
    set_mtime("/patch.bin", 1700000006u);
    SPIFFS_unmount(&fs);
    dump(argv[1]);

    /* Power cut: flash writes fail from some point during more rewrites. */
    if (mount() < 0)
        die("remount");
    budget = 157;
    for (unsigned i = 0; i < 40; i++) {
        if (put("/over.bin", 200 + i, 1500, 0) < 0)
            break;
        if (put("/churn.bin", 300 + i, 3000, 0) < 0)
            break;
    }
    if (budget != 0) {
        fprintf(stderr, "power cut was never reached\n");
        return 1;
    }
    dump(argv[2]);
    return 0;
}
