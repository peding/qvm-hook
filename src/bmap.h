#ifndef __BMAP_H__
#define __BMAP_H__

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define BMAP_DEFAULT_CAP 8;


typedef struct _bmap_entry {
    uint64_t key;
    uint8_t value[];
} bmap_entry;

typedef struct _bmap {
    bmap_entry *entries;
    uint32_t size, cap, dsize;
    bool alloc;
} bmap;

void bmap_new(bmap *map, uint32_t dsize, bool alloc);
void bmap_free(bmap *map);
uint64_t bmap_entries_size(bmap *map, uint32_t count);
bmap_entry *bmap_get_entry(bmap *map, uint64_t i);
uint64_t bmap_insert_index(bmap *map, uint64_t key);
uint64_t bmap_index(bmap *map, uint64_t key);
void *bmap_add(bmap *map, uint64_t key, void *value);
bool bmap_remove(bmap *map, uint64_t key);
void *bmap_get(bmap *map, uint64_t key);

#endif
