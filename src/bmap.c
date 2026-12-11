#include "bmap.h"


void bmap_new(bmap *map, uint32_t dsize, bool alloc) {
    map->dsize = dsize;
    map->size = 0;
    map->cap = BMAP_DEFAULT_CAP;
    map->alloc = alloc;
    map->entries = malloc(bmap_entries_size(map, map->cap));
}

void bmap_free(bmap *map) {
    if (map->alloc) {
        for (uint64_t i = 0; i < map->size; i++) {
            free(*(void **)bmap_get_entry(map, i)->value);
        }
    }
    free(map->entries);

    memset(map, 0, sizeof(bmap));
}

uint64_t bmap_entries_size(bmap *map, uint32_t count) {
    if (map->alloc) {
        return (sizeof(uint64_t) + sizeof(void *)) * count;
    } else {
        return (sizeof(uint64_t) + map->dsize) * count;
    }
}

bmap_entry *bmap_get_entry(bmap *map, uint64_t i) {
    return (bmap_entry *)((uint8_t *)map->entries + bmap_entries_size(map, i));
}

uint64_t bmap_insert_index(bmap *map, uint64_t key) {
    int32_t start = 0;
    int32_t end = map->size - 1;
    int32_t mid = start + (end - start) / 2;

    while (start <= end && bmap_get_entry(map, mid)->key != key) {
        if (bmap_get_entry(map, mid)->key > key) {
            end = mid - 1;
        } else {
            start = mid + 1;
        }

        mid = start + (end - start) / 2;
    }

    return mid;
}


uint64_t bmap_index(bmap *map, uint64_t key) {
    int32_t i = bmap_insert_index(map, key);
    if (i >= map->size || bmap_get_entry(map, i)->key != key) {
        return -1;
    }

    return i;
}

void *bmap_add(bmap *map, uint64_t key, void *value) {
    uint64_t i = bmap_insert_index(map, key);
    if (i >= map->size || bmap_get_entry(map, i)->key != key) {
        if (map->size == map->cap) {
            map->cap *= 2;
            map->entries = realloc(map->entries, bmap_entries_size(map, map->cap));
        }
        if (map->alloc && i < map->size && bmap_get_entry(map, i)->key == key) {
            void **v = (void **)bmap_get_entry(map, i)->value;
            free(*v);
            *v = 0;
        }

        memmove(bmap_get_entry(map, i + 1), bmap_get_entry(map, i), bmap_entries_size(map, map->size - i));

        bmap_get_entry(map, i)->key = key;
        map->size++;
    }

    if (map->alloc) {
        void **v = (void **)bmap_get_entry(map, i)->value;
        *v = malloc(map->dsize);
        memcpy(*v, value, map->dsize);
        return *v;
    } else {
        void *v = (void *)bmap_get_entry(map, i)->value;
        memcpy(v, value, map->dsize);
        return v;
    }
}

bool bmap_remove(bmap *map, uint64_t key) {
    uint64_t i = bmap_index(map, key);
    if (i == -1) {
        return false;
    }

    if (map->alloc) {
        void **v = (void **)bmap_get_entry(map, i)->value;
        free(*v);
        *v = 0;
    }

    memmove(bmap_get_entry(map, i), bmap_get_entry(map, i + 1), bmap_entries_size(map, map->size - i - 1));
    map->size--;
    return true;
}

void *bmap_get(bmap *map, uint64_t key) {
    uint64_t i = bmap_index(map, key);
    if (i == -1) {
        return 0;
    }

    if (map->alloc) {
        return *(void **)bmap_get_entry(map, i)->value;
    } else {
        return bmap_get_entry(map, i)->value;
    }
}

bool bmap_has(bmap *map, uint64_t key) {
    return bmap_get(map, key) != 0;
}
