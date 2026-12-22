/* Source-only PR 79 candidate. Keep this internal; do not expose a URI flag.
** The caller supplies a trusted per-image auxiliary stem. Filesystem checks,
** O_NOFOLLOW/Win32 equivalent, and durability remain the adapters' job.
*/
#ifndef UDDL_REGISTERED_IMAGE_PATHS_INC
#define UDDL_REGISTERED_IMAGE_PATHS_INC
typedef enum UddlImageCompanion {
  UDDL_IMAGE_WAL,
  UDDL_IMAGE_SHM,
  UDDL_IMAGE_JOURNAL
} UddlImageCompanion;

/* Calling code includes the SQLite internal headers defining error codes
** and the C library prototypes for strlen and memmove.
*/
static int sqlite3UddlSidecarPath(const char *stem, UddlImageCompanion kind,
                                char *out, size_t cap){
  const char *suffix;
  size_t nStem, nSuffix;
  if( !stem || !stem[0] || !out ) return SQLITE_CANTOPEN;
  switch( kind ){
    case UDDL_IMAGE_WAL: suffix = "-wal"; break;
    case UDDL_IMAGE_SHM: suffix = "-shm"; break;
    case UDDL_IMAGE_JOURNAL: suffix = "-journal"; break;
    default: return SQLITE_CANTOPEN;
  }
  nStem = strlen(stem);
  nSuffix = strlen(suffix);
  if( nStem >= cap || nSuffix >= cap - nStem ) return SQLITE_CANTOPEN;
  memmove(out, stem, nStem);
  memcpy(out+nStem, suffix, nSuffix+1);
  return SQLITE_OK;
}
#endif
