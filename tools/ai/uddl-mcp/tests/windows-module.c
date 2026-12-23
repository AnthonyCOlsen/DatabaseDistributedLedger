/* Positive only: caller supplies the trusted fixture from the package receipt. */
#include <stdio.h>
#include "../win_module.inc"
int wmain(int argc, WCHAR **argv){
    static const char *const names[] = {
        "open_v2","close","shutdown","db_readonly","limit","set_authorizer",
        "progress_handler","prepare_v3","stmt_readonly","bind_parameter_count",
        "bind_parameter_name","bind_null","bind_int64","bind_double","bind_text",
        "bind_blob","column_count","column_name","column_decltype","column_type",
        "column_int64","column_double","column_text","column_blob","column_bytes",
        "step","errcode","extended_errcode","errmsg","finalize"
    };
    UddlWinModule lib;
    if (argc!=2 || !uddlOpenWinModule(argv[1],&lib)) return 1;
    for (size_t i=0;i<ARRAYSIZE(names);++i){
        char name[64];
        if (sprintf_s(name,sizeof(name),"sqlite3_%s",names[i])<0 ||
            !uddlWinModuleExport(&lib,name)){
            uddlCloseWinModule(&lib);
            fprintf(stderr,"FAIL required export check for sqlite3_%s\n",names[i]);
            return 2;
        }
    }
    uddlCloseWinModule(&lib);
    printf("PASS %zu SQLite exports from the selected Windows module; no API invoked.\n",ARRAYSIZE(names));
    return 0;
}
