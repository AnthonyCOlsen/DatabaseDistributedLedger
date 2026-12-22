!IF "$(PLATFORM)"!="x64" || "$(UDDL_NATIVE)"!="1"
!ERROR Registered Windows WAL requires the x64 UDDL native build.
!ENDIF
!include "$(TOP)\Makefile.msc"

# Share SQLite's exact release flags and generated source. The reader and
# projector must never share a compiled SQLite object or role selection.
WAL_INTEROP = $(TOP)\..\UserDimensions.Ledger\NativeInterop
WAL_COMMON = -DUDDL_WIN_REGISTERED_WAL=1 -I"$(WAL_INTEROP)"
CORE_COMPILE_OPTS = $(CORE_COMPILE_OPTS) $(WAL_COMMON) -DUDDL_WAL_TARGET_READER=1

wal-pair: $(SQLITE3DLL) sqlite3.projector.dll

projector.lo: sqlite3.c
	$(LTCOMPILE) $(CORE_CCONV_OPTS) $(WAL_COMMON) -c "$(WAL_INTEROP)\RegisteredWalWindowsProjector.c"

sqlite3.projector.dll: projector.lo
	$(LD) $(LDFLAGS) $(LTLINKOPTS) $(LTLIBPATHS) /DLL /DEF:projector.def /OUT:$@ projector.lo $(LTLIBS) $(TLIBS)
