!IF "$(PLATFORM)"!="x64" || "$(UDDL_NATIVE)"!="1"
!ERROR Registered Windows WAL requires the x64 UDDL native build.
!ENDIF

# NMAKE must see the reader options before it reads the sqlite3.lo rule.
# The projector below uses only the common flags and its own source.
WAL_INTEROP = $(TOP)\..\UserDimensions.Ledger\NativeInterop
WAL_COMMON = -DUDDL_WIN_REGISTERED_WAL=1 -I"$(WAL_INTEROP)"
CORE_COMPILE_OPTS = $(CORE_CCONV_OPTS) $(WAL_COMMON) -DUDDL_WAL_TARGET_READER=1
!include "$(TOP)\Makefile.msc"

wal-pair: $(SQLITE3DLL) sqlite3.projector.dll

projector.lo: sqlite3.c
	$(LTCOMPILE) $(CORE_CCONV_OPTS) $(WAL_COMMON) -c "$(WAL_INTEROP)\RegisteredWalWindowsProjector.c"

sqlite3.projector.dll: projector.lo
	$(LD) $(LDFLAGS) $(LTLINKOPTS) $(LTLIBPATHS) /DLL /DEF:projector.def /OUT:$@ projector.lo $(LTLIBS) $(TLIBS)

# Build only from the Step 2 generated sqlite3.c, sqlite3.h and sqlite3.def in a
# separate directory. No embedded flags reach the normal reader or projector.
embedded.lo: pin.h
	$(LTCOMPILE) $(CORE_COMPILE_OPTS) -DUDDL_MCP_EMBEDDED_READER=1 -FIpin.h -c sqlite3.c

embedded-reader: embedded.lo
	$(LD) $(LDFLAGS) $(LTLINKOPTS) $(LTLIBPATHS) /DLL /DEF:sqlite3.def /OUT:sqlite3.dll embedded.lo $(LTLIBS) $(TLIBS)
