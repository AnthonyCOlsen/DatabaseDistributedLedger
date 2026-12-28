from edge_proof import need

def module_paths(process_handle):
    """Read-only PSAPI enumeration on original retained browser HANDLE, never by PID."""
    import ctypes as c
    from ctypes import wintypes as w
    need(c.sizeof(c.c_void_p)==8,'BITNESS')
    k=c.WinDLL('kernel32',use_last_error=True)
    enum=k.K32EnumProcessModulesEx
    enum.argtypes=[w.HANDLE,c.POINTER(w.HMODULE),w.DWORD,c.POINTER(w.DWORD),w.DWORD]
    enum.restype=w.BOOL
    name=k.K32GetModuleFileNameExW
    name.argtypes=[w.HANDLE,w.HMODULE,w.LPWSTR,w.DWORD]
    name.restype=w.DWORD
    modules=(w.HMODULE*2048)()
    size=w.DWORD()
    need(enum(process_handle,modules,c.sizeof(modules),c.byref(size),3)
         and 0<size.value<=c.sizeof(modules) and size.value%8==0,'MODULES')
    paths=[]
    for module in modules[:size.value//8]:
        buf=c.create_unicode_buffer(32768)
        need(module and 0<name(process_handle,module,buf,len(buf))<len(buf)-1,'MODULE_NAME')
        paths.append(buf.value)
    return tuple(paths)
