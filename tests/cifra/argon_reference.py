"""Independent system libargon2 oracle, including the standard secret parameter."""
import ctypes as C
import ctypes.util
class Context(C.Structure):
    _fields_=[(name,typ) for name,typ in (
        ('out',C.c_void_p),('outlen',C.c_uint32),('pwd',C.c_void_p),('pwdlen',C.c_uint32),
        ('salt',C.c_void_p),('saltlen',C.c_uint32),('secret',C.c_void_p),('secretlen',C.c_uint32),
        ('ad',C.c_void_p),('adlen',C.c_uint32),('t_cost',C.c_uint32),('m_cost',C.c_uint32),
        ('lanes',C.c_uint32),('threads',C.c_uint32),('version',C.c_uint32),
        ('allocate_cbk',C.c_void_p),('free_cbk',C.c_void_p),('flags',C.c_uint32))]
lib=C.CDLL(ctypes.util.find_library('argon2'))
lib.argon2_ctx.argtypes=[C.POINTER(Context),C.c_int];lib.argon2_ctx.restype=C.c_int

def argon(data,salt,size,secret=b'',memory=1048576,passes=3,lanes=4):
    out=C.create_string_buffer(size);pwd=C.create_string_buffer(data);s=C.create_string_buffer(salt);k=C.create_string_buffer(secret)
    ctx=Context(C.cast(out,C.c_void_p),size,C.cast(pwd,C.c_void_p),len(data),C.cast(s,C.c_void_p),len(salt),
                C.cast(k,C.c_void_p) if secret else None,len(secret),None,0,passes,memory,lanes,lanes,0x13,None,None,0)
    code=lib.argon2_ctx(C.byref(ctx),2)
    assert code==0,('libargon2',code)
    return out.raw

def A(domain,data,size=32,secret=b''):
    return argon(data,domain.encode('ascii'),size,secret)
