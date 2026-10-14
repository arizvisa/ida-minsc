r"""
Hexrays module (internal)

This module wraps a number of features provided by the Hex-Rays decompiler
so that it can be dumbed down a bit. This module is used internally and thus
doesn't provide anything that a user should find useful. Nonetheless, we
document this to allow curious individuals to determine how it all works.
"""

import functools, itertools, logging, builtins, operator, weakref, contextlib, ctypes
import idaapi, internal, microarchitecture, processors
from internal import utils, interface, types, exceptions
log = logging.getLogger(__name__)

### some decorators to help guard the available of certain functions.
def guarded(callable):
    '''This decorator is just responsible for guarding a function so that it only works when the Hex-Rays Decompiler is initialized.'''
    def wrapper(F, *args, **kwargs):
        if not ida_hexrays.init_hexrays_plugin():
            fullname = '.'.join([getattr(F, attribute) for attribute in ['__module__', '__name__'] if hasattr(F, attribute)])
            raise internal.exceptions.UnsupportedCapability(u"{:s} : Hex-rays is either unable to be initialized or unsupported for the current database.".format(fullname))
        return F(*args, **kwargs)
    def result(F):
        return utils.wrap(F, wrapper)
    return result(callable)

### general utilities to interact with the global state of the decompiler.
@guarded
def version():
    '''Return the version of the decompiler as a 4-element tuple that can be compared.'''
    Fmake_number = utils.fcatch(unparseable=None)(unparseable=0.0)(float)
    Fattempt_integer = utils.fcondition(lambda number: int(number) == number)(int, float)

    version = ida_hexrays.get_hexrays_version() or '0.0.0.0'
    components = version.split('.', 3)
    numerical = map(Fmake_number, components)
    integers_and_floats = map(Fattempt_integer, numerical)
    return tuple(integers_and_floats)

### this closure returns a descriptor which will give priority to one object when fetching a
### specific attribute, and fall back to the other object when if the attribute was not found.
def missing_descriptor(module, missing):
    """Return a descriptor that attempts to fetch an attribute from the given `module`, or returns the one from `missing`."

    If a callable ends up being fetched from `missing`, the callable is executed with the desired module and attribute.
    """
    class descriptor(object):
        def __init__(self, attribute):
            missing_attribute = getattr(missing, attribute, None)
            if hasattr(module, attribute):
                self.__result__ = getattr(module, attribute)
            elif hasattr(missing, attribute) and callable(getattr(missing, attribute)):
                Fmissing_attribute = utils.pycompat.function.extract(missing_attribute)
                self.__result__ = Fmissing_attribute(module, attribute)
            else:
                self.__result__ = getattr(missing, attribute)
            return
        def __get__(self, obj, type=None):
            return self.__result__
    return descriptor

def new_partial_api(name, object, descriptor):
    '''Create a new type with the specified `name` that contains the specified `descriptor` for each attribute inside `object`.'''
    namespace = { attribute : descriptor(attribute) for attribute, _ in object.__dict__.items() if not attribute.startswith('_') }
    return type(name, (object,), namespace)

def missing_callable(object, attribute):
    '''Return a callable for ``missing_descriptor`` that will raise an ``UnsupportedCapability`` exception when called.'''
    def missing_callable(*args, **kwargs):
        '''This api is inaccessible either due to an error during import or is missing from the "ida_hexrays" module.'''
        raise internal.exceptions.UnsupportedCapability(u"The requested function \"{:s}\" is currently inaccessible or is missing.".format(utils.string.escape('.'.join([object.__name__, attribute]), '"')))
    return missing_callable

def simulate_missing_callable(level, Fcallable):
    '''Return a callable for ``missing_descriptor`` that will log an ``UnsupportedCapability`` exception and then call the given `callable` to return its result.'''
    def simulate_missing_callable(object, attribute):
        '''This api is inaccessible either due to an error during import or is missing from the "ida_hexrays" module.'''
        def simulate_missing_callable(Fcallable, Fraise_exception, *args, **kwargs):
            try:
                discard = Fraise_exception(*args, **kwargs)
                raise AssertionError(u"An unexpected error has occurred when trying to raise an exception for the missing attribute \"{:s}\".".format(utils.string.escape('.'.join([object.__name__, attribute]), '"')))
            except internal.exceptions.UnsupportedCapability as E:
                log(level, u"Simulating the requested function \"{:s}\" due to it being currently inaccessible or missing.".format(utils.string.escape('.'.join([object.__name__, attribute]), '"')))
            return Fcallable(*args, **kwargs)
        return functools.partial(simulate_missing_callable, Fcallable, missing_callable(object, attribute))
    return simulate_missing_callable

def missing_callable(object, attribute):
    '''Return a callable for ``missing_descriptor`` that will raise an ``UnsupportedCapability`` exception when called.'''
    def missing_callable(*args, **kwargs):
        '''This api is inaccessible either due to an error during import or is missing from the "ida_hexrays" module.'''
        raise internal.exceptions.UnsupportedCapability(u"The requested function \"{:s}\" is currently inaccessible or is missing.".format(utils.string.escape('.'.join([object.__name__, attribute]), '"')))
    return missing_callable

def use_callable(callable):
    '''Return a callable that when used by ``missing_descriptor``, will return the specified `callable`.'''
    def use_callable(object, attribute):
        return callable
    return use_callable

def missing_class(module, attribute):
    '''Return a class for ``missing_descriptor`` that will raise an ``UnsupportedCapability`` exception when used.'''
    class missing_class(object):
        def __new__(*args, **kwargs):
            '''This api is inaccessible either due to an error during import or is missing from the "ida_hexrays" module.'''
            raise internal.exceptions.UnsupportedCapability(u"The requested class \"{:s}\" is currently inaccessible or is missing.".format(utils.string.escape('.'.join([module.__name__, attribute]), '"')))
        __slots__ = ()
    return missing_class

def use_class(type):
    '''Return a callable that when used by ``missing_descriptor``, will return the specified `type`.'''
    def use_class(object, attribute):
        return type
    return use_class

### This class is to provide a backing namespace for things missing from the "ida_hexrays" module.
class ida_hexrays_template(object):
    """
    This class is just a template for the "ida_hexrays" module and
    is used to generate a namespace that can be substitued in place
    of the module in case there's any attrbutes that might be missing.
    """

    mop_z, NOSIZE = 0x0, -1
    mop_r, mop_n, mop_str = 0x1, 0x2, 0x3
    mop_d, mop_S, mop_v   = 0x4, 0x5, 0x6
    mop_b, mop_f, mop_l   = 0x7, 0x8, 0x9
    mop_a, mop_h, mop_c   = 0xa, 0xb, 0xc
    mop_fn, mop_p, mop_sc = 0xd, 0xe, 0xf

    m_nop = 0x00
    m_stx = 0x01
    m_ldx = 0x02
    m_ldc = 0x03
    m_mov = 0x04
    m_neg = 0x05
    m_lnot = 0x06
    m_bnot = 0x07
    m_xds = 0x08
    m_xdu = 0x09
    m_low = 0x0a
    m_high = 0x0b
    m_add = 0x0c
    m_sub = 0x0d
    m_mul = 0x0e
    m_udiv = 0x0f
    m_sdiv = 0x10
    m_umod = 0x11
    m_smod = 0x12
    m_or = 0x13
    m_and = 0x14
    m_xor = 0x15
    m_shl = 0x16
    m_shr = 0x17
    m_sar = 0x18
    m_cfadd = 0x19
    m_ofadd = 0x1a
    m_cfshl = 0x1b
    m_cfshr = 0x1c
    m_sets = 0x1d
    m_seto = 0x1e
    m_setp = 0x1f
    m_setnz = 0x20
    m_setz = 0x21
    m_setae = 0x22
    m_setb = 0x23
    m_seta = 0x24
    m_setbe = 0x25
    m_setg = 0x26
    m_setge = 0x27
    m_setl = 0x28
    m_setle = 0x29
    m_jcnd = 0x2a
    m_jnz = 0x2b
    m_jz = 0x2c
    m_jae = 0x2d
    m_jb = 0x2e
    m_ja = 0x2f
    m_jbe = 0x30
    m_jg = 0x31
    m_jge = 0x32
    m_jl = 0x33
    m_jle = 0x34
    m_jtbl = 0x35
    m_ijmp = 0x36
    m_goto = 0x37
    m_call = 0x38
    m_icall = 0x39
    m_ret = 0x3a
    m_push = 0x3b
    m_pop = 0x3c
    m_und = 0x3d
    m_ext = 0x3e
    m_f2i = 0x3f
    m_f2u = 0x40
    m_i2f = 0x41
    m_u2f = 0x42
    m_f2f = 0x43
    m_fneg = 0x44
    m_fadd = 0x45
    m_fsub = 0x46
    m_fmul = 0x47
    m_fdiv = 0x48

    cot_empty = 0
    cot_asg = 2             # x = y
    cot_asgbor = 3          # x |= y
    cot_asgxor = 4          # x ^= y
    cot_asgband = 5         # x &= y
    cot_asgadd = 6          # x += y
    cot_asgsub = 7          # x -= y
    cot_asgmul = 8          # x *= y
    cot_asgsshr = 9         # x >>= y signed
    cot_asgushr = 10        # x >>= y unsigned
    cot_asgshl = 11         # x <<= y
    cot_asgsdiv = 12        # x /= y signed
    cot_asgudiv = 13        # x /= y unsigned
    cot_asgsmod = 14        # x %= y signed
    cot_asgumod = 15        # x %= y unsigned

    # FIXME: check each of these against older versions of the decompiler.
    cot_tern = 16           # x ? y : z
    cot_lor = 17            # x || y
    cot_land = 18           # x && y
    cot_bor = 19            # x | y
    cot_xor = 20            # x ^ y
    cot_band = 21           # x & y
    cot_eq = 22             # x == y int or fpu (see EXFL_FPOP)
    cot_ne = 23             # x != y int or fpu (see EXFL_FPOP)
    cot_sge = 24            # x >= y signed or fpu (see EXFL_FPOP)
    cot_uge = 25            # x >= y unsigned
    cot_sle = 26            # x <= y signed or fpu (see EXFL_FPOP)
    cot_ule = 27            # x <= y unsigned
    cot_sgt = 28            # x >  y signed or fpu (see EXFL_FPOP)
    cot_ugt = 29            # x >  y unsigned
    cot_slt = 30            # x <  y signed or fpu (see EXFL_FPOP)
    cot_ult = 31            # x <  y unsigned
    cot_sshr = 32           # x >> y signed
    cot_ushr = 33           # x >> y unsigned
    cot_shl = 34            # x << y
    cot_add = 35            # x + y
    cot_sub = 36            # x - y
    cot_mul = 37            # x * y
    cot_sdiv = 38           # x / y signed
    cot_udiv = 39           # x / y unsigned
    cot_smod = 40           # x % y signed
    cot_umod = 41           # x % y unsigned
    cot_fadd = 42           # x + y fp
    cot_fsub = 43           # x - y fp
    cot_fmul = 44           # x * y fp
    cot_fdiv = 45           # x / y fp

    cot_fneg = 46           # -x fp
    cot_neg = 47            # -x
    cot_cast = 48           # (type)x
    cot_lnot = 49           # !x
    cot_bnot = 50           # ~x
    cot_ptr = 51            # *x, access size in 'ptrsize'
    cot_ref = 52            # &x
    cot_postinc = 53        # x++
    cot_postdec = 54        # x--
    cot_preinc = 55         # ++x
    cot_predec = 56         # --x

    cot_call = 57           # x(...)
    cot_idx = 58            # x[y]
    cot_memref = 59         # x.m
    cot_memptr = 60         # x->m, access size in 'ptrsize'
    cot_num = 61            # n
    cot_fnum = 62           # fpc
    cot_str = 63            # string constant
    cot_obj = 64            # obj_ea
    cot_var = 65            # v
    cot_insn = 66           # instruction in expression, internal representation only
    cot_sizeof = 67         # sizeof(x)
    cot_helper = 68         # arbitrary name
    cot_type = 69           # arbitrary type

    cot_last = 69           # last expression item

    cit_empty = 70          # instruction types start here
    cit_block = 71          # block-statement: { ... }
    cit_expr = 72           # expression-statement: expr;
    cit_if = 73             # if-statement
    cit_for = 74            # for-statement
    cit_while = 75          # while-statement
    cit_do = 76             # do-statement
    cit_switch = 77         # switch-statement
    cit_break = 78          # break-statement
    cit_continue = 79       # continue-statement
    cit_return = 80         # return-statement
    cit_goto = 81           # goto-statement
    cit_asm = 82            # asm-statement

    MMIDX_GLBLOW = 0
    MMIDX_LVARS = 1
    MMIDX_RETADDR = 2
    MMIDX_SHADOW = 3
    MMIDX_ARGS = 4
    MMIDX_GLBHIGH = 5

    IPROP_OPTIONAL = 1 << 0
    IPROP_PERSIST = 1 << 1
    IPROP_WILDMATCH = 1 << 2
    IPROP_CLNPOP = 1 << 3
    IPROP_FPINSN = 1 << 4
    IPROP_FARCALL = 1 << 5
    IPROP_TAILCALL = 1 << 6
    IPROP_ASSERT = 1 << 7
    IPROP_SPLITMASK = 7 << 8
    IPROP_SPLIT1 = 1 << 8
    IPROP_SPLIT2 = 2 << 8
    IPROP_SPLIT3 = 3 << 8
    IPROP_SPLIT8 = 4 << 8
    IPROP_COMBINED = 1 << 11
    IPROP_EXTSTX = 1 << 12
    IPROP_IGNLOWSRC = 1 << 13
    IPROP_INV_JX = 1 << 14
    IPROP_WAS_NORET = 1 << 15
    IPROP_MULTI_MOV = 1 << 16
    IPROP_DONT_PROP = 1 << 17
    IPROP_DONT_COMB = 1 << 18
    IPROP_MBARRIER = 1 << 19
    IPROP_UNMERGED = 1 << 20

    DECOMP_NO_WAIT = 1
    DECOMP_NO_CACHE = 2
    DECOMP_NO_FRAME = 4
    DECOMP_WARNINGS = 8
    DECOMP_ALL_BLKS = 0x10
    DECOMP_NO_HIDE = 0x20
    DECOMP_NO_XREFS = 0x40
    DECOMP_VOID_MBA = 0x100

    MMAT_ZERO = 0
    MMAT_GENERATED = 1
    MMAT_PREOPTIMIZED = 2
    MMAT_LOCOPT = 3
    MMAT_CALLS = 4
    MMAT_GLBOPT1 = 5
    MMAT_GLBOPT2 = 6
    MMAT_GLBOPT3 = 7
    MMAT_LVARS = 8

    MBA_PRCDEFS = 1 << 0
    MBA_NOFUNC = 1 << 1
    MBA_PATTERN = 1 << 2
    MBA_LOADED = 1 << 3
    MBA_RETFP = 1 << 4
    MBA_SPLINFO = 1 << 5
    MBA_PASSREGS = 1 << 6
    MBA_THUNK = 1 << 7
    MBA_CMNSTK = 1 << 8
    MBA_PREOPT = 1 << 9
    MBA_CMBBLK = 1 << 10
    MBA_ASRTOK = 1 << 11
    MBA_CALLS = 1 << 12
    MBA_ASRPROP = 1 << 13
    MBA_SAVRST = 1 << 14
    MBA_RETREF = 1 << 15
    MBA_GLBOPT = 1 << 16
    MBA_LVARS0 = 1 << 18
    MBA_LVARS1 = 1 << 19
    MBA_DELPAIRS = 1 << 20
    MBA_CHVARS = 1 << 21
    MBA_SHORT = 1 << 22
    MBA_COLGDL = 1 << 23
    MBA_INSGDL = 1 << 24
    MBA_NICE = 1 << 25
    MBA_REFINE = 1 << 26
    MBA_WINGR32 = 1 << 28
    MBA_NUMADDR = 1 << 29
    MBA_VALNUM = 1 << 30

    MBA2_LVARNAMES_OK = 1 << 0
    MBA2_LVARS_RENAMED = 1 << 1
    MBA2_OVER_CHAINS = 1 << 2
    MBA2_VALRNG_DONE = 1 << 3
    MBA2_IS_CTR = 1 << 4
    MBA2_IS_DTR = 1 << 5
    MBA2_ARGIDX_OK = 1 << 6
    MBA2_NO_DUP_CALLS = 1 << 7
    MBA2_NO_DUP_LVARS = 1 << 8
    MBA2_UNDEF_RETVAR = 1 << 9
    MBA2_ARGIDX_SORTED = 1 << 10
    MBA2_CODE16_BIT = 1 << 11
    MBA2_STACK_RETVAL = 1 << 12
    MBA2_HAS_OUTLINES = 1 << 13
    MBA2_NO_FRAME = 1 << 14
    MBA2_PROP_COMPLEX = 1 << 15
    MBA2_DONT_VERIFY = 1 << 31

    GCA_EMPTY  = 1 << 0
    GCA_SPEC   = 1 << 1
    GCA_ALLOC  = 1 << 2
    GCA_NALLOC = 1 << 3
    GCA_OFIRST = 1 << 4
    GCA_OLAST  = 1 << 5

    MERR_OK = 0
    MERR_BLOCK = 1
    MERR_INTERR = -1
    MERR_INSN = -2
    MERR_MEM = -3
    MERR_BADBLK = -4
    MERR_BADSP = -5
    MERR_PROLOG = -6
    MERR_SWITCH = -7
    MERR_EXCEPTION = -8
    MERR_HUGESTACK = -9
    MERR_LVARS = -10
    MERR_BITNESS = -11
    MERR_BADCALL = -12
    MERR_BADFRAME = -13
    MERR_UNKTYPE = -14
    MERR_BADIDB = -15
    MERR_SIZEOF = -16
    MERR_REDO = -17
    MERR_CANCELED = -18
    MERR_RECDEPTH = -19
    MERR_OVERLAP = -20
    MERR_PARTINIT = -21
    MERR_COMPLEX = -22
    MERR_LICENSE = -23
    MERR_ONLY32 = -24
    MERR_ONLY64 = -25
    MERR_BUSY = -26
    MERR_FARPTR = -27
    MERR_EXTERN = -28
    MERR_FUNCSIZE = -29
    MERR_BADRANGES = -30
    MERR_STOP = -33

    USE_KEYBOARD = 0
    USE_MOUSE = 1
    USE_CURLY_BRACES = 2

    MLI_NAME = 1
    MLI_TYPE = 2
    MLI_CMT = 4
    MLI_SET_FLAGS = 8
    MLI_CLR_FLAGS = 16

    SVW_INT = 0
    SVW_FLOAT = 1
    SVW_SOFT = 2

    MBL_NONFAKE = 0
    MBL_PRIV = 1
    MBL_FAKE = 2
    MBL_GOTO = 4
    MBL_TCAL = 8
    MBL_PUSH = 16
    MBL_DMT64 = 32
    MBL_COMB = 64
    MBL_PROP = 128
    MBL_DEAD = 256
    MBL_LIST = 512
    MBL_INCONST = 1024
    MBL_CALL = 2048
    MBL_BACKPROP = 4096
    MBL_NORET = 8192
    MBL_DSLOT = 16384
    MBL_VALRANGES = 32768
    MBL_KEEP = 65536

    BLT_NONE = 0
    BLT_STOP = 1
    BLT_0WAY = 2
    BLT_1WAY = 3
    BLT_2WAY = 4
    BLT_NWAY = 5
    BLT_XTRN = 6

    MUST_ACCESS = 0
    MAY_ACCESS = 1
    MAYMUST_ACCESS_MASK = 1

    INCLUDE_SPOILED_REGS = 64
    INCLUDE_UNUSED_SRC = 2048
    INCLUDE_DEAD_RETREGS = 4096
    INCLUDE_RESTRICTED = 8192

    GC_REGS_AND_STKVARS = 0
    GC_ASR = 1
    GC_XDSU = 2
    GC_END = 3
    GC_DIRTY_ALL = 63

    EQ_IGNSIZE = 0x0001
    EQ_IGNCODE = 0x0002
    EQ_CMPDEST = 0x0004
    EQ_OPTINSN = 0x0008

    ROLE_UNK = 0x00
    ROLE_EMPTY = 0x01
    ROLE_MEMSET = 0x02
    ROLE_MEMSET32 = 0x03
    ROLE_MEMSET64 = 0x04
    ROLE_MEMCPY = 0x05
    ROLE_STRCPY = 0x06
    ROLE_STRLEN = 0x07
    ROLE_STRCAT = 0x08
    ROLE_TAIL = 0x09
    ROLE_BUG = 0x0a
    ROLE_ALLOCA = 0x0b
    ROLE_BSWAP = 0x0c
    ROLE_PRESENT = 0x0d
    ROLE_CONTAINING_RECORD = 0x0e
    ROLE_FASTFAIL = 0x0f
    ROLE_READFLAGS = 0x10
    ROLE_IS_MUL_OK = 0x11
    ROLE_SATURATED_MUL = 0x12
    ROLE_BITTEST = 0x13
    ROLE_BITTESTANDSET = 0x14
    ROLE_BITTESTANDRESET = 0x15
    ROLE_BITTESTANDCOMPLEMENT = 0x16
    ROLE_VA_ARG = 0x17
    ROLE_VA_COPY = 0x18
    ROLE_VA_START = 0x19
    ROLE_VA_END = 0x1a
    ROLE_ROL = 0x1b
    ROLE_ROR = 0x1c
    ROLE_CFSUB3 = 0x1d
    ROLE_OFSUB3 = 0x1e
    ROLE_ABS = 0x1f
    ROLE_3WAYCMP0 = 0x20
    ROLE_3WAYCMP1 = 0x21
    ROLE_WMEMCPY = 0x22
    ROLE_WMEMSET = 0x23
    ROLE_WCSCPY = 0x24
    ROLE_WCSLEN = 0x25
    ROLE_WCSCAT = 0x26
    ROLE_SSE_CMP4 = 0x27
    ROLE_SSE_CMP8 = 0x28

    FCI_PROP = 0x1
    FCI_DEAD = 0x2
    FCI_FINAL = 0x4
    FCI_NORET = 0x8
    FCI_PURE = 0x10
    FCI_NOSIDE = 0x20
    FCI_SPLOK = 0x40
    FCI_HASCALL = 0x80
    FCI_HASFMT = 0x100
    FCI_EXPLOCS = 0x400

    hexrays_failure_t = missing_class
    DecompilationFailure = missing_class
    hexwarn_t = missing_class
    hexwarns_t = missing_class

    cfunc_t = missing_class
    cfuncptr_t = missing_class
    codegen_t = missing_class
    mba_t = missing_class
    mba_ranges_t = missing_class
    mlist_t = missing_class
    minsn_t = missing_class
    mblock_t = missing_class
    block_chains_t = missing_class
    boundaries_t = missing_class
    mbl_array_t = missing_class
    mbl_graph_t = missing_class

    bitset_t = missing_class
    rlist_t = missing_class
    ivlset_t = missing_class
    ivl_t = missing_class
    lvar_t = missing_class
    lvars_t = missing_class
    lvar_locator_t = missing_class
    lvar_saved_info_t = missing_class
    uval_ivl_ivlset_t = missing_class
    uval_ivl_t = missing_class
    valrng_t = missing_class
    var_ref_t = missing_class
    vdloc_t = missing_class
    voff_t = missing_class
    vivl_t = missing_class

    vdui_t = missing_class
    mop_t = missing_class
    gco_info_t = missing_class
    number_format_t = missing_class
    operand_locator_t = missing_class
    optblock_t = missing_class
    optinsn_t = missing_class
    udc_filter_t = missing_class
    microcode_filter_t = missing_class

    mnumber_t = missing_class
    minsn_t = missing_class
    stkvar_ref_t = missing_class
    mcallinfo_t = missing_class
    lvar_ref_t = missing_class
    mop_addr_t = missing_class
    mcallarg_t = missing_class
    mcases_t = missing_class
    fnumber_t = missing_class
    mop_pair_t = missing_class
    scif_t = missing_class

    init_hexrays_plugin = use_callable(utils.fconstant(False))
    get_hexrays_version = use_callable(utils.fconstant('0.0.0.0'))
    decompile = use_callable(utils.fconstant(None))
    has_cached_cfunc = use_callable(utils.fconstant(False))
    mark_cfunc_dirty = missing_callable

    is_mcode_addsub = use_callable(utils.fconstant(False))
    is_mcode_call = use_callable(utils.fconstant(False))
    is_mcode_commutative = use_callable(utils.fconstant(False))
    is_mcode_convertible_to_jmp = use_callable(utils.fconstant(False))
    is_mcode_convertible_to_set = use_callable(utils.fconstant(False))
    is_mcode_divmod = use_callable(utils.fconstant(False))
    is_mcode_fpu = use_callable(utils.fconstant(False))
    is_mcode_j1 = use_callable(utils.fconstant(False))
    is_mcode_jcond = use_callable(utils.fconstant(False))
    is_mcode_propagatable = use_callable(utils.fconstant(False))
    is_mcode_set1 = use_callable(utils.fconstant(False))
    is_mcode_set = use_callable(utils.fconstant(False))
    is_mcode_shift = use_callable(utils.fconstant(False))
    is_mcode_xdsu = use_callable(utils.fconstant(False))

    # mreg conditions
    mr_none = -1
    mr_cf = 0
    mr_zf = 1
    mr_sf = 2
    mr_of = 3
    mr_pf = 4
    cc_count = mr_pf - mr_cf + 1
    mr_cc = 5
    mr_first = 8

    is_type_correct = use_callable(utils.fconstant(False))
    is_small_udt = use_callable(utils.fconstant(False))
    is_nonbool_type = use_callable(utils.fconstant(False))
    is_ptr_or_array = use_callable(utils.fconstant(False))
    is_paf = use_callable(utils.fconstant(False))
    is_inplace_def = use_callable(utils.fconstant(False))

    def __decompile_func(pfn, hf, decomp_flags):
        ea = interface.range.start(pfn)
        return idaapi.decompile(pfn, hf)
    decompile_func = use_callable(__decompile_func)

    gen_microcode = simulate_missing_callable(logging.WARNING, utils.fconstant(None))
    create_cfunc = missing_callable
    get_widget_vdui = missing_callable
    get_current_operand = missing_callable
    modify_user_lvar_info = missing_callable
    must_mcode_close_block = missing_callable

    def __get_merror_desc(code, mba):
        error_description = {
            0: 'ok',
            1: 'no error, switch to new block',
            -1: 'internal error',
            -2: 'cannot convert to microcode',
            -3: 'not enough memory',
            -4: 'bad block found',
            -5: 'positive sp value has been found',
            -6: 'prolog analysis failed',
            -7: 'wrong switch idiom',
            -8: 'exception analysis failed',
            -9: 'stack frame is too big',
            -10: 'local variable allocation failed',
            -11: '16-bit functions cannot be decompiled',
            -12: 'could not determine call arguments',
            -13: 'function frame is wrong',
            -14: 'undefined type %s (currently unused error code)',
            -15: 'inconsistent database information',
            -16: 'wrong basic type sizes in compiler settings',
            -17: 'redecompilation has been requested',
            -18: 'decompilation has been cancelled',
            -19: 'max recursion depth reached during lvar allocation',
            -20: 'variables would overlap: %s',
            -21: 'partially initialized variable %s',
            -22: 'too complex function',
            -23: 'no license available',
            -24: 'only 32-bit functions can be decompiled for the current database',
            -25: 'only 64-bit functions can be decompiled for the current database',
            -26: 'already decompiling a function',
            -27: 'far memory model is supported only for pc',
            -28: 'special segments cannot be decompiled',
            -29: 'too big function',
            -30: 'bad input ranges',
        }
        return error_description.get(code, "error {:d}".format(code))

    get_merror_desc = use_callable(__get_merror_desc)

    get_temp_regs = missing_callable
    get_mreg_name = missing_callable
    reg2mreg = missing_callable
    mreg2reg = missing_callable
    is_kreg = missing_callable

    VDI_NONE = 0
    VDI_EXPR = 1
    VDI_LVAR = 2
    VDI_FUNC = 3
    VDI_TAIL = 4

    RETRIEVE_ONCE = 0
    RETRIEVE_ALWAYS = 1

    ITP_EMPTY = 0
    ITP_ARG1 = 1
    ITP_ARG64 = 64
    ITP_BRACE1 = 65
    ITP_INNER_LAST = 65
    ITP_ASM = 66
    ITP_ELSE = 67
    ITP_DO = 68
    ITP_SEMI = 69
    ITP_CURLY1 = 70
    ITP_CURLY2 = 71
    ITP_BRACE2 = 72
    ITP_COLON = 73
    ITP_BLOCK1 = 74
    ITP_BLOCK2 = 75
    ITP_SIGN = 536870912
    ITP_CASE = 1073741824

    CFS_BOUNDS = 1
    CFS_TEXT = 2
    CFS_LVARS_HIDDEN = 4

    CV_FAST = 0x0000
    CV_PRUNE = 0x0001
    CV_PARENTS = 0x0002
    CV_POST = 0x0004
    CV_RESTART= 0x0008
    CV_INSNS = 0x0010

    citem_t = missing_class
    cnumber_t = missing_class
    cinsn_t = missing_class
    cexpr_t = missing_class
    citem_cmt_t = missing_class
    citem_locator_t = missing_class
    ctree_item_t = missing_class
    treeloc_t = missing_class
    ctext_position_t = missing_class
    ctree_visitor_t = missing_class
    mop_visitor_t = missing_class
    minsn_visitor_t = missing_class
    mlist_mop_visitor_t = missing_class
    op_parent_info_t = missing_class
    chain_visitor_t = missing_class
    chains_t = missing_class
    block_chains_t = missing_class
    graph_chains_t = missing_class
    qstring_printer_t = missing_class

    ceinsn_t = missing_class
    cif_t = missing_class
    cloop_t = missing_class
    cfor_t = missing_class
    cwhile_t = missing_class
    cdo_t = missing_class
    creturn_t = missing_class
    cgoto_t = missing_class
    casm_t = missing_class
    cblock_t = missing_class
    carg_t = missing_class
    carglist_t = missing_class
    ccase_t = missing_class
    ccases_t = missing_class
    cswitch_t = missing_class

    has_cached_cfunc = use_callable(utils.fconstant(False))

    user_labels_begin = user_labels_end = user_labels_next = user_labels_first = user_labels_second = missing_callable
    user_iflags_begin = user_iflags_end = user_iflags_next = user_iflags_first = user_iflags_second = missing_callable
    user_unions_begin = user_unions_end = user_unions_next = user_unions_first = user_unions_second = missing_callable
    user_numforms_begin = user_numforms_end = user_numforms_next = user_numforms_first = user_numforms_second = missing_callable

# Try and import the module. If we can, then all the attributes from our descriptor
# should end up being forwarded directly to the module as they originally were.
try:
    hexrays_descriptor = missing_descriptor(__import__('ida_hexrays'), ida_hexrays_template)

# If we couldn't import the "ida_hexrays" module, then this descriptor acts as a
# compatibility layer that allows users of the module to still be compiled (evaluated).
except ImportError:
    hexrays_descriptor = missing_descriptor(object, ida_hexrays_template)

# Use the template to generate a new object that wraps the "ida_hexrays" module.
ida_hexrays = new_partial_api('ida_hexrays', ida_hexrays_template, hexrays_descriptor)

# ...and then delete all the things that we don't need anymore.
del(ida_hexrays_template)
del(hexrays_descriptor)
del(new_partial_api)

### The following class is intended to be used by pattern-matching
### so that importing a plugin module for Hex-Rays can still work
### regardless of whether or not the "ida_hexrays" module exists.
class ida_hexrays_types(object):
    """
    This class is just the types from the "ida_hexrays" module and
    is used when defining multi-cased functions. Each of these need
    to be types in order to for the functions to be matched correctly.
    If the type doesn't exist (as per "ida_hexrays_template), then we
    return a `callable` so that the type matching still sorta works.
    """
    Fget_type_from_module = lambda module, name: (lambda value: value if isinstance(value, type) else callable)(getattr(module, name))
    bitset_t            = Fget_type_from_module(ida_hexrays, 'bitset_t')
    block_chains_t      = Fget_type_from_module(ida_hexrays, 'block_chains_t')
    boundaries_t        = Fget_type_from_module(ida_hexrays, 'boundaries_t')
    cexpr_t             = Fget_type_from_module(ida_hexrays, 'cexpr_t')
    cfuncptr_t          = Fget_type_from_module(ida_hexrays, 'cfuncptr_t')
    cfunc_t             = Fget_type_from_module(ida_hexrays, 'cfunc_t')
    chains_t            = Fget_type_from_module(ida_hexrays, 'chains_t')
    cinsn_t             = Fget_type_from_module(ida_hexrays, 'cinsn_t')
    citem_t             = Fget_type_from_module(ida_hexrays, 'citem_t')
    cnumber_t           = Fget_type_from_module(ida_hexrays, 'cnumber_t')
    codegen_t           = Fget_type_from_module(ida_hexrays, 'codegen_t')
    ctext_position_t    = Fget_type_from_module(ida_hexrays, 'ctext_position_t')
    ctree_item_t        = Fget_type_from_module(ida_hexrays, 'ctree_item_t')
    fnumber_t           = Fget_type_from_module(ida_hexrays, 'fnumber_t')
    gco_info_t          = Fget_type_from_module(ida_hexrays, 'gco_info_t')
    graph_chains_t      = Fget_type_from_module(ida_hexrays, 'graph_chains_t')
    hexrays_failure_t   = Fget_type_from_module(ida_hexrays, 'hexrays_failure_t')
    ivl_t               = Fget_type_from_module(ida_hexrays, 'ivl_t')
    ivlset_t            = Fget_type_from_module(ida_hexrays, 'ivlset_t')
    lvar_locator_t      = Fget_type_from_module(ida_hexrays, 'lvar_locator_t')
    lvar_ref_t          = Fget_type_from_module(ida_hexrays, 'lvar_ref_t')
    lvar_saved_info_t   = Fget_type_from_module(ida_hexrays, 'lvar_saved_info_t')
    lvars_t             = Fget_type_from_module(ida_hexrays, 'lvars_t')
    lvar_t              = Fget_type_from_module(ida_hexrays, 'lvar_t')
    mba_ranges_t        = Fget_type_from_module(ida_hexrays, 'mba_ranges_t')
    mba_t               = Fget_type_from_module(ida_hexrays, 'mba_t')
    mblock_t            = Fget_type_from_module(ida_hexrays, 'mblock_t')
    mbl_array_t         = Fget_type_from_module(ida_hexrays, 'mbl_array_t')
    mbl_graph_t         = Fget_type_from_module(ida_hexrays, 'mbl_graph_t')
    mcallarg_t          = Fget_type_from_module(ida_hexrays, 'mcallarg_t')
    mcallinfo_t         = Fget_type_from_module(ida_hexrays, 'mcallinfo_t')
    mcases_t            = Fget_type_from_module(ida_hexrays, 'mcases_t')
    microcode_filter_t  = Fget_type_from_module(ida_hexrays, 'microcode_filter_t')
    minsn_t             = Fget_type_from_module(ida_hexrays, 'minsn_t')
    mlist_t             = Fget_type_from_module(ida_hexrays, 'mlist_t')
    mnumber_t           = Fget_type_from_module(ida_hexrays, 'mnumber_t')
    mop_addr_t          = Fget_type_from_module(ida_hexrays, 'mop_addr_t')
    mop_t               = Fget_type_from_module(ida_hexrays, 'mop_t')
    mop_pair_t          = Fget_type_from_module(ida_hexrays, 'mop_pair_t')
    mop_addr_t          = Fget_type_from_module(ida_hexrays, 'mop_addr_t')
    number_format_t     = Fget_type_from_module(ida_hexrays, 'number_format_t')
    op_parent_info_t    = Fget_type_from_module(ida_hexrays, 'op_parent_info_t')
    operand_locator_t   = Fget_type_from_module(ida_hexrays, 'operand_locator_t')
    optblock_t          = Fget_type_from_module(ida_hexrays, 'optblock_t')
    optinsn_t           = Fget_type_from_module(ida_hexrays, 'optinsn_t')
    rlist_t             = Fget_type_from_module(ida_hexrays, 'rlist_t')
    scif_t              = Fget_type_from_module(ida_hexrays, 'scif_t')
    stkvar_ref_t        = Fget_type_from_module(ida_hexrays, 'stkvar_ref_t')
    treeloc_t           = Fget_type_from_module(ida_hexrays, 'treeloc_t')
    udc_filter_t        = Fget_type_from_module(ida_hexrays, 'udc_filter_t')
    uval_ivl_ivlset_t   = Fget_type_from_module(ida_hexrays, 'uval_ivl_ivlset_t')
    uval_ivl_t          = Fget_type_from_module(ida_hexrays, 'uval_ivl_t')
    valrng_t            = Fget_type_from_module(ida_hexrays, 'valrng_t')
    var_ref_t           = Fget_type_from_module(ida_hexrays, 'var_ref_t')
    vdloc_t             = Fget_type_from_module(ida_hexrays, 'vdloc_t')
    vdui_t              = Fget_type_from_module(ida_hexrays, 'vdui_t')
    vivl_t              = Fget_type_from_module(ida_hexrays, 'vivl_t')
    voff_t              = Fget_type_from_module(ida_hexrays, 'voff_t')

    ceinsn_t            = Fget_type_from_module(ida_hexrays, 'ceinsn_t')
    cif_t               = Fget_type_from_module(ida_hexrays, 'cif_t')
    cloop_t             = Fget_type_from_module(ida_hexrays, 'cloop_t')
    cfor_t              = Fget_type_from_module(ida_hexrays, 'cfor_t')
    cwhile_t            = Fget_type_from_module(ida_hexrays, 'cwhile_t')
    cdo_t               = Fget_type_from_module(ida_hexrays, 'cdo_t')
    creturn_t           = Fget_type_from_module(ida_hexrays, 'creturn_t')
    cgoto_t             = Fget_type_from_module(ida_hexrays, 'cgoto_t')
    casm_t              = Fget_type_from_module(ida_hexrays, 'casm_t')
    cblock_t            = Fget_type_from_module(ida_hexrays, 'cblock_t')
    carg_t              = Fget_type_from_module(ida_hexrays, 'carg_t')
    carglist_t          = Fget_type_from_module(ida_hexrays, 'carglist_t')
    ccase_t             = Fget_type_from_module(ida_hexrays, 'ccase_t')
    ccases_t            = Fget_type_from_module(ida_hexrays, 'ccases_t')
    cswitch_t           = Fget_type_from_module(ida_hexrays, 'cswitch_t')
    del(Fget_type_from_module)

    # types related to python glue.
    DecompilationFailure = getattr(ida_hexrays, 'DecompilationFailure', utils.fconstant(None))

    ## just some type groups to reduce amount of typing needed for multicase decorations.

    # types that can get us to a cfunc of some sort.
    hexrays_func_types = (
        types.integer, idaapi.func_t,
        mba_t,
        cfuncptr_t, cfunc_t,
        vdui_t,
    )

    # types that are an actual variable locator.
    hexrays_varloc_types = (
        lvar_locator_t, lvar_t,
        var_ref_t, lvar_ref_t, stkvar_ref_t,
    )

    # types that can get us to a variable locator.
    hexrays_var_types = tuple(itertools.chain(
        hexrays_varloc_types,

        # structure member types which can be used to select a frame variable by
        # its frame member. later versions of the disassembler deprecate the
        # older structure api, so we only add `idaapi.member_t` if it exists.
        [idaapi.member_t, internal.structure.member_t] if hasattr(idaapi, 'member_t') else [internal.structure.member_t],
    ))

    # types that can get us to a variable locator if given with a function.
    hexrays_funcvar_types = tuple(itertools.chain(hexrays_var_types, [
        types.string,
        interface.bounds_t, interface.location_t, types.integer
        ]))

    # types that can represent a microcode list storage location.
    hexrays_mlist_types = (
        interface.register_t, interface.partialregister_t, interface.location_t,
        mlist_t, rlist_t, ivlset_t,
        ivl_t, vivl_t,
    )

class region(object):
    """
    This namespace is for interacting with regions from Hex-Rays.
    Since regions aren't available in older versions of Hex-Rays,
    we include a number of utilities in case they are necessary.
    """

    __descriptions = {getattr(ida_hexrays, attribute) : attribute for attribute in dir(ida_hexrays) if attribute.startswith('MMIDX_')}
    __descriptions[ida_hexrays.MMIDX_GLBHIGH] = 'global'
    __descriptions[ida_hexrays.MMIDX_GLBLOW] = 'bottom-stack'

    @classmethod
    def format(cls, index):
        '''Return the description of the region specified by `index` as a string.'''
        descriptions = cls.__descriptions
        if index in descriptions:
            return "{:s}({:d})".format(descriptions.get(index), index)
        return "{:#x}".format(index)

class variables(object):
    """
    This namespace contains utilities that are related to the local
    variables from a function produced by the decompiler. Generally,
    it tries to avoid dealing with both the ``ida_hexrays.lvar_t`` and
    ``ida_hexrays.lvars_t`` types since both of them can become de-scoped
    when the microcode for the function they belong to is refreshed.

    This is an internal namespace and is intended to be similar
    to the contents of the ``internal.interface`` module.
    """

    def __new__(cls, func, cached=True):
        '''Return the ``ida_hexrays.lvars_t`` for the function specified by `func`.'''
        MMAT_ZERO = ida_hexrays.CMAT_ZERO if hasattr(ida_hexrays, 'CMAT_ZERO') else ida_hexrays.MMAT_ZERO
        if isinstance(func, (ida_hexrays_types.cfuncptr_t, ida_hexrays_types.cfunc_t)):
            return func.lvars if func.maturity > MMAT_ZERO else func.mba.vars
        elif isinstance(func, ida_hexrays_types.mba_t):
            return func.vars
        elif isinstance(func, ida_hexrays_types.lvars_t):
            return func
        cfunc = function(func, cached=cached)
        return cfunc.lvars if cfunc.maturity > MMAT_ZERO else cfunc.mba.vars

    @classmethod
    def iterate(cls, func):
        '''Yield the index and ``ida_hexrays.lvar_locator_t`` for each variable in the function `func`.'''
        lvars = cls(func)
        for index in range(lvars.size()):
            lvar = lvars[index]
            yield index, variable.new_locator(lvar.defea, lvar.location)
        return

    @classmethod
    def get(cls, *args):
        '''Return an ``ida_hexrays.lvar_t`` for the variable identified by the given `args`.'''
        fn = args[0] if len(args) > 1 else None

        # Resolve the function or microcode a single time so that the locator and
        # the list of variables are taken from the very same object.
        if fn is None:
            locator = cls.by(*args)
            if not variable.has_location(locator):
                raise exceptions.DecompilerError(u"{:s}.get({!s}) : Unable to access the location for the specified variable due it using an invalid address ({:#x}).".format('.'.join([__name__, cls.__name__]), variable.repr_locator(locator), idaapi.as_signed(locator.defea, interface.database.bits())))
            resolved = function(locator.defea)
        elif isinstance(fn, ida_hexrays_types.mba_t):
            resolved = code(fn)
            locator = cls.by(resolved, *args[1:])
        elif isinstance(fn, (types.integer, idaapi.func_t, ida_hexrays_types.hexrays_func_types)):
            resolved = function(fn)
            locator = cls.by(resolved, *args[1:])
        else:
            raise exceptions.InvalidParameterError(u"{:s}.get({!s}{!s}) : Unable to get the variables for the specified type ({!s}) due to it being unsupported.".format('.'.join([__name__, cls.__name__]), fn, ", {!s}".format(', '.join(args[1:])) if args[1:] else '', fn.__class__))

        # Now we can search the function variables for the locator.
        ea, lvars = locator.defea, cls(resolved)
        lvar = lvars.find(locator)
        if lvar is None:
            description = variable.repr_locator(locator)
            raise exceptions.ItemNotFoundError(u"{:s}.get({:#x}, {:s}) : Unable to find the variable for the specified locator in the function at {:#x}.".format('.'.join([__name__, cls.__name__]), ea, description, ea))
        return lvar

    @classmethod
    def by_offset(cls, func, offset):
        '''Return an ``ida_hexrays.lvar_locator_t`` for the variable at the given `offset` in the frame for the function `func`.'''
        origin = code if isinstance(func, ida_hexrays_types.mba_t) else function
        resolved = origin(func)
        bounds = offset.bounds if isinstance(offset, interface.location_t) else offset

        # grab the storage for each variable (reusing the resolved function) and
        # filter them for only the locations stored within the frame.
        iterable = ((item, cls.storage(resolved, item)) for index, item in cls.iterate(resolved))
        filtered = ((item, storage) for item, storage in iterable if isinstance(storage, interface.location_t))

        # now we search for any variable whose storage overlaps the given bounds.
        iterable = (item for item, storage in filtered if storage.bounds.overlaps(bounds))
        res = next(iterable, None)
        if res is None:
            ea, description = origin.address(resolved), "{:#x}".format(offset) if isinstance(offset, types.integer) else bounds
            raise exceptions.MemberNotFoundError(u"{:s}.by_offset({:#x}, {:s}) : Unable to find a variable in the frame for the given function ({:#x}) at the specified offset {:s}.".format('.'.join([__name__, cls.__name__]), ea, description, ea, description))
        return res

    @classmethod
    def by_member(cls, func, member):
        '''Return an ``ida_hexrays.lvar_locator_t`` for the variable overlapping the given `member` in the function `func`.'''
        mid = member.id if isinstance(member, idaapi.member_t) else member.ptr.id
        mptr, _, sptr = idaapi.get_member_by_id(mid)
        fn = interface.function.by_frame(sptr)

        # now we need to use the member offset to get a location_t, and then we
        # translate that location from frame member to the hexrays stack
        # position. we include the size because we might miss it due to there
        # being no correlation between the disassembler and decompiler frames.
        offset = interface.function.frame_offset(fn, mptr.soff)
        location = interface.location_t(offset, internal.structure.member.size(mptr))
        return cls.by(func, location)

    @classmethod
    def by_string(cls, func, name):
        '''Return an ``ida_hexrays.lvar_locator_t`` for the variable with the given `name` in the function `func`.'''
        origin = code if isinstance(func, ida_hexrays_types.mba_t) else function
        resolved = origin(func)
        ea, locator = origin.address(resolved), ida_hexrays.lvar_locator_t()
        if hasattr(ida_hexrays, 'locate_lvar') and ida_hexrays.locate_lvar(locator, ea, name):
            return locator

        # otherwise we search the resolved function variables in linear time.
        lvars = cls(resolved)
        for index, locator in cls.iterate(resolved):
            lvar = lvars.find(locator)
            if utils.string.of(lvar.name) == name:
                return locator
            continue
        raise exceptions.ItemNotFoundError(u"{:s}.by_string({:#x}, {!r}) : Unable to find a variable with the given name in the variables for the chosen function ({:#x}).".format('.'.join([__name__, cls.__name__]), ea, name, ea))

    ### Wildcard argument functions...
    @classmethod
    def by(cls, *args):
        '''Return an ``ida_hexrays.lvar_locator_t`` for the variable identified by the given `args`.'''
        if len(args) > 1:
            [func, arg] = args
            if isinstance(arg, (ida_hexrays_types.lvar_locator_t, ida_hexrays_types.lvar_t)):
                return variable.get_locator(arg)
            elif isinstance(arg, (ida_hexrays_types.var_ref_t, ida_hexrays_types.lvar_ref_t, ida_hexrays_types.stkvar_ref_t)):
                return cls.by(arg)

            # resolve the function or microcode once for the lookup below.
            origin = code if isinstance(func, ida_hexrays_types.mba_t) else function
            resolved = origin(func)
            if isinstance(arg, types.string):
                return cls.by_string(resolved, arg)
            elif isinstance(arg, (idaapi.member_t, internal.structure.member_t)):
                return cls.by_member(resolved, arg)
            elif isinstance(arg, (interface.bounds_t, interface.location_t)):
                return cls.by_offset(resolved, arg)
            elif isinstance(arg, types.integer):
                return variable.get_locator(cls(resolved)[arg])
            raise exceptions.InvalidTypeOrValueError(u"{:s}.by({:#x}, {!r}) : Unable to locate a variable in the given function ({:#x}) using an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), origin.address(resolved), arg, origin.address(resolved), arg.__class__))

        [locator] = args
        if isinstance(locator, (ida_hexrays_types.var_ref_t, ida_hexrays_types.lvar_ref_t)):
            lvar = locator.mba.vars[locator.idx]
            return variable.get_locator(lvar)

        elif isinstance(locator, ida_hexrays_types.stkvar_ref_t):
            lvars, stkoff = locator.mba.vars, locator.off
            mptr = locator.get_stkvar()
            if not mptr:
                raise exceptions.MemberNotFoundError(u"{:s}.by({:#x}, {!r}) : Unable to locate a member at the given offset ({:+#x}) of the frame for the specified function ({:#x}).".format('.'.join([__name__, cls.__name__]), code.address(locator.mba), locator, stkoff, code.address(locator.mba)))
            msize = internal.structure.member.size(mptr)
            lvar = lvars.find_stkvar(locator.off, msize)
            return variable.get_locator(lvar)

        elif isinstance(locator, (idaapi.member_t, internal.structure.member_t)):
            mid = locator.id if isinstance(locator, idaapi.member_t) else locator.ptr.id
            mptr, _, sptr = idaapi.get_member_by_id(mid)
            fn = interface.function.by_frame(sptr)
            return cls.by_member(fn, mptr)

        elif not isinstance(locator, (ida_hexrays_types.lvar_locator_t, ida_hexrays_types.lvar_t)):
            raise exceptions.InvalidTypeOrValueError(u"{:s}.by({!r}) : Unable to locate a variable with a locator type ({!s}) that is unsupported.".format('.'.join([__name__, cls.__name__]), locator, locator.__class__))

        elif not variable.has_location(locator):
            raise exceptions.DecompilerError(u"{:s}.by({!s}) : Unable to access the location for the specified variable due to it using an invalid address ({:#x}).".format('.'.join([__name__, cls.__name__]), variable.repr_locator(locator), idaapi.as_signed(locator.defea, interface.database.bits())))

        # resolve the containing function once and search it for the locator.
        resolved = function(locator.defea)
        lvars = cls(resolved)
        lvar = lvars.find(locator)
        if lvar is None:
            ea, description = function.address(resolved), variable.repr_locator(locator)
            raise exceptions.ItemNotFoundError(u"{:s}.by({:#x}, {:s}) : Unable to find a variable for the specified locator in the function at {:#x}.".format('.'.join([__name__, cls.__name__]), ea, description, ea))
        return locator

    @classmethod
    def has(cls, *args):
        '''Return whether the variable identified by the specified `args` can be found in the given or determined function.'''
        func, locator = args if len(args) > 1 else (None, args)
        if len(args) == 1:
            [locator] = args
            if isinstance(locator, (ida_hexrays_types.var_ref_t, ida_hexrays_types.lvar_ref_t)):
                fn, locator = code.address(locator.mba), locator.mba.vars[locator.idx]
            elif isinstance(locator, ida_hexrays_types.stkvar_ref_t):
                fn, lvars, stkoff = code.address(locator.mba), locator.mba.vars, locator.off
                mptr = locator.get_stkvar()
                if not mptr:
                    raise exceptions.MemberNotFoundError(u"{:s}.has({:#x}, {!r}) : Unable to locate a member at the given offset ({:+#x}) of the frame for the specified function ({:#x}).".format('.'.join([__name__, cls.__name__]), fn, locator, stkoff, fn))
                msize = internal.structure.member.size(mptr)
                locator = lvars.find_stkvar(locator.off, msize)
            elif isinstance(locator, (idaapi.member_t, internal.structure.member_t)):
                mid = locator.id if isinstance(locator, idaapi.member_t) else locator.ptr.id
                mptr, _, sptr = idaapi.get_member_by_id(mid)
                fn = interface.function.by_frame(sptr)
            elif isinstance(locator, (ida_hexrays_types.lvar_locator_t, ida_hexrays_types.lvar_t)) and variable.has_location(locator):
                fn = function(locator.defea)
                locator = locator if cls(fn).find(locator) else None
            else:
                fn, locator = idaapi.BADADDR, None

            # if we couldn't determine a locator, then we can just return false.
            if not locator or fn == idaapi.BADADDR:
                return False
            func = fn

        # resolve the function or microcode once for the checks below.
        origin = code if isinstance(func, ida_hexrays_types.mba_t) else function
        resolved = origin(func)
        if isinstance(locator, (ida_hexrays_types.lvar_locator_t, ida_hexrays_types.lvar_t)):
            ea = origin.address(resolved)
            chunks = map(interface.range.unpack, interface.function.chunks(ea))
            if not any(left <= locator.defea < right for left, right in chunks):
                return False
            return cls(resolved).find(locator) is not None

        elif isinstance(locator, (ida_hexrays_types.var_ref_t, ida_hexrays_types.lvar_ref_t)):
            lvar = locator.mba.vars[locator.idx]
            return cls.has(resolved, variable.get_locator(lvar))

        elif isinstance(locator, ida_hexrays_types.stkvar_ref_t):
            mptr, lvar = locator.get_stkvar(), None
            if mptr:
                msize = internal.structure.member.size(mptr)
                lvar = locator.mba.vars.find_stkvar(locator.off, msize)
            if lvar:
                return cls.has(resolved, variable.get_locator(lvar))
            return False

        elif isinstance(locator, types.string):
            lvars, name = cls(resolved), locator
            iterable = (lvars.find(item) for index, item in cls.iterate(resolved))
            filtered = (lvar for lvar in iterable if lvar is not None)
            return any(utils.string.of(lvar.name) == name for lvar in filtered)

        elif isinstance(locator, (idaapi.member_t, internal.structure.member_t)):
            mid = locator.id if isinstance(locator, idaapi.member_t) else locator.ptr.id
            mptr, _, sptr = idaapi.get_member_by_id(mid)
            fn = interface.function.by_frame(sptr)
            offset = interface.function.frame_offset(fn, mptr.soff)
            location = interface.location_t(offset, internal.structure.member.size(mptr))
            return cls.has(resolved, location)

        elif isinstance(locator, (interface.bounds_t, interface.location_t, types.integer)):
            bounds = locator.bounds if isinstance(locator, interface.location_t) else locator
            iterable = ((item, cls.storage(resolved, item)) for index, item in cls.iterate(resolved))
            filtered = ((item, storage) for item, storage in iterable if isinstance(storage, interface.location_t))
            matched = (item for item, storage in filtered if storage.bounds.overlaps(bounds))
            return next(matched, None) is not None
        raise exceptions.InvalidTypeOrValueError(u"{:s}.has({:#x}, {!r}) : Unable to locate a variable in the given function ({:#x}) with an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), origin.address(resolved), locator, origin.address(resolved), locator.__class__))

    @classmethod
    def storage(cls, *args):
        '''Return the storage location for the variable identified by the given `locator` and `size` in the function `func`.'''
        if len(args) > 2:
            fn, locator, size, count = itertools.chain(args, [2])
        elif len(args) > 1 and isinstance(args[0], (ida_hexrays_types.lvar_locator_t, ida_hexrays_types.lvar_t, ida_hexrays_types.var_ref_t, ida_hexrays_types.lvar_ref_t, ida_hexrays_types.stkvar_ref_t)) and isinstance(args[1], types.integer):
            fn, locator, size, count = itertools.chain([None], args, [1])
        elif len(args) > 1:
            fn, locator, size, count = itertools.chain(args, [0], [-1])
        else:
            fn, locator, size, count = itertools.chain([None], args, [0, -1])

        # Now we can use the locator to grab the function, or use the parameter
        # if we were actually given one. With that, we can grab its variables.
        if fn is None:
            locator = cls.by(locator)
            if not variable.has_location(locator):
                raise exceptions.DecompilerError(u"{:s}.storage({!s}{:s}) : Unable to determine the function for the variable `{!s}` due to its usage of an invalid address ({:#x}).".format('.'.join([__name__, cls.__name__]), variable.repr_locator(locator), ", {:d}".format(size) if count > 0 else '', variable.repr_locator(locator), idaapi.as_signed(locator.defea, interface.database.bits())))
            resolved = function(locator.defea)
        elif isinstance(fn, ida_hexrays_types.mba_t):
            resolved = code(fn)
            locator = cls.by(resolved, locator)
        elif isinstance(fn, (types.integer, idaapi.func_t, ida_hexrays_types.hexrays_func_types)):
            resolved = function(fn)
            locator = cls.by(resolved, locator)
        else:
            raise exceptions.InvalidParameterError(u"{:s}.storage({!s}) : Unable to get the variables for the specified type ({!s}) due to the type being unsupported.".format('.'.join([__name__, cls.__name__]), fn, fn.__class__))

        # Derive the variables and microcode from the single resolved object.
        ea, lvars, mba = locator.defea, cls(resolved), code(resolved)
        iterable = itertools.chain(["{:#x}".format(ea), variable.repr_locator(locator)], ["{:d}".format(size)] if count > 0 else [])
        descriptions = [description for description in iterable]

        # Search for the locator and figure out the width for the location.
        lvar = lvars.find(locator)
        if not lvar:
            raise exceptions.ItemNotFoundError(u"{:s}.storage({!s}) : Unable to find the variable for the locator `{!s}` in the function at {:#x}.".format('.'.join([__name__, cls.__name__]), ', '.join(descriptions), variable.repr_locator(locator), ea))
        width = size if count > 0 else lvar.width

        # Now we can return the location information translated by our delta
        # relative to the entrypoint when the variable lives inside the frame.
        delta = -mba.stacksize
        alocinfo = interface.tinfo.location_raw(locator.location)

        # Unpack the location information and check to see if it is a stack
        # location or the address of a static variable.
        atype, locinfo = alocinfo
        if atype in {idaapi.ALOC_STATIC, idaapi.ALOC_STACK}:
            location = interface.tinfo.location(width, microarchitecture, *alocinfo)

        # If it is a register type, then check if it is a temporary kreg that we
        # handle... which is why we're not using `interface.tinfo.location`.
        elif atype == idaapi.ALOC_REG1 and ida_hexrays.is_kreg(locinfo & 0x0000ffff):
            index, offset = (locinfo & 0x0000ffff) >> 0, (locinfo & 0xffff0000) >> 16
            if not microarchitecture.has(mba, index):
                name = ida_hexrays.get_mreg_name(index, width) or "k{:d}_{:d}".format(index, 8 * width)
                raise exceptions.DecompilerError(u"{:s}.storage({:#x}) : Unable to resolve the microcode temporary register \"{:s}\" as it is not available for the microcode at the specified address ({:#x}).".format('.'.join([__name__, cls.__name__]), mba.entry_ea, name, mba.entry_ea))

            # Go ahead and grab the microregister which should be cached.
            register = microarchitecture.by(mba, index)
            if register.size != width:
                register = microarchitecture.by_partial(register, 0, width)

            # Figure out whether it's a register or a phrase with an offset.
            location = interface.phrase_t(register, offset) if offset else register

        # If it's a double-register type, then go through and filter things out
        # so that we can identify which register is a temporary one.
        elif atype == idaapi.ALOC_REG2 and any(ida_hexrays.is_kreg(0xFFFF & (locinfo // pow(2, bit))) for bit in [0, 16]):
            regs = (locinfo & 0x0000ffff) >> 0, (locinfo & 0xffff0000) >> 16
            if not all(microarchitecture.has(mba, index) for index in regs):
                names = [ida_hexrays.get_mreg_name(index, width // 2) or "k{:d}_{:d}".format(index, 4 * width) for index in regs]
                unresolved = [names[position] for position, index in enumerate(regs) if not microarchitecture.has(mba, index)]
                raise exceptions.DecompilerError(u"{:s}.storage({:#x}) : Unable to resolve the register pair ({:s}) for the microcode at the specified address ({:#x}) because the microcode temporary register{:s} ({:s}) {:s} not available.".format('.'.join([__name__, cls.__name__]), mba.entry_ea, ', '.join(names), mba.entry_ea, '' if len(unresolved) == 1 else 's', ', '.join(unresolved), 'is' if len(unresolved) == 1 else 'are'))

            # Get all the registers, and pack them into a list for the location.
            iterable = (microarchitecture.by(mba, ridx) for ridx in regs)
            location = [(reg if reg.size == width else microarchitecture.by_partial(reg, 0, width)) for reg in iterable]

        # If it's a register-relative type, then check if its register is a
        # temporary register that we need to fetch.
        elif atype == idaapi.ALOC_RREL and (lambda ridx, roff: ida_hexrays.is_kreg(ridx))(*locinfo):
            index, offset = locinfo
            if not microarchitecture.has(mba, index):
                name = ida_hexrays.get_mreg_name(index, width) or "k{:d}_{:d}".format(index, 8 * width)
                raise exceptions.DecompilerError(u"{:s}.storage({:#x}) : Unable to resolve the microcode temporary register \"{:s}\" as it is not available for the microcode at the specified address ({:#x}).".format('.'.join([__name__, cls.__name__]), mba.entry_ea, name, mba.entry_ea))

            # Check if we need to fragment it into a partial register.,
            register = microarchitecture.by(mba, index)
            if register.size != width:
                register = microarchitecture.by_partial(register, 0, width)

            # If we have an offset, then return a phrase. Otherwise a register.
            location = interface.phrase_t(register, offset) if offset else register

        # If it's a scattered type, then just pass it on through since we don't
        # really support these. The decompiler doesn't like these types anyways.
        elif atype == idaapi.ALOC_DIST:
            location = interface.tinfo.location(width, microarchitecture, *alocinfo)

        # Otherwise we can just trust whatever `interface.tinfo.location` gives.
        else:
            location = interface.tinfo.location(width, microarchitecture, *alocinfo)
        return location + delta if isinstance(location, interface.integerish) else location

    class chains(object):
        """
        This namespace exposes the decompiler's def-use and use-def dataflow
        chains for the microcode of an ``ida_hexrays.mba_t``, resolved to the
        minsc-native identity types. The chains are read directly from the
        microcode graph without marking the block lists dirty, so the
        local-variable allocation that the locations rely upon is preserved.

        A location is a plain integer for a variable, a microarchitecture
        register for a register, or an ``interface.location_t`` for a stack
        location.
        """

        def __new__(cls, mba):
            '''Return the chains of the microcode `mba` collated as a dictionary mapping each block to a list of location and chain pairs.'''
            mcode, result = code.ready(mba), {}
            for serial, chain in cls.get(mcode):
                result.setdefault(serial, []).append((cls.identity(mcode, chain), chain))
            return result

        @classmethod
        def apply(cls, mba, callable, *args, **kwds):
            '''Apply the given `callable` to every def-use and use-def chain of the blocks from the microcode specified by `mba`.'''
            visitor = chain_visitor_t(callable, *args, **kwds)

            # Take the chains directly when we were given a graph of them.
            # Otherwise collect both directions from the ready microcode.
            if isinstance(mba, ida_hexrays.graph_chains_t):
                mcode, directions = mba, [mba]
            else:
                mcode = code.ready(mba)
                graph, category = code.graph(mcode), ida_hexrays.GC_REGS_AND_STKVARS
                directions = (Fgraph_get(category) for Fgraph_get in [graph.get_du, graph.get_ud])

            # now we can just dispatch to our visitor to visit all the chains.
            for direction in directions:
                direction.acquire()
                try:
                    ok = not direction.for_all_chains(visitor, ida_hexrays.GCA_EMPTY | ida_hexrays.GCA_SPEC)
                finally:
                    direction.release()
                if not ok:
                    break
                continue
            return mcode

        @classmethod
        def get(cls, mba):
            '''Return each block and chain from both the def-use and use-def chains of the microcode specified by `mba`.'''
            rows = []
            cls.apply(mba, lambda serial, chain: rows.append((serial, chain)))
            return rows

        @classmethod
        def identity(cls, mba, chain):
            '''Return the location for the ``ida_hexrays.chain_t`` in `chain` for the microcode specified by `mba`.'''
            if 0 <= chain.varnum < mba.vars.size():
                return int(chain.varnum)
            elif chain.is_reg():
                return microarchitecture.by_partial(chain.get_reg(), 0, chain.width)
            elif chain.is_stkoff():
                fn = interface.function.by(mba.entry_ea)
                return interface.function.frame_offset(fn, interface.location_t(chain.get_stkoff(), chain.width))
            return None

        @classmethod
        def location(cls, mba, item):
            '''Return the location for the specified `item` from the microcode `mba`.'''
            if isinstance(item, types.string):
                iterable = (index for index in range(mba.vars.size()) if mba.vars[index].name == item)
                return next(iterable, None)
            elif isinstance(item, ida_hexrays_types.hexrays_varloc_types):
                identity = variable.identity(variable.get_locator(item))
                iterable = (index for index in range(mba.vars.size()) if variable.identity(variable.get_locator(mba.vars[index])) == identity)
                return next(iterable, None)
            return item

        @classmethod
        def dependencies(cls, mba):
            '''Return the variable-dependency graph for the microcode specified by `mba` as a tuple of locations affected and locations required.'''
            mcode = code.ready(mba)

            # Collect every chain's location together with the memory that it covers.
            information = []
            for _, chain in cls.get(mcode):
                location = cls.identity(mcode, chain)
                if location is not None:
                    mlist = ida_hexrays.mlist_t()
                    chain.append_list(mcode, mlist)
                    information.append((location, mlist))
                continue

            # Reduce a memory list to the set of locations whose chains it intersects.
            def Flocations(mlist):
                res = {item for item in []}
                for location, candidate in information:
                    if mlist.empty():
                        continue
                    elif mlist.has_common(candidate):
                        res.add(location)
                    continue
                return res

            # Link each used location to the locations defined by the same instruction.
            forward, reverse = {}, {}
            for mblock in map(mcode.get_mblock, range(mcode.qty)):
                for minsn in code.block(mcode, mblock):
                    defined = Flocations(snippet.block.defs(mblock, minsn, ida_hexrays.MUST_ACCESS))
                    for use in Flocations(snippet.block.uses(mblock, minsn)):
                        definitions = defined - {use}
                        forward.setdefault(use, {item for item in []}).update(definitions)
                        for definition in definitions:
                            reverse.setdefault(definition, {item for item in []}).add(use)
                        continue
                    continue
                continue
            return forward, reverse

        @classmethod
        def reaching(cls, mba, location):
            '''Return the locations reachable for the specified `location` from the microcode specified by `mba`.'''
            if isinstance(mba, types.dictionary):
                graph, seed = mba, location
            else:
                mcode = code.ready(mba)
                _, graph = cls.dependencies(mcode)
                seed = cls.location(mcode, location)

            # Iterate through the the graph for the microcode while looking for
            # the locations reachable for the given location.
            seen, queue = {item for item in []}, [seed]
            while queue:
                for item in graph.get(queue.pop(), []):
                    if item not in seen:
                        seen.add(item), queue.append(item)
                    continue
                continue
            seen.discard(seed)
            return seen

        @classmethod
        def overlapping(cls, pairs, location):
            '''Return a list of tuples for each location whose chain overlaps a chain of the given `location`.'''
            if not isinstance(pairs, types.list):
                chains, collection = cls(pairs), []
                for _, items in chains.items():
                    for pair in items:
                        collection.append(pair)
                    continue
                pairs = collection

            # Unpack all of the chains from the pairs we were given.
            subjects = [ chain for candidate, chain in pairs if candidate == location ]

            # Measure how far every other location's chains overlap the requested one.
            seen, result = {}, []
            for subject in subjects:
                for candidate, chain in pairs:
                    if candidate == location or not subject.overlap(chain):
                        continue

                    # Take the byte interval covered by the requested chain.
                    skey = subject.key()
                    sleft, sright = skey.off, skey.off + subject.width

                    # Take the byte interval covered by the candidate chain.
                    ckey = chain.key()
                    cleft, cright = ckey.off, ckey.off + chain.width

                    # Keep the widest overlap that has been seen for the candidate.
                    left, right = max(sleft, cleft), min(sright, cright)
                    if candidate not in seen:
                        seen[candidate] = len(result)
                        result.append((candidate, right - left))
                    elif right - left > result[seen[candidate]][1]:
                        result[seen[candidate]] = (candidate, right - left)
                    continue
                continue
            return result

        @classmethod
        def enumerate(cls, mba):
            '''Return a location, memory list, and span of blocks for every chain from the microcode specified by `mba`.'''
            mcode, result = code.ready(mba), []
            for _, items in cls(mcode).items():
                for location, chain in items:
                    mlist = ida_hexrays.mlist_t()
                    chain.append_list(mcode, mlist)
                    result.append((location, mlist, [block for block in chain]))
                continue
            return result

        @classmethod
        def spans(cls, mba):
            '''Return a dictionary mapping each location to the set of blocks its chains span for the microcode specified by `mba`.'''
            result, iterable = {}, mba if isinstance(mba, types.list) else cls.enumerate(mba)
            for location, mlist, blocks in iterable:
                result.setdefault(location, {item for item in []}).update(blocks)
            return result

        @classmethod
        def unique(cls, locations):
            '''Return the given `locations` de-duplicated while preserving their order.'''
            seen, result = {item for item in []}, []
            for location in locations:
                if location not in seen:
                    seen.add(location), result.append(location)
                continue
            return result

    @classmethod
    def address(cls, *args):
        '''Attempt to return the address for the variable identified by the given `args`.'''
        owner, locator = itertools.chain([None] if len(args) < 2 else [], args)

        # If it's a variable reference, then we can get an `lvar_locator_t`
        # without needing the function. we can just hand it off here.
        if isinstance(locator, (ida_hexrays_types.var_ref_t, ida_hexrays_types.lvar_ref_t)):
            return variable.address(locator)

        # If it's a `stkvar_ref_t` or an instance of our `structure.member_t`,
        # then we can get an `idaapi.member_t` out of it.
        elif isinstance(locator, internal.structure.member_t):
            mptr = locator.ptr

        elif isinstance(locator, ida_hexrays_types.stkvar_ref_t):
            mptr = locator.get_stkvar()

        # If we were given a `cfunc_t` or `mba_t` and the class allows us to use
        # it for finding an `lvar_locator_t`, then use both of them to get it.
        elif owner and cls.has(owner, locator):
            return variable.address(cls.by(owner, locator))

        # If it was anything else, such as a string, `location_t`, or even a
        # `bounds_t`, then we don't support it and can't do anything.
        else:
            raise exceptions.InvalidTypeOrValueError(u"{:s}.address({!r}) : Unable to fetch the address from an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), locator, locator.__class__))

        # Using an `idaapi.member_t`, we can use the id to get the owner, which
        # should be a frame. With the frame, we can get the function and thus
        # its address. This doesn't give us the exact member, but we can use it
        # to find an `lvar_locator_t` and then recurse to get the address.
        if isinstance(mptr, idaapi.member_t):
            mowner, _, mptr = internal.structure.members.by_identifier(mptr.id)
            if not(mowner.props & idaapi.SF_FRAME):
                raise exceptions.InvalidTypeOrValueError(u"{:s}.address({!r}) : Unable to fetch a location from a member ({:#x}) that does not belong to a frame ({:#x}).".format('.'.join([__name__, cls.__name__]), locator, mptr.id, mowner.sid))

            # First we figure out what function this member is associated with.
            fn, sid = interface.function.by_frame(mowner), interface.tinfo.identifier(mowner)
            if not fn:
                raise exceptions.InvalidTypeOrValueError(u"{:s}.address({!r}) : Unable to determine the address of the function that owns the specified frame ({:#x}).".format('.'.join([__name__, cls.__name__]), locator, sid))

            # Now we can grab its variables, and figure out what index
            # represents the `idaapi.member_t` that we have.
            lvars = cls(fn if owner is None else owner)
            index = lvars.find_stkvar(mptr.soff, internal.structure.member.size(mptr))

            # We now have an index we can use. If we don't, then we need to
            # complain about it since there's no other way to proceed.
            if index < 0:
                raise exceptions.MemberNotFoundError(u"{:s}.address({!r}) : Unable to find a variable for the specified member \"{!s}\" ({:#x}).".format('.'.join([__name__, cls.__name__]), locator, utils.string.escape(internal.structure.member.fullname(mptr), '"'), mptr.id))
            return variable.address(lvars[index])

        # If we got this far, then we have no idea what type this is, nor how
        # to use whatever it was we were given.
        raise exceptions.InvalidTypeOrValueError(u"{:s}.address({!r}) : Unable to fetch an address from an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), locator, mptr.__class__))

    @classmethod
    def repr(cls, *args):
        '''Return the canonical string representation for the variable identified by the given `args`.'''
        func, arg = itertools.chain([None] if len(args) < 2 else [], args)

        # If we were just given a locator without a function, then figure out
        # the function and return the variable rendered to a string.
        if func is None and isinstance(arg, ida_hexrays_types.hexrays_var_types):
            locator = cls.by(arg)
            if not variable.has_location(locator):
                description = variable.repr_locator(locator)
                raise exceptions.DecompilerError(u"{:s}.repr({!s}) : Unable to access the location for the specified variable due to it using an invalid address ({:#x}).".format('.'.join([__name__, cls.__name__]), description, idaapi.as_signed(locator.defea, interface.database.bits())))
            ea = function.address(locator.defea)
            cfunc = function(ea)
            return cls.repr(cfunc, arg)

        # If we got an unsupported type, then throw up an exception.
        elif not isinstance(func, ida_hexrays_types.hexrays_func_types):
            raise exceptions.InvalidTypeOrValueError(u"{:s}.repr({!r}, {!r}) : Unable to determine the function belonging to the specified variable using an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), func, arg, func.__class__))

        # If we were given a valid variable type, then we're good to go and only
        # need to grab the `cfunc_t` and the `lvar_locator_t` for the variable.
        elif isinstance(arg, ida_hexrays_types.hexrays_funcvar_types):
            owner = func if isinstance(func, ida_hexrays_types.mba_t) else function(func)
            locator = cls.by(owner, arg)

            # Now we just need to grab the properties for the variable.
            ti = variable.get_type(owner, locator)
            name = variable.get_name(owner, locator)
            location = cls.storage(owner, locator)
            comment = variable.get_comment(owner, locator)
            state = internal.comment.decode(comment)

            #flags = "notarg({:d}),regvar({:d}),argvar({:d})".format(lvar.is_notarg(), lvar.is_reg_var(), lvar.is_arg_var)
            description = idaapi.print_tinfo('', 0, 0, 0, ti, utils.string.to(name), '') or "{!s}".format(ti)
            return "{:s} /* {!s} ({:#x}) */{:s}".format(description, location, locator.defea, " /* {!r} */".format(state) if state else '')# + '\t'+flags

        # If we got here, then the variable type is completely unsupported.
        raise exceptions.InvalidTypeOrValueError(u"{:s}.repr({!r}, {!r}) : Unable to render the specified variable using an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), func, arg, func.__class__))

    @classmethod
    def requires(cls, function, *variables):
        '''Return a list of the `variables` from the specified `function` containing each variable and what it is computed from.'''
        mcode = code.ready(function)
        Flocation = lambda item: cls.by(mcode, item) if isinstance(item, types.integer) else item
        forward, reverse = cls.chains.dependencies(mcode)
        [iterable] = variables if variables else [range(mcode.vars.size())]
        if isinstance(iterable, (types.integer, types.string, interface.bounds_t, interface.location_t, ida_hexrays_types.hexrays_varloc_types)):
            selected = [iterable]
        elif isinstance(iterable, (types.unordered, types.dictionary)):
            selected = sorted(iterable)
        else:
            selected = iterable

        # Go through each of the selected seeds and collect the normalized items
        # that we will be returning to the caller.
        result = []
        for seed in selected:
            locations, reaching = [], cls.chains.reaching(reverse, cls.chains.location(mcode, seed))
            for item in reaching:
                locations.append(Flocation(item))

            # If there are any locations, then go ahead and add to our results.
            location = cls.by(mcode, seed)
            if locations:
                result.append((location, locations))
            continue
        return result

    @classmethod
    def affects(cls, function, *variables):
        '''Return a list of the `variables` from the specified `function` containing each variable and what it affects.'''
        mcode = code.ready(function)
        Flocation = lambda item: cls.by(mcode, item) if isinstance(item, types.integer) else item
        forward, reverse = cls.chains.dependencies(mcode)
        [iterable] = variables if variables else [range(mcode.vars.size())]
        if isinstance(iterable, (types.integer, types.string, interface.bounds_t, interface.location_t, ida_hexrays_types.hexrays_varloc_types)):
            selected = [iterable]
        elif isinstance(iterable, (types.unordered, types.dictionary)):
            selected = sorted(iterable)
        else:
            selected = iterable

        # Go through each of the selected seeds and collect the normalized items
        # that we will be returning to the caller.
        result = []
        for seed in selected:
            locations, reaching = [], cls.chains.reaching(forward, cls.chains.location(mcode, seed))
            for item in reaching:
                locations.append(Flocation(item))

            # If there are any locations, then go ahead and add to our results.
            location = cls.by(mcode, seed)
            if locations:
                result.append((location, locations))
            continue
        return result

    @classmethod
    def aliases(cls, function, *variables):
        '''Return a list of the `variables` from the specified `function` containing each variable and what it overlaps.'''
        mcode = code.ready(function)
        Flocation = lambda item: cls.by(mcode, item) if isinstance(item, types.integer) else item
        pairs = [pair for _, items in cls.chains(mcode).items() for pair in items]
        [iterable] = variables if variables else [range(mcode.vars.size())]
        if isinstance(iterable, (types.integer, types.string, interface.bounds_t, interface.location_t, ida_hexrays_types.hexrays_varloc_types)):
            selected = [iterable]
        elif isinstance(iterable, (types.unordered, types.dictionary)):
            selected = sorted(iterable)
        else:
            selected = iterable

        # Go through each of the selected seeds and collect the normalized items
        # that we will be returning to the caller.
        result = []
        for seed in selected:
            locations, overlapping = [], cls.chains.overlapping(pairs, cls.chains.location(mcode, seed))
            for item, width in overlapping:
                locations.append((Flocation(item), width))
            location = cls.by(mcode, seed)
            if locations:
                result.append((location, locations))
            continue
        return result

    @classmethod
    def dead(cls, function, *blocks):
        '''Return a list of blocks from the specified `blocks` and the locations that are dead from the specified `function`.'''
        mcode, Fblock = cls.ready(function), lambda mblock: mblock.serial if isinstance(mblock, ida_hexrays.mblock_t) else mblock
        Flocation = lambda item: cls.by(mcode, item) if isinstance(item, types.integer) else item
        information = cls.chains.enumerate(mcode)
        [iterable] = blocks if blocks else [range(mcode.qty)]
        if isinstance(iterable, (types.integer, ida_hexrays_types.mblock_t, interface.bounds_t, interface.location_t)):
            ordered = map(Fblock, [iterable])
        elif isinstance(iterable, (types.unordered, types.dictionary)):
            ordered = sorted(map(Fblock, iterable))
        else:
            ordered = map(Fblock, iterable)

        # Now we can iterate through and collect all of the locations that are
        # dead for the blocks that are selected.
        result = {}
        for block in ordered:
            mblock = mcode.get_mblock(block)
            dead = snippet.block.dead(mblock)
            iterable = ((location, mlist) for location, mlist, _ in information if not dead.empty())
            selected = (location for location, mlist in iterable if dead.has_common(mlist))
            locations = cls.chains.unique(selected)
            if locations:
                result[block] = [Flocation(item) for item in locations]
            continue
        return result

    @classmethod
    def live(cls, function, *blocks):
        '''Return a list of blocks from the specified `blocks` and the locations that are live from the specified `function`.'''
        mcode, Fblock = cls.ready(function), lambda mblock: mblock.serial if isinstance(mblock, ida_hexrays.mblock_t) else mblock
        Flocation = lambda item: cls.by(mcode, item) if isinstance(item, types.integer) else item
        information = cls.chains.enumerate(mcode)
        [iterable] = blocks if blocks else [range(mcode.qty)]
        if isinstance(iterable, (types.integer, ida_hexrays_types.mblock_t, interface.bounds_t, interface.location_t)):
            ordered = map(Fblock, [iterable])
        elif isinstance(iterable, (types.unordered, types.dictionary)):
            ordered = sorted(map(Fblock, iterable))
        else:
            ordered = map(Fblock, iterable)

        # Now we can iterate through all of the selected blocks to gather the
        # locations that are alive for each of them.
        result = {}
        for block in ordered:
            mblock = mcode.get_mblock(block)
            dead = snippet.block.dead(mblock)
            iterable = ((location, span) for location, _, span in information) # if block in span and any(predecessor < block for predecessor in span))
            filtered = ((location, span) for location, span in iterable if block in span)
            selected = (location for location, span in filtered if any(predecessor < block for predecessor in span))
            locations = cls.chains.unique(selected)
            if locations:
                result[block] = [Flocation(item) for item in locations]
            continue
        return result

    @classmethod
    def origin(cls, function, *variables):
        '''Return a list of locations and immediate sources for each of the `variables` from the specified `function`.'''
        mcode = code.ready(function)
        forward, reverse = cls.chains.dependencies(mcode)
        Flocation = lambda item: cls.by(mcode, item) if isinstance(item, types.integer) else item
        [iterable] = variables if variables else [range(mcode.vars.size())]
        if isinstance(iterable, (types.integer, types.string, interface.bounds_t, interface.location_t, ida_hexrays_types.hexrays_varloc_types)):
            selected = [iterable]
        elif isinstance(iterable, (types.unordered, types.dictionary)):
            selected = sorted(iterable)
        else:
            selected = iterable

        # Use the selection to get the immediate source for the given variables.
        result, empty = [], {item for item in []}
        for seed in selected:
            location = cls.chains.location(mcode, seed)
            sources = reverse.get(location, empty)
            locations = [Flocation(item) for item in sources - {location}]
            if locations:
                result.append((cls.by(mcode, seed), locations))
            continue
        return result

    @classmethod
    def results(cls, function):
        '''Return a list of locations and callsite address for each variable in the specified `function` that stores a result.'''
        mcode, processor = code.ready(function), processors.hexrays
        Flocation = lambda item: cls.by(mcode, item) if isinstance(item, types.integer) else item

        # Build an index for all of the instructions in the microcode.
        tops = {(mblock.serial, index) : minsn for mblock, index, minsn in snippet.instructions(mcode)}
        coordinates = (coordinate[:2] for coordinate in snippet.calls(mcode) if len(coordinate) == 2 or coordinate[2] == u'l')

        # Iterate through all of the coordinates for each call in the function.
        seen, result, information = {item for item in []}, [], cls.chains.enumerate(mcode)
        for block, index in coordinates:
            minsn = tops[block, index]
            if not processor.instruction.is_call(minsn):
                continue

            # Figure out which register is being returned.
            iterable = (mop.f.return_regs for mop in [minsn.l, minsn.r, minsn.d] if mop and mop.t == ida_hexrays.mop_f)
            returned = next(iterable, None)
            if not returned:
                continue
            elif returned.empty():
                continue

            # Get the target address of the current call instruction.
            call = processor.instruction.callee(minsn)
            ea = None if call == idaapi.BADADDR else call
            for location, mlist, span in information:
                if returned.has_common(mlist) and (location, ea) not in seen:
                    seen.add((location, ea)), result.append((Flocation(location), ea))
                continue
            continue
        return result

    @classmethod
    def arguments(cls, function):
        '''Return a list of locations and callsite address for each variable in the specified `function` that is used as an argument to a called function.'''
        mcode, processor = code.ready(function), processors.hexrays
        Flocation = lambda item: cls.by(mcode, item) if isinstance(item, types.integer) else item

        # Build an index for all of the instructions in the microcode.
        tops = {(mblock.serial, index) : minsn for mblock, index, minsn in snippet.instructions(mcode)}
        coordinates = (coordinate[:2] for coordinate in snippet.calls(mcode) if len(coordinate) == 2 or coordinate[2] == u'l')

        # Iterate through all of the coordinates for each call in the function.
        seen, result = {item for item in []}, []
        for block, index in coordinates:
            minsn = tops[block, index]
            if not processor.instruction.is_call(minsn):
                continue

            # Get the target address of the current call instruction.
            call = processor.instruction.callee(minsn)
            ea = None if call == idaapi.BADADDR else call

            # Iterate through all of the arguments for the call instruction.
            for argument in processor.instruction.arguments(minsn):
                location = processor.operand.chain_location(mcode, argument)
                if location and (location, ea) not in seen:
                    seen.add((location, ea)), result.append((Flocation(location), ea))
                continue
            continue
        return result

    @classmethod
    def selectors(cls, function):
        '''Return the variable indices used in a branch condition for the specified `function`.'''
        mcode = code.ready(function)
        roles = snippet.roles(mcode)
        return [ cls.by(mcode, index) for index in sorted(roles) if 'condition' in roles[index] ]

    @classmethod
    def addressed(cls, function):
        '''Return the locations whose address is taken within the specified `function`.'''
        mcode = code.ready(function)
        Flocation = lambda item: cls.by(mcode, item) if isinstance(item, types.integer) else item

        # Collect the location of every operand whose address is taken.
        locations = []
        for mop in snippet.operands(mcode, lambda mop: mop.t == ida_hexrays.mop_a and mop.a):
            location = processors.hexrays.operand.chain_location(mcode, mop.a)
            if location:
                locations.append(location)
            continue
        return [Flocation(location) for location in cls.chains.unique(locations)]

    @classmethod
    def inducers(cls, function):
        '''Return the locations of all the loop induction-variable candidates from the specified function.'''
        mcode = code.ready(function)
        Flocation = lambda item: cls.by(mcode, item) if isinstance(item, types.integer) else item
        dominators = snippet.blocks.dominators(mcode)

        # First gather tall of the backedges from the microblocks.
        backedges = []
        for block, mblock in snippet.blocks(mcode):
            dominating = dominators.get(block, {block for block in []})
            for successor in mblock.succset:
                if successor in dominating:
                    backedges.append((block, successor))
                continue
            continue

        # Now we can iterate through all the chains extracting the inducers.
        locations = []
        for location, mlist, span in cls.chains.enumerate(mcode):
            extent = {block for block in span}
            iterable = (tail in extent and header in extent for tail, header in backedges)
            if len(extent) > 1 and any(iterable):
                locations.append(location)
            continue
        return [Flocation(item) for item in cls.chains.unique(locations)]

    # XXX: the following function might not actually be necessary at all...
    @classmethod
    def same(cls, func, locators):
        '''Return whether the specified `variables` belonging to the function `func` are the exact same.'''
        owner = func if isinstance(func, ida_hexrays_types.mba_t) else function(func)

        # Gather all of the data for each variable and store it in a dictionary.
        res = {}
        for locator in locators:
            id = variable.identity(locator)
            items = res.setdefault(id, [])
            lvar = locator if isinstance(locator, ida_hexrays_types.lvar_t) else variables.get(owner, locator)
            name, type = variable.get_name(lvar), variable.get_type(lvar)
            items.append((name, type))

        # If the identity of all the variables does not coalesce to the same id,
        # then the set of variables are not equai. Then we can grab the result.
        if len(res) != 1:
            return False

        # Now we go through each of the variables at the same location, so
        # that we can check if their names and types are at all different.
        items = next(value for _, value in res.items())
        names = {name for name, _ in items}
        types = [type for _, type in items]

        # All that's left to do is to check the list of types. We don't bother
        # checking the name in case the variables come from different functions.
        iterable = iter(types)
        reduced = functools.reduce(lambda agg, item: agg + [(item, interface.tinfo.equals(agg[-1][0], item))], iterable, [(next(iterable), True)])
        return all(ok for type, ok in reduced)

    class criteria(object):
        """
        This namespace produces the slicing criteria that are consumed by the
        `snippet.slice` and `code.slice` namespaces. Each specialization returns
        a dictionary that maps a block serial to the storage locations to seed at
        that block. Calling it seeds each selected variable or location at every
        block of the microcode that defines or uses it.
        """

        def __new__(cls, mba, *criteria):
            '''Return the selected `criteria` from the microcode specified by `mba` coalesced in its canonical form for the given locations.'''
            [selected] = criteria if criteria else [()]

            # a selection that is not already a criteria mapping resolves to
            # the blocks that access (define or use) it.
            if not isinstance(selected, types.dictionary):
                return cls.accessed(mba, *criteria)

            # a criteria mapping is coalesced per block into a single mlist of
            # the slice's seed coordinates, translating each stack location.
            mcode, Fblock = snippet(mba), lambda mblock: mblock.serial if isinstance(mblock, ida_hexrays.mblock_t) else mblock
            region, result = mcode.get_lvars_region(), {}
            for block, locations in selected.items():
                iterable = [locations] if isinstance(locations, ida_hexrays_types.hexrays_mlist_types) else locations
                translated, locations = [], iterable
                for location in locations:
                    if isinstance(location, interface.location_t):
                        location += region.off
                    translated.append(location)
                mlist = result.setdefault(Fblock(block), ida_hexrays.mlist_t())
                mlist.add(list.encode(translated))
                continue
            return result

        @classmethod
        def accessed(cls, mba, *locations):
            '''Return the criteria seeding the given `locations` at every block that defines or uses it from the microcode specified by `mba`.'''
            mcode, [storage] = snippet.ready(mba), locations if locations else [()]

            # figure out what the user gave us to expose as the criteria.
            if not locations:
                iterable = itertools.starmap(interface.location_t, snippet.globals(mcode).items())
                iterable = map(operator.attrgetter('bounds'), iterable)
                iterable = itertools.chain(iterable, *(F(mcode).values() for F in [snippet.registers, snippet.stackvars]))
            elif isinstance(storage, (ida_hexrays_types.hexrays_mlist_types, ida_hexrays_types.hexrays_funcvar_types)):
                iterable = [storage]
            elif isinstance(storage, (interface.location_t, interface.bounds_t, types.string, types.ellipsis)):
                iterable = [storage]
            elif isinstance(storage, (types.unordered, types.dictionary)):
                iterable = [item for item in storage]
            else:
                ea = snippet.address(mcode)
                raise exceptions.InvalidParameterError(u"{:s}.accessed({:#x}, {!s}) : Unable to determine the storage locations from the parameter ({!s}) due to the type ({!s}) being unsupported.".format('.'.join([__name__, cls.__name__]), ea, ", {!s}".format("{!r}".format(storage)) if locations else '', "{!r}".format(storage), storage.__class__))

            # seed both directions with the locations from the parameters.
            locations = [cls.__storage_locations(mcode, storage) for storage in iterable]
            return cls.__seed_locations(mcode, locations, [snippet.block.maydefs, snippet.block.mayuses])

        @classmethod
        def defined(cls, mba, *locations):
            '''Return the criteria seeding the given `locations` at every block that defines it from the microcode specified by `mba`.'''
            mcode, [storage] = snippet.ready(mba), locations if locations else [()]

            # figure out what the user gave us to expose as the criteria.
            if not locations:
                iterable = itertools.starmap(interface.location_t, snippet.globals(mcode).items())
                iterable = map(operator.attrgetter('bounds'), iterable)
                iterable = itertools.chain(iterable, *(F(mcode).values() for F in [snippet.registers, snippet.stackvars]))
            elif isinstance(storage, (ida_hexrays_types.hexrays_mlist_types, ida_hexrays_types.hexrays_funcvar_types)):
                iterable = [storage]
            elif isinstance(storage, (interface.location_t, interface.bounds_t, types.string, types.ellipsis)):
                iterable = [storage]
            elif isinstance(storage, (types.unordered, types.dictionary)):
                iterable = [item for item in storage]
            else:
                ea = snippet.address(mcode)
                raise exceptions.InvalidParameterError(u"{:s}.defined({:#x}{!s}) : Unable to determine the storage locations from the parameter ({!s}) due to the type ({!s}) being unsupported.".format('.'.join([__name__, cls.__name__]), ea, ", {!s}".format("{!r}".format(storage)) if locations else '', "{!r}".format(storage), storage.__class__))

            # seed using the storage locations from the given parameters.
            locations = [cls.__storage_locations(mcode, storage) for storage in iterable]
            return cls.__seed_locations(mcode, locations, [snippet.block.maydefs])

        @classmethod
        def used(cls, mba, *locations):
            '''Return the criteria seeding the given `locations` at every block using it from the microcode specified by `mba`.'''
            mcode, [storage] = snippet.ready(mba), locations if locations else [()]

            # figure out what the user gave us to expose as the criteria.
            if not locations:
                iterable = itertools.starmap(interface.location_t, snippet.globals(mcode).items())
                iterable = map(operator.attrgetter('bounds'), iterable)
                iterable = itertools.chain(iterable, *(F(mcode).values() for F in [snippet.registers, snippet.stackvars]))
            elif isinstance(storage, (ida_hexrays_types.hexrays_mlist_types, ida_hexrays_types.hexrays_funcvar_types)):
                iterable = [storage]
            elif isinstance(storage, (interface.location_t, interface.bounds_t, types.string, types.ellipsis)):
                iterable = [storage]
            elif isinstance(storage, (types.unordered, types.dictionary)):
                iterable = [item for item in storage]
            else:
                ea = snippet.address(mcode)
                raise exceptions.InvalidParameterError(u"{:s}.used({:#x}{!s}) : Unable to determine the storage locations from the parameter ({!s}) due to the type ({!s}) being unsupported.".format('.'.join([__name__, cls.__name__]), ea, ", {!s}".format("{!r}".format(storage)) if locations else '', "{!r}".format(storage), storage.__class__))

            # seed with the storage locations from the parameters we were given.
            locations = [cls.__storage_locations(mcode, storage) for storage in iterable]
            return cls.__seed_locations(mcode, locations, [snippet.block.mayuses])

        @classmethod
        def at(cls, mba, point, *locations):
            """Return the criteria seeding each variable or `locations` at the specified `point` of the microcode `mba`.

            The given `point` can be an ``ida_hexrays.mblock_t`` or a block
            serial to reference the whole block. If a microinstruction or a
            container of microinstructions is specified, then return the
            criteria seeding those particular instructions.
            """
            mcode, [storage] = snippet.ready(mba), locations if locations else [()]

            # with no locations, enumerate every storage the microcode exposes
            # and keep only those that the given point defines or uses.
            if not locations:
                carriers = itertools.starmap(interface.location_t, snippet.globals(mcode).items())
                carriers = map(operator.attrgetter('bounds'), carriers)
                carriers = itertools.chain(carriers, *(F(mcode).values() for F in [snippet.registers, snippet.stackvars]))

                # now we go through and get everything that is ever touched.
                touched = ida_hexrays.mlist_t()
                if isinstance(point, (types.integer, ida_hexrays_types.mblock_t)):
                    mblock = mcode.get_mblock(point) if isinstance(point, types.integer) else point
                    defsuses = ([Fmaybe(mblock)] for Fmaybe in [snippet.block.maydefs, snippet.block.mayuses])
                elif isinstance(point, ida_hexrays_types.minsn_t):
                    identities = {int(instruction.this) for instruction in [point] if isinstance(instruction, ida_hexrays_types.minsn_t)}
                    instructions = ((mcode.get_mblock(block), minsn) for block, _, minsn in snippet.blocks.iterate(mcode))
                    iterable = ((mblock, minsn) for mblock, minsn in instructions if int(minsn.this) in identities)
                    defsuses = ((F(*coordinate) for F in [snippet.block.defs, snippet.block.uses]) for coordinate in iterable)
                else:
                    identities = {int(minsn.this) for minsn in point if isinstance(minsn, ida_hexrays_types.minsn_t)}
                    instructions = ((mcode.get_mblock(block), minsn) for block, _, minsn in snippet.blocks.iterate(mcode))
                    iterable = ((mblock, minsn) for mblock, minsn in instructions if int(minsn.this) in identities)
                    defsuses = ((F(*coordinate) for F in [snippet.block.defs, snippet.block.uses]) for coordinate in iterable)

                # flatten everything that was touched, collect the storage
                # locations and then filter everything from the microcode.
                [touched.add(locations) for locations in itertools.chain(*defsuses)]
                storage_locations = ((storage, list.encode(cls.__storage_locations(mcode, storage))) for storage in carriers)
                iterable = (storage for storage, encoded in storage_locations if encoded.has_common(touched))
            elif isinstance(storage, (ida_hexrays_types.hexrays_mlist_types, ida_hexrays_types.hexrays_funcvar_types)):
                iterable = [storage]
            elif isinstance(storage, (interface.location_t, interface.bounds_t, types.string, types.ellipsis)):
                iterable = [storage]
            elif isinstance(storage, (types.unordered, types.dictionary)):
                iterable = [item for item in storage]
            elif isinstance(point, (types.integer, ida_hexrays_types.mblock_t, ida_hexrays_types.minsn_t)):
                ea, description = snippet.address(mcode), "{:#x}".format(point.ea) if isinstance(point, ida_hexrays_types.minsn_t) else "{:d}".format(getattr(point, 'serial', point))
                raise exceptions.InvalidParameterError(u"{:s}.at({:#x}, {!s}, {!s}) : Unable to determine the storage locations from the parameter ({!s}) due to the type ({!s}) being unsupported.".format('.'.join([__name__, cls.__name__]), ea, description, "{!r}".format(storage), "{!r}".format(storage), storage.__class__))
            else:
                ea, description = snippet.address(mcode), "{!r}".format(point)
                raise exceptions.InvalidParameterError(u"{:s}.at({:#x}, {!s}, {!s}) : Unable to determine the storage locations from the parameter ({!s}) due to the type ({!s}) being unsupported.".format('.'.join([__name__, cls.__name__]), ea, description, "{!r}".format(storage), "{!r}".format(storage), storage.__class__))

            # resolve the input to storage, translate stack locations, and then
            # coalesce them to an mlist of the seed coordinates from the slice.
            region = mcode.get_lvars_region()
            resolved = [cls.__storage_locations(mcode, storage) for storage in iterable]
            locations = list.encode([entry + region.off if isinstance(entry, interface.location_t) else entry for entry in resolved])

            # a microblock (mblock_t) or a block serial seeds the whole block.
            if isinstance(point, ida_hexrays_types.mblock_t):
                return {point.serial : locations}

            # an integer represents the block index (serial) to seed.
            elif isinstance(point, types.integer):
                return {point : locations}

            # if it is a microinstruction, then its a single point.
            elif isinstance(point, ida_hexrays_types.minsn_t):
                instructions = [point]

            # otherwise, it is multiple points that we need to convert.
            else:
                instructions = point

            # map every resident microinstruction to the serial and index it
            # occupies by the identity of the microinstruction.
            iterable = ((block, index, int(minsn.this)) for block, index, minsn in snippet.blocks.iterate(mcode))
            resolved = {id : (block, index) for block, index, id in iterable}
            coordinates, unique = [], {item for item in []}

            # refuse anything that is not a microinstruction resident in this
            # microcode, then keep the coordinate of each one in order.
            for instruction in instructions:
                if not isinstance(instruction, ida_hexrays_types.minsn_t):
                    ea = snippet.address(mcode)
                    raise exceptions.InvalidParameterError(u"{:s}.at({:#x}, {!r}) : Unable to seed a point from the item ({!r}) of the given selection as its type ({!s}) is not the microinstruction required to seed a point rather than an address.".format('.'.join([__name__, cls.__name__]), ea, point, instruction, instruction.__class__))

                # grab the instruction identity and check if it is resident.
                id = int(instruction.this)
                if id not in resolved:
                    ea = snippet.address(mcode)
                    raise exceptions.MicroInstructionNotFoundError(u"{:s}.at({:#x}, {!r}) : Unable to locate the given microinstruction ({!r}) within the microcode.".format('.'.join([__name__, cls.__name__]), ea, point, instruction))

                # keep the coordinate once, preserving the first time it was seen.
                coordinate = resolved[int(instruction.this)]
                if coordinate not in unique:
                    coordinates.append(coordinate), unique.add(coordinate)
                continue

            # if it's an instruction, then keep it as a single point. if it's
            # ordered, then preserve it. if it's unordered, then sort it.
            if isinstance(point, ida_hexrays_types.minsn_t):
                iterable = coordinates
                return {tuple(iterable) : locations}
            elif isinstance(point, types.ordered):
                iterable = coordinates
                return {tuple(iterable) : locations}
            elif isinstance(point, (types.unordered, types.dictionary)):
                iterable = sorted(coordinates)
                return {tuple(iterable) : locations}

            # if it is an invalid type, then throw up a complaint.
            ea = snippet.address(mcode)
            raise exceptions.InvalidParameterError(u"{:s}.at({:#x}, {!r}) : Unable to seed a point from the given selection as its type ({!s}) is unsupported.".format('.'.join([__name__, cls.__name__]), ea, point, point.__class__))

        @classmethod
        def arguments(cls, mba, *location):
            '''Return the criteria seeding the arguments at the specified `location` of the microcode `mba`.'''
            mcode, accessors = snippet.ready(mba), [snippet.block.maydefs, snippet.block.mayuses]
            entry, [selected] = 0, location if location else [[]]

            # if there is no location, use the detected argument variables.
            if not location:
                lvars = variables(mcode)
                locations = [cls.__storage_locations(mcode, lvars[index]) for index in range(lvars.size()) if lvars[index].is_arg_var]
                return cls.__seed_locations(mcode, locations, accessors)

            # a container contributes each of its storage locations.
            elif isinstance(selected, (types.ordered, types.unordered)):
                iterable = (cls.__storage_locations(mcode, storage) for storage in selected)
                return cls.__seed_locations(mcode, [storage for storage in iterable], accessors)

            # if it is not a type, then it's a single storage location.
            elif not isinstance(selected, idaapi.tinfo_t):
                storage = cls.__storage_locations(mcode, selected)
                return cls.__seed_locations(mcode, [storage], accessors)

            # otherwise we need to unpack the locations from the type.
            else:
                prototype = interface.tinfo.function(selected)

            # otherwise take each storage from the prototype arguments, which
            # may be a register, a register pair, or a stack location.
            locations, result = [], prototype.pop(0)
            for name, type, storage in prototype:
                if isinstance(storage, (interface.register_t, interface.partialregister_t)):
                    locations.append(microarchitecture.select(storage))
                elif isinstance(storage, types.list) and storage:
                    locations.extend(microarchitecture.select(register) for register in storage)
                elif isinstance(storage, interface.location_t):
                    locations.append(storage + mcode.stacksize)
                continue
            return cls.__seed_locations(mcode, locations, accessors)

        @classmethod
        def argument(cls, mba, index, *location):
            '''Return the criteria seeding the argument at the specified `index` of the microcode specified by `mba`.'''
            mcode, accessors = snippet.ready(mba), [snippet.block.maydefs, snippet.block.mayuses]
            [selected] = location if location else [[]]

            # if there is no location, use the argument variable at the index.
            if not location:
                lvars = variables(mcode)
                arguments = [lvars[position] for position in range(lvars.size()) if lvars[position].is_arg_var]
                storage = cls.__storage_locations(mcode, arguments[index])
                return cls.__seed_locations(mcode, [storage], accessors)

            # a value that is not a type is a storage location seeded directly.
            elif not isinstance(selected, idaapi.tinfo_t):
                storage = cls.__storage_locations(mcode, selected)
                return cls.__seed_locations(mcode, [storage], accessors)

            # otherwise we need to unpack the indexed argument from the type.
            else:
                prototype = interface.tinfo.function(selected)
                result = prototype.pop(0) if prototype else ()

            # otherwise take the indexed storage from the prototype, which
            # may be a register, a register pair, or a stack location.
            name, type, storage = prototype[index]
            if isinstance(storage, (interface.register_t, interface.partialregister_t)):
                return cls.__seed_locations(mcode, [microarchitecture.select(storage)], accessors)
            elif isinstance(storage, types.list) and storage:
                return cls.__seed_locations(mcode, [microarchitecture.select(register) for register in storage], accessors)
            elif isinstance(storage, interface.location_t):
                return cls.__seed_locations(mcode, [storage + mcode.stacksize], accessors)
            return cls.__seed_locations(mcode, [], accessors)

        @classmethod
        def result(cls, mba, *location):
            '''Return the criteria seeding the return value of the specified `mba` at its exit block, taken from an optional ``idaapi.tinfo_t`` or storage location in `location`.'''
            mcode, BTF_VOID = snippet.ready(mba), idaapi.BTF_VOID if hasattr(idaapi, 'BTF_VOID') else getattr(idaapi, 'BT_VOID', 1) | getattr(idaapi, 'BTMT_SIZE0', 0)
            exit, [selected] = mcode.qty - 1, location if location else [[]]
            region = mcode.get_lvars_region()

            # with no location, use whatever is still live leaving the exit.
            if not location:
                mblock = mcode.get_mblock(exit)
                uses = ida_hexrays.mlist_t()
                uses.add(snippet.block.mayuses(mblock))
                locations = [uses]

            # a value that is not a type is a storage location used directly.
            elif not isinstance(selected, idaapi.tinfo_t):
                locations = [cls.__storage_locations(mcode, selected)]

            # otherwise take the first storage from the prototype, which may
            # be a register, a register pair, or a stack location.
            else:
                prototype = interface.tinfo.function(selected)
                result = prototype.pop(0) if prototype else ()
                name, type, storage = result if result else ('', idaapi.tinfo_t(BTF_VOID), None)
                if isinstance(storage, (interface.register_t, interface.partialregister_t)):
                    iterable = [microarchitecture.select(storage)]
                elif isinstance(storage, types.list) and storage:
                    iterable = [microarchitecture.select(register) for register in storage]
                elif isinstance(storage, interface.location_t):
                    iterable = [storage + mcode.stacksize]
                else:
                    iterable = []
                locations = [item for item in iterable]

            # coalesce the storage and return a criteria with the encoded result
            # being associated with the exit-block from the microcode.
            result = []
            for location in locations:
                if isinstance(location, interface.location_t):
                    location += region.off
                result.append(location)
            return {exit : list.encode(result)}

        @classmethod
        def selectors(cls, mba):
            '''Return the criteria seeding the branch-condition variables of the microcode specified by `mba`.'''
            mcode, lvars = snippet.ready(mba), snippet.ready(mba, ida_hexrays.MMAT_LVARS)
            locations = [cls.__storage_locations(lvars, locator) for locator in variables.selectors(lvars)]
            return cls.__seed_locations(mcode, locations, [snippet.block.maydefs, snippet.block.mayuses])

        @classmethod
        def addressed(cls, mba):
            '''Return the criteria seeding the address-taken variables of the microcode specified by `mba`.'''
            mcode, lvars = snippet.ready(mba), snippet.ready(mba, ida_hexrays.MMAT_LVARS)
            locations = [cls.__storage_locations(lvars, locator) for locator in variables.addressed(lvars)]
            return cls.__seed_locations(mcode, locations, [snippet.block.maydefs, snippet.block.mayuses])

        @classmethod
        def inducers(cls, mba):
            '''Return the criteria seeding the loop induction variables of the microcode specified by `mba`.'''
            mcode, lvars = snippet.ready(mba), snippet.ready(mba, ida_hexrays.MMAT_LVARS)
            locations = [cls.__storage_locations(lvars, locator) for locator in variables.inducers(lvars)]
            return cls.__seed_locations(mcode, locations, [snippet.block.maydefs, snippet.block.mayuses])

        @classmethod
        def results(cls, mba):
            '''Return the criteria seeding the return value of each called function within the microcode specified by `mba`.'''
            mcode, lvars = snippet.ready(mba), snippet.ready(mba, ida_hexrays.MMAT_LVARS)
            locations = [cls.__storage_locations(lvars, locator) for locator, ea in variables.results(lvars)]
            return cls.__seed_locations(mcode, locations, [snippet.block.maydefs, snippet.block.mayuses])

        @classmethod
        def union(cls, mba, *criteria):
            '''Return the every storage location from the microcode in `mba` seeded together from each criterion in the specified `criteria`.'''
            mcode, Fblock = snippet(mba), lambda mblock: mblock.serial if isinstance(mblock, ida_hexrays.mblock_t) else mblock
            region, result = mcode.get_lvars_region(), {}

            # Encode each criterion's locations per block and union the storage
            # from every criterion that seeds the same block.
            for criterion in criteria:
                data = criterion if isinstance(criterion, types.dictionary) else cls(mcode, criterion)
                for block, locations in data.items():
                    iterable = [locations] if isinstance(locations, ida_hexrays_types.hexrays_mlist_types) else locations
                    storage, locations = [], iterable
                    for location in locations:
                        if isinstance(location, interface.location_t):
                            location += region.off
                        storage.append(location)
                    encoded = list.encode(storage)
                    mlist = result.setdefault(Fblock(block), ida_hexrays.mlist_t())
                    mlist.add(encoded)
                continue
            return result

        @classmethod
        def intersection(cls, mba, criteria, other):
            '''Return the specified `criteria` for the microcode specified by `mba` seeding the storage locations that are in common with the same blocks from `other`.'''
            this, that = (cls.union(mba, items) for items in [criteria, other])

            # Keep only the storage that both criteria actually seed.
            # Iterate through the criteria that have the same block, so that we
            # can keep only the storage that both criteria have in common.
            result = {}
            for block, mlist in this.items():
                if block in that:
                    other = that[block]
                else:
                    continue

                # Add the current mlist to our shared blocks while removing the
                # ones that belong to the other selected criteria from it.
                shared, removed = ida_hexrays.mlist_t(), ida_hexrays.mlist_t()
                shared.add(mlist)
                removed.add(shared)
                removed.sub(other)
                shared.sub(removed)

                # If we have any items remaining, then add it to our results.
                if shared.count():
                    result[block] = shared
                continue
            return result

        @classmethod
        def difference(cls, mba, criteria, subtract):
            '''Return the specified `criteria` for the microcode specified by `mba` with the storage locations that are in common with `other` removed from them.'''
            this = cls.union(mba, criteria)
            removed = cls.union(mba, subtract)

            # Iterate through all the criteria and using the mlist for each
            # block as the base to remove common elements from.
            result = {}
            for block, mlist in this.items():
                remaining = ida_hexrays.mlist_t()
                remaining.add(mlist)

                # If the current block exists in the selected criteria to
                # remove, then use its mlist to subtract what is remaining.
                if block in removed:
                    remaining.sub(removed[block])

                # If we have any items in the mlist remaining, then add it.
                if remaining.count():
                    result[block] = remaining
                continue
            return result

        @classmethod
        def __storage_locations(cls, mba, location):
            '''Return the storage location in `mba` for the specified `location`.'''
            mcode, locator = snippet(mba), location

            # a location represents a frame variable, so translate it from the
            # disassembler frame so that the decompiler can understand it.
            if isinstance(locator, interface.location_t):
                offset, size = locator
                if isinstance(offset, (interface.register_t, interface.partialregister_t)):
                    return list.encode(offset)
                return locator + mcode.stacksize

            # an `interface.bounds_t` is a range over some absolute addresses.
            elif isinstance(locator, interface.bounds_t):
                return cls.__memory_location(locator)

            # if it is one of the native mlist types, then return it as-is.
            elif isinstance(locator, ida_hexrays_types.hexrays_mlist_types):
                return locator

            # an ellipsis resolves to the any-memory wildcard.
            elif isinstance(locator, types.ellipsis):
                return cls.__memory_location(locator)

            # a variable reference might not be resident in this microcode when
            # its locator was produced at a different maturity. so, we go ahead
            # and try to re-resolve it against mature microcode where it exists.
            elif isinstance(locator, ida_hexrays_types.lvar_locator_t):
                identity = variable.identity(locator)
                lvars = map(functools.partial(operator.getitem, mcode.vars), range(mcode.vars.size()))
                locations = map(variable.get_locator, lvars)
                resident = any(id == identity for id in map(variable.identity, locations))
                reference = mcode if resident else code.maturity(snippet.address(mcode), ida_hexrays.MMAT_LVARS)

            else:
                reference = mcode

            # resolve the variable storage and then add the frame back, since
            # the stack-variable location is always relative to the entrypoint.
            storage = variables.storage(reference, locator)
            if isinstance(storage, interface.location_t):
                return storage + mcode.stacksize

            # a static variable resolves to a bare absolute address, so lower
            # that address directly into a memory list.
            elif isinstance(storage, types.integer):
                return cls.__memory_location(storage)
            return storage

        @classmethod
        def __seed_locations(cls, mba, locations, accessors):
            '''Return the criteria seeding each of the `locations` as an ``ida_hexrays.mlist_t`` at every block of `mba` whose `accessors` list overlaps it.'''
            mcode = snippet(mba)

            # translate each location into the slice's absolute address and keep
            # it at any block that defines or uses it per the chosen accessors.
            result, region = {}, mcode.get_lvars_region()
            for location in locations:
                query = list.encode(location + region.off if isinstance(location, interface.location_t) else location)
                for id, block in snippet.blocks(mcode):
                    if any(query.has_common(accessor(block)) for accessor in accessors):
                        result.setdefault(id, ida_hexrays.mlist_t()).add(query)
                    continue
                continue
            return result

        @classmethod
        def __memory_location(cls, location):
            '''Return an ``ida_hexrays.mlist_t`` seeding the absolute memory address described by the specified `location`.'''
            offset, size = location if isinstance(location, interface.location_t) else (location, 1)

            # if the location offset is an ellipsis, then use it as any address.
            if isinstance(offset, types.ellipsis):
                result = ida_hexrays.mlist_t()
                result.mem.add(ida_hexrays.ivl_t(0, idaapi.BADADDR))
                return result

            # a location carries an offset and a size. the offset can also be
            # either a register or an integer representing an absolute address.
            elif isinstance(location, interface.location_t):
                offset, size = location
                if isinstance(offset, (interface.register_t, interface.partialregister_t)):
                    return list.encode(offset)
                ea, size = int(offset), size or interface.address.size(int(offset)) or 1

            # a bounds is a address range over the absolute memory.
            elif isinstance(location, interface.bounds_t):
                left, right = location
                ea, size = left, max(1, right - left)

            # otherwise it is a bare absolute address whose size is derived.
            else:
                resolved = int(location)
                ea, size = resolved, interface.address.size(resolved) or 1

            # validate the resolved address before building its memory interval.
            result = ida_hexrays.mlist_t()
            if isinstance(location, interface.bounds_t):
                result.addmem(ea, size)
            elif interface.address.has(ea):
                result.addmem(ea, size)
            else:
                raise exceptions.InvalidParameterError(u"{:s}.__memory_location({!r}) : Refusing to seed the address ({:#x}) because it is not within the database.".format('.'.join([__name__, cls.__name__]), location, ea))
            return result

class variable(object):
    """
    This namespace contains utilities that are related to an individual variable
    from a function produced by the decompiler. To avoid dealing with the
    ``ida_hexrays.lvar_t`` type, all of the functions within this namespace use
    the ``ida_hexrays.lvar_locator_t`` due to it being more stable and not
    requiring us to tamper with a reference count.

    This is an internal namespace and is intended to be similar
    to the contents of the ``internal.interface`` module.
    """

    @classmethod
    def copy_vdloc(cls, atype, alocinfo):
        '''Return a new instance of ``ida_hexrays.vdloc_t`` using the given `atype` and `alocinfo`.'''
        result = ida_hexrays.vdloc_t()

        # In case we receive this type, then there is absolutely nothing to do.
        if atype in {idaapi.ALOC_NONE}:
            pass

        # If we were given a single register, then use it.
        elif atype in {idaapi.ALOC_REG1}:
            result.set_reg1(alocinfo & 0x0000FFFF)

        # According to documentation, the `ida_hexrays.vdloc_t` does not ever
        # use the `ALOC_REG2` type. Despite this constraint, the decompiler
        # doesn't give a single fuck what the documentation says. So, we handle
        # it with the expectation that the decompiler will fix things.
        elif atype in {idaapi.ALOC_REG2}:
            iterable = [alocinfo & 0x0000FFFF, alocinfo & 0xFFFF0000]
            [reg1, reg2] = (reg // pow(0x10000, index) for index, reg in enumerate(iterable))
            result.set_reg2(reg1, reg2)

        # Both the static and stack types are damned near the same.
        elif atype in {idaapi.ALOC_STATIC}:
            result.set_ea(alocinfo)

        elif atype in {idaapi.ALOC_STACK}:
            result.set_stkoff(alocinfo)

        # If we're using a register relative type, then we repack our location
        # information back into its individual fields.
        elif atype in {idaapi.ALOC_RREL}:
            rrel = idaapi.rrel_t()
            rrel.reg, rrel.off = alocinfo
            result.consume_rrel(rrel)

        # If the type is ALOC_DIST, then we need to recurse for each of its members.
        elif atype in {idaapi.ALOC_DIST}:
            assert(isinstance(alocinfo, types.ordered))
            scattered_aloc = idaapi.scattered_aloc_t()
            for satype, (item, offset, size) in alocinfo:
                vdloc = cls.copy_vdloc(satype, item)
                argpart = idaapi.argpart_t(vdloc)
                argpart.off, argpart.size = offset, size
                scattered_aloc.push_back(argpart)
            result.consume_scattered(scattered_aloc)

        # Abort just in case we were given an unsupported type.
        else:
            ltypes = {getattr(idaapi, attribute) : attribute for attribute in dir(idaapi) if attribute.startswith('ALOC_')}
            raise exceptions.InvalidTypeOrValueError(u"{:s}.copy_vdloc({:d}, {!r}) : Unable to duplicate a location of type {:s} for the specified location information ({!r}).".format('.'.join([__name__, cls.__name__]), atype, alocinfo, "{:s}({:d})".format(ltypes[atype], atype) if atype in ltypes else "{:d}".format(atype), alocinfo))
        return result

    @classmethod
    def new_locator(cls, ea, locator):
        '''Return the ``ida_hexrays.lvar_locator_t`` for a variable defined at the address `ea` using the given `locator` as its type.'''
        ea = int(ea)
        if isinstance(locator, internal.types.tuple) and len(locator) == 2:
            alocinfo = locator
        else:
            alocinfo = interface.tinfo.location_raw(locator)
        vdloc = cls.copy_vdloc(*alocinfo)
        return ida_hexrays.lvar_locator_t(vdloc, ea)

    @classmethod
    def get_locator(cls, reference):
        '''Return the ``ida_hexrays.lvar_locator_t`` for the variable described by the specified `reference`.'''
        types = ida_hexrays_types.hexrays_varloc_types

        # first check if we were given an expression of the correct op type.
        if isinstance(reference, ida_hexrays_types.citem_t) and reference.op in {ida_hexrays.cot_var}:
            expr = reference if isinstance(reference, ida_hexrays_types.cexpr_t) else reference.cexpr
            reference = expr.v

        # if we were given a serialized identity, then we can convert it back.
        elif isinstance(reference, internal.types.tuple):
            if len(reference) != 3:
                raise exceptions.InvalidTypeOrValueError(u"{:s}.get_locator({!r}) : Unable to fetch the variable locator from the requested reference ({!r}) due to it being an unsupported type {:s} as a result of its length ({:d}).".format('.'.join([__name__, cls.__name__]), reference, reference, utils.pycompat.fullname(reference.__class__), len(reference)))
            ea, atype, alocinfo = reference
            return cls.new_locator(ea, (atype, alocinfo))

        # otherwise it needs to be one of the supported types to continue.
        elif not isinstance(reference, types):
            raise exceptions.InvalidTypeOrValueError(u"{:s}.get_locator({!r}) : Unable to fetch the variable locator from the requested reference ({!r}) due to it being an unsupported type {:s}.".format('.'.join([__name__, cls.__name__]), reference, reference, utils.pycompat.fullname(reference.__class__)))

        elif isinstance(reference, ida_hexrays_types.lvar_locator_t):
            return cls.new_locator(reference.defea, reference.location)

        # a stack-variable reference points into a microcode frame, so resolve
        # it to the local variable allocated at its offset.
        elif isinstance(reference, ida_hexrays_types.stkvar_ref_t):
            index = reference.mba.vars.find_stkvar(reference.off, 1)
            if not (0 <= index < reference.mba.vars.size()):
                raise exceptions.ItemNotFoundError(u"{:s}.get_locator({!r}) : Unable to fetch the variable locator from the requested reference ({!r}) because there is no local variable allocated at the stack offset ({:#x}).".format('.'.join([__name__, cls.__name__]), reference, reference, reference.off))
            reference = reference.mba.vars[index]

        # extract the lvar_t from the reference, and use it to create a
        # completely new (and hopefully safe) instance of lvar_locator_t.
        lvar = reference if isinstance(reference, ida_hexrays_types.lvar_t) else reference.getv()
        return cls.new_locator(lvar.defea, lvar.location)

    @classmethod
    def describe_location(cls, location):
        '''Return a description for the variable at the specified `location` initialized at address `ea`.'''
        atype, alocinfo = location if isinstance(location, internal.types.tuple) else interface.tinfo.location_raw(location)

        # we need to define a closure so that we can recursively render each of
        # the entires for the specified variable location.
        def recurse(atype, alocinfo):
            if atype == idaapi.ALOC_STACK:
                return "STACK({:+#x})".format(alocinfo)
            elif atype == idaapi.ALOC_STATIC:
                return "STATIC({:#x})".format(alocinfo)
            elif atype == idaapi.ALOC_REG1 and not hasattr(alocinfo, '__iter__'):
                return "REG1({:#0{:d}x})".format(alocinfo, 2 + 8)
            elif atype == idaapi.ALOC_REG2 and not hasattr(alocinfo, '__iter__'):
                return "REG2({:#0{:d}x})".format(alocinfo, 2 + 8)
            elif atype == idaapi.ALOC_RREL:
                ridx, roff = alocinfo
                return "RREL({:d}, {:d})".format(ridx, roff)
            elif atype == idaapi.ALOC_DIST:
                F = lambda atype, item, offset, size: (offset, recurse(atype, (item, offset, size)))
                iterable = ( F(atype, *item) for atype, item in alocinfo )
                dictionary = {offset : item for offset, item in iterable}
                return "DIST({{{!s}}})".format(', '.join("{:d}: {!s}".format(offset, dictionary[offset]) for offset in sorted(dictionary)))
            elif atype == idaapi.ALOC_REG1:
                locinfo, offset, size = alocinfo
                return "REG1({:#x}{:+#x}, {:#0{:d}x})".format(offset, size, locinfo, 2 + 8)
            elif atype == idaapi.ALOC_STACK:
                locinfo, offset, size = alocinfo
                return "STACK({:#x}{:+#x}, {:+#x})".format(offset, size, locinfo)
            elif atype == idaapi.ALOC_NONE:
                return 'NONE'
            return "UNKNOWN({!s})".format(alocinfo)
        return recurse(atype, alocinfo)

    @classmethod
    def has_location(cls, locator):
        '''Return whether the variable `locator` has a valid address and contains valid location.'''
        ea, location = locator.defea, locator.location
        invalid = {idaapi.BADADDR}

        # There are situations where a variable can have an address of -4, which
        # seems to only occur when examining a variable result that has one of
        # the weird storage types when using a __usercall calling convention.
        # So, before doing anything we check if it is using this bunk address.
        invalid |= {-4}

        # XXX: From my rudimentary testing, this mostly occurs when accessing a
        #      result variable. However, when testing the different location
        #      types, things such as ALOC_STATIC and ALOC_RREL result in the
        #      prototype not being serializable. Using ALOC_REG2 and ALOC_DIST
        #      result in the result variable not even being created. So, that
        #      leaves ALOC_STACK and ALOC_REG1 which can have -4 as its address.

        # I've encountered an argument location once that had an address of -2.
        invalid |= {-2}

        signed = idaapi.as_signed(ea, interface.database.bits())
        return all(address not in invalid for address in [ea, signed])

    @classmethod
    def repr_locator(cls, locator):
        '''Return a description for the given ``ida_hexrays.lvar_locator_t`` in `locator` defined at the address `ea`.'''
        ea, location = locator.defea, locator.location
        atype, alocinfo = interface.tinfo.location_raw(location)
        description = cls.describe_location((atype, alocinfo))
        return "{:s}({:#x}, {:s})".format(internal.utils.pycompat.fullname(ida_hexrays.lvar_locator_t), ea, description)

    @classmethod
    def identity(cls, locator):
        '''Return a unique identity that can be used in comparisons for the ``ida_hexrays.lvar_locator_t`` specified by `locator`.'''
        ea, vdloc = locator.defea, locator.location
        atype, alocinfo = interface.tinfo.location_raw(vdloc)
        if isinstance(alocinfo, internal.types.list):
            return ea, atype, tuple(alocinfo)
        return ea, atype, alocinfo

    @classmethod
    def address(cls, locator):
        '''Attempt to return the address for the variable specified by `locator`.'''
        variable = locator

        # If it's a variable reference, then we can get an `lvar_locator_t` out
        # of it which contains the address that it was created at.
        if isinstance(variable, (ida_hexrays_types.var_ref_t, ida_hexrays_types.lvar_ref_t)):
            mba, index = variable.mba, variable.idx
            lvar = mba.vars[index]
            ea = variable.defea

        # If it's an `lvar_locator_t`, then we can extract the address directly.
        elif isinstance(variable, (ida_hexrays_types.lvar_locator_t, ida_hexrays_types.lvar_t)):
            ea = variable.defea

        # If we don't have an integer yet, then we couldn't figure out the
        # `lvar_locator_t` for the variable. If we do, then just return it.
        elif not isinstance(variable, internal.types.integer):
            raise exceptions.InvalidTypeOrValueError(u"{:s}.address({!r}) : Unable to fetch an address from an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), locator, variable.__class__))
        return ea

    @classmethod
    def requires(cls, function, variable):
        '''Return the locations that the `variable` from the specified `function` is computed from.'''
        mcode = code.ready(function)
        Flocation = lambda item: variables.by(mcode, item) if isinstance(item, types.integer) else item
        return [Flocation(item) for item in variables.chains.reaching(mcode, variable)]

    @classmethod
    def affects(cls, function, variable):
        '''Return the locations that are affected by the `variable` from the specified `function`.'''
        mcode = code.ready(function)
        Flocation = lambda item: variables.by(mcode, item) if isinstance(item, types.integer) else item
        forward, reverse = variables.chains.dependencies(mcode)
        return [Flocation(item) for item in variables.chains.reaching(forward, variables.chains.location(mcode, variable))]

    @classmethod
    def aliases(cls, function, variable):
        '''Return a list of locations whose storage overlaps the `variable` from the specified `function`.'''
        mcode = code.ready(function)
        Flocation = lambda item: variables.by(mcode, item) if isinstance(item, types.integer) else item
        location = variables.chains.location(mcode, variable)
        return [(Flocation(item), width) for item, width in variables.chains.overlapping(mcode, location)]

    @classmethod
    def live(cls, function, variable):
        '''Return the indices of the blocks from the specified `function` where the given `variable` is live.'''
        mcode, empty = code.ready(function), {item for item in []}
        location = variables.chains.location(mcode, variable)
        spans = variables.chains.spans(mcode)
        res = spans.get(location, empty)
        return sorted(res)

    @classmethod
    def origin(cls, function, variable):
        '''Return the locations that are immediately required by the `variable` from the specified `function`.'''
        mcode, empty = code.ready(function), {item for item in []}
        Flocation = lambda item: variables.by(mcode, item) if isinstance(item, types.integer) else item
        forward, reverse = variables.chains.dependencies(mcode)
        location = variables.chains.location(mcode, variable)
        return [Flocation(item) for item in reverse.get(location, empty) - {location}]

    @classmethod
    def upstream(cls, function, variable, coordinate):
        '''Return a list of coordinates and locations for the defining sites of the `variable` reaching the given `coordinate` in the specified `function`.'''
        mcode = code.ready(function)
        Flocation = lambda item: variables.by(mcode, item) if isinstance(item, types.integer) else item
        location = variables.chains.location(mcode, variable)

        # Gather the memory covered by every dataflow chain that belongs to
        # the chosen variable into a single list to test for intersections.
        mlist = ida_hexrays.mlist_t()
        for candidate, chain_mlist, span in variables.chains.enumerate(mcode):
            if candidate == location:
                mlist.add(chain_mlist)
            continue

        # Give up when the variable has no chains to follow. Otherwise resolve
        # the requested point into a block serial and an instruction index.
        if mlist.empty():
            return []
        else:
            block, index = processors.hexrays.chain.coordinate(mcode, coordinate)

        # Group every instruction of the function underneath the serial of the
        # block that contains it, preserving their order for scanning.
        table = {}
        for mblock, position, minsn in snippet.instructions(mcode):
            points = table.setdefault(mblock.serial, [])
            points.append((position, minsn))

        # Search a single block, from its last instruction backwards, for the
        # nearest definition of the variable that precedes the given point.
        result, sites = [], {item for item in []}
        def firstdefinition(block, until):
            entries = table.get(block, [])
            for position in range(len(entries))[::-1]:
                index, minsn = entries[position]
                if isinstance(until, types.integer) and index >= until:
                    continue
                elif not snippet.block.defs(mcode.get_mblock(block), minsn, ida_hexrays.MUST_ACCESS).has_common(mlist):
                    continue
                elif (block, index) not in sites:
                    sites.add((block, index))
                    result.append(((block, index), location))
                return True
            return False

        # Look for the first definition at the requested point.
        queue, visited = [], {item for item in []}
        if not firstdefinition(block, index):
            queue.extend(snippet.blocks.predecessors(mcode, block))

        # Walk outward through the queued predecessor blocks one at a time,
        while queue:
            block = queue.pop()
            if block in visited:
                continue

            # Mark the block as examined. When it holds no definition of the
            # variable, queue its own predecessors so the walk keeps climbing.
            visited.add(block)
            if not firstdefinition(block, None):
                queue.extend(snippet.blocks.predecessors(mcode, block))
            continue
        return [point for point, where in result]

    @classmethod
    def downstream(cls, function, variable, coordinate):
        '''Return a list of coordinates and locations for the usage sites of the `variable` that are reached from the given `coordinate` in the specified `function`.'''
        mcode = code.ready(function)
        Flocation = lambda item: variables.by(mcode, item) if isinstance(item, types.integer) else item
        location = variables.chains.location(mcode, variable)

        # Gather the memory covered by every dataflow chain that belongs to
        # the chosen variable into a single list to test for intersections.
        mlist = ida_hexrays.mlist_t()
        for candidate, chain_mlist, span in variables.chains.enumerate(mcode):
            if candidate == location:
                mlist.add(chain_mlist)
            continue

        # Give up when the variable has no chains to follow. Otherwise resolve
        # the requested point into a block serial and an instruction index.
        if mlist.empty():
            return []
        else:
            block, index = processors.hexrays.chain.coordinate(mcode, coordinate)

        # Group every instruction of the function underneath the serial of the
        # block that contains it, preserving their order for scanning.
        table = {}
        for mblock, position, minsn in snippet.instructions(mcode):
            points = table.setdefault(mblock.serial, [])
            points.append((position, minsn))

        # Scan a block forward from the given point, recording every available
        # instruction that uses the variable and is reporting a redefinition.
        result, sites = [], {item for item in []}
        def collect(block, after):
            mblock = mcode.get_mblock(block)
            for index, minsn in table.get(block, []):
                if isinstance(after, types.integer) and index <= after:
                    continue

                # Fetch the memory that this instruction reads together with the
                # memory that it is guaranteed to overwrite.
                uses = snippet.block.uses(mblock, minsn)
                defs = snippet.block.defs(mblock, minsn, ida_hexrays.MUST_ACCESS)

                # Record a use site the first time this instruction actually
                # reads the variable and the coordinate has not been seen yet.
                if uses.has_common(mlist) and (block, index) not in sites:
                    sites.add((block, index))
                    result.append(((block, index), location))

                # Stop following once the instruction redefines the variable.
                if defs.has_common(mlist):
                    return True
                continue
            return False

        # Record the uses at the requested point first.
        queue, visited = [], {item for item in []}
        if not collect(block, index):
            queue.extend(snippet.blocks.successors(mcode, block))

        # Walk outward through the queued successor blocks one at a time.
        while queue:
            block = queue.pop()
            if block in visited:
                continue

            # Mark the block as examined and queue its own successors.
            visited.add(block)
            if not collect(block, None):
                queue.extend(snippet.blocks.successors(mcode, block))
            continue
        return [point for point, where in result]

    @classmethod
    def get_storage(cls, locator, size):
        '''Return the storage location of the variable described by the given `locator` and `size`.'''
        ea = locator.defea

        # First we need to make sure the address actually points to a function.
        if not cls.has_location(locator):
            raise exceptions.DecompilerError(u"{:s}.get_storage({!s}, {:d}) : Unable to access the location for the specified variable due to it using an invalid address ({:#x}).".format('.'.join([__name__, cls.__name__]), cls.repr_locator(locator), size, idaapi.as_signed(ea, interface.database.bits())))
        else:
            fn = interface.function.by(ea)

        # If this function has already been decompiled, then we can grab the
        # cached bytecode and copy out the decompiler stacksize for the frame.
        if function.has(fn):
            mba = function.cached(fn).mba
            tmpstk_size = mba.tmpstk_size
            stacksize = mba.stacksize

        # Otherwise, we crawl the stack points ourselves, and use them to
        # calculate the points used by the decompiler for the frame.
        else:
            chunks = map(interface.range.start, interface.function.chunks(fn))
            iterable = map(functools.partial(interface.function.points, fn), chunks)
            points = [(ea, delta) for ea, delta in itertools.chain(*iterable)]

            # We need to know the stack delta changes for the prologue in order
            # to know how much stack the decompiler allocated for the frame.
            allocate = {ea for ea in interface.function.prologue(fn)}
            deallocate = {ea for ea in interface.function.epilogue(fn)}
            deltas = {spd for ea, spd in points if ea in allocate}

            # Next we need to know the maximum stack value (minimum, really).
            # This is needed so that we can calculate the temporary stack size
            # which changes when parameters are pushed onto the stack.
            minimum = min({spd for _, spd in points}) if points else 0
            allocation_delta = min(deltas) if deltas else 0

            # Finally we can calculate the temporary stack size by taking the
            # difference of the maximum stack value and the prologue delta, and
            # then adding it to the frame size to get the full stack size.
            tmpstk_size = allocation_delta - minimum
            stacksize = sum([tmpstk_size, fn.frsize, fn.frregs])

        # Our stack vantage point is from the perspective of the function entry
        # point. Essentially, offset 0 should be pointing directly at our return
        # address which requires us to translate it by the decompiler stacksize.
        delta = -stacksize

        # Now we can return the location information translated by our delta if
        # it's actually a variable that is found in the stack frame.
        alocinfo = interface.tinfo.location_raw(locator.location)
        location = interface.tinfo.location(size, microarchitecture, *alocinfo)
        return location + delta if isinstance(location, interface.integerish) else location

    @classmethod
    def get_name(cls, *args):
        '''Return the name from the variable identified by the given `args`.'''
        if len(args) == 1 and isinstance(args[0], ida_hexrays_types.lvar_t):
            return utils.string.of(args[0].name)
        lvar = variables.get(*args)
        return utils.string.of(lvar.name)

    @classmethod
    def member_name(cls, *args):
        '''Return the matching or default name (disassembler) for the variable identified by the given `args`.'''
        if len(args) > 1 and isinstance(args[0], ida_hexrays_types.mba_t):
            fn = args[0]
        elif len(args) > 1:
            fn = function(*args[:1])
        else:
            fn = None

        # use the function to get the variable from the remaining parameters.
        lvar = variables.get(*itertools.chain(args if fn is None else [fn], args[1:]))
        owner = function(lvar.defea) if fn is None else fn

        # grab all information about the function containing the variable.
        ea, locator = owner.entry_ea, cls.get_locator(lvar)
        fn, frame = (F(ea) for F in [interface.function.by, interface.function.frame])

        # get the frame type and use it to get the correct namespaces.
        sptr = getattr(frame, 'ptr', frame)
        nsmember = internal.structure.v9member if isinstance(sptr, idaapi.tinfo_t) else internal.structure.member
        nsmembers = internal.structure.v9members if isinstance(sptr, idaapi.tinfo_t) else internal.structure.members
        Fscale = functools.partial(operator.mul, 8 if isinstance(sptr, idaapi.tinfo_t) else 1)
        specials = saved, returned = [' s', ' r'] if idaapi.__version__ < 8.5 else ['__saved_registers', '__return_address']

        # grab the storage location for the variable. if it's a register, figure
        # out whether its an arg or var and suffix its name with the register.
        store = variables.storage(owner, locator, lvar.width)
        if not isinstance(store, interface.location_t):
            res = 'arg' if lvar.is_arg_var else 'var', store.name
            return interface.tuplename(*res)

        # if it wasn't a register, then it's in the stack frame. so, we need to
        # translate its offset to the frame member offset.
        offset, size = store + fn.frsize + fn.frregs

        # now we can use the offset to check for a frame member that overlaps
        # the offset with size. if not, then use the offset to generate a name.
        withgaps = {'withgaps': True} if isinstance(sptr, idaapi.tinfo_t) else {}
        if not nsmembers.has_bounds(frame, *map(Fscale, [offset, offset + size]), **withgaps):
            delta = fn.frregs
            default = nsmember.default_name(frame, None, offset)
            return default.replace(' ', '$') if default in specials else default

        # otherwise, a member exists at the given offset of the frame and we can
        # use our store location to gather valid member candidates for it.
        iterable = nsmembers.at_bounds(frame, *map(Fscale, [offset, offset + size]))
        candidates = [packed for packed in iterable]

        # if there were no member candidates, then we have to do it ourselves.
        if not candidates:
            frameoffset = interface.function.frame_member_offset(fn, offset)
            if offset < fn.frsize:
                res = 'var', frameoffset
            elif offset < fn.frsize + interface.function.frame_registers(fn):
                res = [saved if offset < fn.frsize + fn.frregs else returned]
            else:
                res = 'arg', frameoffset
            return interface.tuplename(*res)

        # otherwise, a member exists at the given offset of the frame and we can
        # use our location to snag its name, check the size, and apply it.
        [(mowner, mindex, mptr)] = candidates[:1]

        if isinstance(mowner, idaapi.tinfo_t):
            fullname = internal.structure.v9member.fullname(mowner, mindex)
            bits = internal.structure.v9member.size(mowner, mindex)
            res, extra = divmod(bits, 8)
        else:
            fullname = internal.structure.member.fullname(mptr)
            res, extra = internal.structure.member.size(mptr), 0

        # if the size does not match the member then just log a warning.
        size = res + 1 if extra else res
        if size != store.size:
            log.warning(u"{:s}.member_name({:#x}, {:s}) : The storage location {!s} for the variable named \"{:s}\" is not the same size ({:d}) as the frame member \"{:s}\" in the given function ({:#x}).".format('.'.join([__name__, cls.__name__]), ea, cls.repr_locator(locator), store, utils.string.escape(utils.string.of(lvar.name), '"'), size, utils.string.escape(fullname, '"'), ea))

        # now we can go ahead and return the frame member name for the variable.
        if isinstance(mowner, idaapi.tinfo_t):
            return internal.structure.v9member.get_name(mowner, mindex)
        return internal.structure.member.get_name(mptr)

    @classmethod
    def default_name(cls, *args):
        '''Return the default name (decompiler) for the variable identified by the given `args`.'''
        if len(args) > 1 and isinstance(args[0], ida_hexrays_types.mba_t):
            fn = args[0]
        elif len(args) > 1:
            fn = function(*args[:1])
        else:
            fn = None

        # use the function to get the variable from the remaining parameters.
        lvar = variables.get(*itertools.chain(args if fn is None else [fn], args[1:]))
        owner = function(lvar.defea) if fn is None else fn

        # fetch all of the details from the function owning our variable, and
        # then grab the variables for it so that we can figure out the variable
        # index so that we can distinguish the correct prefix for us to use.
        ea, locator = owner.entry_ea, cls.get_locator(lvar)
        fn = interface.function.by(ea)
        specials = saved, returned = [' s', ' r'] if idaapi.__version__ < 8.5 else ['__saved_registers', '__return_address']
        lvars = variables(owner)

        # if it's not an argument, then we just need the index of the variable
        if not lvar.is_arg_var:
            index = lvars.find_lvar(lvar.location, lvar.width)
            prefix, suffix = 'v', index

        # if we are using microcode, then we try to verify there is no prototype
        # at its address. if there is we can fall through, otherwise we guess.
        elif isinstance(owner, ida_hexrays_types.mba_t) and interface.function.has_typeinfo(owner.entry_ea):
            indices = {owner.argidx[index] : index for index in range(owner.argidx.size())}
            argindex = lvars.find_input_lvar(lvar.location, lvar.width)
            if argindex < 0:
                iterable = (index for index in range(lvars.size()) if (lvars[index].defea, lvars[index].location) == (lvar.defea, lvar.location))
                prefix, index = 'v', next(iterable, -1)
            else:
                prefix, index = 'a', argindex
            prefix, suffix = 'v', index

        # if it's an argument, then we need to figure it out from the prototype.
        # then build an index for the storage of all of the argument variables.
        else:
            ti = interface.function.typeinfo(owner.entry_ea) if isinstance(owner, ida_hexrays_types.mba_t) else owner.type
            iterable = enumerate(interface.tinfo.function(ti))
            iterable = ((index, isinstance(storage, interface.register_t), storage) for index, (_, _, storage) in iterable if storage is not None)
            cfunc, arguments = owner, {}
            for index, register, storage in iterable:
                if not storage:
                    continue
                elif register and microarchitecture.has(storage, 8 * lvar.width):
                    key = microarchitecture.select(storage, 8 * lvar.width)
                elif register:
                    key = microarchitecture.full(storage)
                elif isinstance(storage, interface.location_t):
                    key = idaapi.get_frame_retsize(fn) + storage
                elif isinstance(storage, internal.types.list):
                    key = tuple(microarchitecture.select(item) for item in storage)
                elif isinstance(storage, (internal.types.integer, internal.types.tuple)):
                    key = storage
                else:
                    description = cls.repr_locator(locator)
                    logging.warning(u"{:s}.default_name({:#x}, {!s}) : Unable to handle the storage ({!r}) for the current argument ({:d}) due to it being of an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), cfunc.entry_ea, description, storage, index, storage.__class__))
                    continue
                arguments[key] = index

            # now we can look up the index using our variable storage.
            store = variables.storage(cfunc, locator, lvar.width)
            if isinstance(store, interface.register_t) and microarchitecture.has(store, 8 * lvar.width):
                key = microarchitecture.select(store, 8 * lvar.width)
            elif isinstance(store, interface.register_t):
                key = microarchitecture.full(store)
            else:
                key = store
            prefix, suffix = 'a', arguments.get(key, -1)

        # check the index in the suffix. if it is invalid, then return an empty
        # string as an error. otherwise we render them together for the name.
        return '' if suffix < 0 else "{:s}{:d}".format(prefix, suffix)

    @classmethod
    def remove_name(cls, *args):
        '''Remove the name from the variable identified by the given `args`.'''
        if len(args) > 1 and isinstance(args[0], ida_hexrays_types.mba_t):
            fn = args[0]
        elif len(args) > 1:
            fn = function(*args[:1])
        else:
            fn = None

        # use the function to get the variable from the remaining parameters,
        # and check that the locator actually belongs to it.
        lvar = variables.get(*itertools.chain(args if fn is None else [fn], args[1:]))
        if fn is None and not cls.has_location(lvar):
            description = cls.repr_locator(lvar)
            raise exceptions.DecompilerError(u"{:s}.remove_name({!s}{!s}) : Unable to access the location for the specified variable due to it using an invalid address ({:#x}).".format('.'.join([__name__, cls.__name__]), description if fn is None else "{:#x}".format(fn.entry_ea), '' if fn is None else ", {:s}".format(description), idaapi.as_signed(lvar.defea, interface.database.bits())))

        # grab the function and then use everything to get the default name so
        # that we can apply it and return the old one back to the caller.
        owner = function(lvar.defea) if fn is None else fn
        #default = cls.member_name(owner, lvar) or cls.default_name(owner, lvar)
        default = cls.default_name(owner, lvar)
        return cls.set_name(owner, lvar, default)

    @classmethod
    def set_name(cls, *args):
        '''Modify the name of the `variable` from the specified function to the given `string`.'''
        if len(args) not in {2, 3}:
            raise exceptions.InvalidParameterError(u"{:s}.set_name({:s}) : Unable to modify the name of the specified variable due to being called with an unsupported number of parameters ({:d}).".format('.'.join([__name__, cls.__name__]), ', '.join("{!r}".format(item) for item in args), len(args)))

        # unpack the head and tail (name) from the parameters we were given.
        head, string = args[:-1], args[-1]
        packed = interface.tuplename(*itertools.chain([string] if isinstance(string, types.string) else string))

        # figure out whether we take the function as-is or we need to decompile.
        if len(head) > 1 and isinstance(head[0], ida_hexrays_types.mba_t):
            fn = head[0]
        elif len(head) > 1 and head[0] is not None:
            fn = function(*head[:1])
        else:
            fn = None
        variable = head[-1]

        # grab the variable locator and use it to determine the function if we
        # weren't given one. after verifying, we can then get the decompilation.
        locator = variables.by(*([fn, variable] if fn is not None else [variable]))
        if fn is None and not cls.has_location(locator):
            raise exceptions.DecompilerError(u"{:s}.set_name({!s}, {!s}, {!r}) : Unable to access the location for the specified variable due to it using an invalid address ({:#x})".format('.'.join([__name__, cls.__name__]), fn, cls.repr_locator(locator), packed, idaapi.as_signed(locator.defea, interface.database.bits())))

        # if we were given microcode, then we need to use a different api to
        # update the name for the given variable.
        elif isinstance(fn, ida_hexrays_types.mba_t):
            lvar = variables.get(fn, locator)
            res, ok = lvar.name, fn.set_lvar_name(lvar, utils.string.to(packed), 0x00000004 | 0x00000020)
            if not ok:
                raise exceptions.DecompilerError(u"{:s}.set_name({!s}, {!s}, {!r}) : Unable to apply the specified name to the variable from the specified microcode ({:#x})".format('.'.join([__name__, cls.__name__]), fn, cls.repr_locator(locator), packed, fn.entry_ea))
            return utils.string.of(res)
        owner = function(locator.defea) if fn is None else fn

        # use everything to build the lvar_saved_info_t that we pass to the api.
        lvarinfo = ida_hexrays.lvar_saved_info_t()
        lvarinfo.ll = locator
        lvarinfo.name = utils.string.to(packed)

        # now we just need to apply the name to the variable, and return the old one.
        ea, lvar = owner.entry_ea, variables.get(owner, locator)
        res = utils.string.of(lvar.name)
        if res != packed and not ida_hexrays.modify_user_lvar_info(ea, ida_hexrays.MLI_NAME, lvarinfo):
            raise exceptions.DecompilerError(u"{:s}.set_name({:#x}, {:s}, {!r}) : Unable to call `{:s}({:#x}, {:d}, {!r})` for variable \"{:s}\" defined at {:#x} ({:d}) with size {:+#x}.".format('.'.join([__name__, cls.__name__]), ea, cls.repr_locator(locator), packed, utils.pycompat.fullname(ida_hexrays.modify_user_lvar_info), ea, ida_hexrays.MLI_NAME, utils.string.of(lvarinfo.name), utils.string.escape(res, '"'), lvar.defea, lvar.defblk, lvar.width))

        # because the hexrays "lvar_name_changed" event is fucking retarded, we
        # need to stimulate the decompilermonitor state directly.
        import hook
        try:
            hook.decompilermonitor.lvar_name_changed(owner, locator, packed, True)
        finally:
            hook.decompilermonitor.consume(owner)
        return res

    @classmethod
    def get_comment(cls, *args):
        '''Return the comment from the variable identified by the given `args`.'''
        lvar = variables.get(*args)
        return utils.string.of(lvar.cmt)

    @classmethod
    def remove_comment(cls, *args):
        '''Remove the comment from the variable identified by the given `args`.'''
        if len(args) > 1 and isinstance(args[0], ida_hexrays_types.mba_t):
            fn = args[0]
        elif len(args) > 1:
            fn = function(*args[:1])
        else:
            fn = None

        # now we can use the function to get the variable and clear its comment.
        locator = variables.by(*itertools.chain(args if fn is None else [fn], args[1:]))
        if fn is None and not cls.has_location(locator):
            raise exceptions.DecompilerError(u"{:s}.remove_comment({!s}) : Unable to access the location for the specified variable due to it using an invalid address ({:#x}).".format('.'.join([__name__, cls.__name__]), cls.repr_locator(locator), idaapi.as_signed(locator.defea, interface.database.bits())))
        owner = function(locator.defea) if fn is None else fn
        return cls.set_comment(owner, locator, '')

    @classmethod
    def set_comment(cls, *args):
        '''Modify the comment of the `variable` from the specified function to the given `string`.'''
        if len(args) not in {2, 3}:
            raise exceptions.InvalidParameterError(u"{:s}.set_comment({:s}) : Unable to modify the comment of the specified variable due to being called with an unsupported number of parameters ({:d}).".format('.'.join([__name__, cls.__name__]), ', '.join("{!r}".format(item) for item in args), len(args)))

        # unpack the head and tail (comment) from the parameters we were given.
        head, string = args[:-1], args[-1]
        if len(head) > 1 and isinstance(head[0], ida_hexrays_types.mba_t):
            fn = head[0]
        elif len(head) > 1 and head[0] is not None:
            fn = function(*head[:1])
        else:
            fn = None
        variable = head[-1]

        # grab the variable locator and the function information if available.
        locator = variables.by(*[variable] if fn is None else [fn, variable])
        if fn is None and not cls.has_location(locator):
            raise exceptions.DecompilerError(u"{:s}.set_comment({!s}, {!s}, {!r}) : Unable to access the location for the specified variable due to it using an invalid address ({:#x}).".format('.'.join([__name__, cls.__name__]), fn, cls.repr_locator(locator), string, idaapi.as_signed(locator.defea, interface.database.bits())))
        owner = function(locator.defea) if fn is None else fn

        # use everything to build the lvar_saved_info_t that we pass to the api.
        lvarinfo = ida_hexrays.lvar_saved_info_t()
        lvarinfo.ll = locator
        lvarinfo.cmt = utils.string.to(string)

        # now we just need to apply the comment to the variable, and return the old one.
        ea, lvar = owner.entry_ea, variables.get(owner, locator)
        res = utils.string.of(lvar.cmt)
        if res == string:
            return res

        # if we were given microcode, then we just update the comment.
        elif isinstance(owner, ida_hexrays_types.mba_t):
            lvar.cmt = lvarinfo.cmt
            return res

        # XXX: sometimes ida_hexrays.modify_user_lvar_info fails when modifying
        #      a variable comment. however, if you just try it again it will
        #      eventually succeed. so, we try to do it twice before failing.
        ok = ida_hexrays.modify_user_lvar_info(ea, ida_hexrays.MLI_CMT, lvarinfo)
        if not ok and not ida_hexrays.modify_user_lvar_info(ea, ida_hexrays.MLI_CMT, lvarinfo):
            name = utils.string.of(lvar.name)
            raise exceptions.DecompilerError(u"{:s}.set_comment({:#x}, {:s}, {!r}) : Unable to call `{:s}({:#x}, {:d}, {!r})` for variable \"{:s}\" defined at {:#x} ({:d}) with size {:+#x}.".format('.'.join([__name__, cls.__name__]), ea, cls.repr_locator(locator), string, utils.pycompat.fullname(ida_hexrays.modify_user_lvar_info), ea, ida_hexrays.MLI_CMT, utils.string.of(lvarinfo.cmt), utils.string.escape(name, '"'), lvar.defea, lvar.defblk, lvar.width))

        # because the hexrays "lvar_cmt_changed" event is fucking retarded, we
        # need to stimulate the decompilermonitor state directly.
        import hook
        try:
            hook.decompilermonitor.lvar_cmt_changed(owner, locator, string)
        finally:
            hook.decompilermonitor.consume(owner)
        return res

    @classmethod
    def get_type(cls, *args):
        '''Return the type from the variable identified by the given `args`.'''
        if len(args) == 1 and isinstance(args[0], ida_hexrays_types.lvar_t):
            return interface.tinfo.copy(args[0].tif)
        lvar = variables.get(*args)
        return interface.tinfo.copy(lvar.tif)

    @classmethod
    def remove_type(cls, *args):
        '''Remove the type from the variable identified by the given `args`.'''
        if len(args) > 1 and isinstance(args[0], ida_hexrays_types.mba_t):
            fn = args[0]
        elif len(args) > 1:
            fn = function(*args[:1])
        else:
            fn = None

        # use the function or microcode to get the variable locator.
        locator = variables.by(*itertools.chain(args if fn is None else [fn], args[1:]))
        if fn is None and not cls.has_location(locator):
            raise exceptions.DecompilerError(u"{:s}.remove_type({!s}) : Unable to access the location for the specified variable due to it using an invalid address ({:#x}).".format('.'.join([__name__, cls.__name__]), cls.repr_locator(locator), idaapi.as_signed(locator.defea, interface.database.bits())))
        owner = function(locator.defea) if fn is None else fn

        # you really can't remove a type from a variable using the decompiler,
        # so instead we decomplexify the type into a similar primitive that
        # matches the original type size to avoid damaging any other variables.
        lvar = variables.get(owner, locator)
        reduced = interface.tinfo.reduce(lvar.tif, lvar.width)
        return cls.set_type(owner, locator, reduced)

    @classmethod
    def set_type(cls, *args):
        '''Apply the given type to the `variable` from the specified `function`.'''
        if len(args) not in {2, 3}:
            raise exceptions.InvalidParameterError(u"{:s}.set_type({:s}) : Unable to modify the type of the specified variable due to being called with an unsupported number of parameters ({:d}).".format('.'.join([__name__, cls.__name__]), ', '.join("{!r}".format(item) for item in args), len(args)))

        # unpack the head and tail (type) from the parameters we were given.
        head, type = args[:-1], args[-1]
        ti = interface.tinfo.parse(None, type, idaapi.PT_SIL) if isinstance(type, types.string) else type
        if len(head) > 1 and isinstance(head[0], ida_hexrays_types.mba_t):
            fn = head[0]
        elif len(head) > 1 and head[0] is not None:
            fn = function(*head[:1])
        else:
            fn = None
        variable = head[-1]

        # grab the variable locator and entrypoint for the function owning it.
        locator = variables.by(*[variable] if fn is None else [fn, variable])
        if fn is None and not cls.has_location(locator):
            description = "{!s}".format(ti)
            raise exceptions.DecompilerError(u"{:s}.set_type({!s}, {!s}, {!r}) : Unable to access the location for the specified variable due to it using an invalid address ({:#x}).".format('.'.join([__name__, cls.__name__]), fn, cls.repr_locator(locator), description, idaapi.as_signed(locator.defea, interface.database.bits())))
        owner = function(locator.defea) if fn is None else fn

        # use everything to build the lvar_saved_info_t that we pass to the api.
        lvarinfo = ida_hexrays.lvar_saved_info_t()
        lvarinfo.ll = locator
        lvarinfo.type = ti

        # now we just need to apply the name to the variable, and return the old one.
        ea, lvar = owner.entry_ea, variables.get(owner, locator)
        res = interface.tinfo.copy(lvar.tif)

        if isinstance(owner, ida_hexrays_types.mba_t) and not lvar.set_lvar_type(lvarinfo.type):
            name, description = utils.string.of(lvar.name), "{!s}".format(ti)
            raise exceptions.DecompilerError(u"{:s}.set_type({:#x}, {:s}, {!r}) : Unable to call `{:s}({:#x}, {:d}, {!r})` for variable \"{:s}\" defined at {:#x} ({:d}) with size {:+#x}.".format('.'.join([__name__, cls.__name__]), ea, cls.repr_locator(locator), description, utils.pycompat.fullname(lvar.set_lvar_type), ea, ida_hexrays.MLI_TYPE, description, utils.string.escape(name, '"'), lvar.defea, lvar.defblk, lvar.width))
        elif isinstance(owner, ida_hexrays_types.mba_t):
            return res
        elif not ida_hexrays.modify_user_lvar_info(ea, ida_hexrays.MLI_TYPE, lvarinfo):
            name, description = utils.string.of(lvar.name), "{!s}".format(ti)
            raise exceptions.DecompilerError(u"{:s}.set_type({:#x}, {:s}, {!r}) : Unable to call `{:s}({:#x}, {:d}, {!r})` for variable \"{:s}\" defined at {:#x} ({:d}) with size {:+#x}.".format('.'.join([__name__, cls.__name__]), ea, cls.repr_locator(locator), description, utils.pycompat.fullname(ida_hexrays.modify_user_lvar_info), ea, ida_hexrays.MLI_TYPE, description, utils.string.escape(name, '"'), lvar.defea, lvar.defblk, lvar.width))

        # because the hexrays "lvar_type_changed" event is fucking retarded, we
        # need to stimulate the decompilermonitor state directly.
        import hook
        try:
            hook.decompilermonitor.lvar_type_changed(owner, locator, ti)
        finally:
            hook.decompilermonitor.consume(owner)
        return res

    @classmethod
    def get_size(cls, *args):
        '''Return the size for the variable identified by the given `args`.'''
        lvar = variables.get(*args)
        return lvar.width

    @classmethod
    def set_size(cls, *args):
        '''Apply the given size to the given `variable` from the specified `function`.'''
        if len(args) not in {2, 3}:
            raise exceptions.InvalidParameterError(u"{:s}.set_size({:s}) : Unable to modify the size of the specified variable due to being called with an unsupported number of parameters ({:d}).".format('.'.join([__name__, cls.__name__]), ', '.join("{!r}".format(item) for item in args), len(args)))

        # unpack the head and tail (size) from the parameters we were given.
        head, size = args[:-1], args[-1]
        if len(head) > 1 and isinstance(head[0], ida_hexrays_types.mba_t):
            fn = head[0]
        elif len(head) > 1 and head[0] is not None:
            fn = function(*head[:1])
        else:
            fn = None
        variable = head[-1]

        # grab the variable locator and the function information if available.
        locator = variables.by(*[variable] if fn is None else [fn, variable])
        if fn is None and not cls.has_location(locator):
            raise exceptions.DecompilerError(u"{:s}.set_size({!s}, {!s}, {:d}) : Unable to access the location for the specified variable due to it using an invalid address ({:#x}).".format('.'.join([__name__, cls.__name__]), fn, cls.repr_locator(locator), size, idaapi.as_signed(locator.defea, interface.database.bits())))
        owner = function(locator.defea) if fn is None else fn

        # only thing to do is to hand everything off to the set_width method.
        ea, lvar = owner.entry_ea, variables.get(owner, locator)
        result, ti = lvar.width, lvar.tif
        svw_flags = ida_hexrays.SVW_FLOAT if ti.is_float() else ida_hexrays.SVW_SOFT if not ti.is_well_defined() else ida_hexrays.SVW_INT
        if not lvar.set_width(size, svw_flags):
            name = utils.string.of(lvar.name)
            raise exceptions.DecompilerError(u"{:s}.set_size({:#x}, {:s}, {:d}) : Unable to call `{:s}({:d}, {:#x})` for variable \"{:s}\" defined at {:#x} ({:d}) with size {:+#x}.".format('.'.join([__name__, cls.__name__]), ea, cls.repr_locator(locator), size, utils.pycompat.fullname(lvar.set_width), size, svw_flags, utils.string.escape(name, '"'), lvar.defea, lvar.defblk, lvar.width))
        return result

    @classmethod
    def has_user_name(cls, function, variable, *name):
        '''Return whether the `name` of the specified `variable` from the decompiled `function` is potentially user-specified.'''

        # FIXME: the detection of a user-specified variable name can be
        #        vastly-improved. this is because the `lvar_t.has_user_name`
        #        attribute is always set if the user touched it. unfortunately
        #        this means there is no way to revert the name back to normal.

        # if it's a variable identity, then convert it back into a var locator.
        if isinstance(variable, internal.types.tuple):
            defea, atype, alocinfo = variable
            locator = internal.hexrays.variable.new_locator(defea, internal.hexrays.variable.copy_vdloc(atype, alocinfo))
        else:
            locator = variable

        # use the function and locator to get the variable and any indexed tags.
        # we need to be careful with `default_name`, because it's executing in
        # linear time due to variables being suffixed with their index.
        lvar = variables.get(function, locator)
        available = internal.tags.reference.hexvariable.get(locator, target=function)
        default = cls.default_name(function, locator)
        [realname] = name if name else utils.string.of(lvar.name)

        # if the name is default, then we don't have a user-specified name.
        return False if realname == default else True

    @classmethod
    def has_user_type(cls, function, variable, *type):
        '''Return whether the `type` for the specified `variable` from the decompiled `function` is potentially user-specified.'''

        # XXX: the purpose of this function is to attempt to determine whether
        #      the variable type or the specified type was set by something
        #      other than the decompiler. we need this only because the
        #      `lvar_t.has_user_type` property is only ever set when the user
        #      changes the type manually, and not when a type gets its initial
        #      value from a propagated type.

        # if it's a variable identity, then convert it back into a var locator.
        if isinstance(variable, internal.types.tuple):
            defea, atype, alocinfo = variable
            locator = internal.hexrays.variable.new_locator(defea, internal.hexrays.variable.copy_vdloc(atype, alocinfo))
        else:
            locator = variable

        # FIXME: we could probably do better here by doing things like checking
        #        the type of the matching frame member and comparing it to the
        #        variable's type. that is pretty much why this function takes a
        #        full function and variable pair to work with.

        # use the function and locator to get the variable and its indexed tags.
        lvar = variables.get(function, locator)
        available = internal.tags.reference.hexvariable.get(locator, target=function)

        if not lvar.has_user_type:
            return False

        # if it's a primitive type, the decompiler doesn't ever use them, so it
        # must be user-specified. despite that, we want to be able to reset the
        # type to a default, so we assume a primitive is not user-specified.
        [resolved] = map(interface.tinfo.copy, type if type else [lvar.tif])
        while resolved.is_array():
            resolved, _ = interface.tinfo.array(resolved)
        return not interface.tinfo.primitive(resolved)

class function(object):
    """
    This namespace contains tools for a function that is produced by the
    decompiler. It intends to consolidate support for ``ida_hexrays.cfunc_t``,
    ``ida_hexrays.cfuncptr_t``, ``idaapi.func_t``, and addresses. This is
    similar to the ``internal.interface.function`` namespace and its only
    difference is that it acts on output from the decompiler.

    This is an internal namespace and is intended to be similar to the
    contents of the ``internal.interface`` module.
    """

    def __new__(cls, func, cached=True):
        '''Return the ``ida_hexrays.cfunc_t`` for the function specified by `func`.'''
        if isinstance(func, (ida_hexrays_types.cfunc_t, ida_hexrays_types.cfuncptr_t)):
            return func if cached else cls(func.entry_ea, cached=cached)
        elif isinstance(func, ida_hexrays_types.mba_t):
            return cls(func.entry_ea, cached=cached)
        elif isinstance(func, ida_hexrays_types.vdui_t):
            return func.cfunc if cached else cls(func.cfunc.entry_ea, cached=cached)
        elif isinstance(func, (types.integer, idaapi.func_t)):
            return cls.cached(func) if cls.has(func) and cached else cls.by(func)
        elif isinstance(func, ida_hexrays_types.lvar_locator_t):
            return cls(func.defea, cached=cached)
        elif isinstance(func, (ida_hexrays_types.var_ref_t, ida_hexrays_types.lvar_ref_t, ida_hexrays_types.stkvar_ref_t)):
            return cls(func.mba.entry_ea, cached=cached)
        raise exceptions.InvalidTypeOrValueError(u"{:s}({!r}) : Unable to fetch a decompiled function using an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), func, func.__class__))

    @classmethod
    def copy(cls, func):
        '''Return a deep copy of the decompiled function specified by `func`.'''
        cfunc = cls(func)
        mba = ida_hexrays.mba_t.deserialize(cfunc.mba.serialize())
        result = ida_hexrays.create_cfunc(mba)
        result.build_c_tree()
        return result

    @classmethod
    def decompile(cls, mba):
        '''Return an ``ida_hexrays.cfunc_t`` containing the decompilation of the microcode specified by `mba`.'''
        mcode = snippet(mba)
        Fdisown = lambda object: [object.thisown, setattr(object, 'thisown', False), object._deregister()][0]
        Fdisown = Fdisown if hasattr(mcode, '_deregister') else lambda object: [object.thisown, setattr(object, 'thisown', False)][0]
        Fdisown = Fdisown if hasattr(mcode, 'thisown') else lambda object: None

        # if the maturity is not `MMAT_LVARS`, then there is no way for us to
        # return a ctree-based decompilation of the specified microcode.
        if mcode.maturity < ida_hexrays.MMAT_LVARS:
            ea = snippet.address(mcode)
            raise exceptions.InvalidParameterError(u"{:s}.decompile({:#x}) : Unable to decompile the specified microcode ({:#x}) as its maturity ({:d}) is below the required level {!s}.".format('.'.join([__name__, cls.__name__]), ea, ea, mcode.maturity, "{:s} ({:d})".format('.'.join([ida_hexrays.__name__, 'MMAT_LVARS']), ida_hexrays.MMAT_LVARS)))

        # create a cfunc_t from the microcode and then build the ctree for it.
        try:
            owned = getattr(mcode, 'thisown', False)
            cfunc = ida_hexrays.create_cfunc(mcode)
            Fdisown(mcode) if owned else Fdisown
            cfunc.build_c_tree()

        # Rip out the first parameter from the raised exception so that we can
        # get at the `ida_hexrays.failure_t` from the failed decompilation.
        except (ida_hexrays.DecompilationFailure, RuntimeError) as error:
            info = error.args[0] if error.args else ''
            code = getattr(info, 'code', None)
            reason = utils.string.of(info.desc()) if hasattr(info, 'desc') else "{!s}".format(error)
            raise exceptions.DecompilerError(u"{:s}.decompile({:#x}) : Unable to decompile the microcode for the specified function due to a decompilation failure{:s} at {:#x} ({:s}).".format('.'.join([__name__, cls.__name__]), snippet.address(mcode), " code ({:d})".format(code) if code else '', mcode.error_ea, reason))
        return cfunc

    @classmethod
    def by_address(cls, ea, *flags):
        '''Decompile the function at the address `ea` with the given `flags` and return an ``idaapi.cfuncptr_t``.'''
        if not interface.function.has(int(ea)):
            raise interface.function.missing(int(ea), caller=['hexrays', 'function', 'by_address'])

        [flags] = flags if flags else [{getattr(ida_hexrays, attribute, 0) for attribute in ['DECOMP_NO_WAIT', 'DECOMP_NO_XREFS']}]
        failure, defaults = ida_hexrays.hexrays_failure_t(), functools.reduce(operator.or_, flags)

        fn, argcount = int(ea), utils.pycompat.code.argcount(utils.pycompat.function.code(ida_hexrays.decompile))
        res = ida_hexrays.decompile(fn, failure) if argcount < 3 else ida_hexrays.decompile(fn, failure, defaults)
        if res is None:
            raise exceptions.DecompilerError(u"{:s}.by_address({:#x}, {:#x}): Unable to decompile function due to error {:#x} at address {:#x} ({:s}).".format('.'.join([__name__, 'function']), ea, defaults, failure.code, failure.errea, utils.string.of(failure.desc())))

        # XXX: to ensure that the ctree is immediately available for the
        #      decompiled function, we use the get_pseudocode() method before
        #      returning it to the caller.
        discarded = res.get_pseudocode()
        return res

    @classmethod
    def by_function(cls, func, *flags):
        '''Decompile the function specified in `func` with the given `flags` and return an ``idaapi.cfuncptr_t``.'''
        if not hasattr(ida_hexrays, 'decompile_func'):
            ea = cls.address(func)
            return cls.by_address(ea, *flags)

        [flags] = flags if flags else [{getattr(ida_hexrays, attribute, 0) for attribute in ['DECOMP_NO_WAIT', 'DECOMP_NO_XREFS']}]
        failure, defaults = ida_hexrays.hexrays_failure_t(), functools.reduce(operator.or_, flags)

        res = ida_hexrays.decompile_func(func, failure, defaults)
        if res is None:
            ea = cls.address(func)
            raise exceptions.DecompilerError(u"{:s}.by_function({:#x}, {:#x}): Unable to decompile function due to error {:#x} at address {:#x} ({:s}).".format('.'.join([__name__, 'function']), ea, defaults, failure.code, failure.errea, utils.string.of(failure.desc())))

        # XXX: to ensure that the ctree items are immediately available for the
        #      decompiled function, we use the get_pseudocode() method before
        #      returning the decompiled function to the caller.
        discarded = res.get_pseudocode()
        return res

    @classmethod
    def by(cls, func, *flags):
        '''Decompile the function `func` using the given `flags` and return an ``idaapi.cfuncptr_t``.'''
        ea = func.entry_ea if isinstance(func, (ida_hexrays_types.cfuncptr_t, ida_hexrays_types.cfunc_t, ida_hexrays_types.mba_t)) else func
        return cls.by_function(ea, *flags) if isinstance(ea, idaapi.func_t) else cls.by_address(ea, *flags)

    @classmethod
    def cached(cls, func, *flags):
        '''Return the cached decompilation for the function `func` as an ``idaapi.cfuncptr_t``.'''
        ea = cls.address(func)
        if ida_hexrays.has_cached_cfunc(ea):
            return cls.by(ea, *flags)
        raise exceptions.MissingTypeOrAttribute(u"{:s}.cached({:#x}{:s}) : The specified function ({:#x}) does not have any decompilation information currently cached.".format('.'.join([__name__, cls.__name__]), ea, ", {:#x}".format(*flags) if flags else '', ea))

    @classmethod
    def address(cls, func):
        '''Return the address of the entry point for the function `func`.'''
        res = func.entry_ea if isinstance(func, (ida_hexrays_types.cfuncptr_t, ida_hexrays_types.cfunc_t, ida_hexrays_types.mba_t)) else func
        fn = res if isinstance(res, idaapi.func_t) else idaapi.get_func(int(res))
        if not fn:
            raise interface.function.missing(res, caller=['hexrays', 'function', 'address'])
        return interface.range.start(fn)

    @classmethod
    def has(cls, func):
        '''Return if the function `func` has been cached by the decompiler.'''
        ea = cls.address(func)
        return ida_hexrays.has_cached_cfunc(ea)

    @classmethod
    def clear(cls, func):
        '''Clear the decompiler cache for the function described by `func`.'''
        ea = cls.address(func)
        if hasattr(ida_hexrays, 'mark_cfunc_dirty'):
            return ida_hexrays.mark_cfunc_dirty(ea)
        raise exceptions.UnsupportedVersion(u"{:s}.clear({:#x}) : Unable to clear the cache for the specified function ({:#x}) due to the current decompiler ({!s}) not supporting this functionality.".format('.'.join([__name__, cls.__name__]), ea, ea, idaapi.__version__))

    @classmethod
    def view(cls, func, *criteria):
        '''Return an ``ida_hexrays.cfunc_t`` for the microcode from the function `func` selected by the given `criteria`.'''

        # Flatten any collection into individual items.
        iterable = []
        for criterion in criteria:
            if isinstance(criterion, interface.namedtypedtuple):
                iterable.append(criterion)
            elif isinstance(criterion, types.unordered):
                iterable.extend(criterion)
            else:
                iterable.append(criterion)
            continue

        # Go through and normalize any microblocks that we were given.
        Fblock = lambda item: isinstance(item, (types.integer, ida_hexrays_types.mblock_t))
        blocks = [item for item in iterable if Fblock(item)]
        criteria = [item for item in iterable if not Fblock(item)]

        # Merge every criterion into a seed that maps a block serial to the
        # locations that we are trying to keep there.
        iterable = (isinstance(item, types.dictionary) for item in criteria)
        seed, mcode = {}, None if all(iterable) else code.maturity(func, ida_hexrays.MMAT_GLBOPT2)
        for criterion in criteria:
            data = criterion if isinstance(criterion, types.dictionary) else variables.criteria(mcode, criterion)
            for serial, locations in data.items():
                bucket = seed.setdefault(serial, ida_hexrays.mlist_t())
                entries = [locations] if isinstance(locations, ida_hexrays_types.hexrays_mlist_types) else locations
                for entry in entries:
                    if not isinstance(entry, ida_hexrays_types.hexrays_mlist_types):
                        entry = list.encode(entry)
                    bucket.add(entry)
                continue
            continue

        # Render the selected microcode and decompile it into a ctree.
        mba = code.view(func, seed, blocks, ida_hexrays.MMAT_LVARS)
        return cls.decompile(mba)

    class slice(object):
        """
        This namespace realizes a program slice of a whole function as a decompiled
        ``ida_hexrays.cfunc_t``. It mirrors `code.slice`, but where that namespace
        returns the block serials of a slice, this one renders those serials
        into microcode with `code.view` and decompiles that into a ctree.
        Calling it returns the union required by and affected by `criteria`.
        """

        def __new__(cls, func, *criteria):
            '''Return the decompiled `func` for the blocks both required by and affected by the locations in `criteria`.'''
            mba = code.maturity(func, ida_hexrays.MMAT_GLBOPT2)
            blocks = code.slice(mba, *criteria)

            # Render the sliced blocks into a decompiled result, raising when
            # the slice holds nothing outside the entry and exit blocks.
            available = snippet.blocks.interior(mba, blocks)
            if available:
                return function.view(mba, blocks)
            raise exceptions.MicroBlockNotFoundError(u"{:s}({:#x}{!s}) : Unable to realize a decompiled slice of the specified function ({:#x}) because the union of the blocks required by and affected by the given criteria is empty.".format('.'.join([__name__, cls.__name__]), function.address(func), "{!r}".format(*criteria) if criteria else '', function.address(func)))

        @classmethod
        def requires(cls, func, *criteria):
            '''Return the decompiled `func` for the blocks that the locations in `criteria` depend upon.'''
            mba = code.maturity(func, ida_hexrays.MMAT_GLBOPT2)
            blocks = code.slice.requires(mba, *criteria)

            # Render the sliced blocks into a decompiled result, raising when
            # the criteria depend upon nothing outside the entry and exit.
            available = snippet.blocks.interior(mba, blocks)
            if available:
                return function.view(mba, blocks)
            raise exceptions.MicroBlockNotFoundError(u"{:s}.requires({:#x}{!s}) : Unable to realize a decompiled slice of the specified function ({:#x}) because the given criteria depend upon no blocks.".format('.'.join([__name__, cls.__name__]), function.address(func), "{!r}".format(*criteria) if criteria else '', function.address(func)))

        @classmethod
        def affects(cls, func, *criteria):
            '''Return the decompiled `func` for the blocks that depend upon the locations in `criteria`.'''
            mba = code.maturity(func, ida_hexrays.MMAT_GLBOPT2)
            blocks = code.slice.affects(mba, *criteria)

            # Render the sliced blocks into a decompiled result, raising when
            # nothing outside the entry and exit depends upon the criteria.
            available = snippet.blocks.interior(mba, blocks)
            if available:
                return function.view(mba, blocks)
            raise exceptions.MicroBlockNotFoundError(u"{:s}.affects({:#x}{!s}) : Unable to realize a decompiled slice of the specified function ({:#x}) because no blocks depend upon the given criteria.".format('.'.join([__name__, cls.__name__]), function.address(func), "{!r}".format(*criteria) if criteria else '', function.address(func)))

        @classmethod
        def connects(cls, func, source, sink):
            '''Return the decompiled `func` for the blocks that connect the `source` locations to the `sink` locations.'''
            mba = code.maturity(func, ida_hexrays.MMAT_GLBOPT2)
            blocks = code.slice.connects(mba, source, sink)

            # Render the connecting blocks into a decompiled result, raising
            # when nothing connects the source to the sink.
            available = snippet.blocks.interior(mba, blocks)
            if available:
                return function.view(mba, blocks)
            raise exceptions.MicroBlockNotFoundError(u"{:s}.connects({:#x}, {!r}, {!r}) : Unable to realize a decompiled slice of the specified function ({:#x}) because no blocks connect the given source to the sink.".format('.'.join([__name__, cls.__name__]), function.address(func), source, sink, function.address(func)))

        class instruction(object):
            """
            This namespace realizes an instruction-granular program slice of a
            whole function as a decompiled ``ida_hexrays.cfunc_t``. It mirrors
            `code.slice.instruction`, but where that namespace keeps and returns
            the sliced microinstructions, this one decompiles that microcode and
            returns the ctree-based result. Calling it returns the union of the
            instructions required by and affected by the `criteria`.
            """

            def __new__(cls, func, criteria, *maturity):
                '''Return the decompiled `func` for the instructions both required by and affected by the locations in `criteria`.'''
                mcode = code.slice.instruction(func, criteria, *maturity)
                if mcode:
                    return function.decompile(mcode)
                raise exceptions.MicroInstructionNotFoundError(u"{:s}({:#x}, {!r}{:s}) : Unable to realize a decompiled slice of the specified function ({:#x}) because the union of the microinstructions required by and affected by the given criteria is empty.".format('.'.join([__name__, cls.__name__]), function.address(func), criteria, ", {:d}".format(*maturity) if maturity else '', function.address(func)))

            @classmethod
            def requires(cls, func, criteria, *maturity):
                '''Return the decompiled `func` for the instructions that the locations in `criteria` depend upon.'''
                mcode = code.slice.instruction.requires(func, criteria, *maturity)
                if mcode:
                    return function.decompile(mcode)
                raise exceptions.MicroInstructionNotFoundError(u"{:s}.requires({:#x}, {!r}{:s}) : Unable to realize a decompiled slice of the specified function ({:#x}) because the given criteria depend upon no microinstructions.".format('.'.join([__name__, cls.__name__]), function.address(func), criteria, ", {:d}".format(*maturity) if maturity else '', function.address(func)))

            @classmethod
            def affects(cls, func, criteria, *maturity):
                '''Return the decompiled `func` for the instructions that depend upon the locations in `criteria`.'''
                mcode = code.slice.instruction.affects(func, criteria, *maturity)
                if mcode:
                    return function.decompile(mcode)
                raise exceptions.MicroInstructionNotFoundError(u"{:s}.affects({:#x}, {!r}{:s}) : Unable to realize a decompiled slice of the specified function ({:#x}) because no microinstructions depend upon the given criteria.".format('.'.join([__name__, cls.__name__]), function.address(func), criteria, ", {:d}".format(*maturity) if maturity else '', function.address(func)))

            @classmethod
            def connects(cls, func, source, sink, *maturity):
                '''Return the decompiled `func` for the instructions that connect the `source` locations to the `sink` locations.'''
                mcode = code.slice.instruction.connects(func, source, sink, *maturity)
                if mcode:
                    return function.decompile(mcode)
                raise exceptions.MicroInstructionNotFoundError(u"{:s}.connects({:#x}, {!r}, {!r}{:s}) : Unable to realize a decompiled slice of the specified function ({:#x}) because no microinstructions connect the given source to the sink.".format('.'.join([__name__, cls.__name__]), function.address(func), source, sink, ", {:d}".format(*maturity) if maturity else '', function.address(func)))

    @classmethod
    def user_comments(cls, comments):
        '''Yield each user-defined label belonging to the specified `comments`.'''
        user_cmts = comments
        for treeloc, citem in user_cmts.items():
            ea, itp, used = treeloc.ea, treeloc.itp, citem.used
            string = citem.c_str()
            yield ea, itp, utils.string.of(string)
        return

    @classmethod
    def user_iterate(cls, user, Fstart, Fnext, Fend, Ffirst, Fsecond):
        '''Yield each key and value for the specified `user`-defined members using the given callables.'''
        iterator, end = Fstart(user), Fend(user)
        while iterator != end:
            key, value = Ffirst(iterator), Fsecond(iterator)
            yield key, value
            iterator = Fnext(iterator)
        return

    @classmethod
    def user_labels(cls, labels):
        '''Yield each user-defined label belonging to the specified `labels`.'''
        Fstart, Fend = ida_hexrays.user_labels_begin, ida_hexrays.user_labels_end
        Fnext = ida_hexrays.user_labels_next
        Ffirst, Fsecond = ida_hexrays.user_labels_first, ida_hexrays.user_labels_second
        return cls.user_iterate(labels, Fstart, Fnext, Fend, Ffirst, Fsecond)

    #@classmethod
    #def user_formats(cls, formats):
    #    '''Yield each user-defined number format belonging to the specified `formats`.'''
    #    Fstart, Fend = ida_hexrays.user_numforms_begin, ida_hexrays.user_numforms_end
    #    Fnext = ida_hexrays.user_numforms_next
    #    Ffirst, Fsecond = ida_hexrays.user_numforms_first, ida_hexrays.user_numforms_second
    #    iterable = cls.user_iterate(formats, Fstart, Fnext, Fend, Ffirst, Fsecond)
    #    return ((oploc.ea, oploc.opnum, format) for oploc, format in iterable)

    @classmethod
    def user_itemflags(cls, itemflags):
        '''Yield each user-defined item flag belonging to the specified `itemflags`.'''
        Fstart, Fend = ida_hexrays.user_iflags_begin, ida_hexrays.user_iflags_end
        Fnext = ida_hexrays.user_iflags_next
        Ffirst, Fsecond = ida_hexrays.user_iflags_first, ida_hexrays.user_iflags_second
        iterable = cls.user_iterate(itemflags, Fstart, Fnext, Fend, Ffirst, Fsecond)
        return ((iloc.ea, iloc.op, iflags) for iloc, iflags in iterable)

    @classmethod
    def user_unions(cls, unions):
        '''Yield each user-selected union member belonging to the specified `unions`.'''
        Fstart, Fend = ida_hexrays.user_unions_begin, ida_hexrays.user_unions_end
        Fnext = ida_hexrays.user_unions_next
        Ffirst, Fsecond = ida_hexrays.user_unions_first, ida_hexrays.user_unions_second
        iterable = cls.user_iterate(unions, Fstart, Fnext, Fend, Ffirst, Fsecond)
        return ((ea, [intvec[index] for index in range(intvec.size())]) for ea, intvec in iterable)

    @classmethod
    def comments(cls, func):
        '''Yield each of the user-defined comments from the decompilation of the function `func`.'''
        cfunc = cls(func)
        return cls.user_comments(cfunc.user_cmts)

    @classmethod
    def labels(cls, func):
        '''Yield each of the user-defined labels from the decompilation of the function `func`.'''
        cfunc = cls(func)
        return cls.user_labels(cfunc.user_labels)

    @classmethod
    def itemflags(cls, func):
        '''Yield each of the user-defined item flags from the decompilation of the function `func`.'''
        cfunc = cls(func)
        return cls.user_itemflags(cfunc.user_iflags)

    @classmethod
    def unions(cls, func):
        '''Yield each of the user-selected unions from the decompilation of the function `func`.'''
        cfunc = cls(func)
        return cls.user_unions(cfunc.user_unions)

    @classmethod
    def warnings(cls, func):
        '''Yield the address, id, and text for each warning produced by the decompiler for the function `func`.'''
        cfunc = cls(func)
        hexwarns = cfunc.get_warnings()
        iterable = (hexwarns[index] for index in range(hexwarns.size()))
        warnings = [(item.ea, item.id, item.text) for item in iterable]
        for ea, id, text in warnings:
            yield ea, id, text
        return

    @classmethod
    def get_comment(cls, func, ea, itp, *always):
        '''Return the comment at precisely `itp` of address `ea` in the decompiled function `func`.'''
        location, cfunc = ida_hexrays.treeloc_t(), cls(func)
        location.ea, location.itp = ea, idaapi.as_signed(itp, 32)
        res = cfunc.get_user_cmt(location, *always if always else [idaapi.RETRIEVE_ALWAYS])
        return utils.string.of(res)

    @classmethod
    def set_comment(cls, func, ea, itp, comment):
        '''Apply the specified `comment` to precisely `itp` of address `ea` in the decompiled function `func`.'''
        location, cfunc = ida_hexrays.treeloc_t(), cls(func)
        location.ea, location.itp = ea, idaapi.as_signed(itp, 32)
        res = cfunc.get_user_cmt(location, idaapi.RETRIEVE_ALWAYS)
        cfunc.set_user_cmt(location, utils.string.to(comment))
        cfunc.save_user_cmts()
        return utils.string.of(res)

    @classmethod
    def boundaries(cls, func):
        '''Yield the index of each instruction item and its corresponding address range from the function specified by `func`.'''
        cfunc = cls(func)
        boundaries = cfunc.get_boundaries()
        for instruction in boundaries.keys():
            ranges = boundaries[instruction]
            iterable = ((ranges[index].start_ea, ranges[index].end_ea) for index in range(ranges.nranges()))
            index = -1 if instruction.is_epilog() else cfunc.treeitems[instruction.index].index
            yield index, [interface.bounds_t(start, stop) for start, stop in iterable]
        return

    @classmethod
    def intervals(cls, func):
        '''Return a sorted list of intervals for the specified decompiled function `func`.'''
        cfunc, result = cls(func), []
        for index, bounds in cls.boundaries(cfunc):
            if index >= 0:
                iterable = ((item, index) for item in bounds)
                result.extend(iterable)
            continue
        return sorted(result)

    @classmethod
    def precise_location(cls, func, ea, itp, item):
        '''Return if the specified CTREE `item` matches a comment located at address `ea` with the preciser `itp`.'''
        cfunc = cls(func) if isinstance(item, types.integer) else None
        index = item if isinstance(item, types.integer) else item.index
        citem = cfunc.treeitems[index] if cfunc and 0 <= index < cfunc.treeitems.size() else item
        if not isinstance(citem, ida_hexrays.citem_t):
            fn = "{:#x}".format(cls.address(cfunc)) if func else "{!r}".format(item) if isinstance(item, types.string) else "{!s}".format(item)
            description = "{:d}".format(item) if isinstance(item, types.integer) else "{!r}".format(item)
            message = "invalid index ({:d})".format(item) if isinstance(item, types.integer) else "unsupported type ({!s})".format(item.__class__)
            raise exceptions.InvalidParameterError(u"{:s}.precise_location({!s}, {:#x}, {:d}, {!s}) : Unable find the precise location for an item of an {!s}.".format('.'.join([__name__, cls.__name__]), fn, ea, itp, description, message))
        elif itp == ida_hexrays.ITP_SEMI:
            if item.op > ida_hexrays.cot_last:
                expression = ctree.address(item)
                return expression == ea
            return False
        elif itp in (ida_hexrays.ITP_CURLY1, ida_hexrays.ITP_CURLY2):
            if item.op == ida_hexrays.cit_block:
                return item.ea == ea
            elif item.op in {ida_hexrays.cit_if, ida_hexrays.cit_for, ida_hexrays.cit_while, ida_hexrays.cit_do, ida_hexrays.cit_switch}:
                return item.ea == ea
            return False
        elif itp in (ida_hexrays.ITP_BRACE1, ida_hexrays.ITP_BRACE2):
            if item.op <= ida_hexrays.cot_last:
                return item.ea == ea
            return False
        elif itp == ida_hexrays.ITP_COLON:
            if item.op == ida_hexrays.cit_switch:
                return item.ea == ea
            elif item.op < ida_hexrays.cot_last:
                return item.ea == ea
            return False
        return False

    @classmethod
    def graft(cls, func, *calls):
        '''Return an ``ida_hexrays.cfunc_t`` for the function `func` with the target of each call specified by `calls` grafted onto it decompilation.'''
        mba = code.graft_calls(func, *calls)
        maturity, scope = mba.maturity, (code.address(mba), mba.maturity)
        try:
            result = cls.decompile(mba)

        # If we got any kind of exception, then reclaim any temporary registers
        # that we allocated and re-raise it.
        except Exception as exception:
            reclaimed = processors.hexrays.register.reclaim(scope)
            raise exception

        # First we change the scope of all the grafted scratch registers so that
        # they can be resolved from the correct microcode maturity. Then we can
        # grab the scope for the result so that we can identify its registers.
        rescoped = processors.hexrays.register.rescope(result.mba, maturity)
        scope = result.mba.entry_ea, result.mba.maturity

        # Now we can use the current scope and register a weakref callback for
        # the result so that we can release the scratch registers whenever
        # the microcode for the result goes out of scope and is destroyed.
        Frelease = functools.partial(processors.hexrays.register.reclaim, scope)
        weakref.finalize(result, Frelease)

        # Before returning the result, we need to go through the variables and
        # find any without a name. To mirror the decompiler, we generate a name
        # for the scratch variable using the index of the variable.
        lvars = variables(result)
        renamed = [index for index in range(lvars.size()) if not lvars[index].name]
        for index in renamed:
            lvars[index].name = "v{:d}".format(index)
        renamed and result.refresh_func_ctext()
        return result

class list(object):
    """
    This namespace is for interacting with the different list types that are used
    by the decompiler to represent a set of registers and memory locations. The
    following types are supported by this namespace:

        ``ida_hexrays.mlist_t`` - registers and memory locations
        ``ida_hexrays.rlist_t`` - registers
        ``ida_hexrays.ivlset_t`` - memory
        ``register_t`` - register
        ``partialregister_t`` - register slice
        ``location_t`` - memory location

    Each supported type can be used interchangeably throughout this namespace.
    """

    def __new__(cls, mba, container):
        if isinstance(container, (ida_hexrays_types.mlist_t, ida_hexrays_types.rlist_t, ida_hexrays_types.ivlset_t)):
            return {item for item in cls.__iterate__(mba, container)}
        elif isinstance(container, types.unordered):
            return cls.encode(container)
        raise exceptions.InvalidParameterError(u"{:s}(...) : Unable to encode the specified container ({!s}) due to being of an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), container, container.__class__))

    @classmethod
    def copy(cls, list):
        '''Return a copy of the ``ida_hexrays.mlist_t`` specified by `list`.'''
        result = ida_hexrays.mlist_t()
        encoded = list if isinstance(list, ida_hexrays_types.mlist_t) else cls.encode(list)
        result.add(encoded)
        return result

    @classmethod
    def __iterate__(cls, mba, container):
        '''Yield each register or location within the specified `container` belonging to the microcode `mba`.'''
        registers, memory = ida_hexrays.rlist_t(), ida_hexrays.ivlset_t()
        region, fn = mba.get_lvars_region(), idaapi.get_func(mba.entry_ea)
        Fregion = functools.partial(interface.function.frame_offset, fn)
        rleft, rright = region.off, region.off + region.size

        # if its an mlist, then recurse through memory locations and registers.
        if isinstance(container, ida_hexrays_types.mlist_t):
            registers.add(container.reg), memory.add(container.mem)
            Fiterate = functools.partial(cls.__iterate__, mba)
            iterable = itertools.chain(*map(Fiterate, [registers, memory]))

        # if it is a register list, then copy it before yielding each one.
        elif isinstance(container, ida_hexrays_types.rlist_t):
            registers.add(container)
            iterable = microarchitecture.by_rlist(registers)

        # if it's an interval, then copy it and yield an `interface.location_t`.
        elif isinstance(container, ida_hexrays_types.ivlset_t):
            memory.add(container)
            iterable = utils.imap(memory.getivl, range(memory.nivls()))
            iterable = ((rleft <= ivl.off < rright, ivl.off, ivl.size) for ivl in iterable)
            translated = ((inside, Fregion(ioff - rleft), ioff, isize) for inside, ioff, isize in iterable)
            iterable = (interface.location_t(roff if inside else ioff, isize) for inside, roff, ioff, isize in translated)

        # if it is any other supported location or an unordered collection, then
        # encode it and iterate through the result.
        elif isinstance(container, ida_hexrays_types.hexrays_mlist_types) or isinstance(container, types.unordered):
            iterable = cls.__iterate__(mba, cls.encode(container))

        # otherwise it's an unsupported type and we need to raise an exception.
        else:
            raise exceptions.InvalidParameterError(u"{:s}.__iterate__(...) : Unable to iterate through the specified container ({!s}) due to being of an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), container, container.__class__))
        return iterable

    @classmethod
    def encode(cls, items):
        '''Return an ``ida_hexrays.mlist_t`` containing the registers or locations specified by `items`.'''
        result = ida_hexrays.mlist_t()

        # if we were given a native list type, then just go ahead and add it.
        if isinstance(items, ida_hexrays_types.mlist_t):
            result.add(items)
        elif isinstance(items, ida_hexrays_types.rlist_t):
            result.add(items)
        elif isinstance(items, ida_hexrays_types.ivlset_t):
            result.mem.add(items)

        # if we were given a single interval, then add it as a memory location.
        elif isinstance(items, ida_hexrays_types.ivl_t):
            result.add(items)

        # if we were given a register or partial, then add that to the result.
        elif isinstance(items, (interface.register_t, interface.partialregister_t)):
            selected = microarchitecture.select_partial(items)
            size, _ = divmod(selected.bits, 8) if isinstance(selected, interface.partialregister_t) else (selected.size, 0)
            mreg = processors.hexrays.register.id(selected)
            result.add(mreg, size)
            return result

        # if it was a `location_t`, then add it as a memory location.
        # FIXME: check if we can resolve the register before exceptioning.
        elif isinstance(items, interface.location_t):
            offset, size = items
            if not isinstance(offset, types.integer):
                raise exceptions.InvalidParameterError(u"{:s}.encode(...) : Unable to encode the register-relative location ({!s}) because its memory location cannot be resolved.".format('.'.join([__name__, cls.__name__]), items))
            result.addmem(offset, size)

        # if it was a value-interval, then add its register or its memory location.
        elif isinstance(items, ida_hexrays_types.vivl_t):
            if items.is_reg():
                result.add(items.get_reg(), items.size)
            elif items.is_stkoff():
                result.addmem(items.get_stkoff(), items.size)
            else:
                raise exceptions.InvalidParameterError(u"{:s}.encode(...) : Unable to encode the specified value-interval ({!s}) because it is undefined.".format('.'.join([__name__, cls.__name__]), items))
            return result

        # if it is an unordered collection, then add each one to the result.
        elif isinstance(items, types.unordered):
            for item in items:
                result.add(cls.encode(item))
            return result

        # it the item was unsupported, then raise an exception and abort.
        else:
            raise exceptions.InvalidParameterError(u"{:s}.encode(...) : Unable to encode the specified item ({!s}) due to it being of an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), items, items.__class__))
        return result

    @classmethod
    def decode(cls, mba, list):
        '''Return the registers and locations from the specified `list`.'''
        encoded = cls.encode(list)
        return {item for item in cls.__iterate__(mba, encoded)}

    @classmethod
    def has(cls, list, item):
        '''Return whether the specified `list` contains the register, location, or list in `item`.'''
        target, encoded = map(cls.encode, [list, item])
        return target.includes(encoded)

    @classmethod
    def overlaps(cls, list, item):
        '''Return whether the specified `list` shares any register or location with the register, location, or list in `item`.'''
        target, encoded = map(cls.encode, [list, item])
        return target.has_common(encoded)

    @classmethod
    def union(cls, list, item):
        '''Return an ``ida_hexrays.mlist_t`` for the union of the specified `list` and `item`.'''
        target, encoded = map(cls.encode, [list, item])
        target.add(encoded)
        return target

    @classmethod
    def difference(cls, list, other):
        '''Return an ``ida_hexrays.mlist_t`` of the specified `list` with the `other` list removed from it.'''
        target, encoded = map(cls.encode, [list, other])
        target.sub(encoded)
        return target

    @classmethod
    def intersection(cls, list, item):
        '''Return an ``ida_hexrays.mlist_t`` for the intersection of the specified `list` and `item`.'''
        target, encoded = map(cls.encode, [list, item])
        target.intersect(encoded)
        return target

    @classmethod
    def empty(cls, list):
        '''Return whether the specified `list` is empty.'''
        encoded = cls.encode(list)
        return encoded.empty()

    @classmethod
    def count(cls, list):
        '''Return the number of registers and memory locations represented by the specified `list`.'''
        encoded = cls.encode(list)
        return encoded.reg.count() + encoded.mem.nivls()

    @classmethod
    def registers(cls, list):
        '''Return the ``ida_hexrays.rlist_t`` containing only the registers from the specified `list`.'''
        encoded = cls.encode(list)
        result = ida_hexrays.rlist_t()
        result.add(encoded.reg)
        return result

    @classmethod
    def memory(cls, list):
        '''Return the ``ida_hexrays.ivlset_t`` containing only the memory locations from the specified `list`.'''
        encoded = cls.encode(list)
        result = ida_hexrays.ivlset_t()
        result.add(encoded.mem)
        return result

    @classmethod
    def translate(cls, list, bounds, delta):
        '''Return an ``ida_hexrays.mlist_t`` of the `list` with the memory locations inside of `bounds` translated by the specified `delta`.'''
        left, right = bounds.bounds if isinstance(bounds, interface.location_t) else bounds
        region, target = (ida_hexrays.ivl_t(left + offset, right - left) for offset in [0, delta])
        result, inside = cls.difference(cls.difference(list, region), target), cls.memory(cls.intersection(list, region))
        for index in range(inside.nivls()):
            interval = inside.getivl(index)
            result.mem.add(interval.off + delta, interval.size)
        return result

    @classmethod
    def equals(cls, this, that):
        '''Return whether the specified `this` and `that` represent the exact same set of registers and locations.'''
        this, that = map(cls.encode, [this, that])
        return this == that

    @classmethod
    def has_memory(cls, list):
        '''Return whether the specified `list` contains any memory locations.'''
        encoded = cls.encode(list)
        return encoded.has_memory()

    @classmethod
    def has_registers(cls, list):
        '''Return whether the specified `list` contains any registers.'''
        encoded = cls.encode(list)
        memory = ida_hexrays.mlist_t()
        memory.mem.add(encoded.mem)
        return encoded != memory

    @classmethod
    def repr(cls, list):
        '''Return the canonical string representation for the specified `list`.'''
        encoded = cls.encode(list)
        return encoded.dstr()

class chain_visitor_t(ida_hexrays.chain_visitor_t):
    """
    This class is a helper based on the ``ida_hexrays.chain_visitor_t`` class
    that executes a callable for the items from ``ida_hexrays.graph_chains_t``.
    Its purpose is specifically to assist with collecting information from the
    chains for a function.

    If the specified callable has a minimum of two explicit parameters, it
    will be called with the block number and the chain for that block. If it
    is called with one parameter, then only the chain parameter will be used.
    """
    def __init__(self, callable, *args, **kwds):
        super(chain_visitor_t, self).__init__()

        # grab the function and its code type, then count its positional
        # parameters.
        function = utils.pycompat.function.extract(callable)
        code = utils.pycompat.function.code(function)
        defaults = utils.pycompat.function.defaults(function)
        count = utils.pycompat.code.argcount(code)
        count -= len(defaults) if defaults else 0
        count -= 1 if isinstance(callable, types.method) else 0

        # build a shim that calls the specified `callable` with the right number
        # of the natural parameters for the visitor class instance.
        if count > 1:
            F = lambda nblock, chain: callable(nblock, chain, *args, **kwds)
        elif count:
            F = lambda nblock, chain: callable(chain, *args, **kwds)
        else:
            F = lambda nblock, chain: callable(*args, **kwds)
        self.callable = F

    def visit_chain(self, nblock, chain):
        res = self.callable(nblock, chain)
        if isinstance(res, types.bool):
            return 0 if res else 1
        elif isinstance(res, types.integer):
            return res
        elif res is None:
            return 0
        return 0 if res else 1

class snippet(object):
    """
    This namespace is for interacting with any microcode that is produced by the
    decompiler as an ``ida_hexrays.mba_t``. A snippet is used to describe a list
    of `interface.bounds_t`, or is accessible from some of the other decompiler
    types such as ``ida_hexrays.mblock_t``. It provides similar functionality to
    the `code` namespace, but is different in that it is intended to be used
    with microcode that is not guaranteed to belong to a function.

    Many functions within this namespace assume that they are given a proper
    ``ida_hexrays.mba_t`` rather than extracting the address and decompiling
    it as performed by the `code` namespace. When fetching a snippet of
    microcode from any of the supported types, the implementation will always
    try to return the ``ida_hexrays.mba_t`` that is available in its parameter.
    Each function takes care to avoid decompiling anything that is unnecessary.
    """

    def __new__(cls, snippet):
        '''Return the ``ida_hexrays.mba_t`` for the specified microcode `snippet`.'''
        if isinstance(snippet, ida_hexrays_types.mba_t):
            return snippet

        # if we were given a function, then we can extract it pretty easily.
        elif isinstance(snippet, (ida_hexrays_types.cfunc_t, ida_hexrays_types.cfuncptr_t)):
            return snippet.mba

        # types that represent microcode in different ways.
        elif isinstance(snippet, ida_hexrays_types.mblock_t):
            return snippet.mba
        elif isinstance(snippet, ida_hexrays_types.mbl_graph_t):
            return snippet.mba
        elif isinstance(snippet, ida_hexrays_types.codegen_t):
            return snippet.mba

        # visual disassembler user interface
        elif isinstance(snippet, ida_hexrays_types.vdui_t):
            return snippet.mba

        # a reference to an lvar.
        elif isinstance(snippet, ida_hexrays_types.var_ref_t):
            return snippet.mba

        # micro-operations (mops)
        elif isinstance(snippet, (ida_hexrays_types.lvar_ref_t, ida_hexrays_types.stkvar_ref_t, ida_hexrays_types.scif_t)):
            return snippet.mba
        raise exceptions.InvalidTypeOrValueError(u"{:s}({!r}) : Unable to fetch the microcode from a snippet using an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), snippet, snippet.__class__))

    @classmethod
    def copy(cls, mba):
        '''Return a deep-copy of the microcode specified by `mba`.'''
        mcode = cls(mba)
        bytes = mcode.serialize()
        return ida_hexrays.mba_t.deserialize(bytes)

    @classmethod
    def ready(cls, mba, *maturity):
        '''Return the microcode specified by `mba` with its use-def lists ready to be accessed and at the given `maturity`.'''
        Fget_code = cls.maturity if maturity else cls
        mcode, changes = Fget_code(mba, *maturity), 0
        for mblock in map(mcode.get_mblock, range(mcode.qty)):
            if hasattr(mblock, 'mark_lists_dirty'):
                mblock.mark_lists_dirty()
            changes += mblock.make_lists_ready()
        return mcode

    @classmethod
    def graph(cls, mba):
        '''Return the ``ida_hexrays.mbl_graph_t`` dataflow graph for the microcode specified by `mba`.'''
        mbr = cls(mba)
        if mbr.maturity < ida_hexrays.MMAT_LOCOPT:
            ok = mbr.build_graph()
        else:
            ok = ida_hexrays.MERR_OK

        # Now we'll try to get the dataflow graph so we can return it.
        graph = mbr.get_graph() if ok == ida_hexrays.MERR_OK else None
        if graph and ok == ida_hexrays.MERR_OK:
            return graph
        elif ok == ida_hexrays.MERR_OK:
            raise exceptions.DecompilerError(u"{:s}.graph({:#x}) : Unable to get a dataflow graph for the microcode at the specified address ({:#x}).".format('.'.join([__name__, snippet.__name__, cls.__name__]), snippet.address(mbr), snippet.address(mbr)))
        raise exceptions.DecompilerError(u"{:s}.graph({:#x}) : Unable to build a dataflow graph for the microcode at the specified address ({:#x}) due to an error ({:d}).".format('.'.join([__name__, snippet.__name__, cls.__name__]), snippet.address(mbr), snippet.address(mbr), ok))

    @classmethod
    def address(cls, mba):
        '''Return the address of the entry point for the microcode specified by `mba`.'''
        res = mba if isinstance(mba, ida_hexrays_types.mba_t) else cls(mba)
        return res.entry_ea

    @classmethod
    def error(cls, mba, code):
        '''Return the description for the specified error `code` from the microcode specified by `mba`.'''
        merror = idaapi.as_signed(code, 32)
        mcode = mba if isinstance(mba, ida_hexrays_types.mba_t) else cls(mba)
        res = ida_hexrays.get_merror_desc(merror, mcode)
        return utils.string.of(res)

    @classmethod
    @contextlib.contextmanager
    def flags(cls, mba, *flags, **flags2):
        '''Apply the specified `flags` to the microcode `mba`, restoring the originals on exit.'''
        mcode, attributes = cls(mba), ['get_mba_flags', 'clr_mba_flags', 'set_mba_flags']
        [flags1] = flags if flags else [(0, 0)]
        [flags2] = [flags2.get('flags2', (0, 0))]

        # pair up the flags we were given as parameters.
        Fpaired = lambda integer: (integer, integer) if isinstance(integer, types.integer) else integer
        flags = [pair for pair in map(Fpaired, [flags1, flags2])]
        formats = ["{:s}".format, "{:s}2".format]

        # collect a table for all of our getters/setters/clearers.
        accessors = []
        for maskvalue, format in zip(flags, formats):
            Fattributes = operator.attrgetter(*map(format, attributes))
            accessors.append((maskvalue, Fattributes))

        # start out by diligently saving all of our flags.
        flags, iterable = [], ((maskvalue, Fattributes(mcode)) for maskvalue, Fattributes in accessors)
        for (mask, _), (Fget_mba_flags, Fclr_mba_flags, Fset_mba_flags) in iterable:
            packed = (mask, idaapi.as_uint32(Fget_mba_flags()), (Fclr_mba_flags, Fset_mba_flags))
            flags.append(packed)

        # now we apply them to the microcode we were given.
        iterable = (([mask & ~value, mask & value], Fattributes(mcode)) for (mask, value), Fattributes in accessors)
        iterable = (((Fclr_mba_flags, Fset_mba_flags), map(idaapi.as_signed, values)) for values, (_, Fclr_mba_flags, Fset_mba_flags) in iterable)

        # down the road, not across the street...
        for Fvalues in itertools.starmap(zip, iterable):
            for F, value in Fvalues:
                F(value)
            continue

        # ...and give that microcode back to the caller.
        try:
            yield mcode

        # when they're done with it, then we just need to restore the flags.
        finally:
            iterable = (([mask & ~value, mask & value], Fmba_flags) for mask, value, Fmba_flags in flags)
            iterable = ((Fmba_flags, map(idaapi.as_signed, values)) for values, Fmba_flags in iterable)

            # down the vein, not across the wrist...
            [[F(value) for F, value in Fvalues] for Fvalues in itertools.starmap(zip, iterable)]
        return

    @classmethod
    def get(cls, ranges, *flags):
        '''Return the error code, the ``ida_hexrays.mba_t``, and error information generated from the boundaries specified in `ranges` with the given `flags` and requested `maturity` level.'''
        failure = ida_hexrays.hexrays_failure_t()
        if isinstance(ranges, idaapi.func_t):
            mbr, additional, maturity = ida_hexrays.mba_ranges_t(ranges), [], ida_hexrays.MMAT_LVARS
        elif isinstance(ranges, ida_hexrays.mba_ranges_t):
            if hasattr(ranges, 'is_snippet') and ranges.is_snippet():
                additional, maturity = ['DECOMP_NO_FRAME'], ida_hexrays.MMAT_GLBOPT3
            elif getattr(ranges, 'pfn', None):
                additional, maturity = [], ida_hexrays.MMAT_LVARS
            else:
                additional, maturity = ['DECOMP_NO_FRAME'], ida_hexrays.MMAT_GLBOPT3
            mbr = ranges
        elif isinstance(ranges, types.unordered):
            vector = interface.range.vector(ranges)
            mbr, additional, maturity = ida_hexrays.mba_ranges_t(vector), ['DECOMP_NO_FRAME'], ida_hexrays.MMAT_GLBOPT3
        else:
            raise exceptions.InvalidParameterError(u"{:s}.get({!r}) : Unable to determine the ranges for a microcode snippet using an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), ranges, ranges.__class__))

        # Figure out the default flags and maturity level if we weren't given
        # them as the extra parameters.
        iterable = (getattr(ida_hexrays, attribute, 0) for attribute in ['DECOMP_NO_WAIT', 'DECOMP_NO_CACHE', 'DECOMP_ALL_BLKS'] + additional)
        default_flags = functools.reduce(operator.or_, iterable, 0)
        iterable = itertools.chain(flags, [default_flags, maturity][len(flags) - 2:])
        [flags, mmat] = [item for item in iterable][:2]

        # Now we can generate the microcode for the `mba_ranges_t`, and then
        # we return it unless it failed.. in which case we return the failure.
        mba = ida_hexrays.gen_microcode(mbr, failure, None, flags, mmat)
        if failure.code == ida_hexrays.MERR_OK:
            return ida_hexrays.MERR_OK, mba, ()
        description = failure.desc()
        return failure.code, None, (failure.errea, utils.string.of(description))

    @classmethod
    def of(cls, ranges, *flags):
        '''Return an ``ida_hexrays.mba_t`` generated from the boundaries specified in `ranges` with the given `flags` and requested `maturity` level.'''
        failure = ida_hexrays.hexrays_failure_t()
        if isinstance(ranges, idaapi.func_t):
            mbr, additional, maturity = ida_hexrays.mba_ranges_t(ranges), [], ida_hexrays.MMAT_LVARS
            bounds = [interface.range.bounds(ranges)]
        elif isinstance(ranges, types.unordered):
            vector = interface.range.vector(ranges)
            mbr, additional, maturity = ida_hexrays.mba_ranges_t(vector), ['DECOMP_NO_FRAME'], ida_hexrays.MMAT_GLBOPT3
            iterable = (mbr.ranges[index] for index in range(mbr.ranges.size()))
            bounds = [interface.range.bounds(area) for area in iterable]
        else:
            raise exceptions.InvalidParameterError(u"{:s}.of({!r}) : Unable to determine the ranges for a microcode snippet using an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), ranges, ranges.__class__))

        # Figure out the default flags and maturity level if we weren't given
        # them as the extra parameters.
        iterable = (getattr(ida_hexrays, attribute, 0) for attribute in ['DECOMP_NO_WAIT', 'DECOMP_NO_CACHE', 'DECOMP_ALL_BLKS'] + additional)
        default_flags = functools.reduce(operator.or_, iterable, 0)
        iterable = itertools.chain(flags, [default_flags, maturity][len(flags) - 2:])
        [flags, mmat] = [item for item in iterable][:2]

        # Now we can generate the microcode for the `mba_ranges_t`, and then
        # check if it failed. Otherwise, we can just return it.
        mba = ida_hexrays.gen_microcode(mbr, failure, None, flags, mmat)
        if failure.code != ida_hexrays.MERR_OK:
            iterable = map("{:s}".format, bounds)
            parameter = "[{:s}]".format(', '.join(iterable))
            description = "{:#x} ({:s})".format(failure.errea, utils.string.of(failure.desc())) if hasattr(failure, 'desc') else "{:#x}".format(failure.errea)
            raise exceptions.DecompilerError(u"{:s}.of({!s}) : Unable to generate the microcode for the specified ranges due to an error ({:#x}) at {!s}.".format('.'.join([__name__, cls.__name__]), parameter, failure.code, description))
        return mba

    @classmethod
    def maturity(cls, mba, *maturity):
        '''Return the microcode specified by `mba` matured to the requested `maturity` level.'''
        mcode, [target] = cls.copy(mba), maturity if maturity else [ida_hexrays.MMAT_LVARS]
        return cls.immature.advance(mcode, target)

    @classmethod
    def warnings(cls, mba):
        '''Yield each warning that resulted from generating the microcode specified by `mba`.'''
        mblockarray = cls(mba)
        warns = mblockarray.notes
        copied = [(warns[index].ea, warns[index].id, warns[index].text) for index in range(warns.size())]
        for ea, id, text in copied:
            yield ea, id, utils.string.of(text)
        return

    class blocks(object):
        """
        This namespace is for interacting with the dataflow that the decompiler
        computes across every microcode block belonging to an ``ida_hexrays.mba_t``.
        Calling it yields each block and its serial (as the original function did),
        whilst its methods expose the use-def graph and the reaching/reached
        information for the microcode in its entirety.
        """

        def __new__(cls, mba):
            '''Yield each block and its ``ida_hexrays.mblock_t`` from the microcode specified by `mba`.'''
            mcode = snippet(mba)

            # We gather each block as a list before returning the iterator for them
            # since they appear pretty fucking fragile.
            mblocks = []
            for index in range(mcode.qty):
                mblock = mcode.get_mblock(index)
                mblocks.append((mblock.serial, mblock))
            return ((block, mblock) for block, mblock in mblocks)

        @classmethod
        def iterate(cls, mba, *blocks):
            '''Yield each microblock paired with a microinstruction for the specified `blocks` from the microcode `mba`.'''
            mcode = snippet(mba)
            ordered = cls.ordered(mcode, *blocks)
            for block in ordered:
                mblock = mcode.get_mblock(block)
                minsn, index = mblock.head, 0
                while minsn:
                    yield block, index, minsn
                    minsn, index = minsn.next, index + 1
                continue
            return

        @classmethod
        def ordered(cls, mba, *blocks):
            '''Return the specified `blocks` or every block from the microcode `mba` in their executed order.'''
            mcode, Fblock = snippet(mba), lambda mblock: mblock.serial if isinstance(mblock, ida_hexrays.mblock_t) else mblock
            if not blocks:
                return [block for block in range(mcode.qty)]

            # A serial or a block is the only one that is selected.
            [selection] = blocks
            if isinstance(selection, (types.integer, ida_hexrays_types.mblock_t)):
                iterable = [selection]

            # An ordered container keeps its order.
            elif isinstance(selection, types.ordered):
                iterable = selection

            # An unordered container is sorted by the serials.
            elif isinstance(selection, (types.set, types.frozenset, types.dictionary)):
                iterable = sorted(map(Fblock, selection))

            # Refuse a string, which is iterable but never holds any blocks.
            elif isinstance(selection, (types.string, types.bytes, types.bytearray)):
                raise exceptions.InvalidParameterError(u"{:s}.select({:#x}, {!r}) : Unable to select the blocks of the given microcode ({:#x}) from a string ({!s}).".format('.'.join([__name__, 'snippet', cls.__name__]), snippet.address(mcode), selection, snippet.address(mcode), selection.__class__))

            # Any other iterable, like a generator or a range, keeps its order.
            elif hasattr(selection, '__iter__'):
                iterable = selection

            # Refuse anything else, as it does not select any of the blocks.
            else:
                raise exceptions.InvalidParameterError(u"{:s}.select({:#x}, {!r}) : Unable to select the blocks of the given microcode ({:#x}) due to the selection being an unsupported type ({!s}).".format('.'.join([__name__, 'snippet', cls.__name__]), snippet.address(mcode), selection, snippet.address(mcode), selection.__class__))

            # Keep the first occurrence of each block, in the order selected.
            return variables.chains.unique(map(Fblock, iterable))

        @classmethod
        def interior(cls, mba, *blocks):
            '''Return the specified `blocks` or every block from the microcode `mba` other than its entry and its exit.'''
            mcode = snippet(mba)
            res, entryexit = [], {0, mcode.qty - 1}
            for block in cls.ordered(mcode, *blocks):
                if block not in entryexit:
                    res.append(block)
                continue
            return res

        @classmethod
        def at(cls, mba, ea):
            '''Return the serial of the block in `mba` that contains the address `ea`.'''
            for block, mblock in cls(mba):
                if mblock.start <= ea < mblock.end:
                    return block
                continue
            raise exceptions.MicroBlockNotFoundError(u"{:s}.at({:#x}, {:#x}) : Unable to find a block containing the specified address.".format('.'.join([__name__, cls.__name__]), snippet.address(mba), ea))

        @classmethod
        def id(cls, mba, block):
            '''Return the serial of the given `block` from the microcode specified by `mba`.'''
            mcode = snippet(mba)
            if isinstance(block, ida_hexrays_types.mblock_t):
                if hasattr(block, 'mba') and int(block.mba.this) == int(mcode.this):
                    return block.serial

                # If it's not the same mba, then we need to bitch about it.
                ea = snippet.address(mcode)
                raise exceptions.InvalidParameterError(u"{:s}.id({:#x}, {!r}) : The specified block ({:#x}) does not belong to the given microcode ({:#x}).".format('.'.join([__name__, cls.__name__]), ea, block, int(block.this), ea))

            # If we were given a coordinate, then its first item is the block
            # which can be either the block number or the `mblock_t` itself.
            elif isinstance(block, types.tuple):
                candidate, _ = [item for item in itertools.chain(block, [None, None])][:2]
                id = candidate.serial if isinstance(candidate, ida_hexrays_types.mblock_t) else candidate
                if isinstance(candidate, ida_hexrays_types.mblock_t):
                    owned = hasattr(candidate, 'mba') and int(candidate.mba.this) == int(mcode.this)
                else:
                    owned = True

                # If the serial is in-bounds and its block is from the same
                # microcode, then the serial is the id that we were asked for.
                if isinstance(id, types.integer) and owned and 0 <= id < mcode.qty:
                    return id

                # Otherwise, the coordinate does not choose a block from it.
                ea = snippet.address(mcode)
                raise exceptions.InvalidParameterError(u"{:s}.id({:#x}, {!r}) : The block ({!r}) from the specified coordinate ({!r}) does not index a block from the given microcode ({:#x}).".format('.'.join([__name__, cls.__name__]), ea, block, candidate, block, ea))

            # If we were given a microinstruction, then search for it.
            elif isinstance(block, ida_hexrays_types.minsn_t):
                identity = int(block.this)

                # FIXME: O(n)
                for id in range(mcode.qty):
                    mblock = mcode.get_mblock(id)
                    minsn = mblock.head
                    while minsn:
                        if int(minsn.this) == identity:
                            return id
                        minsn = minsn.next
                    continue

                # If we couldn't find the block for the instruction, then abort.
                ea = snippet.address(mcode)
                raise exceptions.MicroBlockNotFoundError(u"{:s}.id({:#x}, {!r}) : Unable to locate the specified microinstruction ({!r}) within the given microcode ({:#x}).".format('.'.join([__name__, cls.__name__]), ea, block, processors.hexrays.instruction_t(block), ea))

            # If we were given an integer, then validate it before returning.
            elif isinstance(block, types.integer):
                if 0 <= block < mcode.qty:
                    return block

                # If the block number was invalid, then throw up an exception.
                ea = snippet.address(mcode)
                raise exceptions.InvalidParameterError(u"{:s}.id({:#x}, {:d}) : Unable to resolve the block at the specified index ({:d}) due to being out of bounds ({:d}..{:d}).".format('.'.join([__name__, cls.__name__]), ea, block, block, 0, mcode.qty))

            # Otherwise we abort everything since we have no idea what this was.
            ea = snippet.address(mcode)
            raise exceptions.InvalidParameterError(u"{:s}.id({:#x}, {!r}) : Unable to resolve the specified block due to its type ({!s}) being unsupported.".format('.'.join([__name__, cls.__name__]), ea, block, block.__class__))

        @classmethod
        def successors(cls, mba, block):
            '''Return the blocks that directly succeed the `block` from the microcode specified by `mba`, in order.'''
            mcode, id = snippet(mba), block.serial if isinstance(block, ida_hexrays.mblock_t) else block
            mblock = mcode.get_mblock(id)
            return [successor for successor in mblock.succset]

        @classmethod
        def predecessors(cls, mba, block):
            '''Return the blocks that directly precede the `block` from the microcode specified by `mba`, in order.'''
            mcode, id = snippet(mba), block.serial if isinstance(block, ida_hexrays.mblock_t) else block
            mblock = mcode.get_mblock(id)
            return [predecessor for predecessor in mblock.predset]

        @classmethod
        def maydefs(cls, mba, *blocks):
            '''Return the ``ida_hexrays.mlist_t`` of locations that might be defined by every block or the specified `blocks` from the microcode `mba`.'''
            mcode, result = snippet(mba), ida_hexrays.mlist_t()
            for block in cls.ordered(mcode, *blocks):
                mblock = mcode.get_mblock(block)

                # Grab each block's list while we are adding it since reading a
                # temporary list after it's freed can error out (INTERR 50313).
                listed = snippet.block.maydefs(mblock)
                result.add(listed)
            return result

        @classmethod
        def mustdefs(cls, mba, *blocks):
            '''Return the ``ida_hexrays.mlist_t`` of locations that will be defined by every block or the specified `blocks` from the microcode `mba`.'''
            mcode, result = snippet(mba), ida_hexrays.mlist_t()
            for block in cls.ordered(mcode, *blocks):
                mblock = mcode.get_mblock(block)

                # Grab each block's list while we are adding it since reading a
                # temporary list after it's freed can error out (INTERR 50313).
                listed = snippet.block.mustdefs(mblock)
                result.add(listed)
            return result

        @classmethod
        def mayuses(cls, mba, *blocks):
            '''Return the ``ida_hexrays.mlist_t`` of locations that might be used by every block or the specified `blocks` from the microcode `mba`.'''
            mcode, result = snippet(mba), ida_hexrays.mlist_t()
            for block in cls.ordered(mcode, *blocks):
                mblock = mcode.get_mblock(block)

                # Grab each block's list while we are adding it since reading a
                # temporary list after it's freed can error out (INTERR 50313).
                listed = snippet.block.mayuses(mblock)
                result.add(listed)
            return result

        @classmethod
        def mustuses(cls, mba, *blocks):
            '''Return the ``ida_hexrays.mlist_t`` of locations that will be used by every block or the specified `blocks` from the microcode `mba`.'''
            mcode, result = snippet(mba), ida_hexrays.mlist_t()
            for block in cls.ordered(mcode, *blocks):
                mblock = mcode.get_mblock(block)

                # Grab each block's list while we are adding it since reading a
                # temporary list after it's freed can error out (INTERR 50313).
                listed = snippet.block.mustuses(mblock)
                result.add(listed)
            return result

        @classmethod
        def spanning(cls, mba, callable):
            '''Return the keys that the specified `callable` returns for operands of more than one block from the microcode `mba`.'''
            mcode, occurrences = snippet(mba), {}

            # Collect the key of every operand of each block in the order of
            # discovery, and keep each key with the blocks it was found in.
            for block in range(mcode.qty):
                found = []
                snippet.block.apply_operands(mcode.get_mblock(block), lambda mop: found.append(callable(mop)))

                # Record the block of each key, skipping operands without one.
                for key in found:
                    if key is not None:
                        empty = {block for block in []}
                        collection = occurrences.setdefault(key, empty)
                        collection.add(block)
                    continue
                continue

            # Only the keys found in more than one block span them.
            return [key for key, blocks in occurrences.items() if len(blocks) > 1]

        @classmethod
        def reachable(cls, mba, *entry):
            '''Return the blocks from the microcode `mba` reachable from each `entry` block in their order of discovery.'''
            mcode = snippet(mba)

            # Collect the entry blocks we were given, preserving them in the
            # correct order and use them to initialize the queue.
            ordered = cls.ordered(mcode, *entry) if entry else [0]
            queue = [block for block in ordered]

            # Consume elements from the queue, walking forward from them and
            # colecting its successors in the order that it was discovered.
            result, seen = [], {block for block in []}
            while queue:
                block = queue.pop(0)

                # If we already processed this microblock, then skip it.
                if block in seen:
                    continue

                # Otherwise collect it and queue each of its successors.
                elif 0 <= block < mcode.qty:
                    result.append(block), seen.add(block)
                    queue.extend(cls.successors(mcode, block))
                continue
            return result

        @classmethod
        def shortest(cls, mba, source, destination):
            '''Return the shortest sequence of blocks connecting the `source` to the `destination` in the microcode specified by `mba`.'''
            Fblock = lambda mblock: mblock.serial if isinstance(mblock, ida_hexrays.mblock_t) else mblock
            source, destination = (block for block in map(Fblock, [source, destination]))

            # Create a queue that will crawl successors until the destination.
            mcode, queue, came = snippet(mba), [source], {source : source}
            while queue:
                block = queue.pop(0)
                if block == destination:
                    break

                # Discover each unvisited successor and record its predecessor.
                for successor in cls.successors(mcode, block):
                    if successor in came:
                        continue
                    came[successor] = block
                    queue.append(successor)
                continue

            # If we never reached the destination, then there is no new path.
            if destination not in came:
                return []

            # Walk the predecessors backwards from the destination.
            result, block = [destination], destination
            while block != source:
                block = came[block]
                result.append(block)
            return result[::-1]

        @classmethod
        def dominators(cls, mba, *blocks):
            '''Return the dominators shared by the specified `blocks` or the whole relation from the microcode `mba`.'''
            mcode, Fblock = snippet(mba), lambda mblock: mblock.serial if isinstance(mblock, ida_hexrays.mblock_t) else mblock
            entry, dominators = 0, {0 : {0}}

            # Grab each unique block reachable from the entrypoint in order.
            used, reachable = {id for id in []}, []
            for block in cls.reachable(mcode, entry):
                if block not in used:
                    reachable.append(block), used.add(block)
                continue

            # Seed every non-entry block with all of the reachable blocks.
            available = {block for block in reachable}
            for block in reachable:
                if block != entry:
                    dominators[block] = {candidate for candidate in reachable}
                continue

            # Go through each block and union it with its shared dominators
            # continuously until we can't do it anymore.
            changed = True
            while changed:
                changed = False
                for block in reachable:
                    if block == entry:
                        continue

                    # Grab the predecessors of the current microblock, and then
                    # merge it with all of the dominators.
                    predecessors = {predecessor for predecessor in cls.predecessors(mcode, block)} & available
                    iterable = (dominators[predecessor] for predecessor in predecessors)
                    shared = functools.reduce(operator.and_, iterable, available)

                    # Next we update the dominators for the current block.
                    updated = ({block} | shared) if predecessors else shared
                    if updated != dominators[block]:
                        dominators[block] = updated
                        changed = True
                    continue
                continue

            # If we were not given anything, then return the whole relation.
            # Otherwise, we figure out whether we were given a block id, mblock,
            # an ordered container, or an unordered container.
            [iterable] = blocks if blocks else [[]]
            if not blocks:
                return dominators
            elif isinstance(iterable, (types.integer, ida_hexrays_types.mblock_t)):
                selected = map(Fblock, [iterable])
            elif isinstance(iterable, types.ordered):
                selected = [block for block in map(Fblock, iterable)]
            elif isinstance(iterable, (types.unordered, types.dictionary)):
                selected = sorted(map(Fblock, iterable))
            else:
                ea = snippet.address(mcode)
                raise exceptions.InvalidParameterError(u"{:s}.dominators({:#x}{!s}) : Unable to resolve the specified blocks due to the selection being an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), ea, ", {!r}".format(iterable) if blocks else '', iterable.__class__))

            # Get an intersection of the blocks, and return their dominators.
            if selected:
                iterable = (dominators.get(id, {block for block in []}) for id in selected)
                return functools.reduce(operator.and_, iterable, available)
            return {block for block in []}

        @classmethod
        def postdominators(cls, mba, *blocks):
            '''Return the post-dominators shared by the specified `blocks` or the whole relation from the microcode `mba`.'''
            mcode, Fblock = snippet(mba), lambda mblock: mblock.serial if isinstance(mblock, ida_hexrays.mblock_t) else mblock
            virtualexit, postdominators = mcode.qty, {mcode.qty : {mcode.qty}}

            # Collect the reachable blocks and identify real exits as blocks
            # that have no successors. This way we can avoid the assumption that
            # a function exit will always exist at only one place in the code.
            forward = cls.reachable(mcode, 0)
            available = {block for block in forward}
            exits = [block for block in forward if not cls.successors(mcode, block)]
            sentinels = {block for block in exits}

            # Walk backwards from each exit looking for reachable exit blocks.
            used, reachable, queue = {block for block in []}, [], [block for block in exits]
            while queue:
                block = queue.pop(0)
                if block in used:
                    continue

                # Add whatever we were able to reach, and then queue up the
                # remaining predecessors to continue finding reachable blocks.
                reachable.append(block), used.add(block)
                iterable = filter(functools.partial(operator.contains, available), cls.predecessors(mcode, block))
                queue.extend(iterable)

            # Here we seed each post-dominator with a virtual-exit block. So,
            # basically the post-dominators are rooted at the virtual-exit block
            # which sits after a real exit. We already seeded the virtual-exit
            # block with itself when we initialized the `postdominators`.
            for block in reachable:
                postdominators[block] = {candidate for candidate in reachable} | {virtualexit}

            # Go through each block and union it with its post-dominators. The
            # post-dominators are the ones sitting above a "real" exit.
            changed, selected = True, {block for block in reachable} | {virtualexit}
            while changed:
                changed = False
                for block in reachable:
                    successors = {successor for successor in cls.successors(mcode, block)} & selected

                    # Treat the reachable successors for the current block as a
                    # predecessor. If the block is a sentinel then we include
                    # the virtual-exit block so that we support multiple exits.
                    sentineled = {virtualexit} if block in sentinels else {block for block in []}
                    predecessors = successors | sentineled

                    # Now we can use the predecessors to merge the blocks that
                    # are post-dominators for the blocks that are reachable.
                    iterable = (postdominators[predecessor] for predecessor in predecessors)
                    shared = functools.reduce(operator.and_, iterable, selected)

                    # Then we update the post-dominators for the current block.
                    updated = ({block} | shared) if predecessors else shared
                    if updated != postdominators[block]:
                        postdominators[block] = updated
                        changed = True
                    continue
                continue

            # Now we need to strip the virtual-exit block from the entire
            # relation so that an invalid block never leaks into any result.
            iterable = ((block, candidates) for block, candidates in postdominators.items() if block != virtualexit)
            postdominators = {block : candidates - {virtualexit} for block, candidates in iterable}

            # If we were not given any parameters, then return the whole thing.
            # Otherwise, we figure out whether we were given a block id, mblock,
            # an ordered container, or an unordered container.
            [iterable] = blocks if blocks else [[]]
            if not blocks:
                return postdominators
            elif isinstance(iterable, (types.integer, ida_hexrays_types.mblock_t)):
                selected = map(Fblock, [iterable])
            elif isinstance(iterable, types.ordered):
                selected = [block for block in map(Fblock, iterable)]
            elif isinstance(iterable, (types.unordered, types.dictionary)):
                selected = sorted(map(Fblock, iterable))
            else:
                ea = snippet.address(mcode)
                raise exceptions.InvalidParameterError(u"{:s}.postdominators({:#x}{!s}) : Unable to resolve the specified blocks due to the selection being an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), ea, ", {!r}".format(iterable) if blocks else '', iterable.__class__))

            # Get the intersection of every specified block so that we can
            # return the post-dominators that are common to all of them.
            if selected:
                iterable = (postdominators.get(id, {block for block in []}) for id in selected)
                return functools.reduce(operator.and_, iterable, available)
            return {block for block in []}

        @classmethod
        def postdominator(cls, mba, block, *relation):
            '''Return the immediate post-dominator of the microblock specified by `block` from the microcode `mba`.'''
            mcode, empty = snippet(mba), {id for id in []}

            # Ensure we were given a proper representation of a block.
            if not isinstance(block, (types.integer, ida_hexrays_types.mblock_t)):
                ea = snippet.address(mcode)
                raise exceptions.InvalidParameterError(u"{:s}.postdominator({:#x}, {!r}{:s}) : Unable to resolve the specified block due to it being an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), ea, block, ", {!r}".format(*relation) if relation else '', block.__class__))

            # Normalize the block to an microblock index.
            elif isinstance(block, ida_hexrays_types.mblock_t):
                block = block.serial

            # Use a precomputed post-dominator relation if we were given one.
            [relation] = relation if relation else [cls.postdominators(mcode)]
            strict = relation.get(block, empty) - {block}

            # Select the strict post-dominator that is closest to the block.
            iterable = (block for block in sorted(strict))
            filtered = ((block, relation[block]) for block in iterable if block in relation)
            selected = (block for block, relation in filtered if relation == strict)
            return builtins.next(selected, None)

        @classmethod
        def join(cls, mba, block, *relation):
            '''Return the immediate post-dominator of the specified `block` from the microcode `mba` or its exit block.'''
            mcode = snippet(mba)
            postdominator = cls.postdominator(mcode, block, *relation)
            if postdominator is None:
                return mcode.qty - 1
            return postdominator

        @classmethod
        def controls(cls, mba, blocks, *relation):
            '''Return the blocks that are control-dependent on the specified `blocks` from the microcode `mba`, optionally using a precomputed post-dominator `relation`.'''
            mcode, Fblock = snippet(mba), lambda mblock: mblock.serial if isinstance(mblock, ida_hexrays.mblock_t) else mblock

            # Figure out whether we were given a block id, an mblock, an ordered
            # container, or an unordered container of decision blocks.
            if isinstance(blocks, (types.integer, ida_hexrays_types.mblock_t)):
                selected = map(Fblock, [blocks])
            elif isinstance(blocks, types.ordered):
                selected = [block for block in map(Fblock, blocks)]
            elif isinstance(blocks, (types.unordered, types.dictionary)):
                selected = sorted(map(Fblock, blocks))
            else:
                ea = snippet.address(mcode)
                raise exceptions.InvalidParameterError(u"{:s}.controls({:#x}, {!r}{:s}) : Unable to resolve the specified blocks due to the selection being an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), ea, blocks, ", {!r}".format(relation[0]) if relation else '', blocks.__class__))

            # Use a precomputed post-dominator relation if we were given one.
            [relation] = relation if relation else [cls.postdominators(mcode)]

            # A block is considered control-dependent on a decision block when it
            # post-dominates a successor of the decision. So, we union this
            # across every specified block whilst preserving the order.
            seen, result = {block for block in []}, []
            for decision in selected:
                dominated = relation.get(decision, {block for block in []})
                for successor in cls.successors(mcode, decision):
                    for block in sorted(relation.get(successor, {block for block in []})):
                        if block not in seen and block == decision:
                            result.append(block), seen.add(block)
                        elif block not in seen and block not in dominated:
                            result.append(block), seen.add(block)
                        continue
                    continue
                continue
            return result

        @classmethod
        def seal_exit(cls, mba, *block):
            '''Add an explicit edge to the block that passes into the exit of the microcode `mba` unless it is the given `block`.'''
            mcode = snippet(mba)
            if len(block) > 1:
                raise exceptions.InvalidParameterError(u"{:s}.seal_exit({:#x}{:s}) : Unable to seal the exit of the specified microcode ({:#x}) due to an unsupported number of parameters ({:d}).".format('.'.join([__name__, 'snippet', cls.__name__]), snippet.address(mcode), ''.join(", {!r}".format(item) for item in block), snippet.address(mcode), len(block)))
            [selected] = block if block else [None]

            # New blocks always get inserted in front of the exit. So if the
            # block before the exit falls through, it would end up executing the
            # new blocks. If they read a temporary register that's not defined
            # on that path, then the decompiler treats it as an argument when
            # allocating variables. On both 32-bit (INTERR 51049) and 64-bit
            # (INTERR 52368), the register argument can't match its location.
            stop = mcode.get_mblock(mcode.qty - 1)
            predecessor = mcode.get_mblock(max(0, mcode.qty - 2))

            # Grab the instruction that closes the block, if there is one. We
            # also need to know if it's an external block, since those need to
            # be empty and we can't add a goto for them (INTERR 51814).
            closing = snippet.block.terminator(predecessor)
            external = predecessor.type == ida_hexrays.BLT_XTRN

            # If the block was given to us, then the caller is going to handle
            # its edge. If it's the entry block, then it also has to be empty
            # and we can't add anything to it (INTERR 51814).
            excluded = selected.serial if isinstance(selected, ida_hexrays.mblock_t) else selected
            if predecessor.serial in {excluded, 0}:
                return None

            # If the block has no successor, like when it ends with a call that
            # does not return, then there is no edge that we need to preserve.
            elif predecessor.type == ida_hexrays.BLT_0WAY:
                return None

            # If the block ends with a call that hasn't been analyzed, then the
            # call has to be the last instruction (INTERR 50864). We can't add a
            # goto after, so we put it in its own block and jump to the exit.
            elif not any([closing, external]) and predecessor.tail and ida_hexrays.must_mcode_close_block(predecessor.tail.opcode, predecessor.tail.d.empty()):
                return snippet.block.trampoline(predecessor, stop, predecessor.tail.ea)

            # If nothing closes the block, then it falls through into the exit
            # and we only need to add a goto. This includes any empty blocks.
            elif not any([closing, external]):
                return snippet.block.connect(predecessor, stop)

            # If it's a conditional branch, then it falls through when the
            # branch isn't taken. A goto can't follow the branch (INTERR 50864),
            # so we put it inside its own block that jumps to the exit.
            elif closing and ida_hexrays.is_mcode_jcond(closing.opcode):
                return snippet.block.trampoline(predecessor, stop, closing.ea)
            return None

        @classmethod
        def clone(cls, mba, target, ea, exit):
            '''Copy the interior blocks using the address `ea` from the `target` microcode in front of the exit of the microcode `mba` returning to the block specified by `exit`.'''
            mcode, processor = snippet(mba), processors.hexrays

            # Refuse a target without any interior blocks to clone.
            if target.qty < 3:
                raise exceptions.InvalidParameterError(u"{:s}.clone({:#x}, {:#x}, {:#x}, {!r}) : Unable to clone the given microcode ({:#x}) due it having no interior blocks ({:d}).".format('.'.join([__name__, 'snippet', cls.__name__]), snippet.address(mcode), snippet.address(target), ea, exit, snippet.address(target), target.qty))

            # Refuse an exit that is neither a block nor a block id.
            elif not isinstance(exit, (types.integer, ida_hexrays_types.mblock_t)):
                raise exceptions.InvalidParameterError(u"{:s}.clone({:#x}, {:#x}, {:#x}, {!r}) : Unable to clone the given microcode ({:#x}) with an exit of an unsupported type ({!s}).".format('.'.join([__name__, 'snippet', cls.__name__]), snippet.address(mcode), snippet.address(target), ea, exit, snippet.address(target), exit.__class__))

            # Refuse a block id that is not one of the blocks of the microcode.
            elif isinstance(exit, types.integer) and not 0 <= exit < mcode.qty:
                raise exceptions.InvalidParameterError(u"{:s}.clone({:#x}, {:#x}, {:#x}, {!r}) : Unable to clone the given microcode ({:#x}) with an exit block ({:d}) that is not from the microcode ({:#x}).".format('.'.join([__name__, 'snippet', cls.__name__]), snippet.address(mcode), snippet.address(target), ea, exit, snippet.address(target), exit, snippet.address(mcode)))

            # Resolve the exit first, since adding blocks can change its id.
            # Then add an empty block for each interior of the target. They all
            # need an address range, otherwise any goto instructions that we add
            # won't have an address either (INTERR 50795).
            destination = mcode.get_mblock(exit) if isinstance(exit, types.integer) else exit
            blockrefs, cloned = {}, []
            for block in cls.interior(target):
                new = snippet.block.new(mcode)
                new.start, new.end = ea, ea + 1
                blockrefs[block] = new.serial
                cloned.append((block, new))

            # Map the exit of the target to the destination, now that its block
            # id won't change anymore. The entry is always empty (INTERR 51814)
            # and wasn't cloned, so map it to the clone of the very first block.
            blockrefs[target.qty - 1] = destination.serial
            blockrefs[0] = blockrefs.get(1)

            # Copy the instructions from each block into its clone.
            for block, clone in cloned:
                snippet.block.copy(target.get_mblock(block), clone)

            # The branches and switches that we copied still use the block ids
            # from the target, so we need to change them to the new ones.
            for block, clone in cloned:
                snippet.rewrite_blockref(clone, blockrefs)

            # Add a goto to each clone that needs one in order to continue to
            # the same successor as the block that it was copied from.
            for block, clone in cloned:
                mblock = target.get_mblock(block)
                branches = processor.instruction.branches(clone.tail)

                # A branch already has its targets, so there's nothing to add.
                # Any other block will have a successor unless it ends with
                # something like a call that doesn't return.
                successors = [] if branches else mblock.succset
                iterable = (block for block in successors)
                successor = builtins.next(iterable, -1)

                # If there's a successor, then connect the clone to whichever
                # block has replaced it. Otherwise, there's nowhere to go.
                if successor in blockrefs:
                    snippet.block.connect(clone, blockrefs[successor])
                continue

            # The last clone is right before the exit of the microcode. So if it
            # ends with a conditional branch, then it goes to that exit instead
            # of the destination whenever the branch isn't taken.
            _, last = cloned[-1]
            closing = snippet.block.terminator(last)

            # To fix this, we need to jump with a goto to the destination. It
            # can't follow the branch (INTERR 50864), so it goes to its own.
            if closing and ida_hexrays.is_mcode_jcond(closing.opcode):
                snippet.block.trampoline(last, destination, ea)
            return cloned

    class slice(object):
        """
        This namespace is for computing program slices over the dataflow of an
        ``ida_hexrays.mba_t``. Where `snippet.blocks` is concerned with the
        control-flow between microcode blocks, this namespace is driven by the
        storage locations that a slice depends upon, resolving each of them to
        the blocks that define or use them.

        The functionality in this namespace returns a union of the locations
        that are required by or affected by the given criteria.
        """

        def __new__(cls, mba, *criteria):
            '''Return the blocks both required by and affected by the locations in `criteria` from the microcode specified by `mba`.'''
            required = cls.requires(mba, *criteria)
            affected = cls.affects(mba, *criteria)
            return cls.union(required, affected)

        @classmethod
        def requires(cls, mba, *criteria):
            '''Return the blocks that the locations in `criteria` depend upon in the microcode specified by `mba`.'''
            mcode = snippet(mba)
            writers = snippet.chain.writers(mcode, *criteria)
            requires = snippet.chain.requires(mcode, *criteria)
            unioned = cls.union(requires, writers)
            return cls.closed(mcode, unioned)

        @classmethod
        def affects(cls, mba, *criteria):
            '''Return the blocks that depend upon the locations in `criteria` in the microcode specified by `mba`.'''
            mcode = snippet(mba)
            readers = snippet.chain.readers(mcode, *criteria)
            affects = snippet.chain.affects(mcode, *criteria)
            controlled = cls.controlled(mcode, affects)
            unioned = cls.union(controlled, readers)
            return cls.closed(mcode, unioned)

        @classmethod
        def connects(cls, mba, source, sink):
            '''Return the blocks that connect the `source` locations to the `sink` locations in the microcode specified by `mba`.'''
            mcode = snippet(mba)
            affects = snippet.chain.affects(mcode, source)
            dependents = cls.controlled(mcode, affects)
            dependencies = snippet.chain.requires(mcode, sink)
            available = {block for block in dependencies}
            connected = [block for block in dependents if block in available]
            return cls.closed(mcode, connected)

        @classmethod
        def union(cls, blocks, additional):
            '''Return the specified `blocks` followed by any in `additional` while preserving their order.'''
            seen, result = {block for block in blocks}, [block for block in blocks]
            for block in additional:
                if block not in seen:
                    result.append(block), seen.add(block)
                continue
            return result

        @classmethod
        def reachable(cls, mba, blocks):
            '''Return the reachable blocks from the entry of the microcode specified by `mba` using only those in `blocks`.'''
            mcode, Fblock = snippet(mba), lambda mblock: mblock.serial if isinstance(mblock, ida_hexrays.mblock_t) else mblock
            Favailable = functools.partial(operator.contains, {block for block in map(Fblock, blocks)})
            seen, result, queue = {block for block in []}, [], [0]
            while queue:
                block = queue.pop(0)
                mblock = mcode.get_mblock(block if isinstance(block, types.integer) else block.serial)
                if block not in seen and Favailable(block):
                    seen.add(block), result.append(block)
                    successors = filter(Favailable, mblock.succset)
                    queue.extend(successors)
                continue
            return result

        @classmethod
        def controlled(cls, mba, blocks):
            '''Spread the condition `blocks` through the blocks they control from the microcode specified by `mba`.'''
            mcode, Fblock = snippet(mba), lambda mblock: mblock.serial if isinstance(mblock, ida_hexrays.mblock_t) else mblock

            # Collect the blocks we're given in order as the current selection.
            current, ordered = {block for block in []}, []
            for block in map(Fblock, blocks):
                if block not in current:
                    ordered.append(block), current.add(block)
                continue
            blocks = ordered

            # Collect each conditional and the blocks it post-dominates. These
            # are the blocks that are responsible for controlling the condition.
            conditionals = [block for block in range(mcode.qty) if mcode.get_mblock(block).nsucc() > 1]
            relation = snippet.blocks.postdominators(mcode)
            iterable = ((block, snippet.blocks.controls(mcode, block, relation)) for block in conditionals)
            controlled = {block : {item for item in controls} for block, controls in iterable}

            # Fold each block controlled by a condition into the slice. Then, we
            # reach into what those blocks define until there is nothing new.
            snapshot = not blocks
            while snapshot != blocks:
                snapshot = [block for block in blocks]
                for block in conditionals:
                    if block not in current:
                        continue

                    # Find the blocks that are controlling the current block. If
                    # there aren't any then we try the next conditional block.
                    affected = sorted(controlled[block] - current)
                    if not affected:
                        continue

                    # Add the controlling blocks to our list that we snapshot.
                    for id in affected:
                        if id not in current:
                            blocks.append(id), current.add(id)
                        continue

                    # Use all the memory locations that might be defined to add
                    # the next set of blocks that we affect.
                    iterable = ((id, mcode.get_mblock(id)) for id in affected)
                    maybe_defined = {id : snippet.block.maydefs(mblock) for id, mblock in iterable}
                    for id in snippet.chain.affects(mcode, maybe_defined):
                        if id not in current:
                            blocks.append(id), current.add(id)
                        continue
                    continue
                continue
            return blocks

        @classmethod
        def guards(cls, mba, *criteria):
            '''Return the branch blocks whose condition controls whether the blocks holding the locations in `criteria` are executed in the microcode specified by `mba`.'''
            mcode = snippet(mba)

            # Resolve the criteria to the blocks that actually hold them.
            targets = {block for mlist, block in snippet.chain.seeds(mcode, *criteria)}

            # Grab all of the conditionals by checking the number of successors.
            conditionals = [block for block in range(mcode.qty) if mcode.get_mblock(block).nsucc() > 1]

            # Use the postdominators from the microcode, and gather all of the
            # controlling blocks so that we can look them up on the spot.
            relation = snippet.blocks.postdominators(mcode)

            # Keep each conditional whose decision controls one of the targets.
            result = []
            for decision in conditionals:
                controlled = {block for block in snippet.blocks.controls(mcode, decision, relation)}
                if controlled & targets:
                    result.append(decision)
                continue
            return result

        @classmethod
        def input(cls, mba, blocks):
            '''Return the locations used by the specified `blocks` from the microcode `mba` but never defined by them (inputs).'''
            mcode = snippet(mba)
            selected = snippet.blocks.ordered(mcode, blocks)
            used = snippet.blocks.mayuses(mcode, selected)
            defined = snippet.blocks.maydefs(mcode, selected)
            used.sub(defined)
            return used

        @classmethod
        def output(cls, mba, blocks):
            '''Return the locations defined by the given `blocks` from the microcode specified by `mba` that are used by blocks outside of them (outputs).'''
            mcode = snippet(mba)
            region = {block for block in snippet.blocks.ordered(mcode, blocks)}

            # Grab the maybe-defined memory lists from each microblock.
            defined = snippet.blocks.maydefs(mcode, region)

            # Grab the maybe-uses memory lists from each microblock that wasn't
            # selected. These are the external accesses that we will diff.
            exterior = [block for block in range(mcode.qty) if block not in region]
            external = snippet.blocks.mayuses(mcode, exterior)

            # The outputs are defined locations that are used externally. So, we
            # take the intersection of them and subtract that from the defined.
            removed = ida_hexrays.mlist_t()
            removed.add(defined)
            removed.sub(external)
            defined.sub(removed)
            return defined

        @classmethod
        def signature(cls, mba, blocks):
            '''Return a list of tuples composed of the name, type, and storage for the prototype of the slice over the given `blocks` from the microcode specified by `mba`.'''
            mcode = snippet(mba)

            # Define a table for looking up a specific type by its size.
            primitives = {
                0: idaapi.BT_VOID | idaapi.BTMT_SIZE0,
                1: idaapi.BT_VOID | idaapi.BTMT_SIZE12,
                2: idaapi.BT_UNK | idaapi.BTMT_SIZE12,
                4: idaapi.BT_VOID | idaapi.BTMT_SIZE48,
                8: idaapi.BT_UNK | idaapi.BTMT_SIZE48,
                16: idaapi.BT_VOID | idaapi.BTMT_SIZE128,
            }

            # Order the boundary storage with registers before stack by index.
            def order(storage):
                if isinstance(storage, interface.register_t):
                    return 0, storage.id, 0
                elif isinstance(storage, interface.partialregister_t):
                    return 0, storage.register.id, storage.position
                elif isinstance(storage, interface.location_t):
                    offset, _ = storage
                    return 1, offset if isinstance(offset, types.integer) else 0, 0
                return 2, 0, 0

            # Resolve the specified width to a primitive type or an array.
            def primitive(size):
                if size in primitives:
                    return idaapi.tinfo_t(primitives[size])

                # First figure out the largest power of size that can fit.
                iterable = ((choice, divmod(size, choice)) for choice in sorted(primitives)[::-1])
                candidates = (choice for choice, (_, remainder) in iterable if remainder == 0)
                element = next(candidates)

                # Then we use the element to create an array type descriptor.
                atd = idaapi.array_type_data_t()
                atd.base = 0
                atd.nelems, _ = divmod(size, element)
                atd.elem_type = idaapi.tinfo_t(primitives[element])

                # Finally we use the array type descriptor to build the type.
                result = idaapi.tinfo_t()
                if not result.create_array(atd):
                    raise exceptions.DisassemblerError(u"{:s}.signature({:#x}, {!s}) : Unable to describe a storage of {:d} byte{:s} as an array of integers with the calculated width ({:d}).".format('.'.join([__name__, cls.__name__]), snippet.address(mcode), blocks, size, '' if size == 1 else 's', element))
                return result

            # Capture the inputs and outputs from the microcode.
            inputs = sorted(list.decode(mcode, cls.input(mcode, blocks)), key=order)
            outputs = sorted(list.decode(mcode, cls.output(mcode, blocks)), key=order)

            # Then we calculate the result type for the first element.
            size = sum(storage.size for storage in outputs)
            iterable = (storage for storage in outputs)
            if not outputs:
                result = [(u'', primitive(size), None)]
            elif len(outputs) == 1:
                result = [(u'', primitive(size), next(iterable))]
            else:
                result = [(u'', primitive(size), [storage for storage in iterable])]

            # Finally we can finish up by appending each of the arguments.
            for storage in inputs:
                result.append(('', primitive(storage.size), storage))
            return result

        @classmethod
        def closed(cls, mba, blocks):
            '''Return the specified `blocks` closed into a connected, control-dependent region of the microcode `mba`.'''
            mcode, Fblock = snippet(mba), lambda block: block.serial if isinstance(block, ida_hexrays.mblock_t) else block

            # Grab all of the conditionals by checking the number of successors.
            iterable = ((block, mcode.get_mblock(block)) for block in range(mcode.qty))
            conditionals = [block for block, mblock in iterable if mblock.nsucc() > 1]

            # Use the postdominators from the microcode, and gather all of the
            # controlling blocks so that we can look them up on the spot.
            relations = snippet.blocks.postdominators(mcode)
            iterable = ((block, snippet.blocks.controls(mcode, block, relations)) for block in conditionals)
            controlled = {block : {item for item in controls} for block, controls in iterable}

            # Begin the region with the given blocks and repeatedly close over
            # it. Only stop when an iteration leaves the region unchanged.
            region = [block for block in map(Fblock, blocks)]
            seen = {block for block in region}
            snapshot = not seen
            while seen != snapshot:
                snapshot = {block for block in seen}

                # Keep every conditional that controls a block we are keeping.
                for block in conditionals:
                    if block not in seen and block in controlled and controlled[block] & seen:
                        region.append(block), seen.add(block)
                    continue

                # Connect blocks unable to reach the entry while continuing to
                # drop the ones having no path until the region stabilizes.
                entry, connected = 0, None
                while seen != connected:
                    connected = {block for block in seen}

                    # Figure out the blocks that can be reached from the entry,
                    # and save all of the ones that aren't in that list.
                    reaching = {block for block in cls.reachable(mcode, region)}
                    Funreachable = utils.fcompose(functools.partial(operator.contains, reaching), operator.not_)
                    for block in sorted(filter(Funreachable, region)):
                        path = snippet.blocks.shortest(mcode, entry, block)
                        additions = (id for id in path if id not in seen)
                        removals = (id for id in [block] if id in seen)
                        if path:
                            [(region.append(id), seen.add(id)) for id in additions]
                        else:
                            [(region.remove(id), seen.discard(id)) for id in removals]
                        continue
                    continue

                # Reseed each kept branch condition back through the list.
                conditions = {}
                for block in region:
                    mblock = mcode.get_mblock(block)
                    if mblock.nsucc() < 2:
                        continue

                    # The condition for a block is carried by its terminator.
                    terminator = snippet.block.terminator(mblock)
                    if not terminator:
                        continue

                    # Reseed whatever the terminator reads so that the inputs
                    # for the condition remain in the slice.
                    used = snippet.block.uses(mblock, terminator)
                    if not used.empty():
                        conditions[block] = used
                    continue

                # Fold the blocks that compute those conditions back into the
                # region so that it says closed over its dependent branches.
                for id in snippet.chain.requires(mcode, conditions):
                    if id not in seen:
                        region.append(id), seen.add(id)
                    continue
                continue
            return region

        class instruction(object):
            """
            This namespace isolates an instruction-granular program slice within
            the microcode of an ``ida_hexrays.mba_t``. It mirrors `snippet.slice`,
            but where that namespace returns the block serials of a slice, this one
            selects the participating microinstructions with `processors.hexrays`
            and isolates them, returning the resulting microcode. Calling it keeps
            the union of the instructions required by and affected by the `criteria`.
            """

            def __new__(cls, mba, criteria):
                '''Isolate the instructions both required by and affected by the locations in `criteria` within the microcode specified by `mba`.'''
                selection = processors.hexrays.chain.union(processors.hexrays.chain.requires(mba, snippet.slice.requires, criteria), processors.hexrays.chain.affects(mba, snippet.slice.affects, criteria))
                return processors.hexrays.slice.isolate(mba, selection)

            @classmethod
            def requires(cls, mba, criteria):
                '''Isolate the instructions that the locations in `criteria` depend upon within the microcode specified by `mba`.'''
                return processors.hexrays.slice.requires(mba, snippet.slice.requires, criteria)

            @classmethod
            def affects(cls, mba, criteria):
                '''Isolate the instructions that depend upon the locations in `criteria` within the microcode specified by `mba`.'''
                return processors.hexrays.slice.affects(mba, snippet.slice.affects, criteria)

            @classmethod
            def connects(cls, mba, source, sink):
                '''Isolate the instructions that connect the `source` locations to the `sink` locations within the microcode specified by `mba`.'''
                return processors.hexrays.slice.connects(mba, snippet.slice.affects, snippet.slice.requires, source, sink)

    class block(object):
        """
        This namespace provides a number of tools for interacting with a
        basic-block containing microcode. Each block sits below the microcode
        and contains a list of instructions. Each instruction is a container
        that contains the operands of the instruction. Calling it yields each
        microinstruction belonging to the block, whilst its methods expose its
        dataflow and provide ways to modify it.
        """

        def __new__(cls, mba, block, *index):
            '''Return the instructions for the given `block` from the microcode `mba` at the specified `index` (if provided).'''
            mcode = snippet(mba)
            id = snippet.blocks.id(mcode, block)
            instructions, minsn = [], mcode.get_mblock(id).head
            while minsn:
                instructions.append(minsn)
                minsn = minsn.next

            # If we were not given an index, then we return every instruction.
            if not index:
                return instructions

            # Map each microinstruction to its position, so that any of them
            # from the block can be used in place of the index for itself.
            [selection] = index
            positions = {int(minsn.this) : position for position, minsn in enumerate(instructions)}
            Fposition = lambda item: positions.get(int(item.this), item) if isinstance(item, ida_hexrays_types.minsn_t) else item

            # If we were given an index, then it can count from either end.
            if isinstance(selection, types.integer) and -len(instructions) <= selection < len(instructions):
                return instructions[selection]

            # If we were given a microinstruction, it must be from the block.
            elif isinstance(selection, ida_hexrays_types.minsn_t) and int(selection.this) in positions:
                return selection

            # If we were given a slice, then each end can be an index, nothing,
            # or a microinstruction from the block. Its step is just an index.
            elif isinstance(selection, types.slice) and all(isinstance(item, (types.integer, types.none)) for item in [Fposition(selection.start), Fposition(selection.stop), selection.step]) and selection.step != 0:
                return instructions[Fposition(selection.start) : Fposition(selection.stop) : selection.step]

            # Otherwise, the index does not choose anything from the block.
            raise exceptions.InvalidParameterError(u"{:s}({:#x}, {!r}, {!r}) : Unable to select any microinstructions from the microblock ({:d}) containing {:d} microinstruction{:s} using the specified index ({!r}).".format('.'.join([__name__, cls.__name__]), snippet.address(mcode), block, selection, id, len(instructions), '' if len(instructions) == 1 else 's', selection))

        @classmethod
        def at(cls, mba, ea):
            '''Return the instructions at the address specified by `ea` of the microcode `mba`.'''
            mcode, result = snippet(mba), []
            for mblock in map(mcode.get_mblock, range(mcode.qty)):
                block, minsn = mblock.serial, mblock.head
                while minsn:
                    if minsn.ea == ea:
                        result.append((block, minsn))
                    minsn = minsn.next
                continue
            return result

        @classmethod
        def new(cls, mba, *index, **flags):
            '''Create a new block at the specified `index` or before the exit block of the microcode specified by `mba`.'''
            mba = snippet(mba)
            block = mba.insert_block(*index if index else [mba.qty - 1])
            iterable = (flags.pop(key) for key in ['flag', 'flags'] if key in flags)
            res = next(iterable, ida_hexrays.MBL_FAKE)
            block.flags = res if isinstance(res, types.integer) else functools.reduce(operator.or_, res, 0)
            return block

        @classmethod
        def copy(cls, source, *destination):
            '''Copy every instruction from the block specified by `source` into the given `destination` block and return it.'''
            [mblock] = destination if destination else [cls.new(source.mba)]
            processor, minsn = processors.hexrays, source.head
            while minsn:
                new = processor.instruction.copy(minsn)
                mblock.insert_into_block(new, mblock.tail)
                minsn = minsn.next
            return mblock

        @classmethod
        def defs(cls, block, instruction, *maymust):
            '''Return the ``ida_hexrays.mlist_t`` of locations defined by the specified `instruction` from the given `block`.'''
            [access] = maymust if maymust else [ida_hexrays.MAY_ACCESS]
            return block.build_def_list(instruction, access)

        @classmethod
        def uses(cls, block, instruction, *maymust):
            '''Return the ``ida_hexrays.mlist_t`` of locations used by the specified `instruction` from the given `block`.'''
            [access] = maymust if maymust else [ida_hexrays.MAY_ACCESS]
            return block.build_use_list(instruction, access)

        @classmethod
        def maydefs(cls, block):
            '''Return the ``ida_hexrays.mlist_t`` of locations that might be defined by the given `block`.'''
            mblock, block = block, block.serial
            mblock.mark_lists_dirty(), mblock.make_lists_ready()
            result = ida_hexrays.mlist_t()
            result.add(mblock.maybdef)
            return result

        @classmethod
        def mustdefs(cls, block):
            '''Return the ``ida_hexrays.mlist_t`` of locations that will certainly be defined by the given `block`.'''
            mblock, block = block, block.serial
            mblock.mark_lists_dirty(), mblock.make_lists_ready()
            result = ida_hexrays.mlist_t()
            result.add(mblock.mustbdef)
            return result

        @classmethod
        def mayuses(cls, block):
            '''Return the ``ida_hexrays.mlist_t`` of locations that might be used by the given `block`.'''
            mblock, block = block, block.serial
            mblock.mark_lists_dirty(), mblock.make_lists_ready()
            result = ida_hexrays.mlist_t()
            result.add(mblock.maybuse)
            return result

        @classmethod
        def mustuses(cls, block):
            '''Return the ``ida_hexrays.mlist_t`` of locations that will certainly be used by the given `block`.'''
            mblock, block = block, block.serial
            mblock.mark_lists_dirty(), mblock.make_lists_ready()
            result = ida_hexrays.mlist_t()
            result.add(mblock.mustbuse)
            return result

        @classmethod
        def unused(cls, block):
            '''Return the ``ida_hexrays.mlist_t`` of locations that are defined but not used by the given `block`.'''
            mblock, block = block, block.serial
            mblock.mark_lists_dirty(), mblock.make_lists_ready()
            result = ida_hexrays.mlist_t()
            result.add(mblock.dnu)
            return result

        @classmethod
        def dead(cls, block):
            '''Return the ``ida_hexrays.mlist_t`` of locations that are dead at the entry of the given `block`.'''
            mblock, block = block, block.serial
            mblock.mark_lists_dirty(), mblock.make_lists_ready()
            result = ida_hexrays.mlist_t()
            result.add(mblock.dead_at_start)
            return result

        @classmethod
        def split(cls, block, instruction):
            '''Return a new block composed of the instructions that follow the specified `instruction` in the given `block`.'''
            mcode, mblock = snippet(block), block
            result = cls.new(mcode)
            collected, minsn = [], instruction.next
            while minsn:
                following = mblock.remove_from_block(minsn)
                collected.append(minsn)
                minsn = following

            # reinsert the collected instructions into the new block in the
            # same order that they were removed.
            for minsn in collected:
                result.insert_into_block(minsn, result.tail)
            return result

        @classmethod
        def trampoline(cls, block, destination, *ea):
            '''Insert a new block after the specified `block` that transfers execution to the given `destination` and returns it.'''
            mcode, mblock, block = snippet(block), block, block.serial
            description = ''.join(", {!r}".format(item) for item in ea)
            [address] = ea if len(ea) == 1 else [mblock.tail.ea if mblock.tail else mblock.start]

            # Refuse any block but the one before the exit, as the new block is
            # always inserted in front of the exit and would not be after it.
            if block != mcode.qty - 2:
                raise exceptions.InvalidParameterError(u"{:s}.trampoline({:d}, {!r}{:s}) : Unable to insert a trampoline after the given microblock ({:d}) as it is not the last block ({:d}) before returning.".format('.'.join([__name__, 'snippet', cls.__name__]), block, destination, description, block, mcode.qty - 2))

            # Refuse more than one address for the new block.
            elif len(ea) > 1:
                raise exceptions.InvalidParameterError(u"{:s}.trampoline({:d}, {!r}{:s}) : Unable to insert a trampoline after the given microblock ({:d}) due to an unsupported number of parameters ({:d}).".format('.'.join([__name__, 'snippet', cls.__name__]), block, destination, description, block, len(ea)))

            # Refuse a destination that is neither a block nor a block id.
            elif not isinstance(destination, (types.integer, ida_hexrays_types.mblock_t)):
                raise exceptions.InvalidParameterError(u"{:s}.trampoline({:d}, {!r}{:s}) : Unable to insert a trampoline after the given microblock ({:d}) to a destination that is an unsupported type ({!s}).".format('.'.join([__name__, 'snippet', cls.__name__]), block, destination, description, block, destination.__class__))

            # Refuse a block id that is not one of the blocks of the microcode.
            elif isinstance(destination, types.integer) and not 0 <= destination < mcode.qty:
                raise exceptions.InvalidParameterError(u"{:s}.trampoline({:d}, {!r}{:s}) : Unable to insert a trampoline after the given microblock ({:d}) to a destination ({:d}) that is not within the available blocks ({!s}) of the specified microcode ({:#x}).".format('.'.join([__name__, 'snippet', cls.__name__]), block, destination, description, block, destination, "{:d}..{:d}".format(0, mcode.qty), snippet.address(mcode)))

            # Resolve the destination before the insert renumbers the exit, and
            # give the new block the range of the instruction address. Then we
            # can connect it to the destination with a goto instruction.
            target = mcode.get_mblock(destination) if isinstance(destination, types.integer) else destination
            trampoline = cls.new(mcode)
            trampoline.start, trampoline.end = address, address + 1
            cls.connect(trampoline, target)
            return trampoline

        @classmethod
        def fallthrough(cls, block, destination, *ea):
            '''Make the specified `block` fall through to the `destination` and return the block that is holding the destination.'''
            mcode, mblock, block, processor = snippet(block), block, block.serial, processors.hexrays
            description = ''.join(", {!r}".format(item) for item in ea)

            # Refuse more than one address for a trampoline.
            if len(ea) > 1:
                raise exceptions.InvalidParameterError(u"{:s}.fallthrough({:d}, {!r}{:s}) : Unable to make the given microblock ({:d}) fall-through due to an unsupported number of parameters ({:d}).".format('.'.join([__name__, 'snippet', cls.__name__]), block, destination, description, block, len(ea)))

            # Refuse a destination that is neither a block nor a block id.
            elif not isinstance(destination, (types.integer, ida_hexrays_types.mblock_t)):
                raise exceptions.InvalidParameterError(u"{:s}.fallthrough({:d}, {!r}{:s}) : Unable to make the given microblock ({:d}) fall-through to a destination of an unsupported type ({!s}).".format('.'.join([__name__, 'snippet', cls.__name__]), block, destination, description, block, destination.__class__))

            # Refuse a block id that is not one of the blocks of the microcode.
            elif isinstance(destination, types.integer) and not 0 <= destination < mcode.qty:
                raise exceptions.InvalidParameterError(u"{:s}.fallthrough({:d}, {!r}{:s}) : Unable to make the given microblock ({:d}) fall-through to a destination ({:d}) that is not one of the blocks from the microcode.".format('.'.join([__name__, 'snippet', cls.__name__]), block, destination, description, block, destination))

            # A block that does not branch, which includes an empty block, gets
            # a goto to the destination appended to it.
            elif not processor.instruction.branches(mblock.tail):
                return cls.connect(mblock, destination)

            # A goto never falls through, so there is nothing to return.
            elif mblock.tail.opcode == ida_hexrays.m_goto:
                return None

            # Anything else falls through when it is not take, so the edge gets
            # a block that goes to the specified destination.
            return cls.trampoline(mblock, destination, *ea)

        @classmethod
        def adjacent(cls, block, instruction):
            '''Return the instructions from the specified `block` that are adjacent to the given `instruction` sharing its address and the instruction itself.'''
            mcode, block, mblock, identity = snippet(block), block.serial, block, int(instruction.this)

            # Group the instructions of the block that are adjacent and share an
            # address, and return the group that the instruction belongs to.
            for address, group in itertools.groupby(snippet.block(mcode, mblock), operator.attrgetter('ea')):
                grouped = [minsn for minsn in group]
                if any(int(minsn.this) == identity for minsn in grouped):
                    return grouped
                continue
            raise exceptions.InvalidParameterError(u"{:s}.adjacent({:d}, {:#x}) : Unable to return the adjacent instructions for the given instruction ({:#x}) as it does not belong to the specified microblock ({:d}).".format('.'.join([__name__, 'snippet', cls.__name__]), block, instruction.ea, instruction.ea, block))

        @classmethod
        def live_temporaries(cls, block, instruction):
            '''Return an operand for each part of a temporary register that is live after the given `instruction` of the specified `block`.'''
            mcode, mblock, block, processor = snippet(block), block, block.serial, processors.hexrays

            # Take the instructions after the given one, which is refused if it
            # does not belong to the block.
            following = snippet.block(mcode, mblock, types.slice(instruction, None))[1:]

            # Collect what the instructions after the cut may read before they
            # may write it, which is what a block holding them would need to
            # receive from the blocks before it.
            used, defined = ida_hexrays.mlist_t(), ida_hexrays.mlist_t()
            for minsn in following:
                uses = cls.uses(mblock, minsn)
                uses.sub(defined)
                used.add(uses)
                defined.add(cls.defs(mblock, minsn))

            # A temporary register must be dead at the end of a block. So to
            # avoid it (INTERR 50920), we keep only the parts of temporaries.
            used.intersect(ida_hexrays.get_temp_regs())

            # Iterate through the variables after the cut and grab the index of
            # each one that may be read before all of its bytes are written. A
            # variable that is written first only shares its location with the
            # value that is live, so it does not need to be received. The bytes
            # that an instruction reads are read before the ones it writes.
            Fvariable = lambda mop: mop.t == ida_hexrays.mop_l
            locals, written = [], {}
            for minsn in following:
                destinations = []
                for path, mop in processor.operand.paths(minsn, Fvariable):
                    offsets = {offset for offset in range(mop.l.off, mop.l.off + max(mop.size, 1))}
                    if path == u'd' and minsn.modifies_d():
                        destinations.append((mop.l.idx, offsets))
                    elif offsets - written.get(mop.l.idx, {item for item in []}):
                        locals.append(mop.l.idx)
                    continue
                for local, offsets in destinations:
                    written.setdefault(local, {item for item in []}).update(offsets)
                continue
            locals = {index for index in locals}

            # Now we can iterate through each local and check to see if it is
            # actually using a temporary register that needs to be collected.
            result, covered = [], ida_hexrays.mlist_t()
            for local in sorted(locals):
                lvar = mcode.vars[local]

                # Extract the register information from the location.
                # FIXME: we should probably support the other location types.
                location, width = lvar.location, max(lvar.width, 1)
                if location.is_reg1():
                    parts = [(location.reg1(), width)]
                elif location.is_reg2():
                    parts = [(location.reg1(), width // 2), (location.reg2(), width - width // 2)]
                else:
                    parts = []

                # Now we can just build an operand for it and stash it away.
                if any(used.has_any(mreg, size) for mreg, size in parts):
                    mop = processor.operand.variable(mcode, local, 0, lvar.width)
                    result.append(mop)
                    for mreg, size in parts:
                        covered.add(mreg, size)
                    continue
                continue

            # Every other run of bytes is returned as registers of the sizes
            # that an operand can have.
            remaining = list.difference(used, covered)
            last, mreg = remaining.reg.last(), -1
            for midx in range(last + 2):
                inside = midx <= last and remaining.reg.has(midx)
                if inside and mreg < 0:
                    mreg = midx
                elif not inside and mreg >= 0:
                    for offset, size in processor.operand.partition(midx - mreg, processor.operand.representable):
                        result.append(processor.operand.register(mreg + offset, size))
                    mreg = -1
                continue
            return result

        @classmethod
        def spill_temporaries(cls, block, instruction):
            '''Spill each temporary register that is live after the given `instruction` of the specified `block`, returning the instruction to cut with the kernel registers that were allocated.'''
            mcode, mblock, block, processor = snippet(block), block, block.serial, processors.hexrays

            # FIXME: this function really just migrates any temporary registers
            #        so that they come after the given instruction in the block.

            # Refuse an instruction that does not belong to the block, since
            # the temporaries after it would belong to a different block.
            identities = {int(minsn.this) for minsn in snippet.block(mcode, mblock)}
            if int(instruction.this) not in identities:
                raise exceptions.InvalidParameterError(u"{:s}.spill_temporaries({:d}, {:#x}) : Unable to spill the temporary registers across a cut of the given microblock ({:d}) after an instruction ({:#x}) that does not belong to it.".format('.'.join([__name__, 'snippet', cls.__name__]), block, instruction.ea, block, instruction.ea))

            # Grab all the temporary operands after the given instruction.
            live = cls.live_temporaries(mblock, instruction)
            if not live:
                return instruction, {}

            # FIXME: exception fixes. the exception doesn't say why we do it.
            # A variable that is located in a temporary register moves to the
            # frame, since a copy through a kernel register does not pass the
            # verifier if the microcode is mature (INTERR 50775).
            if not snippet.immature(mcode):
                iterable = ((mop.r, mop.size) for mop in live if mop.t == ida_hexrays.mop_r)
                registers = [ida_hexrays.get_mreg_name(*margs) for margs in iterable]
                if registers:
                    raise exceptions.InvalidParameterError(u"{:s}.spill_temporaries({:d}, {:#x}) : Unable to spill the temporary register{:s} ({:s}) across a cut of the specified microblock ({:d}) after the given instruction ({:#x}) once the variables have been allocated.".format('.'.join([__name__, 'snippet', cls.__name__]), block, instruction.ea, '' if len(registers) == 1 else 's', ', '.join(registers), block, instruction.ea))
                snippet.frame_rehome(mcode, [mop.l.idx for mop in live])
                return instruction, {}

            # Only a kernel register can carry a value from one block to another
            # (INTERR 50920). So each temporary register is saved into a block
            # before the cut and then we restore from it after the cut.
            saves, restores, allocated = [], [], {}
            for mop in live:
                register = processor.register.allocate(mcode, mop.size)
                kernel = processor.operand.register(register.id, mop.size)

                # Create an instruction that moves the operand into a register.
                minsn = processor.instruction.move(instruction.ea, processor.operand.copy(mop), kernel)
                saves.append(minsn)

                # Now we need an instruction to restore it from a register.
                minsn = processor.instruction.move(instruction.ea, processor.operand.copy(kernel), processor.operand.copy(mop))
                restores.append(minsn)

                # Stash the register we used from the microoperand.
                allocated[mop.r] = register

            # Now we can go ahead and gather the list of instructions for saving
            # to a kernel register and restore it afterwards. We will then
            # insert these instructions into the microblock we were given.
            instructions = itertools.chain(saves, restores)
            cls.insert(mblock, [minsn for minsn in instructions], instruction.next)
            mcode.mark_chains_dirty()
            return saves[-1], allocated

        @classmethod
        def detach(cls, block, instruction):
            '''Detach the instructions after the `instruction` from the specified `block` into a new tail that continues to the following block and return the tail.'''
            mcode, mblock, block, processor = snippet(block), block, block.serial, processors.hexrays

            # Collect the instructions of the block, as splitting a block after
            # an instruction from another block would corrupt both of them.
            identities = {int(minsn.this) for minsn in snippet.block(mcode, mblock)}

            # Refuse an instruction that does not belong to the block.
            if int(instruction.this) not in identities:
                raise exceptions.InvalidParameterError(u"{:s}.detach({:d}, {:#x}) : Unable to detach the instructions of the given microblock ({:d}) after an instruction ({:#x}) that does not belong to it.".format('.'.join([__name__, 'snippet', cls.__name__]), block, instruction.ea, block, instruction.ea))

            # Refuse a cut after the last instruction, since the block
            # afterwards would be empty. Connecting a block that ends in a
            # branch to an empty block would result in putting a goto after the
            # branch, violating `must_mcode_close_block` (INTERR 50864).
            if not instruction.next:
                raise exceptions.InvalidParameterError(u"{:s}.detach({:d}, {:#x}) : Unable to detach the instructions of the given microblock ({:d}) after its last instruction ({:#x}) as the tail would be empty.".format('.'.join([__name__, 'snippet', cls.__name__]), block, instruction.ea, block, instruction.ea))

            # A temporary register of the decompiler may not pass a value from
            # one block to another (INTERR 50920). So, we refuse a cut that
            # leaves one live, and the caller can spill it across the cut.
            live = cls.live_temporaries(mblock, instruction)
            if live:
                names = [ida_hexrays.get_mreg_name(mop.r, mop.size) if mop.t == ida_hexrays.mop_r else "{!s}".format(mcode.vars[mop.l.idx].name) for mop in live]
                raise exceptions.InvalidParameterError(u"{:s}.detach({:d}, {:#x}) : Unable to detach the instructions of the given microblock ({:d}) after the instruction ({:#x}) due to {:d} temporary register{:s} ({:s}) being live across the cut.".format('.'.join([__name__, 'snippet', cls.__name__]), block, instruction.ea, block, instruction.ea, len(live), '' if len(live) == 1 else 's', ', '.join(names)))

            # The tail is put in front of the exit, so a block that falls into
            # the exit would fall into the tail instead. So, we make that edge
            # explicit first, unless it belongs to the block we detach from.
            snippet.blocks.seal_exit(mcode, mblock)

            # Remember the block that followed before the split moves the exit,
            # and whether the block has no successor, such as when it ends in a
            # call that does not return. Then move the instructions afterwards
            # into a tail.
            continuation = mcode.get_mblock(block + 1)
            terminal = mblock.type == ida_hexrays.BLT_0WAY
            tail = cls.split(mblock, instruction)

            # Merging a tail without a range can add a branch with no address
            # (INTERR 50795). So, we give it the range of the instruction.
            tail.start, tail.end = instruction.ea, instruction.ea + 1

            # A push or a pop may only be in a block that still needs them to
            # be converted (INTERR 50865), so the tail keeps the MBL_PUSH flag
            # of the block that its instructions were moved from.
            tail.flags |= mblock.flags & ida_hexrays.MBL_PUSH

            # A tail taken from a block without a successor has none either, so
            # it is not connected to the block that followed.
            last = tail.tail
            if terminal:
                return tail

            # An instruction that must close its block without referring to
            # one, such as a call without its argument list or a jump whose
            # target is still an address, cannot be followed by a goto
            # (INTERR 50864). So, the tail falls through to a trampoline that
            # continues to the block that followed the original block.
            elif last and not processor.instruction.branches(last) and ida_hexrays.must_mcode_close_block(last.opcode, last.d.empty()):
                cls.trampoline(tail, continuation, instruction.ea)

            # Otherwise, continue to the block following the original block.
            else:
                cls.fallthrough(tail, continuation, instruction.ea)
            return tail

        @classmethod
        def connect(cls, block, id):
            '''Append a instruction to the specified `block` that transfers execution to the block specified by `id`.'''
            processor, target = processors.hexrays, id.serial if isinstance(id, ida_hexrays.mblock_t) else id
            ea, blockref = block.start, processor.operand.block(target)
            minsn = processor.instruction.new(ea, ida_hexrays.m_goto, left=blockref)
            block.insert_into_block(minsn, block.tail)
            return block

        @classmethod
        def insert(cls, block, instruction, *destination):
            """Insert the specified `instruction` before the `destination` instruction in the specified `block`.

            If no `destination` is specified, then insert it at the beginning of the block.
            """
            mblock, block = block, block.serial
            [anchor] = destination if destination else [None]
            previous = anchor.prev if anchor else anchor

            # A single instruction is inserted before the destination.
            if not isinstance(instruction, types.ordered):
                mblock.insert_into_block(instruction, previous)
                return mblock

            # Refuse a list holding anything but an instruction, before any of
            # the instructions from the list have been inserted into the block.
            elif not all(isinstance(minsn, ida_hexrays_types.minsn_t) for minsn in instruction):
                raise exceptions.InvalidParameterError(u"{:s}.insert({:d}, {!r}{:s}) : Unable to insert the provided list of instructions into the specified microblock ({:d}) as the list contains items that are of an unsupported type.".format('.'.join([__name__, 'snippet', cls.__name__]), block, instruction, ", {:#x}".format(anchor.ea) if anchor else '', block))

            # Each instruction of the list is inserted after the one before it,
            # which keeps the order of the list in front of the destination.
            for minsn in instruction:
                mblock.insert_into_block(minsn, previous)
                previous = minsn
            return mblock

        @classmethod
        def append(cls, block, instruction, *destination):
            """Append the given `instruction` after the `destination` instruction in the specified `block`.

            If no `destination` is specified, then append it at the end of the block.
            """
            block.insert_into_block(instruction, *destination if destination else [block.tail])
            return block

        @classmethod
        def replace_result(cls, block, instruction, value):
            '''Keep the call assigned by the `instruction` from the specified `block`, assigning `value` to its destination and returning that new assignment.'''
            mblock, block = block, block.serial
            processor = processors.hexrays
            minsn = processor.instruction.copy(instruction, left=value, iprops=instruction.iprops & ida_hexrays.IPROP_FPINSN)
            bare = processor.instruction.bare(instruction, instruction)
            cls.append(mblock, minsn, bare)
            return minsn

        @classmethod
        def partition_assignment(cls, block, instruction, *sizes):
            '''Partition the assignment `instruction` from the specified `block` into consecutive assignments of the given `sizes` and return them in order.'''
            mblock, block = block, block.serial
            processor = processors.hexrays

            # Refuse more than one list of sizes.
            if len(sizes) > 1:
                raise exceptions.InvalidParameterError(u"{:s}.partition_assignment({:d}, {:#x}{:s}) : Unable to partition the assignment at {:#x} due to an unsupported number of parameters ({:d}).".format('.'.join([__name__, 'snippet', cls.__name__]), block, instruction.ea, ''.join(", {!r}".format(item) for item in sizes), instruction.ea, len(sizes)))

            # Refuse an instruction that is not a move.
            elif instruction.opcode != ida_hexrays.m_mov:
                raise exceptions.InvalidParameterError(u"{:s}.partition_assignment({:d}, {:#x}, {!r}) : Unable to partition the given microinstruction ({:d}) as it is not an assignment ({:d}).".format('.'.join([__name__, 'snippet', cls.__name__]), block, instruction.ea, sizes, instruction.opcode, ida_hexrays.m_mov))

            # With sizes, make sure to choose the first one provided.
            if sizes:
                selected = [size for size in sizes[0]]

            # Without sizes, split up the move into the defaults of its width.
            else:
                selected = [size for _, size in processor.operand.partition(instruction.d.size)]

            # Refuse to partition the assignment into nothing.
            if not selected:
                raise exceptions.InvalidParameterError(u"{:s}.partition_assignment({:d}, {:#x}, {!r}) : Unable to partition the assignment at {:#x} without any selected sizes.".format('.'.join([__name__, 'snippet', cls.__name__]), block, instruction.ea, selected, instruction.ea))

            # Refuse any size that is not a positive integer.
            elif not all(isinstance(size, types.integer) and size > 0 for size in selected):
                invalid = [size for size in selected if not isinstance(size, types.integer) or size <= 0]
                raise exceptions.InvalidParameterError(u"{:s}.partition_assignment({:d}, {:#x}, {!r}) : Unable to partition the assignment at {:#x} using a size that is of an unsupported type ({!r}).".format('.'.join([__name__, 'snippet', cls.__name__]), block, instruction.ea, selected, instruction.ea, invalid[0]))

            # Refuse sizes that do not add up to the size of the destination.
            elif sum(selected) != instruction.d.size:
                raise exceptions.InvalidParameterError(u"{:s}.partition_assignment({:d}, {:#x}, {!r}) : Unable to partition the assignment at {:#x} into sizes whose total ({:d}) is not the size of its destination ({:d}).".format('.'.join([__name__, 'snippet', cls.__name__]), block, instruction.ea, selected, instruction.ea, sum(selected), instruction.d.size))

            # A move with no scalar or vector representation, such as a large
            # value for an expression (INTERR 50708) or an invalid operand
            # (INTERR 50757) will cause the verifier to fail. So, a copy of each
            # move is made for each piece before the original one was changed.
            pieces, offset = [], 0
            for size in selected:
                minsn = processor.instruction.copy(instruction)
                minsn.l = processor.operand.piece(instruction.l, offset, size)
                minsn.d = processor.operand.piece(instruction.d, offset, size)
                pieces.append(minsn)
                offset += size

            # The first piece reuses the assignment instruction we were given.
            minsn = pieces.pop(0)
            instruction.l, instruction.d = minsn.l, minsn.d

            # Each one after it is a copy of the move instruction that is
            # inserted after the piece that came before it.
            result = [instruction]
            while pieces:
                minsn = pieces.pop(0)
                mblock.insert_into_block(minsn, result[-1])
                result.append(minsn)
            return result

        @classmethod
        def nop(cls, block, instruction):
            '''Convert the specified `instruction` from the given `block` into a no-operation.'''
            has_nop = hasattr(block, 'make_nop')

            # Try to make it a nop instruction using the microblock first.
            if has_nop:
                block.make_nop(instruction)
                return block

            # Otherwise use the instruction and flush the lists for the block.
            instruction._make_nop()
            block.mark_lists_dirty()
            return block

        @classmethod
        def retarget(cls, block, ea):
            '''Update the address of every instruction in the specified `block` to the address `ea`.'''
            mblock, block = block, block.serial
            processor = processors.hexrays
            minsn = mblock.head

            # A callable gives each instruction an address and keeps the range.
            if callable(ea):
                while minsn:
                    processor.instruction.retarget(minsn, ea(minsn))
                    minsn = minsn.next
                return mblock

            # Otherwise every instruction and the range of the block get `ea`.
            while minsn:
                processor.instruction.retarget(minsn, ea)
                minsn = minsn.next
            mblock.start = mblock.end = ea
            return mblock

        @classmethod
        def classify(cls, block):
            '''Set the control-flow type for the specified `block` from its tail and return it.'''
            processor = processors.hexrays
            if block.tail and block.tail.opcode in {ida_hexrays.m_jtbl, ida_hexrays.m_ijmp}:
                return ida_hexrays.BLT_NWAY
            elif processor.instruction.branches(block.tail):
                return ida_hexrays.BLT_1WAY if block.tail.opcode == ida_hexrays.m_goto else ida_hexrays.BLT_2WAY
            return ida_hexrays.BLT_1WAY

        @classmethod
        def apply_operands(cls, block, callable, *args, **kwds):
            '''Apply the given `callable` to every operand of the instructions from the specified `block`.'''
            processor = processors.hexrays
            visitor = processor.operand_visitor_t(callable, *args, **kwds)
            minsn = block.head
            while minsn:
                ok = not minsn.for_all_ops(visitor)
                minsn = minsn.next
            return block

        @classmethod
        def terminator(cls, block):
            '''Return the instruction that closes the specified `block`.'''
            tail = block.tail
            if tail and ida_hexrays.must_mcode_close_block(tail.opcode, False):
                return tail
            return None

        @classmethod
        def references(cls, block):
            '''Collect the explicit block-reference targets in the specified `block`.'''
            mblock, block = block, block.serial
            seen, result = {target for target in []}, []
            for mop in snippet.operands(mblock, lambda mop: mop and mop.t == ida_hexrays.mop_b):
                if mop.b not in seen:
                    result.append(mop.b), seen.add(mop.b)
                continue
            return result

        @classmethod
        def cases(cls, block):
            '''Return the switch-case table that closes the block specified by `block`.'''
            tail = block.tail
            if tail and tail.opcode in {ida_hexrays.m_jtbl, ida_hexrays.m_ijmp}:
                for name in 'rdl':
                    operand = getattr(tail, name, None)
                    if operand and operand.t == ida_hexrays.mop_c:
                        return operand.c
                    continue
                return None
            return None

        @classmethod
        def collapse(cls, block, destination):
            '''Collapse the `block` to an unconditional instruction transfer to the specified `destination`.'''
            terminator, target = cls.terminator(block), destination.serial if isinstance(destination, ida_hexrays.mblock_t) else destination
            if terminator:
                block.remove_from_block(terminator)

            # if we are transferring to the successive block, then it must be a
            # fallthrough and not an actual branch instruction. the microcode
            # verifier complains that the microcode is malformed if we don't.
            if target == block.serial + 1:
                return block
            return cls.connect(block, target)

        @classmethod
        def reroute(cls, block, leaving, destination):
            '''Redirect every control transfer of the `block` whose target is `leaving` to the specified `destination`.'''
            Fblock = lambda block: block.serial if isinstance(block, ida_hexrays.mblock_t) else int(block)
            destination, leaving = Fblock(destination), {target for target in map(Fblock, leaving)}
            mapping = {target : destination for target in leaving}

            # capture all of the edges from references and cases.
            references = cls.references(block)
            cases = cls.cases(block)
            case_targets = {cases.targets[index] for index in range(cases.targets.size())} if cases else {target for target in []}

            # define a closure that rewrites the branches and case edges.
            def rewrite(mop):
                '''Remap the block number of the operand specified by `mop`.'''
                if mop.t == ida_hexrays.mop_b and mop.b in mapping:
                    mop.b = mapping[mop.b]

                # remap the targets for the `ida_hexrays.mcases_t` instruction.
                elif mop.t == ida_hexrays.mop_c:
                    targets = mop.c.targets
                    for index in range(targets.size()):
                        if targets[index] in mapping:
                            targets[index] = mapping[targets[index]]
                        continue
                    return
                return

            # go ahead and apply the write to the operands in the block.
            cls.apply_operands(block, rewrite)

            # if an edge is reached only by fallthrough, then it carries no
            # operand to rewrite. so, we collapse its block into its successor.
            covered = {target for target in references} | case_targets
            if any(target not in covered for target in leaving):
                retained = [target for target in references if target not in leaving]
                cls.collapse(block, retained[0] if len(retained) == 1 else destination)
            return block

    class chain(object):
        """
        This namespace computes the dataflow reach over the microcode of an
        ``ida_hexrays.mba_t`` using only the per-block use-def lists walked across
        the control-flow graph. Unlike `code.chain` -- which follows the decompiler's
        use-def chains and therefore needs a coherent, decompiled mba -- this works on
        any microcode, including the partial or grafted bodies produced while splicing,
        and its result is a sound over-approximation of that precise reach.

        The `criteria` accepted by each verb is polymorphic and variadic: a single
        selector (a variable, register, location, or address), an iterable of them, or
        an already-built criteria dictionary. It is resolved through `variables.criteria`.
        """

        def __new__(cls, mba):
            '''Return the chains of the microcode `mba` collated as a dictionary mapping each block to a list of location and chain pairs.'''
            collated, chains = {}, []
            mcode = cls.apply(mba, lambda *pair: chains.append(pair))
            for block, chain in chains:
                location = cls.identity(mcode, chain)
                collated.setdefault(block, []).append((location, chain))
            return collated

        @classmethod
        def get(cls, mba):
            '''Return each block and chain from both the def-use and use-def chains of the microcode specified by `mba`.'''
            chains = []
            cls.apply(mba, lambda serial, chain: chains.append((serial, chain)))
            return chains

        @classmethod
        def apply(cls, mba, callable, *args, **kwds):
            '''Apply the given `callable` to every def-use and use-def chain of the blocks from the microcode specified by `mba`.'''
            visitor = chain_visitor_t(callable, *args, **kwds)

            # Take the chains directly when we were given a graph of them.
            # Otherwise collect both directions from the ready microcode.
            if isinstance(mba, ida_hexrays.graph_chains_t):
                mcode, directions = mba, [mba]
            else:
                mcode = snippet.ready(mba)
                graph, category = snippet.graph(mcode), ida_hexrays.GC_REGS_AND_STKVARS
                directions = (Fgraph_get(category) for Fgraph_get in [graph.get_du, graph.get_ud])

            # Now we can just dispatch to our visitor to visit all the chains.
            for direction in directions:
                direction.acquire()
                try:
                    ok = not direction.for_all_chains(visitor, ida_hexrays.GCA_EMPTY | ida_hexrays.GCA_SPEC)
                finally:
                    direction.release()
                if not ok:
                    break
                continue
            return mcode

        @classmethod
        def identity(cls, mba, chain):
            '''Return the location for the ``ida_hexrays.chain_t`` in `chain` for the microcode specified by `mba`.'''
            if 0 <= chain.varnum < mba.vars.size():
                return int(chain.varnum)
            elif chain.is_reg():
                return microarchitecture.by_partial(chain.get_reg(), 0, chain.width)
            elif chain.is_stkoff():
                fn = interface.function.by(mba.entry_ea)
                location = interface.location_t(chain.get_stkoff(), chain.width)
                return interface.function.frame_offset(fn, location)
            return None

        @classmethod
        def collate(cls, mba, chains):
            '''Return the dataflow `chains` of the microcode `mba` as a dictionary keyed by block.'''
            mcode, result = snippet(mba), {}
            def collector(block, chain):
                mlist = ida_hexrays.mlist_t()
                chain.append_list(mcode, mlist)
                result.setdefault(block, []).append((mlist, tuple(chain)))
            cls.apply(chains, collector)
            return result

        @classmethod
        def seeds(cls, mba, *criteria):
            '''Compile the `criteria` into a list of ``ida_hexrays.mlist_t`` paired with a block serial for the microcode `mba`.'''
            mcode, region = snippet(mba), mba.get_lvars_region()
            Fblock = lambda mblock: mblock.serial if isinstance(mblock, ida_hexrays.mblock_t) else mblock

            # Resolve each criterion to a criteria dictionary.
            result = []
            for criterion in criteria:
                data = criterion if isinstance(criterion, types.dictionary) else variables.criteria(mcode, criterion)
                for block, locations in data.items():
                    iterable = [locations] if isinstance(locations, ida_hexrays_types.hexrays_mlist_types) else locations

                    # Translate each stack location to its region address.
                    storage = []
                    for location in iterable:
                        if isinstance(location, interface.location_t):
                            storage.append(location + region.off)
                        else:
                            storage.append(location)
                        continue
                    encoded = list.encode(storage)

                    # Figure out whether we are seeding a block or a criteria.
                    if isinstance(block, (types.integer, ida_hexrays.mblock_t)):
                        iterable = [block]
                    else:
                        coordinates = (processors.hexrays.chain.coordinate(mcode, item) for item in block)
                        iterable = (coordinate[0] for coordinate in coordinates)

                    # Snag the seeds we determined and store them in our result.
                    seeds = ((encoded, block) for block in map(Fblock, iterable))
                    result.extend(seeds)
                continue
            return result

        @classmethod
        def requires(cls, mba, *criteria):
            '''Return the blocks that define what the locations in `criteria` need, walking the use-def lists backward across the control-flow graph of `mba`.'''
            mcode, seeds = snippet(mba), cls.seeds(mba, *criteria)

            # Seed the result with each block in the order we were given them.
            seen, blocks = {id for id in []}, []
            for mlist, block in seeds:
                if block not in seen:
                    blocks.append(block), seen.add(block)
                continue

            # Walk each needed set back to the predecessors that may define
            # it, carrying the still-needed storage onward while dropping what
            # a block must-define and adding whatever that block uses.
            queue, processed = [seed for seed in seeds], {}
            while queue:
                needed, block = queue.pop()

                # Skip the block when an earlier visit already carried a needed
                # set covering this one, so the walk cannot loop forever.
                accumulated = processed.setdefault(block, ida_hexrays.mlist_t())
                if accumulated.includes(needed):
                    continue

                # Mark the set as visited, then keep each predecessor block
                # whose may-definitions overlap what is still needed here.
                accumulated.add(needed)
                for id in snippet.blocks.predecessors(mcode, block):
                    mblock = mcode.get_mblock(id)
                    if snippet.block.maydefs(mblock).has_common(needed) and id not in seen:
                        blocks.append(id), seen.add(id)

                    # Carry forward what the block does not must-define, add
                    # what it uses, and queue the predecessor for the walk.
                    carried = ida_hexrays.mlist_t()
                    carried.add(needed)
                    carried.sub(snippet.block.mustdefs(mblock))
                    carried.add(snippet.block.mayuses(mblock))
                    queue.append((carried, id))
                continue
            return blocks

        @classmethod
        def affects(cls, mba, *criteria):
            '''Return the blocks that use what the locations in `criteria` produce, walking the use-def lists forward across the control-flow graph of `mba`.'''
            mcode, seeds = snippet(mba), cls.seeds(mba, *criteria)

            # Seed the result with each seed block in the order we were given.
            seen, blocks = {id for id in []}, []
            for mlist, block in seeds:
                if block not in seen:
                    blocks.append(block), seen.add(block)
                continue

            # Walk each produced set forward to the successors that may use
            # it, carrying the tracked storage onward while dropping what a
            # block must-define and adding whatever that block defines.
            queue, processed = [item for item in seeds], {}
            while queue:
                needed, block = queue.pop()

                # Skip the block when an earlier visit already carried a needed
                # set covering this one, so the walk cannot loop forever.
                accumulated = processed.setdefault(block, ida_hexrays.mlist_t())
                if accumulated.includes(needed):
                    continue

                # Mark the set as visited, then step into each successor of the
                # block to continue the forward walk.
                accumulated.add(needed)
                for id in snippet.blocks.successors(mcode, block):
                    mblock = mcode.get_mblock(id)

                    # Keep the successor when its may-uses overlap what is
                    # still produced and it is not already in the slice.
                    mayuses = snippet.block.mayuses(mblock)
                    if mayuses.has_common(needed) and id not in seen:
                        blocks.append(id), seen.add(id)

                    # Carry forward what the block does not must-define, add
                    # what it defines, and queue the successor for the walk.
                    carried = ida_hexrays.mlist_t()
                    carried.add(needed)
                    carried.sub(snippet.block.mustdefs(mblock))
                    carried.add(snippet.block.maydefs(mblock))
                    queue.append((carried, id))
                continue
            return blocks

        @classmethod
        def writers(cls, mba, *criteria):
            '''Return the blocks that write the memory named by `criteria`, walking the control-flow graph backward across the per-block use-def lists of `mba`.'''
            mcode, aliased = snippet(mba), getattr(mba, 'aliased_memory', None)
            is_aliased = aliased and aliased.count()

            # Collect only the memory portion of each seed from the criteria.
            queue = []
            for locations, block in cls.seeds(mba, *criteria):
                if locations.has_memory():
                    needed = ida_hexrays.ivlset_t()
                    needed.add(locations.mem)
                    queue.append((needed, block))
                continue

            # Keep each predecessor whose may-definitions overlap the tracked
            # memory, counting the aliased catch-all only for an any-address
            # query, stopping a path at a definite redefinition, and carrying
            # whatever memory remains into each predecessor.
            seen, blocks, processed = {id for id in []}, [], {}
            while queue:
                needed, block = queue.pop()
                mblock = mcode.get_mblock(block)

                # Skip the block when an earlier visit already covered this
                # memory here, so the walk terminates.
                accumulated = processed.setdefault(block, ida_hexrays.ivlset_t())
                if accumulated.includes(needed):
                    continue
                accumulated.add(needed)

                # Decide whether this block's may-definitions overlap the
                # tracked memory, and whether the aliased catch-all applies.
                overlaps = snippet.block.maydefs(mblock)
                common = overlaps.has_memory() and needed.has_common(overlaps.mem)
                catchall = common and is_aliased and overlaps.mem.includes(aliased)
                anyquery = common and is_aliased and needed.includes(aliased)

                # Keep the block when it writes the tracked memory, noting what
                # it definitely redefines so the remaining path can narrow.
                if common and not catchall and block not in seen:
                    blocks.append(block), seen.add(block)
                    defined = snippet.block.mustdefs(mblock)
                elif anyquery and block not in seen:
                    blocks.append(block), seen.add(block)
                    defined = snippet.block.mustdefs(mblock)
                else:
                    defined = None

                # A definite redefinition removes that memory from what is
                # still needed beyond this block.
                redefined = defined and defined.has_memory()
                catchall_defined = redefined and is_aliased and defined.mem.includes(aliased)
                if defined and defined.has_memory() and not catchall_defined:
                    remaining = ida_hexrays.ivlset_t()
                    remaining.add(needed), remaining.sub(defined.mem)
                    needed = remaining

                # Stop this path once no tracked memory remains to find.
                if not needed.count():
                    continue

                # Carry whatever memory remains into each predecessor block.
                predecessors = snippet.blocks.predecessors(mcode, block) if needed.count() else []
                for id in predecessors:
                    carried = ida_hexrays.ivlset_t()
                    carried.add(needed)
                    queue.append((carried, id))
                continue
            return blocks

        @classmethod
        def flows(cls, mba, source, sink):
            '''Return whether any dataflow path carries the `source` locations to the `sink` locations in the microcode specified by `mba`.'''
            forward = {block for block in cls.affects(mba, source)}
            return any(block in forward for block in cls.requires(mba, sink))

        @classmethod
        def independent(cls, mba, source, sink):
            '''Return whether neither the `source` nor `sink` locations reach the other through the dataflow of the microcode specified by `mba`.'''
            return not cls.flows(mba, source, sink) and not cls.flows(mba, sink, source)

        @classmethod
        def readers(cls, mba, *criteria):
            '''Return the blocks that read the memory named by `criteria`, walking the control-flow graph forward across the per-block use-def lists of `mba`.'''
            mcode, aliased = snippet(mba), getattr(mba, 'aliased_memory', None)
            is_aliased = aliased and aliased.count()

            # Collect only the memory portion from each seed from the criteria.
            queue = []
            for locations, block in cls.seeds(mba, *criteria):
                if locations.has_memory():
                    needed = ida_hexrays.ivlset_t()
                    needed.add(locations.mem)
                    queue.append((needed, block))
                continue

            # Keep each successor whose may-uses overlap the tracked memory,
            # counting the aliased catch-all only for an any-address query,
            # stopping a path at a definite redefinition, and carrying whatever
            # memory remains into each successor.
            seen, blocks, processed = {id for id in []}, [], {}
            while queue:
                needed, block = queue.pop()
                mblock = mcode.get_mblock(block)

                # Skip the block when an earlier visit already covered this
                # memory here, so the walk terminates.
                accumulated = processed.setdefault(block, ida_hexrays.ivlset_t())
                if accumulated.includes(needed):
                    continue
                accumulated.add(needed)

                # Decide whether this block's may-uses overlap the tracked
                # memory, and whether the aliased catch-all applies.
                overlaps = snippet.block.mayuses(mblock)
                common = overlaps.has_memory() and needed.has_common(overlaps.mem)
                catchall = common and is_aliased and overlaps.mem.includes(aliased)
                anyquery = common and is_aliased and needed.includes(aliased)

                # Keep the block when it reads the tracked memory, noting what
                # it definitely redefines so the remaining path can narrow.
                if common and not catchall and block not in seen:
                    blocks.append(block), seen.add(block)
                    defined = snippet.block.mustdefs(mblock)
                elif anyquery and block not in seen:
                    blocks.append(block), seen.add(block)
                    defined = snippet.block.mustdefs(mblock)
                else:
                    defined = None

                # A definite redefinition removes that memory from what is
                # still needed beyond this block.
                redefined = defined and defined.has_memory()
                catchall_defined = redefined and is_aliased and defined.mem.includes(aliased)
                if defined and defined.has_memory() and not catchall_defined:
                    remaining = ida_hexrays.ivlset_t()
                    remaining.add(needed), remaining.sub(defined.mem)
                    needed = remaining

                # Carry whatever memory remains into each successor block.
                successors = snippet.blocks.successors(mcode, block) if needed.count() else []
                for id in successors:
                    carried = ida_hexrays.ivlset_t()
                    carried.add(needed)
                    queue.append((carried, id))
                continue
            return blocks

        @classmethod
        def reaching(cls, mba, anchor, *locations):
            '''Return the blocks that define any of `locations` reaching `anchor`, walking the use-def lists backward across the control-flow graph of `mba`.'''
            mcode, [storage] = snippet(mba), locations if locations else [()]

            # First we will normalize the anchor we are reaching for.
            block, index = processors.hexrays.chain.coordinate(mcode, anchor)
            region = mcode.get_lvars_region()

            # Resolve the single storage or collection argument into a flat
            # list of individual locations.
            if isinstance(storage, (types.unordered, types.dictionary)):
                iterable = [item for item in storage]
            else:
                iterable = [storage]

            # Translate each stack location to its region address, then encode
            # the whole selection into one query.
            selection = []
            for location in iterable:
                if isinstance(location, interface.location_t):
                    location += region.off
                selection.append(location)
            query = list.encode(selection)

            # Walk predecessors from the anchor, keeping each block that may
            # define the query and carrying onward whatever it doesn't define.
            seen, blocks, processed, queue = {id for id in []}, [], {}, [(query, block)]
            while queue:
                needed, at = queue.pop()

                # Skip the block when an earlier visit already carried a needed
                # set covering this one, so the walk cannot loop forever.
                accumulated = processed.setdefault(at, ida_hexrays.mlist_t())
                if accumulated.includes(needed):
                    continue

                # Mark the set as visited, then keep each predecessor whose
                # may-definitions overlap the query here.
                accumulated.add(needed)
                for id in snippet.blocks.predecessors(mcode, at):
                    mblock = mcode.get_mblock(id)
                    if snippet.block.maydefs(mblock).has_common(needed) and id not in seen:
                        blocks.append(id), seen.add(id)

                    # Carry onward whatever this predecessor does not
                    # must-define, ready for the next step of the walk.
                    carried = ida_hexrays.mlist_t()
                    carried.add(needed)
                    carried.sub(snippet.block.mustdefs(mblock))

                    # Queue the block only when some needed storage remains.
                    if carried.count():
                        queue.append((carried, id))
                    continue
                continue
            return blocks

        @classmethod
        def reached(cls, mba, anchor, *locations):
            '''Return the blocks that use any of `locations` from `anchor`, walking the use-def lists forward across the control-flow graph of `mba`.'''
            mcode, [storage] = snippet(mba), locations if locations else [()]

            # First we need to normalize the anchor we're trying to reach.
            block, index = processors.hexrays.chain.coordinate(mcode, anchor)
            region = mcode.get_lvars_region()

            # Resolve the single storage or collection argument into a flat
            # list of individual locations.
            if isinstance(storage, (types.unordered, types.dictionary)):
                iterable = [item for item in storage]
            else:
                iterable = [storage]

            # Translate each stack location to its region address, then encode
            # the whole selection into one query.
            selection = []
            for location in iterable:
                if isinstance(location, interface.location_t):
                    location += region.off
                selection.append(location)
            query = list.encode(selection)

            # Walk successors from the anchor, keeping each block that may use
            # the query and carrying onward whatever it does not must-define.
            seen, blocks, processed, queue = {id for id in []}, [], {}, [(query, block)]
            while queue:
                needed, at = queue.pop()

                # Skip the block when an earlier visit already carried a needed
                # set covering this one, so the walk cannot loop forever.
                accumulated = processed.setdefault(at, ida_hexrays.mlist_t())
                if accumulated.includes(needed):
                    continue

                # Mark the set as visited, then keep each successor whose
                # may-uses overlap the query here.
                accumulated.add(needed)
                for id in snippet.blocks.successors(mcode, at):
                    mblock = mcode.get_mblock(id)
                    if snippet.block.mayuses(mblock).has_common(needed) and id not in seen:
                        blocks.append(id), seen.add(id)

                    # Carry onward whatever the successor does not must-define
                    # and queue it only when some needed storage remains.
                    carried = ida_hexrays.mlist_t()
                    carried.add(needed), carried.sub(snippet.block.mustdefs(mblock))
                    if carried.count():
                        queue.append((carried, id))
                    continue
                continue
            return blocks

    class immature(object):
        """
        This namespace provides a couple of tools for interacting with microcode
        at a maturity that is less than `ida_hexrays.MMAT_LVARS`. Basically, it
        scans the operands in order to understand the required semantics to
        implement the other tools from the parent `snippet` namespace.
        """

        def __new__(cls, mba):
            '''Return whether the microcode is below ``ida_hexrays.MMAT_LVARS`` and handled by this namespace.'''
            mcode = snippet(mba)
            return mcode.maturity < ida_hexrays.MMAT_LVARS

        @classmethod
        def kregs(cls, mba):
            '''Collect the temporary registers and their widths referenced from the microcode specified by `mba`.'''
            result, (nbytes, _) = {}, divmod(interface.database.bits(), 8)

            # Define a closure that goes through all of the register operands.
            def collect(mop):
                '''Grab the widest access of every register from the operand specified by `mop`.'''
                if mop and mop.t == ida_hexrays.mop_r and ida_hexrays.is_kreg(mop.r):
                    width = mop.size if mop.size > 0 else nbytes
                    result[mop.r] = max(result.get(mop.r, 0), width)
                return

            # Iterate through each operand from each block.
            mcode = snippet(mba)
            for mblock in map(mcode.get_mblock, range(mcode.qty)):
                snippet.apply_operands(mblock, collect)

            # A temporary register can also be used by its parts, and all of
            # them have to stay together. So if any of the registers overlap,
            # then we merge them into the one that starts first.
            merged, first = {}, None
            for index in sorted(result):
                if first is None:
                    first, merged[index] = index, result[index]
                elif index >= first + merged[first]:
                    first, merged[index] = index, result[index]
                else:
                    merged[first] = max(merged[first], index - first + result[index])
                continue
            return merged

        @classmethod
        def stackvars(cls, mba):
            '''Collect the stack offsets and their widths referenced from the microcode specified by `mba`.'''
            result, (nbytes, _) = {}, divmod(interface.database.bits(), 8)

            # Define a closure that goes through the stack-variable operands.
            def collect(mop):
                '''Grab the widest access of every stack-variable from the operand specified by `mop`.'''
                if mop and mop.t == ida_hexrays.mop_S:
                    width = mop.size if mop.size > 0 else nbytes
                    result[mop.s.off] = max(result.get(mop.s.off, 0), width)

                # A scattered operand can also have some of its parts there.
                elif mop and mop.t == ida_hexrays.mop_sc:
                    _, parts = interface.tinfo.location_raw(mop.scif)
                    for atype, (offset, _, width) in parts:
                        if atype == idaapi.ALOC_STACK:
                            result[offset] = max(result.get(offset, 0), width)
                        continue
                    return
                return

            # Iterate through each operand from each block.
            mcode = snippet(mba)
            for mblock in map(mcode.get_mblock, range(mcode.qty)):
                snippet.apply_operands(mblock, collect)
            return result

        @classmethod
        def addressed(cls, mba):
            '''Return the stack offsets whose address is taken by the immature microcode `mba`.'''
            mcode = snippet(mba)
            Ftaken = lambda mop: mop.t == ida_hexrays.mop_a and mop.a and mop.a.t == ida_hexrays.mop_S
            return {mop.a.s.off for mop in snippet.operands(mcode, Ftaken)}

        @classmethod
        def stackvar_extents(cls, target):
            '''Measure the frame extents spanned by the stack-variable operands of the `target` microcode.'''
            layout = cls.stackvars(target)
            if not layout:
                return (), layout

            # Since we have a layout, we can actually return the extents.
            minimum = min(layout)
            maximum = max(offset + width for offset, width in layout.items())

            # A pointer to a stack variable can reach everything above it, and
            # none of the operands tell us how much of that is being used. So
            # if one of them has its address taken, then we also include what
            # is left of the frame up to the registers that are saved in it.
            if target.minstkref < target.stacksize:
                minimum = min(minimum, target.minstkref)
                maximum = max(maximum, target.stacksize - target.frregs)
            return interface.bounds_t(minimum, maximum), layout

        @classmethod
        def foreign(cls, mba, other):
            '''Collect the stack-variable operands from the microcode specified by `mba` that does not belong to the `other` microcode.'''
            result = []

            # Define a closure that goes through the stack-variable operands.
            def collect(mop):
                '''Collect every stack-variable from the operand specified by `mop` that does not belong to the current microcode.'''
                if mop and mop.t == ida_hexrays.mop_S and mop.s.mba.this != other.this:
                    result.append(mop)
                return

            # Iterate through each operand from each block.
            mcode = snippet(mba)
            for mblock in map(mcode.get_mblock, range(mcode.qty)):
                snippet.apply_operands(mblock, collect)
            return result

        @classmethod
        def unscoped(cls, mba, other):
            '''Collect the register operands from the microcode specified by `mba` that does not belong to the `other` microcode.'''
            processor, result = processors.hexrays, []

            # Define a closure that goes through all the register operands.
            def collect(mop):
                '''Collect every register from the operand specified by `mop` that is not within scope of the microcode.'''
                if mop and mop.t == ida_hexrays.mop_r and not processor.register.has(other, mop):
                    result.append(mop)
                return

            # Iterate through each operand from each block.
            mcode = snippet(mba)
            for mblock in map(mcode.get_mblock, range(mcode.qty)):
                snippet.apply_operands(mblock, collect)
            return result

        @classmethod
        def spanning_kregs(cls, mba):
            '''Collect the temporary registers referenced by more than one block from the microcode specified by `mba`.'''
            mcode = snippet(mba)

            # Define a closure that goes through all of the register operands.
            registers = {mreg for mreg in []}
            def collect(mop):
                '''Add every register from the operand specified by `mop` to a set.'''
                if mop and mop.t == ida_hexrays.mop_r and ida_hexrays.is_kreg(mop.r):
                    registers.add(mop.r)
                return

            # Iterate through each of the mba microblocks and tally up a
            # histogram for each available microregister in the microblock.
            counts = {}
            for mblock in map(mcode.get_mblock, range(mcode.qty)):
                registers.clear()
                snippet.apply_operands(mblock, collect)
                for mreg in registers:
                    counts[mreg] = counts.get(mreg, 0) + 1
                continue
            return {mreg for mreg, count in counts.items() if count > 1}

        @classmethod
        def reserve(cls, mba, source, *align):
            '''Reserve space in the frame of the microcode specified by `mba` for the stack variables from the `source` microcode.'''
            bounds, _ = cls.stackvar_extents(source)
            if bounds:
                return snippet.frame_allocate(mba, bounds, *align)
            return 0

        @classmethod
        def rehome_stackvars(cls, mba, source, delta):
            '''Rehome the stack-variable operands shifted by `delta` from the `source` microcode onto the microcode specified by `mba`.'''
            mcode, processor = snippet(mba), processors.hexrays

            # Define a closure that goes through the stack-variable operands.
            def rewrite(mop):
                '''Re-assign a translated offset for each stack-variable operand specified by `mop`.'''
                if mop and mop.t == ida_hexrays.mop_S:
                    moved = processor.operand.stackvar(mba, mop.s.off + delta, mop.size)
                    moved.set_udt() if mop.is_udt() else None
                    mop.assign(moved)

                # A scattered operand also refers to its microcode, and it can
                # have some of its parts in the frame. Python would give up the
                # microcode if we assign it, so we use the one from a block.
                elif mop and mop.t == ida_hexrays.mop_sc:
                    mop.scif.mba = mcode.get_mblock(0).mba
                    for part in mop.scif.scattered():
                        if part.is_stkoff():
                            part.set_stkoff(part.stkoff() + delta)
                        continue
                    return
                return

            # Iterate through each operand from each source block.
            snippet.apply_operands(source, rewrite)
            return

        @classmethod
        def allocate_kregs(cls, mba, source):
            '''Allocate a fresh caller register in `mba` for each temporary register of the `source` microcode.'''
            mapping, processor, kregs = {}, processors.hexrays, cls.kregs(source)
            for kreg, width in kregs.items():
                mapping[kreg] = processor.register.allocate(mba, width)
            return mapping

        @classmethod
        def rehome_calls(cls, mba, source, bounds, delta, *reachable):
            '''Rehome the memory that each call from the `source` microcode can reach within the `bounds` of its frame onto the microcode specified by `mba` by moving it by `delta`, and add the `reachable` memory to every call that can reach anything.'''
            mcode, processor = snippet(mba), processors.hexrays
            start, stop = bounds.bounds if isinstance(bounds, interface.location_t) else sorted(bounds)
            regions = map(mcode.get_std_region, [ida_hexrays.MMIDX_LVARS, ida_hexrays.MMIDX_GLBHIGH])
            base, limit = (region.off for region in regions)
            region = interface.bounds_t(base + start, base + stop)

            # Define a closure that translates the memory for a call. Its stack
            # is the frame of the callee, and only the part within the bounds
            # is still there. If it can reach all of the global memory, then it
            # was given a pointer that the decompiler knows nothing about. So,
            # it can also reach whatever the callee was able to.
            [memory] = reachable if reachable else [ida_hexrays.ivlset_t()]
            def relocate(locations):
                '''Return the memory from the `locations` that a call can reach in the microcode.'''

                # Find every access within the given bounds that intersect with
                # the locations we were passed.
                interval = ida_hexrays.ivl_t(region.left, region.size)
                inside = list.intersection(locations, interval)

                # Find every location access that is outside the lvars region.
                interval = ida_hexrays.ivl_t(base, limit - base)
                outside = list.difference(locations, interval)

                # Translate the inner lvars region of accesses, and join them
                # back together with every location outside the lvars region.
                translated = list.translate(inside, region, delta)
                result = list.union(outside, translated)
                if locations.contains(0):
                    unioned = list.union(result, memory)
                else:
                    unioned = result
                return list.memory(unioned)

            # Go through the call information from each call and grab its
            # visible memory so that we can relocate it and update the operand.
            for mop in snippet.operands(source, processor.operand.is_callinfo):
                visible = processor.operand.call.visible(mop)
                relocated = relocate(visible)
                processor.operand.call.visible(mop, relocated)

                # Grab whatever is spoiled by the call information, and then
                # translate its memory locations to update its operand.
                spoiled = processor.operand.call.spoiled(mop)
                registers = list.registers(spoiled)
                relocated = relocate(list.memory(spoiled))
                processor.operand.call.spoiled(mop, list.union(registers, relocated))

                # Reset its sp value and adjust the top of the stack arguments.
                mop.f.call_spd = mop.f.stkargs_top = 0
            return

        @classmethod
        def rename_kregs(cls, mba, registers, *blocks):
            '''Rename the temporary registers in the specified `blocks` or every block of the microcode `mba` according to the mapping in `registers`.'''
            mcode, mapping, expanded, sized = snippet(mba), {}, {}, {index for index in []}

            # Go through each register and the one that it gets renamed to.
            for register, selected in registers.items():
                indices = []

                # Resolve both of them to an index. An integer is already an
                # index, and anything else is selected from the architecture.
                for item in [register, selected]:
                    resolved = item if isinstance(item, types.integer) else microarchitecture.select_partial(item)

                    # If it's a part of a register, then convert its position
                    # from bits to bytes and add it to the register's index.
                    if isinstance(resolved, interface.partialregister_t):
                        shift, _ = divmod(resolved.position, 8)
                        indices.append(resolved.register.id + shift)

                    # If it's already an index, then we can use it as-is.
                    elif isinstance(resolved, types.integer):
                        indices.append(resolved)

                    # Otherwise, it's a register and we just need its index.
                    else:
                        indices.append(resolved.id)
                    continue

                # Map the first byte of the register to its new index.
                operator.setitem(mapping, *indices)

                # Refuse a replacement that is too narrow for the register.
                if isinstance(register, interface.register_t) and isinstance(selected, (interface.register_t, interface.partialregister_t)) and selected.bits < register.bits:
                    raise exceptions.InvalidParameterError(u"{:s}.rename_kregs({:#x}, {!r}) : Unable to rename the register ({!r}) to a register ({!r}) whose width ({:d}) is narrower than its own ({:d}).".format('.'.join([__name__, 'snippet', cls.__name__]), snippet.address(mcode), registers, register, selected, selected.bits, register.bits))

                # Get the size from the register, or its replacement if we were
                # only given an index.
                source, target = indices
                sizes = [item.size for item in [register, selected] if isinstance(item, interface.register_t)]

                # The first byte has already been mapped. So we expand each of
                # the others to the byte at the same offset in the new one.
                indices = range(1, sizes[0]) if sizes else []
                for index in indices:
                    expanded[source + index] = target + index

                # If we know the size, then track every byte of the register.
                # This is used to check if an operand gets split up by this.
                if sizes:
                    sized.update(range(source, source + sizes[0]))
                continue

            # Now we can add the expanded bytes to the mapping. If any of them
            # were explicitly given to us, then those are already in the mapping
            # and we can just leave them alone.
            for key, value in expanded.items():
                mapping.setdefault(key, value)

            # If the mapping is empty, then there's nothing for us to rename.
            if not mapping:
                return

            # Define a closure that renames the register for an operand. An
            # operand can also cover two registers that are next to each other,
            # like a 64-bit value that is stored in two 32-bit registers. If
            # they aren't next to each other after being renamed, then we need
            # to collect the operands so that we can turn them into a pair.
            pairs = []
            def rewrite(mop):
                '''Re-assign the microregisters for each register microoperand specified by `mop`.'''
                if mop and mop.t == ida_hexrays.mop_r:
                    half, _ = divmod(mop.size, 2)

                    # Get the new index for the first byte of the operand, and
                    # the first byte of its upper half. If one of them is not in
                    # the mapping, then it just keeps the index that it has.
                    low, high = (mapping.get(index, index) for index in [mop.r, mop.r + half])

                    # If the upper half does not follow the lower-half anymore,
                    # then collect it. We can only tell if we know the size of
                    # one of the registers. Otherwise only the first byte is
                    # mapped, and it would look like the upper half was left.
                    if half > 0 and high != low + half and {mop.r, mop.r + half} & sized:
                        pairs.append((mop, low, high, half))

                    # If both halves are still together, then we only need to
                    # change the index that the operand starts at.
                    elif mop.r in mapping:
                        mop.r = low
                    return
                return

            # Apply our closure to every operand from each of the blocks. If we
            # weren't given any blocks to use, then this means all of them.
            for block in snippet.blocks.ordered(mcode, *blocks):
                snippet.apply_operands(mcode.get_mblock(block), rewrite)

            # Now we can turn the operands we collected into pairs. We had to
            # wait until every operand was visited, because the visitor also
            # goes through the halves of a pair which could rename them twice.
            for mop, low, high, half in pairs:
                mop.make_reg_pair(low, high, half)
            return

        @classmethod
        def attempt(cls, mba, *maturity):
            '''Advance the immature microcode in `mba` to the specified `maturity` to allow the decompiler to reoptimize and allocate its local variables.'''
            [mmat] = maturity if maturity else [ida_hexrays.MMAT_LVARS]
            if mba.maturity >= mmat:
                return ida_hexrays.MERR_OK, mba

            # Advance through each maturity until we get to the one that was
            # requested, and return the error code if the decompiler refuses.
            soft = {ida_hexrays.MERR_BLOCK, ida_hexrays.MERR_REDO, ida_hexrays.MERR_STOP}
            source, guard = mba.maturity, 2 * (mmat - mba.maturity) + 4
            while mba.maturity < mmat and guard > 0:
                guard, before, mba.reqmat = guard - 1, mba.maturity, mmat

                # Attempt to optimize the microcode globally.
                rc = mba.optimize_global()

                # Stop on a hard error, after rescoping the registers.
                if rc and rc not in soft:
                    processors.hexrays.register.rescope(mba, source)
                    return rc, mba

                # A redo request marks the microcode as optimized without
                # advancing. So we clear the flag to optimize it again so that
                # register operands don't remain in the CTREE (INTERR 50391),
                # and so `mba_t.alloc_lvars` won't freak out (INTERR 50356).
                elif rc == ida_hexrays.MERR_REDO:
                    mba.clr_mba_flags(ida_hexrays.MBA_GLBOPT)

                # Stop on a stall, as the maturity did not change.
                elif mba.maturity == before:
                    break
                continue

            # Stopping before the last maturity of the optimizer is an error.
            if mba.maturity < min(mmat, ida_hexrays.MMAT_GLBOPT3):
                processors.hexrays.register.rescope(mba, source)
                return rc or ida_hexrays.MERR_STOP, mba

            # The pre-allocation of local variables (`MBA_LVARS0`) leaves the
            # decompiler trusting its chains, but rebuilding the graph drops
            # them. So, we make them again to avoid `mba_t.alloc_lvars`
            # dereferencing a null graph for use-def (INTERR 50346) or def-use
            # (INTERR 50347).
            if mba.maturity < ida_hexrays.MMAT_LVARS <= mmat and mba.get_mba_flags() & ida_hexrays.MBA_LVARS0:
                graph = mba.get_graph()
                graph.get_ud(ida_hexrays.GC_REGS_AND_STKVARS), graph.get_du(ida_hexrays.GC_REGS_AND_STKVARS)

            # Now it should be safe to allocate local variables in the code.
            if mba.maturity < ida_hexrays.MMAT_LVARS <= mmat:
                mba.alloc_lvars()

            # Finally we can rescope and return the final maturity.
            processors.hexrays.register.rescope(mba, source)
            return ida_hexrays.MERR_OK, mba

        @classmethod
        def advance(cls, mba, *maturity):
            '''Advance the immature microcode in `mba` to the specified `maturity` to allow the decompiler to reoptimize and allocate its local variables.'''
            [mmat] = maturity if maturity else [ida_hexrays.MMAT_LVARS]
            soft = {ida_hexrays.MERR_BLOCK, ida_hexrays.MERR_REDO, ida_hexrays.MERR_STOP}
            rc, mcode = cls.attempt(mba, *maturity)

            # A hard error means that the decompiler refused to advance it.
            if rc and rc not in soft:
                raise internal.exceptions.DisassemblerError(u"{:s}.advance({:#x}{!s}) : Refused to advance the microcode to maturity ({:d}) ({:d}).".format('.'.join([__name__, 'snippet', 'immature']), snippet.address(mba), ", {!s}".format(*maturity) if maturity else '', mmat, rc))

            # Any other error means that the microcode stopped short of it.
            elif rc:
                raise internal.exceptions.DisassemblerError(u"{:s}.advance({:#x}{!s}) : Unable to advance the microcode past maturity ({:d}) to the requested maturity ({:d}) ({:d}).".format('.'.join([__name__, 'snippet', 'immature']), snippet.address(mba), ", {!s}".format(*maturity) if maturity else '', mba.maturity, mmat, rc))
            return mcode

        @classmethod
        def containers(cls, mba, target, registers):
            '''Return the full registers for the list `registers` of the microcode `mba` that can be replaced by a temporary one in the callee `target`.'''
            (nbytes, _), result = divmod(interface.database.bits(), 8), {register for register in []}
            stack = list.encode(microarchitecture.select(microarchitecture.full('sp'), 8 * nbytes))
            physical = list.encode(microarchitecture.physical)
            temporaries = ida_hexrays.get_temp_regs()

            # Remove the stack pointer, the condition codes, the temporary
            # registers of the decompiler, and the temporary registers of the
            # callee. The temporary registers of the decompiler are also
            # removed because they cannot cross a block (INTERR 50920).
            selected = ida_hexrays.mlist_t()
            selected.add(registers)
            selected.sub(stack)
            selected.sub(ida_hexrays.mlist_t(0, 8))
            selected.sub(temporaries)
            for index, width in cls.kregs(target).items():
                selected.sub(ida_hexrays.mlist_t(index, width))
            selected.intersect(physical)

            # Now we can resolve whatever is left to the register holding it,
            # but only up to the widest temporary register (16 bytes) so that
            # one can be allocated for it (INTERR 50421).
            register_sizes = {1, 2, 4, 8, 16}
            for item in list(mba, selected):
                full = item.register if isinstance(item, interface.partialregister_t) else microarchitecture.full(item)
                if microarchitecture.has(full, 8 * nbytes) and item.bits <= 8 * nbytes < full.bits:
                    container = microarchitecture.select(full, 8 * nbytes)
                else:
                    container = full

                # Use the first that can be allocated and contains the item. If
                # it is wider than a pointer, then we prefer the item itself.
                candidates, encoded = [item, container] if item.bits > 8 * nbytes else [container, item, full], list.encode(item)
                fitting = [register for register in candidates if isinstance(register, interface.register_t) and register.size in register_sizes]
                holding = [register for register in fitting if register.id >= 0 and list.encode(register).includes(encoded)]
                result.update(holding[:1])
            return result

        @classmethod
        def preserved(cls, mba, target, call):
            '''Return the full registers that the interior blocks of `target` may define, or that the `call` in `mba` passes an argument in, and that the `call` does not spoil.'''
            processor = processors.hexrays

            # Collect the registers that the interior blocks may define. The
            # registers of a temporary list do not outlive it (INTERR 50313),
            # so we hold onto the list while adding its registers.
            interior = snippet.blocks.interior(target)
            defined = snippet.blocks.maydefs(target, interior)
            registers = list.encode(defined.reg)

            # Passing an argument in a register also defines it.
            callinfo = processor.instruction.callinfo(call) or []
            for _, _, storage in callinfo[1:]:
                if isinstance(storage, (internal.types.list, interface.register_t, interface.partialregister_t)):
                    registers.add(list.encode(storage))
                continue

            # The result can be in a single register or a pair of them. If the
            # call does not return anything, then there aren't any registers.
            results = []
            for _, _, storage in callinfo[:1]:
                if isinstance(storage, internal.types.list):
                    results.extend(storage)
                elif isinstance(storage, (interface.register_t, interface.partialregister_t)):
                    results.append(storage)
                continue

            # The result of the call has to survive, so remove each register
            # that holds it. The call might only spoil a part of it, so we also
            # need to remove the full one unless it's a container without an
            # index, such as the one for the registers of the FPU.
            for register in results:
                selected = register.register if isinstance(register, interface.partialregister_t) else register
                full = microarchitecture.full(selected)
                for item in [selected, full] if full.id >= 0 else [selected]:
                    registers.sub(list.encode(item))
                continue

            # Remove the registers that the call spoils, since the caller does
            # not expect any of them to survive.
            registers.sub(processor.instruction.spoiled(call))
            return cls.containers(mba, target, registers)

        @classmethod
        def protect(cls, mba, *opcode):
            '''Mark every definition reaching an instruction from the microcode `mba` containing the given `opcode` so that it does not propagate and return the modified microcode.'''
            [selected] = opcode if len(opcode) == 1 else [ida_hexrays.m_ext]
            if len(opcode) > 1:
                raise exceptions.InvalidParameterError(u"{:s}.protect({:#x}{:s}) : Unable to protect the definitions within the given microcode ({:#x}) due to an unsupported number of parameters ({:d}).".format('.'.join([__name__, 'snippet', cls.__name__]), snippet.address(mba), ''.join(", {!r}".format(item) for item in opcode), snippet.address(mba), len(opcode)))

            # The optimizer folds a value into an operand of a copied external
            # instruction which is refused by the verifier (INTERR 50808),
            # unless what it reaches does not propagate. So, we start from each
            # marked instruction.
            mcode, coordinates, pending = snippet(mba), {}, []
            for block in range(mcode.qty):
                for _, index, minsn in snippet.blocks.iterate(mcode, block):
                    identity = int(minsn.this)
                    coordinates[identity] = block, index
                    if minsn.iprops & ida_hexrays.IPROP_DONT_PROP and minsn.contains_opcode(selected):
                        pending.append((block, index, minsn))
                    continue
                continue

            # Walk transitively because the optimizer can see through a copy
            # and fold the value into the "l" operand (INTERR 50807), the "r"
            # operand (INTERR 50808), or the "d" operand (INTERR 50809).
            protected = {int(minsn.this) for _, _, minsn in pending}
            while pending:
                block, index, minsn = pending.pop()
                mblock = mcode.get_mblock(block)
                uses = list.copy(snippet.block.uses(mblock, minsn))

                # Find where to search backwards from. If the instruction does
                # not use anything, then there is nothing that reaches it.
                if uses.empty():
                    continue
                elif index > 0:
                    origins = [(block, index - 1)]
                else:
                    origins = [predecessor for predecessor in snippet.blocks.predecessors(mcode, block)]

                # Go through every definition that reaches the instruction.
                for origin in origins:
                    chains = processors.hexrays.chain.reaching(mcode, snippet.chain.reaching, origin, uses)
                    for _, definitions in chains.items():
                        for definition in definitions:
                            identity = int(definition.this)
                            if identity in protected:
                                continue

                            # Mark the definition and everything nested in it,
                            # since the optimizer can replace a move with its
                            # nested instruction.
                            for item in processors.hexrays.instruction.subinstructions(definition):
                                item.iprops |= ida_hexrays.IPROP_DONT_PROP
                            container, place = coordinates[identity]
                            pending.append((container, place, definition))
                            protected.add(identity)
                        continue
                    continue
                continue
            return mcode

        @classmethod
        def graftable_call(cls, call):
            '''Return whether the specified `call` microinstruction can be grafted below the lvar-allocation maturity where its result occupies a single register and each argument occupies a single register or an incoming stack slot.'''
            processor = processors.hexrays

            # extract the call information from the specified call instruction
            # so that we can get ahold of the result that it returns.
            resolved = processor.instruction.callinfo(call) or []
            if not resolved:
                return True

            # define some closures that can be used to check the storage type.
            # the splice can only move a value between a single register, an
            # ordered pair of registers, or a stack location for an argument.
            def register_based_storage(name, type, storage):
                '''Return whether the specified `storage` is a register or a pair of registers.'''
                if isinstance(storage, interface.register_t):
                    return True
                elif not isinstance(storage, internal.types.list):
                    return False
                elif len(storage) != 2:
                    return False
                return all(isinstance(item, interface.register_t) for item in storage)

            def argument_storage(name, type, storage):
                '''Return whether the specified `storage` is register-based or frame-based.'''
                if storage is None:
                    return False
                elif register_based_storage(name, type, storage):
                    return True
                elif isinstance(storage, interface.location_t):
                    return True
                return False

            # check if the results and the arguments are supported.
            packed = name, type, result = resolved.pop(0)
            result_ok = result is None or register_based_storage(*packed)
            arguments_ok = all(itertools.starmap(argument_storage, resolved))
            return result_ok and arguments_ok

        @classmethod
        def splice(cls, mba, location, target, *align):
            """Splice the immature `target` microcode into the microcode specified by `mba` at the coordinate selected by `location`.

            This function returns a tuple containing the scratch and a
            dictionary mapping the coordinate of each call that was spliced into
            `mba` to the address of its callee. The scratch is a dictionary of
            every register or frame location that was allocated in order to lift
            a call, evaluate an argument, or rename and preserve a register
            while performing the splice.
            """
            mcode, processor = snippet(mba), processors.hexrays
            nbytes, _ = divmod(interface.database.bits(), 8)
            entry, calls = 1, {ida_hexrays.m_call, ida_hexrays.m_icall}
            description = ''.join(", {!r}".format(item) for item in align)

            # Define some closures for identifying instructions and operands.
            Fis_call = lambda minsn: minsn.opcode in calls
            Fop_call = lambda mop: processor.operand.is_instruction(mop, calls)
            Fop_register = lambda mop: mop.t == ida_hexrays.mop_r

            # The alignment is a single optional value, so we abort if we were
            # given anything more than that.
            if len(align) > 1:
                raise exceptions.InvalidParameterError(u"{:s}.splice({:#x}, {!r}, {:#x}{:s}) : Unable to splice the microcode for {:#x} due to an unsupported number of parameters ({:d}).".format('.'.join([__name__, 'snippet', cls.__name__]), snippet.address(mcode), location, snippet.address(target), description, snippet.address(target), len(align)))

            # Validate the target to make sure that it has something to splice.
            elif target.qty < 3:
                raise exceptions.InvalidParameterError(u"{:s}.splice({:#x}, {!r}, {:#x}{:s}) : Unable to splice the microcode for {:#x} as it has no interior microblocks ({:d}) that can be spliced.".format('.'.join([__name__, 'snippet', cls.__name__]), snippet.address(mcode), location, snippet.address(target), description, snippet.address(target), target.qty))

            # The location must be an instruction or operand coordinate.
            elif not isinstance(location, types.tuple):
                raise exceptions.InvalidParameterError(u"{:s}.splice({:#x}, {!r}, {:#x}{:s}) : Unable to splice the microcode for {:#x} at a location ({!r}) that is not the coordinate of an instruction or an operand.".format('.'.join([__name__, 'snippet', cls.__name__]), snippet.address(mcode), location, snippet.address(target), description, snippet.address(target), location))
            elif len(location) not in {2, 3}:
                raise exceptions.InvalidParameterError(u"{:s}.splice({:#x}, {!r}, {:#x}{:s}) : Unable to splice the microcode for {:#x} at a location ({!r}) that is not the coordinate of an instruction or an operand.".format('.'.join([__name__, 'snippet', cls.__name__]), snippet.address(mcode), location, snippet.address(target), description, snippet.address(target), location))
            elif not isinstance(location[0], (types.integer, ida_hexrays_types.mblock_t)):
                raise exceptions.InvalidParameterError(u"{:s}.splice({:#x}, {!r}, {:#x}{:s}) : Unable to splice the microcode for {:#x} at a location ({!r}) that is not the coordinate of an instruction or an operand.".format('.'.join([__name__, 'snippet', cls.__name__]), snippet.address(mcode), location, snippet.address(target), description, snippet.address(target), location))

            # Unpack the location, and identify each instruction in its block.
            block, selected = snippet.blocks.id(mcode, location[0]), location[1]
            mblock, path = mcode.get_mblock(block), location[2] if len(location) == 3 else u''
            identities = {int(minsn.this) for minsn in snippet.block(mcode, mblock)}

            # If the instruction is not in the block, then search for the
            # operand that it is nested in.
            if len(location) == 2 and isinstance(selected, ida_hexrays_types.minsn_t) and int(selected.this) not in identities:
                iterable = ((coordinate, item) for coordinate, item in snippet.site(mcode, selected) if len(coordinate) == 3)
                filtered = (coordinate for coordinate, item in iterable if coordinate[0] == block and int(item.d.this) == int(selected.this))
                _, instruction, path = builtins.next(filtered, (block, None, path))

            # Otherwise it's a coordinate, and it only needs to be normalized.
            elif len(location) == 2:
                _, instruction = processor.chain.coordinate(mcode, (mblock, selected))

            else:
                _, instruction = processor.chain.coordinate(mcode, location)

            # Now we can grab the instruction. If there isn't a path and it
            # closes its block, then it can also be a branch that has an edge.
            top, edge = None, None
            if isinstance(instruction, types.integer) and 0 <= instruction < len(identities):
                top = snippet.block(mcode, mblock, instruction)

            if top and not path and not top.next:
                edge = processor.instruction.edge(top)

            # Figure out what was selected. If the call has to be lifted out of
            # its instruction, then we keep its path in `nested`.
            if top is None:
                call, nested = None, u''

            # If it's a branch, then there's no call and we just needs its edge.
            elif edge:
                call, nested = None, u''

            # Without a path, the call is the instruction or the source of an
            # assignment. If it is not assigned to a register or a stack
            # variable, then we treat it as nested.
            elif not path:
                if Fis_call(top):
                    nested = u''
                elif processor.instruction.is_assignment(top):
                    nested = u''
                else:
                    nested = u'l'
                call = processor.instruction.call(top)

            # If the path is for the source of an assignment, then it selects
            # the same call that we would get without a path. So, whether it is
            # nested also depends on where the assignment puts its result.
            elif path == u'l' and top.opcode == ida_hexrays.m_mov:
                if processor.instruction.is_assignment(top):
                    nested = u''
                else:
                    nested = u'l'
                call = processor.instruction.call(top)

            # Any other path has got to be for an operand that is exactly a call
            # that is nested inside of the instruction.
            else:
                operand = processor.operand(top, path)
                call, nested = operand.d if Fop_call(operand) else None, path

            # If there's no branch or call, then there is nothing to replace.
            if not edge and not call:
                raise exceptions.InvalidParameterError(u"{:s}.splice({:#x}, {!r}, {:#x}{:s}) : Unable to splice the microcode for {:#x} at a location ({!r}) that does not select a call or a branch.".format('.'.join([__name__, 'snippet', cls.__name__]), snippet.address(mcode), location, snippet.address(target), description, snippet.address(target), location))

            # If it's a call, then check that we support each of the locations
            # it uses. This needs to be done before changing any microcode.
            elif call and not cls.graftable_call(call):
                raise exceptions.InvalidParameterError(u"{:s}.splice({:#x}, {!r}, {:#x}{:s}) : Refusing to splice the call at {:#x} because it uses a location for an argument or its result that is unsupported.".format('.'.join([__name__, 'snippet', cls.__name__]), snippet.address(mcode), location, snippet.address(target), description, call.ea))

            # Get the arguments of the call and where each one is passed.
            sitearguments, storages = [], []
            if call:
                callinfo = processor.instruction.callinfo(call) or []
                sitearguments = processor.instruction.arguments(call)
                storages = [storage for _, _, storage in callinfo[1:]]

            # Only the arguments after the fixed ones are variadic.
            remaining = storages
            if storages and call.d.f.is_vararg():
                remaining = storages[call.d.f.solid_args:]
            stacked = all(isinstance(storage, interface.location_t) for storage in remaining)

            # If the callee saved its variadic arguments outside of the shadow
            # area, then we can only pass them on the stack.
            incoming = int(target.inargoff - target.shadow_args)
            if target.minargref < incoming and not stacked:
                raise exceptions.InvalidParameterError(u"{:s}.splice({:#x}, {!r}, {:#x}{:s}) : Refusing to splice the call at {:#x} because one of its arguments can not be passed to the microcode for {:#x}.".format('.'.join([__name__, 'snippet', cls.__name__]), snippet.address(mcode), location, snippet.address(target), description, call.ea, snippet.address(target)))

            # Find the first argument that is on the stack. The distance from
            # it to any others is the same for both the caller and callee.
            offsets = [storage.offset for storage in storages if isinstance(storage, interface.location_t)]
            first = min(offsets) if offsets else 0

            # Find the slot in the frame of the callee for each argument. A
            # register only has one if there is a shadow area.
            slots, (extents, layout) = {}, cls.stackvar_extents(target)
            for position, (argument, storage) in enumerate(zip(sitearguments, storages)):
                size = argument.size if argument.size > 0 else nbytes
                if isinstance(storage, interface.location_t):
                    left = int(target.inargoff + int(storage - first))
                elif position * nbytes < target.shadow_args:
                    left, size = incoming + position * nbytes, min(size, nbytes)
                else:
                    continue

                # Check if any operand of the callee uses a part of this slot.
                slot, accessed = interface.bounds_t(left, left + size), False
                for offset, width in layout.items():
                    if slot.overlaps(interface.bounds_t(offset, offset + width)):
                        accessed = True
                    continue

                # Keep it if the callee uses or can reach it with a pointer.
                if accessed or target.minargref <= left:
                    slots[position] = slot
                continue

            # Get the boundaries of everything that needs space in the frame.
            # This is each slot that the callee reads, and its stack variables.
            needed = [slots[position] for position in sorted(slots)]
            if extents:
                needed.append(extents)

            bounds = interface.bounds_t(0, 0)
            if needed:
                bounds = functools.reduce(operator.or_, needed)

            # An argument or nested call might need a temporary. A register can
            # not be wider than 16 bytes (INTERR 50421), so anything wider than
            # that needs to be stored in the frame.
            sizes = []
            if call:
                sizes.extend(mop.size for mop in sitearguments)
                sizes.extend(mop.size for _, mop in processor.operand.paths(top, Fop_call))
            sizes = [size for size in sizes if size > 16]

            # Align all of the sizes so that we can take their total to get the
            # extent. If there is not enough space and the frame can't grow,
            # then we refuse the splice before changing any microcode.
            scale = max(itertools.chain([nbytes], align))
            iterable = ((size, divmod(-size, scale)) for size in itertools.chain([bounds.size], sizes))
            extent = sum(size + adjustment for size, (_, adjustment) in iterable)
            if extent and snippet.frame_space(mcode, extent) < 0 and snippet.frame_fixed(mcode):
                raise exceptions.InvalidParameterError(u"{:s}.splice({:#x}, {!r}, {:#x}{:s}) : Refusing to splice the microcode for {:#x} at {:#x} because it needs space in a frame that can not grow due to its variable argument list.".format('.'.join([__name__, 'snippet', cls.__name__]), snippet.address(mcode), location, snippet.address(target), description, snippet.address(target), top.ea))

            # Figure out the path of the call within the nested instruction.
            # Everything nested under this path is evaluated before the call.
            if nested:
                prefix = nested
            elif edge or Fis_call(top):
                prefix = u''
            else:
                prefix = u'l'

            # Lift each of the other calls that can change something, since
            # they still have to run before the arguments are passed.
            lifted = []
            paths = processor.operand.paths(top, Fop_call) if call else []
            for path, mop in paths:
                if path == prefix:
                    pass
                elif not path.startswith(prefix):
                    pass
                elif mop.d.has_side_effects():
                    lifted.append((block, instruction, path))
                elif not processor.instruction.overwrites(mcode, mop.d).empty():
                    lifted.append((block, instruction, path))
                continue

            # If the call is nested, then it needs to be lifted too because
            # only an entire instruction can be replaced.
            if nested:
                lifted.append((block, instruction, nested))

            # Now we can proceed to lift them. Each one is put into a statement
            # in front of the original instruction, in the order that they run.
            scratch, statement = {}, top
            if lifted:
                scratch = snippet.hoist(mcode, lifted)

            # If the call was nested, then its statement is the last one.
            if nested:
                statement = snippet.block(mcode, mblock, instruction + len(scratch) - 1)

            # Get the targeted block now, since its id can change later.
            ea, edgeblock = statement.ea, None
            if edge:
                edgeblock = mcode.get_mblock(edge.b)

            # Allocate a kernel register for each one used by the callee, so
            # that they don't clash with the ones that are used by the caller.
            renaming = cls.allocate_kregs(mcode, target)
            scratch.update(renaming)

            # Sort the registers of the callee to figure out which ones can be
            # renamed. They can be used without an operand (unnamed), be read
            # next to a call that spoils them (spoiled), have to be kept
            # (fixed), or be written to by an operand (assigned).
            unnamed, spoiled, fixed, assigned = (ida_hexrays.mlist_t() for _ in range(4))
            for id in snippet.blocks.interior(target):
                original = target.get_mblock(id)
                for minsn in snippet.block(target, original):
                    used = snippet.block.uses(original, minsn)
                    defined = snippet.block.defs(original, minsn)
                    external = minsn.contains_opcode(ida_hexrays.m_ext)

                    # Get the registers spoiled by each nested call.
                    spoils = []
                    for callpath, mop in processor.operand.paths(minsn, Fop_call):
                        spoils.append((callpath, processor.instruction.spoiled(mop.d)))

                    # The destination of a call is its arguments, which are
                    # only read.
                    modifies = minsn.modifies_d() and not processor.operand.is_callinfo(minsn.d)

                    # Separate the registers that are named by an operand. An
                    # external instruction uses the same registers regardless
                    # of its operands.
                    named = [] if external else processor.operand.paths(minsn, Fop_register)
                    for path, mop in named:
                        register = ida_hexrays.mlist_t(mop.r, mop.size)
                        if modifies and path.startswith(u'd'):
                            defined.sub(register)
                            assigned.add(register)
                            continue

                        # Check if it's spoiled by a call that it is not passed.
                        used.sub(register)
                        for callpath, changed in spoils:
                            if path.startswith(callpath):
                                pass
                            elif changed.has_common(register):
                                spoiled.add(register)
                            continue
                        continue

                    # Anything remaining is not named by an operand.
                    unnamed.add(used)
                    unnamed.add(defined)

                    # Keep any registers that are used implicitly, assigned by
                    # an external instruction, or used to return a result.
                    fixed.add(used)
                    if external:
                        fixed.add(defined)

                    for _, mop in processor.operand.paths(minsn, processor.operand.is_callinfo):
                        fixed.add(mop.f.return_regs)
                    continue
                continue

            # Define a closure that creates an instruction to copy a register.
            Fregister = processor.operand.register
            Fcopy = lambda source, destination, size: processor.instruction.move(ea, Fregister(source, size), Fregister(destination, size))

            # Preserve the registers that the caller still needs after the
            # call. A branch does not promise to preserve anything.
            moves, restores = [], []
            preserved = [] if edge else cls.preserved(mcode, target, statement)
            for register in sorted(preserved, key=operator.attrgetter('id')):
                width, _ = divmod(register.bits, 8)
                temporary = processor.register.allocate(mcode, width)
                moves.append(Fcopy(register, temporary, width))

                # If the callee uses the register without naming it, then we
                # can't rename it. So we have to restore its value afterwards.
                if list.overlaps(unnamed, register):
                    scratch[register] = temporary
                    restores.append(Fcopy(temporary, register, width))

                # Otherwise, the callee can use the kernel register instead.
                else:
                    renaming[register] = temporary
                    scratch[register.id] = temporary
                    fixed.add(list.encode(register))
                continue

            # The optimizer loses the value of a register if it is used after a
            # call in the same instruction spoils it. A kernel register is
            # never spoiled, so we use one of those instead.
            containers = cls.containers(mcode, target, spoiled)
            for register in sorted(containers, key=operator.attrgetter('id')):
                if list.overlaps(fixed, register):
                    continue

                # Copy it into a kernel register that the callee uses instead.
                width, _ = divmod(register.bits, 8)
                temporary = processor.register.allocate(mcode, width)
                moves.append(Fcopy(register, temporary, width))
                renaming[register] = temporary
                scratch[register.id] = temporary

                # If it's a branch and the callee assigns to this register,
                # then the caller can be using it, so we need to copy it back.
                if edge and list.overlaps(assigned, register):
                    restores.append(Fcopy(temporary, register, width))
                continue

            # Map each byte of a register that we replaced to its kernel
            # register, so that we know what the callee is using in its place.
            renames = {}
            for register, temporary in renaming.items():
                if isinstance(register, interface.register_t):
                    renames.update((register.id + index, temporary.id + index) for index in range(register.size))
                continue

            # Define a closure that gets the operand for a register that the
            # call uses for an argument or its result. The operand is for the
            # callee, so it needs to be renamed. We can only use a single
            # register or a pair of them, so anything else gets refused.
            def callee_register(storage, size):
                '''Return an operand of the given `size` for the register that the callee uses in place of the specified `storage`.'''
                if storage is None:
                    return None
                elif isinstance(storage, interface.register_t):
                    mop = processor.operand.register(storage, size)
                elif isinstance(storage, internal.types.list) and storage:
                    half, _ = divmod(size, len(storage))
                    mop = processor.operand.registerpair(storage, half)
                else:
                    raise exceptions.InvalidParameterError(u"{:s}.splice({:#x}, {!r}, {:#x}{:s}) : Refusing to splice the call at {:#x} because it uses an argument or result location ({!r}) that is not a single register.".format('.'.join([__name__, 'snippet', cls.__name__]), snippet.address(mcode), location, snippet.address(target), description, ea, storage))

                # Rename the register, or both of them if this is a pair.
                items = [mop.pair.lop, mop.pair.hop] if mop.t == ida_hexrays.mop_p else [mop]
                for item in items:
                    if item.t == ida_hexrays.mop_r:
                        item.r = renames.get(item.r, item.r)
                    continue
                return mop

            # Figure out the register to load an argument into. If an argument
            # is on the stack and the callee does not read it, then we skip it.
            loads, loaded, conflict = [], [], False
            sitearguments = [] if edge else processor.instruction.arguments(statement)
            for position, (argument, storage) in enumerate(zip(sitearguments, storages)):
                size = argument.size if argument.size > 0 else nbytes
                if not isinstance(storage, interface.location_t):
                    destination = callee_register(storage, size)
                elif position in slots:
                    destination = None
                else:
                    continue

                # A call evaluates all of its arguments before passing them. So
                # it is a conflict if an argument uses a register that gets
                # overwritten from loading any arguments in front of it.
                conflict = conflict or not processor.chain.stable(mcode, loaded, argument)
                if destination:
                    loaded.append(processor.instruction.move(ea, argument, destination))
                loads.append((position, destination))

            # Define a closure that adjusts each of the locations in our
            # scratch. If the frame needs to grow, then everything inside it is
            # moved. So we use the previous offset of its arguments to figure
            # out by how much.
            def adjust_scratch(offset):
                '''Move each location in the scratch by the distance between the frame arguments and their previous `offset`.'''
                grown = mcode.inargoff - offset
                for key, item in scratch.items() if grown else []:
                    if isinstance(item, interface.location_t):
                        scratch[key] = item + grown
                    continue
                return

            # If there was a conflict, then we evaluate every argument into its
            # own temporary first so that loading one does not affect another.
            evaluated = loads if conflict else []
            for position, _ in evaluated:
                minsn = processor.instruction.call(statement)
                argument = minsn.d.f.args[position]

                # Find the path of the argument to get its coordinate. If it's
                # in our scratch, then it was already lifted into a temporary.
                Fmatch = lambda mop: int(mop.this) == int(argument.this)
                [path] = (path for path, mop in processor.operand.paths(minsn, Fmatch))
                coordinate = block, instruction, prefix + path
                if coordinate in scratch:
                    continue

                # Otherwise, move it into a temporary. This can grow the frame.
                offset = mcode.inargoff
                temporary, _ = snippet.materialize_variable(mcode, mblock, statement, argument)
                adjust_scratch(offset)
                scratch[coordinate] = temporary

            # Reserve the space in the frame. This can move the variables of
            # the caller, so it is done before copying any operands.
            offset, delta = mcode.inargoff, 0
            if needed:
                delta = snippet.frame_allocate(mcode, bounds, *align)
            adjust_scratch(offset)

            # Load each argument into its register. If the callee also reads it
            # from the frame, then it needs to be stored into its slot as well.
            # We do that from its register, after the arguments have been loaded.
            stores = []
            sitearguments = [] if edge else processor.instruction.arguments(statement)
            for position, destination in loads:
                argument, slot = sitearguments[position], None
                if position in slots:
                    left, size = slots[position].left + delta, slots[position].size
                    slot = processor.operand.stackvar(mcode, int(left), int(size))

                # If there isn't a register, then we store it into its slot.
                if not destination:
                    moves.append(processor.instruction.move(ea, argument, slot))
                    continue

                # Otherwise, load its register and copy that into any slot.
                moves.append(processor.instruction.move(ea, argument, destination))
                if slot:
                    source = callee_register(storages[position], slot.size)
                    stores.append(processor.instruction.move(ea, source, slot))
                continue
            moves.extend(stores)

            # If the call assigns its result to something, then grab the
            # operand that it gets assigned and the location it gets returned.
            result, callinfo = None, []
            if not edge and processor.instruction.is_assignment(statement):
                result = processor.operand.copy(statement.d)
                callinfo = processor.instruction.callinfo(statement) or []

            # Once the callee is done, we need to restore the registers and
            # copy its result to where the caller wants. The result has to be
            # last, since it can be assigned to the registers that we restore.
            epilogue = [minsn for minsn in restores]
            if callinfo:
                _, _, storage = callinfo[0]
                source = callee_register(storage, result.size if result.size else nbytes)
                if source:
                    epilogue.append(processor.instruction.move(ea, source, result))

            # Next we figure where to resume after the splice. We do this by
            # finding the following instruction and collecting each successor.
            following, iterable = statement.next, map(mcode.get_mblock, mblock.succset)
            successors = [successor for successor in iterable]

            # Every block that we add goes in front of the exit, so a block
            # that falls into the exit would fall into the first one that we
            # added instead. This makes a path that skips the code assigning
            # our kernel registers, and so the decompiler can treat them as
            # arguments of the function. On 32-bit, this fails when allocating
            # the variables (INTERR 51049). It also fails on 64-bit, but with a
            # different error (INTERR 52368). To avoid both of them, each case
            # seals the exit so that the block keeps its path to it.

            # A branch keeps its block, so it resumes at the block that its
            # edge was originally targeting. If there are registers to restore,
            # then we do it in a new block that continues to the original one.
            if edge:
                snippet.blocks.seal_exit(mcode)
                continuation = edgeblock
                if epilogue:
                    last = mcode.get_mblock(mcode.qty - 2)
                    continuation = snippet.block.trampoline(last, continuation, ea)
                    snippet.block.insert(continuation, epilogue)

            # If a call has instructions after it, then we cut its block behind
            # the call so that they become a tail of their own. A temporary
            # register of the decompiler can't be live across that cut
            # (INTERR 50920), so we save each one into a kernel register and
            # restore it in the tail.
            elif following:
                _, registers = snippet.block.spill_temporaries(mblock, statement)

                # The instructions that save them were added after the call. We
                # are replacing the call with a goto that has to close its
                # block, so each of these needs to be moved in front of it.
                for _ in registers:
                    minsn = statement.next
                    mblock.remove_from_block(minsn)
                    snippet.block.insert(mblock, minsn, statement)
                scratch.update(registers)

                # Now we can detach the tail, which also seals the exit and
                # gives the tail the address of the call. If a tail doesn't
                # have an address, then the decompiler can merge it with
                # another block and add a goto that doesn't have an address
                # either (INTERR 50795).
                continuation = snippet.block.detach(mblock, statement)
                snippet.block.insert(continuation, epilogue, following)

            # If the call closes its block, then resume at its successor.
            elif successors:
                snippet.blocks.seal_exit(mcode, mblock)
                [continuation] = successors
                if epilogue:
                    last = mcode.get_mblock(mcode.qty - 2)
                    continuation = snippet.block.trampoline(last, continuation, ea)
                    snippet.block.insert(continuation, epilogue)

            # Otherwise the call does not return, and we use the exit block
            # since there isn't anything for us to resume executing at.
            else:
                snippet.blocks.seal_exit(mcode, mblock)
                continuation = mcode.get_mblock(mcode.qty - 1)

            # The callee can reach the same memory that the call was able to. A
            # branch does not have this information, so we use whatever a
            # pointer can reach.
            if edge:
                reachable = mcode.aliased_memory
            else:
                reachable = processor.instruction.call(statement).d.f.visible_memory

            # Now we can clone each of the interior blocks belonging to the
            # callee, and then move the clones onto the frame and the registers
            # that we've allocated.
            cloned = snippet.blocks.clone(mcode, target, ea, continuation)
            for _, clone in cloned:
                cls.rehome_stackvars(mcode, clone, delta)
                cls.rehome_calls(mcode, clone, bounds, delta, reachable)
            cls.rename_kregs(mcode, renaming, [clone for _, clone in cloned])

            # Wire the call or branch into the entry. A branch copies its
            # registers in a separate block, since it can change them.
            entry = builtins.next(clone for id, clone in cloned if id == entry)
            if edge and moves:
                front = snippet.block.new(mcode)
                front.start, front.end = ea, ea + 1
                snippet.block.connect(front, entry)
                snippet.block.insert(front, moves)
                edge.b = front.serial

            # If there isn't anything to copy, then we only retarget its edge.
            elif edge:
                edge.b = entry.serial

            # A call is rewritten into a goto that goes to the entry block. The
            # arguments get loaded in front of the call, rather than in the
            # entry block, because the entry block can also be a loop.
            else:
                snippet.block.insert(mblock, moves, statement)
                minsn = processor.instruction.goto(entry.serial)
                processor.instruction.copy(minsn, statement, ea=ea)

            # The decompiler remembers where the external instructions of a
            # function are, so that it doesn't propagate their values. It
            # doesn't know about the ones that we've cloned, so we need to
            # collect their addresses.
            externals = {ea for ea in []}
            for _, clone in cloned:
                for minsn in snippet.block(mcode, clone):
                    if minsn.contains_opcode(ida_hexrays.m_ext):
                        externals.add(minsn.ea)
                    continue
                continue

            # Mark each of them so that their value is not propagated. If it
            # ends up being propagated into an assignment or a store, then the
            # decompiler fails (INTERR 50531). It also fails if the value is
            # propagated into any other instruction, but with a different error
            # (INTERR 50530).
            for _, clone in cloned:
                for minsn in snippet.block(mcode, clone):
                    if minsn.ea in externals:
                        minsn.iprops |= ida_hexrays.IPROP_DONT_PROP
                    continue
                continue

            # Now we can retarget the instructions of each clone. Each one gets
            # a fictitious address of its own that maps to the real address of
            # the call, so that the optimizer does not try to coalesce the ones
            # that would otherwise be at the exact same address. We also empty
            # the range of each clone.
            origin = snippet.origin(mcode, ea)
            for _, clone in cloned:
                snippet.block.retarget(clone, lambda minsn: mcode.alloc_fict_ea(origin))
                clone.start = clone.end

            # Reclassify the control-flow type of the block with the call or
            # branch, and of each block that we cloned.
            for current in itertools.chain([mblock], (clone for _, clone in cloned)):
                current.type = snippet.block.classify(current)

            # An external block is empty, and its range is the address that it
            # jumps to. If we do not preserve its type and range, then the
            # optimizer folds it into the next block and the jump ends up at
            # the wrong code. Once the variables have been allocated, nothing
            # folds it anymore and the decompiler fails on the empty block
            # instead (INTERR 51813).
            for id, clone in cloned:
                original = target.get_mblock(id)
                if original.type == ida_hexrays.BLT_XTRN:
                    clone.type = original.type
                    clone.start = original.start
                    clone.end = original.end
                continue

            # Rebuild the microcode before returning our results.
            mcode, callmap = snippet.rebuild(mcode), {}

            # Go through the coordinates for every call and collect the callee
            # for each one that belongs to a block that we splice.
            spliced = {clone.serial for _, clone in cloned}
            for coordinate in snippet.calls(mcode):
                block, index = coordinate[:2]
                if block in spliced:
                    minsn = snippet.block(mcode, block, index)
                    call = processor.operand(minsn, coordinate[2]).d if len(coordinate) == 3 else minsn
                    callmap[coordinate] = processor.instruction.callee(call)
                continue
            return scratch, callmap

    @classmethod
    def apply_operands(cls, target, callable, *args, **kwds):
        '''Apply the specified `callable` to every operand of the instruction, block, or microcode `target`, in place.'''
        processor = processors.hexrays
        if isinstance(target, ida_hexrays_types.mblock_t):
            return cls.block.apply_operands(target, callable, *args, **kwds)
        elif isinstance(target, ida_hexrays_types.minsn_t):
            return processor.instruction.apply_operands(target, callable, *args, **kwds)
        elif isinstance(target, ida_hexrays_types.mba_t):
            for mblock in map(target.get_mblock, range(target.qty)):
                cls.block.apply_operands(mblock, callable, *args, **kwds)
            return target
        raise exceptions.InvalidParameterError(u"{:s}.apply_operands({!s}, {:s}) : Unable to apply the provided callable ({!s}) to the operands from the unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), target, utils.pycompat.fullname(callable), callable, target.__class__))

    @classmethod
    def new_variable(cls, mba, locator, type=None, *hint, **attributes):
        """Append a new register-backed variable to the microcode specified by `mba` using the specified `type` and return its index.

        If the `hint` parameter is true, then the variable type is treated as a
        hint that can be updated by the decompiler. If it's false, then its type
        is explicitly specified. By default the type is explicitly specified.
        """
        mcode = cls(mba)
        ea, index = cls.address(mcode), mcode.vars.size()

        # First check the number of parameters we were given so we can abort.
        if len(hint) not in {0, 1}:
            type_description = "{!s}".format(None) if type is None else "{!r}".format("{!s}".format(type))
            iterable = itertools.chain(map("{!r}".format, hint), [utils.string.kwargs(attributes)] if attributes else [])
            optionals = [optional for optional in iterable]
            raise exceptions.InvalidParameterError(u"{:s}.new_variable({:#x}, {!r}, {!s}{!s}) : Refusing to create a new variable due to an invalid number of parameters ({:d}).".format('.'.join([__name__, cls.__name__]), cls.address(mcode), locator, type_description, ", {:s}".format(', '.join(optionals)), 3 + len(hint)))

        # Allocate a slot for the new variable by resizing them. afterwards, we
        # can grab the lvar and update so that it pointers to the user location.
        mcode.vars.resize(index + 1)
        fn, lvar = interface.function.by(ea), mcode.vars[index]

        # FIXME: We can definitely support more types here. Really, we should be
        #        implementing a way of creating locations from user input.
        if isinstance(locator, interface.location_t):
            defea, (offset, width) = idaapi.BADADDR, locator
            lvar.location.set_stkoff(0 - interface.function.frame_offset(fn, -offset))
        elif isinstance(locator, internal.types.tuple):
            defea, atype, alocinfo = locator
            lvar.location = variable.copy_vdloc(atype, alocinfo)
            width = -1
        elif isinstance(locator, ida_hexrays_types.lvar_locator_t):
            defea, width = locator.defea, -1
            atype, alocinfo = interface.tinfo.location_raw(locator.location)
            lvar.location = variable.copy_vdloc(atype, alocinfo)
        elif isinstance(locator, interface.register_t):
            selected = microarchitecture.select(locator, *[8 * attributes['width']] if 'width' in attributes else [])
            defea, width = idaapi.BADADDR, selected.size
            lvar.location.set_reg1(selected.id)
        elif isinstance(locator, types.integer):
            defea, width = idaapi.BADADDR, interface.address.size(locator)
            lvar.location.set_ea(locator)
        else:
            type_description = "{!s}".format(None) if type is None else "{!r}".format("{!s}".format(type))
            iterable = itertools.chain(map("{!s}".format, hint) if hint else [], [utils.string.kwargs(attributes)] if attributes else [])
            optionals = [optional for optional in filter(None, iterable)]
            raise exceptions.InvalidParameterError(u"{:s}.new_variable({:#x}, {!r}, {!s}{!s}) : Unable to apply the given location ({!r}) to the new variable at index {:d} due to an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), cls.address(mcode), locator, type_description, ", {:s}".format(', '.join(optionals)) if optionals else '', locator, index, locator.__class__))

        # Determine the variable's type and name from the given type argument.
        if isinstance(type, (idaapi.tinfo_t, types.none)):
            tinfo, name = type, attributes.pop('name', '')
        elif isinstance(type, types.string):
            name, tinfo = interface.tinfo.parse(None, type, idaapi.PT_SIL|idaapi.PT_VAR|idaapi.PT_NDC) or (attributes.get('name', ''), interface.tinfo.parse(None, type, idaapi.PT_SIL))
        else:
            iterable = itertools.chain(map("{!s}".format, hint) if hint else [], [utils.string.kwargs(attributes)] if attributes else [])
            optionals = [optional for optional in filter(None, iterable)]
            raise exceptions.InvalidParameterError(u"{:s}.new_variable({:#x}, {!r}, {!s}{!s}) : Unable to parse the specified type information ({!r}) due to it being an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), cls.address(mcode), locator, "{!r}".format(type), ", {:s}".format(', '.join(optionals)) if optionals else '', type, type.__class__))

        # Figure out the width from the type if the location didn't have one.
        width = interface.tinfo.size(tinfo) if width < 0 and tinfo else width

        # We need to figure out the width using the parameter if given one.
        if width > 0:
            lvar.set_width(attributes.pop('width', width))
        elif 'width' in attributes:
            lvar.set_width(attributes.pop('width'))

        # Apply the type after the width since changing it modifies the type.
        if tinfo and interface.tinfo.size(tinfo) == lvar.width:
            lvar.set_lvar_type(tinfo)

        # If there was no width, then assign the type anyways to correct it.
        elif tinfo and lvar.width <= 0:
            lvar.set_lvar_type(tinfo)

        # Apply the name and attributes we were given.
        res = name or "{:s}{:d}".format('v', index)
        lvar.name = utils.string.to(attributes.pop('name', res))

        iterable = (attributes.pop(attribute) for attribute in ['defea', 'ea'] if attribute in attributes)
        lvar.defea = next(iterable, defea)
        lvar.defblk = attributes.pop('block', -1)

        # Apply the remaining attributes.
        for attribute, value in attributes.items():
            setattr(lvar, attribute, value)

        # Set some flags. If the type was specified as hint, then mark it as
        # such otherwise we set it as typed so that the selected type stays.
        [hinted] = hint if hint else [False]
        lvar.set_used()
        lvar.set_non_typed() if hinted else lvar.set_typed()
        lvar.set_notarg()
        lvar.set_mreg_done()
        return index

    @classmethod
    def anchor(cls, mba, index):
        '''Update the variable at the given `index` or a container of indices from the microcode specified by `mba` to the block that defines it.'''
        mcode = cls(mba)
        lvars = variables(mcode)

        # Anchor a variable to its definition to avoid a situation where the
        # `defblk` of the variable is refused by the decompiler (INTERR 50895).
        if isinstance(index, types.unordered):
            result, found = {}, {item for item in []}

            # Keep the indices in their order of first appearance, each of them
            # anchored to the entry block until the walk finds its definition.
            for item in index:
                if not isinstance(item, types.integer):
                    raise exceptions.InvalidParameterError(u"{:s}.anchor({:#x}, {!r}) : Unable to anchor the variable at the given index ({!r}) within the specified microcode ({:#x}) due to it being an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), cls.address(mcode), index, item, cls.address(mcode), item.__class__))

                # Every index starts out anchored to the entry block.
                result.setdefault(item, 0)

            # Walk the instructions once, keeping the first block that defines
            # each variable, and stop as soon as every variable has been found.
            for mblock, _, minsn in cls.instructions(mcode):
                destination = minsn.d and minsn.d.t == ida_hexrays.mop_l and minsn.d.l

                # Only the first definition of each variable is kept.
                if destination and destination.idx in result and destination.idx not in found:
                    result[destination.idx] = mblock.serial
                    found.add(destination.idx)

                # Every variable has its definition, so there is nothing left.
                if len(found) == len(result):
                    break
                continue

            # Update each variable to its block, and return them by index.
            for item, block in result.items():
                lvars[item].defblk = block
            return result

        # Refuse anything that is neither an index nor a container of them.
        elif not isinstance(index, types.integer):
            raise exceptions.InvalidParameterError(u"{:s}.anchor({:#x}, {!r}) : Unable to anchor the variables within the microcode ({:#x}) using the specified index due to being of an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), cls.address(mcode), index, cls.address(mcode), index.__class__))

        # An index is anchored to the first block defining it, or to the entry.
        for mblock, _, minsn in cls.instructions(mba):
            destination = minsn.d and minsn.d.t == ida_hexrays.mop_l and minsn.d.l
            if destination and destination.idx == index:
                lvars[index].defblk = mblock.serial
                return mblock.serial
            continue

        # Otherwise it starts at the entrypoint.
        lvars[index].defblk = 0
        return 0

    @classmethod
    def arguments(cls, mba, *call):
        '''Return the indices of the argument local variables of the microcode `mba`, in declaration order or as the index and distance of each one that is located at an argument of the given `call`.'''
        mcode, processor = cls(mba), processors.hexrays
        indices, args, lvars = [], mcode.argidx, variables(mcode)
        for index in range(args.size()):
            indices.append(args[index])

        # If we weren't given a call, then we only need the order of them.
        if not call:
            return indices

        # Grab the location of each argument from the call, and translate it to
        # where the microcode expects to find it.
        [minsn] = map(processor.instruction.call, call)
        callinfo = minsn.d.f if processor.operand.is_callinfo(minsn.d) else None
        iterable = (callinfo.args[index] for index in range(callinfo.args.size() if callinfo else 0))
        locations = [(mcode.idaloc2vd(arg.argloc, arg.size), arg.size) for arg in iterable]

        # Define a closure that figures out how far a variable is away from the
        # location of an argument.
        def distance(location, lvar):
            '''Return the number of bytes from the `location` of an argument to the variable `lvar`.'''
            (atype, start), (kind, stop) = map(interface.tinfo.location_raw, [location, lvar.location])
            if location == lvar.location:
                return 0
            elif atype == kind and atype in {idaapi.ALOC_STACK, idaapi.ALOC_REG1}:
                return stop - start
            raise exceptions.InvalidParameterError(u"{:s}.arguments({:#x}, {!r}) : Unable to match the arguments of the call at {:#x} to the variable \"{:s}\" due to its location being of a different kind.".format('.'.join([__name__, cls.__name__]), cls.address(mcode), minsn, minsn.ea, utils.string.of(lvar.name)))

        # If a register gets skipped so that the argument after it is aligned,
        # then the decompiler has a variable for it that a call never passes. A
        # call that was made before the prototype was known can also pass both
        # halves of a variable by themselves, or two variables at once. So, we
        # can't use their order, and we have to match them by their location.
        result = []
        for location, size in locations:
            matches = []
            for index in indices:
                lvar = lvars[index]
                if lvar.has_common_bit(location, size):
                    matches.append((index, distance(location, lvar)))
                continue
            result.append(matches)
        return result

    @classmethod
    def instructions(cls, mba):
        '''Yield each block and instruction pair from the microcode specified by `mba`.'''
        mcode = cls(mba)
        for block in range(mcode.qty):
            mblock = mcode.get_mblock(block)
            minsn, index = mblock.head, 0
            while minsn:
                yield mblock, index, minsn
                minsn, index = minsn.next, index + 1
            continue
        return

    @classmethod
    def site(cls, mba, location, *critique):
        '''Yield the coordinate of each call or branch at the given `location` of the microcode `mba` that is accepted by the specified `critique`.'''
        processor, mcode = processors.hexrays, cls(mba)
        Fblock = lambda mblock: mblock.serial if isinstance(mblock, ida_hexrays.mblock_t) else mblock
        Fcall = lambda minsn: minsn.opcode in {ida_hexrays.m_call, ida_hexrays.m_icall}

        # Define a closure that converts a critique into a callable that is
        # used to determine whether a candidate microinstruction is yielded.
        def Fcritique(critique):
            '''Return a callable that accepts an instruction when it satisfies the given `critique`.'''

            # An ellipsis accepts every call and branch that was found.
            if isinstance(critique, types.ellipsis):
                return lambda minsn: True

            # The value `None` accepts any call that transfers indirectly.
            elif isinstance(critique, types.none):
                return lambda minsn: Fcall(minsn) and processor.instruction.is_indirect(minsn)

            # An integer accepts any call that transfers to that address.
            elif isinstance(critique, types.integer):
                return lambda minsn: Fcall(minsn) and processor.instruction.callee(minsn) == critique

            # A string accepts any call to the helper with that name.
            elif isinstance(critique, types.string):
                return lambda minsn: Fcall(minsn) and minsn.l.t == ida_hexrays.mop_h and utils.string.of(minsn.l.helper) == critique

            # A callable decides for itself whether a candidate is accepted.
            elif builtins.callable(critique):
                return critique

            # A container accepts anything that any of its critiques accepts.
            elif isinstance(critique, types.unordered):
                critiques = [Fcritique(item) for item in critique]
                return lambda minsn: any(F(minsn) for F in critiques)

            # Otherwise, the critique is of a type that we do not support.
            raise exceptions.InvalidParameterError(u"{:s}.site({:#x}, {!r}) : Unable to return sites from the given microcode ({:#x}) using the specified critique ({!r}) due to it being of an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), cls.address(mcode), location, cls.address(mcode), critique, critique.__class__))

        # If we were given a microinstruction, then a candidate matches when it
        # or the top-level instruction containing it has the same identity.
        if isinstance(location, ida_hexrays_types.minsn_t):
            identity = int(location.this)
            Flocation = lambda block, index, path, minsn, candidate: identity in {int(minsn.this), int(candidate.this)}

        # If we were given an address, then a candidate matches when it or the
        # top-level instruction containing it is at that address.
        elif isinstance(location, types.integer):
            Flocation = lambda block, index, path, minsn, candidate: location in {minsn.ea, candidate.ea}

        # A microinstruction can only be used with an `ida_hexrays.mblock_t`.
        elif isinstance(location, types.tuple) and len(location) in {2, 3} and isinstance(location[1], ida_hexrays_types.minsn_t) and not isinstance(location[0], ida_hexrays_types.mblock_t):
            raise exceptions.InvalidParameterError(u"{:s}.site({:#x}, {!r}) : Unable to return sites from the specified microcode ({:#x}) at the provided coordinate for the given microinstruction ({:#x}) due to its microblock ({!r}) being of an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), cls.address(mcode), location, cls.address(mcode), location[1].ea, location[0], location[0].__class__))

        # If we were given a coordinate, then a candidate matches when the
        # top-level instruction containing it occupies that coordinate.
        elif isinstance(location, types.tuple) and (len(location) in {1, 2} or len(location) == 3 and isinstance(location[2], types.string) and processor.operand.has(location[2])):
            target, position = Fblock(location[0]), location[1] if len(location) > 1 else None
            selected = location[2] if len(location) > 2 else None
            if isinstance(position, ida_hexrays_types.minsn_t):
                identity = int(position.this)
                Fposition = lambda index, minsn: int(minsn.this) == identity
            else:
                Fposition = lambda index, minsn: position in {None, index, Ellipsis}
            Flocation = lambda block, index, path, minsn, candidate: block == target and Fposition(index, minsn) and (selected is None or path == selected)

        # Otherwise, the location is of a type that we do not support.
        else:
            raise exceptions.InvalidParameterError(u"{:s}.site({:#x}, {!r}) : Unable to return sites from the specified microcode ({:#x}) at the given location ({!r}) due to it being of an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), cls.address(mcode), location, cls.address(mcode), location, location.__class__))

        # Create a closure that can be used for critiquing the given site.
        Faccept = Fcritique(critique) if critique else Fcritique(builtins.Ellipsis)

        # Group the path of each call by the instruction that holds it.
        grouped = {}
        for coordinate in cls.calls(mcode):
            grouped.setdefault(coordinate[:2], []).append(coordinate[2] if len(coordinate) == 3 else u'')

        # Now we can yield each site in canonical order back to the caller. The
        # caller will need to reverse the ordering of this list when editing so
        # that any coordinates which have not yet been edited get preserved.
        for mblock, index, minsn in cls.instructions(mcode):
            block = mblock.serial
            branched = int(minsn.this) == int(mblock.tail.this) and processor.instruction.is_branch(minsn)
            for path in itertools.chain([u''] if branched else [], grouped.get((block, index), [])):
                item = processor.operand(minsn, path) if path else minsn
                call = item.d if path else item
                if Flocation(block, index, path, minsn, call) and Faccept(call):
                    if path:
                        yield (block, index, path), item
                    else:
                        yield (block, index), item
                    continue
                continue
            continue
        return

    @classmethod
    def calls(cls, mba, *callees):
        '''Return the instruction or operand coordinate of each call to the given `callees` from the microcode specified by `mba`.'''
        mcode, processor = cls(mba), processors.hexrays
        Fcall = lambda mop: processor.operand.is_instruction(mop, {ida_hexrays.m_call, ida_hexrays.m_icall})
        if len(callees) > 1:
            raise exceptions.InvalidParameterError(u"{:s}.calls({:#x}, {:s}) : Unable to select the calls from the specified microcode ({:#x}) due to an unsupported number of parameters ({:d}).".format('.'.join([__name__, cls.__name__]), cls.address(mcode), ', '.join(map("{!r}".format, callees)), cls.address(mcode), len(callees)))

        # Without any callees, every call is kept. An address or a container
        # of them keeps the calls to those addresses, and anything else none.
        [target] = callees if callees else [None]
        if not callees:
            Fkeep = lambda call: True
        elif isinstance(target, (types.integer, types.unordered)):
            targets = {ea for ea in target} if isinstance(target, types.unordered) else {target}
            Fkeep = lambda call: processor.instruction.callee(call) in targets
        else:
            Fkeep = lambda call: False

        # Collect the instruction or operand coordinate of each discovered call.
        result = []
        for mblock, index, minsn in cls.instructions(mcode):
            if minsn.opcode in {ida_hexrays.m_call, ida_hexrays.m_icall} and Fkeep(minsn):
                result.append((mblock.serial, index))
            for path, mop in processor.operand.paths(minsn, Fcall):
                if Fkeep(mop.d):
                    result.append((mblock.serial, index, path))
                continue
            continue
        return result

    @classmethod
    def subcalls(cls, mba, *depth):
        '''Return each block and instruction pair for every call reachable from the microcode specified by `mba` descending into subinstructions up to the given `depth`.'''
        mcode, [levels], processor = cls(mba), depth if depth else [-1], processors.hexrays
        ranks = {u'l': 2, u'r': 1, u'd': 0, u'a': 0, u'<': 0, u'>': 1}
        Forder = lambda path: [ranks[step] if step in ranks else -ord(step) for step in path]

        # Iterate through all of the calls traversing the operands in order.
        result, tops = [], {(mblock.serial, index) : (mblock, minsn) for mblock, index, minsn in cls.instructions(mcode)}
        for (block, index), coordinates in itertools.groupby(cls.calls(mcode), operator.itemgetter(0, 1)):
            mblock, minsn = tops[block, index]
            paths = [coordinate[2] if len(coordinate) == 3 else u'' for coordinate in coordinates]
            for path in sorted(paths, key=Forder):
                nested = [mop for mop in processor.operand.path(minsn, path) if mop.t == ida_hexrays.mop_d]
                if 0 <= levels < len(nested):
                    continue
                result.append((mblock, index, nested[-1].d if nested else minsn))
            continue
        return result

    @classmethod
    def callees(cls, mba, *depth, **maturity):
        """Yield each callee and its microcode reachable from the microcode `mba` starting at the optional `depth`.

        If the `maturity` is specified, then the generated microcode will be at
        the requested code maturity. If `cached` is true, then only yield the
        cached microcode for each callee target.
        """
        processor, cached = processors.hexrays, maturity.get('cached', True)
        requested = maturity.get('maturity', ida_hexrays.MMAT_GENERATED)

        # Define a closure for fetching the microcode for an address.
        def Fget_microcode(ea, maturity):
            '''Build the microcode for the function specified by `ea` with the given `maturity`.'''
            cfunc = ida_hexrays.decompile(ea, ida_hexrays.hexrays_failure_t()) if cached and ida_hexrays.has_cached_cfunc(ea) else None
            if hasattr(cfunc, 'mba'):
                return cfunc.mba

            # Otherwise it's uncached and we need to generate the microcode.
            attributes = ['DECOMP_NO_WAIT', 'DECOMP_NO_CACHE', 'DECOMP_ALL_BLKS']
            iterable = (getattr(ida_hexrays, attribute, 0) for attribute in attributes)
            flags = functools.reduce(operator.or_, iterable, 0)
            fn = interface.function.by(ea)
            return cls.of(fn, flags, maturity)

        # Figure out how to get the actual microcode from the parameter.
        if ida_hexrays.MMAT_GENERATED > requested:
            ea = interface.range.start(interface.function.by(mba)) if isinstance(mba, (types.integer, idaapi.func_t)) else cls.address(mba)
            raise exceptions.InvalidParameterError(u"{:s}.callees({:#x}{!s}{!s}) : Unable to recurse through the callees of the specified microcode ({:#x}) at the requested maturity ({!s}) as it precedes the maturity ({:d}) at which the calls are listed.".format('.'.join([__name__, cls.__name__]), ea, ", {:d}".format(*depth) if depth else '', ", {!s}".format(utils.string.kwargs(maturity)) if maturity else '', ea, "{:d}".format(requested), ida_hexrays.MMAT_GENERATED))
        elif isinstance(mba, (types.integer, idaapi.func_t)):
            mcode = Fget_microcode(mba, requested)
        else:
            mcode = cls(mba)

        # Define a closure resolving the instruction `minsn` and descending
        # into its target yielding each address and microcode being pointed to.
        def Fcallee(minsn, depth, visited={cls.address(mcode)}):
            '''Yield each address and its microcode up to the given `depth` that is reachable from the instruction `minsn`.'''
            callee = processor.instruction.callee(minsn)
            if callee == idaapi.BADADDR:
                return []
            elif callee in visited:
                return []
            elif not interface.function.has(callee):
                return []
            else:
                visited.add(callee)

            # Descend into our children up to the specified depth.
            current = (callee, child) = callee, Fget_microcode(callee, requested)
            if depth and depth > 0:
                iterable = Fdescend(child, depth - 1)
            elif depth:
                iterable = Fdescend(child, depth)
            else:
                iterable = []
            return itertools.chain(iterable, [current])

        # Define a closure for yielding each call target and its microcode.
        def Fdescend(mba, depth):
            '''Yield the address and microcode for each call target from the microcode `mba` up to the given `depth`.'''
            tops = {(mblock.serial, index) : minsn for mblock, index, minsn in cls.instructions(mba)}

            # Each coordinate is either a top-level call or the operand holding
            # a nested call, so resolve it to the call instruction it selects.
            for coordinate in cls.calls(mba):
                top = tops[coordinate[:2]]
                call = processor.operand(top, coordinate[2]).d if len(coordinate) == 3 else top
                for ea, mcode in Fcallee(call, depth):
                    yield ea, mcode
                continue
            return
        return Fdescend(mcode, *depth[:1] or [-1])

    @classmethod
    def switches(cls, mba):
        '''Return each block, instruction, and case mapping for every switch from the microcode specified by `mba`.'''
        processor, mcode = processors.hexrays, cls(mba)

        # Define a closure that extracts the case-table from the microoperands.
        def Foperand(instruction):
            '''Return the case-table operand from the specified switch `instruction`.'''
            minsn = instruction
            iterable = (mop.c for mop in [minsn.l, minsn.r, minsn.d] if mop and mop.t == ida_hexrays.mop_c)
            return next(iterable, None)

        # Define a closure that returns the case and target pairs for an entry.
        def Fentry(entry, target):
            '''Return the case and target address for the specified case-table `entry`.'''
            cases = [entry[position] for position in range(entry.size())]
            return [(case, target) for case in cases] or [(None, target)]

        # Define a closure that returns a target address for a microblock.
        def Ftarget(block):
            '''Return the starting address of the block specified by `block`.'''
            if 0 <= block < mcode.qty:
                mblock = mcode.get_mblock(block)
                return mblock.start
            return idaapi.BADADDR

        # Define a closure that returns all the cases as a dictionary.
        def Fcases(cases):
            '''Return a dictionary containing the case number and target address for the specified `cases`.'''
            Fpairs = lambda index: Fentry(cases.values[index], Ftarget(cases.targets[index]))
            iterable = [] if cases is None else utils.flatmap(Fpairs, range(cases.targets.size()))
            return {case : target for case, target in iterable}

        # Now collect each switch microinstruction along with its case mapping.
        iterable = filter(utils.fcompose(operator.itemgetter(-1), processor.instruction.is_switch), cls.instructions(mcode))
        return [(mblock, minsn, Fcases(Foperand(minsn))) for mblock, index, minsn in iterable]

    @classmethod
    def globals(cls, mba):
        '''Return a dictionary containing the address and size for every global operand referenced by the microcode specified by `mba`.'''
        mcode, result = cls(mba), {}
        nbytes, _ = divmod(interface.database.bits(), 8)

        # Record the address and size of each global operand that is visited.
        def collect(mop):
            '''Collect the address of each global-variable from the operand specified by `mop`.'''
            if mop.t == ida_hexrays.mop_v:
                ea = mop.g
                result[ea] = max(result.get(ea, 0), mop.size if mop.size > 0 else nbytes)
            return

        # Visit every operand in the blocks to collect the referenced globals.
        for mblock in map(mcode.get_mblock, range(mcode.qty)):
            cls.apply_operands(mblock, collect)
        return result

    @classmethod
    def locals(cls, mba):
        '''Return a dictionary for each local-variable index of the microcode `mba` containing its size, whether its address is taken, and whether it is accessed.'''
        mcode, result = cls(mba), {}
        nbytes, _ = divmod(interface.database.bits(), 8)

        # Define a closure for collecting the size of each discovered local
        # along with whether the address is taken or if it is used
        def collect(mop):
            '''Collect the address of each address and local-variable from each operand specified by `mop`.'''
            innermop = mop.a if mop.t == ida_hexrays.mop_a else mop
            lvarindex = innermop.l.idx if innermop and innermop.t == ida_hexrays.mop_l else -1
            size, taken, used = result[lvarindex] if lvarindex in result else (0, False, False)

            if mop.t == ida_hexrays.mop_a:
                taken = True
            elif mop.t == ida_hexrays.mop_l:
                size = max(size, mop.size if mop.size > 0 else nbytes)
                used = used if used else True if mop.l.off else False

            if lvarindex >= 0:
                result[lvarindex] = size, taken, used
            return

        # Visit every operand in the blocks to collect the referenced locals.
        cls.apply_operands(mcode, collect)
        return result

    @classmethod
    def registers(cls, mba):
        '''Return a dictionary mapping each microregister referenced by the microcode `mba`.'''
        mcode = cls(mba)
        nbytes, _ = divmod(interface.database.bits(), 8)

        # Define a closure that grabs all of the unique microregisters and
        # stashes the size from the microoperand that is used to access it.
        mregs = {}
        def collect(mop):
            '''Collect the widest access of every microregister from the operand specified by `mop`.'''
            if mop and mop.t == ida_hexrays.mop_r:
                width = mregs.get(mop.r, 0)
                default = mop.size if mop.size > 0 else nbytes
                mregs[mop.r] = max(width, default)
            return

        # Visit every operand to collect the referenced microregisters.
        for mblock in map(mcode.get_mblock, range(mcode.qty)):
            cls.apply_operands(mblock, collect)

        # Resolve each microregister to the register for its observed width.
        result = {}
        for mreg, width in mregs.items():
            if not microarchitecture.has(mcode, mreg):
                continue

            # Select the microregister and try to get a partial for its width.
            selected = microarchitecture.by(mcode, mreg)
            if selected.size == width:
                register = selected
            else:
                register = microarchitecture.by_partial(selected, 0, width)

            # Save the register in our results.
            result[mreg] = register

        # If we're processing immature microcode, then we've done everything we
        # can and so we can return our results because there's no variables yet.
        if cls.immature(mcode):
            return result

        # We also need to collect the registers from the local variables. So, we
        # go and grab each variable and flatten all register-related locations.
        lvars = map(functools.partial(operator.getitem, mcode.vars), range(mcode.vars.size()))
        for lvar in filter(operator.methodcaller('is_reg_var'), lvars):
            location, width = lvar.location, lvar.width if lvar.width > 0 else nbytes

            # Skip any lvar backed by a temporary kreg that `variables.storage`
            # cannot resolve due to us not being responsible for its scope.
            atype, locinfo = interface.tinfo.location_raw(location)
            if atype == idaapi.ALOC_REG1 and ida_hexrays.is_kreg(locinfo & 0xFFFF):
                continue
            elif atype == idaapi.ALOC_REG2 and any(ida_hexrays.is_kreg(0xFFFF & locinfo >> bit) for bit in [0, 16]):
                continue
            storage = variables.storage(mcode, lvar)

            # Use the storage location from the variable and iterate through it.
            iterable = storage if isinstance(storage, types.list) else [storage]
            for location in iterable:
                mreg = partial = location.register if isinstance(location, interface.phrase_t) else location
                if isinstance(mreg, interface.register_t):
                    result.setdefault(mreg.id, mreg)
                elif isinstance(partial, interface.partialregister_t):
                    result.setdefault(partial.register.id, partial)
                continue
            continue
        return result

    @classmethod
    def stackvars(cls, mba):
        '''Return a dictionary mapping each region-absolute stack offset referenced by the microcode `mba`.'''
        mcode = cls(mba)
        nbytes, _ = divmod(interface.database.bits(), 8)
        region = mcode.get_lvars_region()

        # Define a closure for collecting the width of every stack-variable.
        stackvars = {}
        def collect(mop):
            '''Collect the widest access of every stack-variable from the operand specified by `mop`.'''
            if mop and mop.t == ida_hexrays.mop_S:
                offset = region.off + mop.s.off
                width = stackvars.get(offset, 0)
                default = mop.size if mop.size > 0 else nbytes
                stackvars[offset] = max(width, default)
            return

        # Visit every operand to collect the referenced stack-variables.
        for mblock in map(mcode.get_mblock, range(mcode.qty)):
            cls.apply_operands(mblock, collect)

        # Next we need to go through all of the variables and grab their widths.
        # if we are processing mature microcode, then we will also need to go
        # through all of the variables and grab the widths from them too.
        lvars = map(functools.partial(operator.getitem, mcode.vars), range(mcode.vars.size()))
        iterable = [] if cls.immature(mba) else filter(operator.methodcaller('is_stk_var'), lvars)
        for lvar in iterable:
            offset = region.off + lvar.get_stkoff()
            width = stackvars.get(offset, 0)
            default = lvar.width if lvar.width > 0 else nbytes
            stackvars[offset] = max(width, default)

        # Now we can go through each collected width and build a memory list.
        result = {}
        for offset, width in stackvars.items():
            memory = ida_hexrays.mlist_t()
            memory.addmem(offset, width)
            result[offset] = memory
        return result

    @classmethod
    def constants(cls, mba):
        '''Return a dictionary containing the width for every constant referenced in the microcode specified by `mba`.'''
        mcode = cls(mba)
        nbytes, _ = divmod(interface.database.bits(), 8)

        # Define a closure for grabbing any numeric constant from the operands.
        constants = {}
        def collect(mop):
            '''Collect the value and width of each constant from the operand specified by `mop`.'''
            if mop.t == ida_hexrays.mop_n:
                value = mop.nnn.value
                width = constants.get(value, 0)
                default = mop.size if mop.size > 0 else nbytes
                constants[value] = max(width, default)
            return

        # Visit every operand in each block to collect the referenced constants.
        for mblock in map(mcode.get_mblock, range(mcode.qty)):
            cls.apply_operands(mblock, collect)
        return constants

    @classmethod
    def pointers(cls, mba):
        '''Return a dictionary that maps each pointer referenced by the microcode specified by `mba` to the offsets accessed through it.'''
        mcode, processor = cls(mba),  processors.hexrays
        nbytes, _ = divmod(interface.database.bits(), 8)
        fn = idaapi.get_func(mcode.entry_ea)

        # Define a closure that separates an microoperand into its base operand
        # and the constant displacement that is applied to said base operand.
        def displacement(mop):
            '''Return the base operand and the constant offset from the operand specified by `mop`.'''
            if processor.operand.is_instruction(mop, {ida_hexrays.m_add}) and mop.d.r.t == ida_hexrays.mop_n:
                return mop.d.l, mop.d.r.nnn.value
            return mop, 0

        # Define a closure that resolves the available pointers from the
        # microoperands into its base, its value, and its relative offsets.
        def resolve(mop):
            '''Return the pointer identity for the pointer from the micooperand specified by `mop`.'''
            if mop.t == ida_hexrays.mop_r and microarchitecture.has(mcode, mop.r):
                width = mop.size if mop.size > 0 else nbytes
                selected = microarchitecture.by(mcode, mop.r)
                register = microarchitecture.by_partial(selected, 0, width)
                result = register, mop.valnum, ()
            elif mop.t == ida_hexrays.mop_v:
                result = mop.g, mop.valnum, ()
            elif mop.t == ida_hexrays.mop_S:
                width = mop.size if mop.size > 0 else nbytes
                offset = interface.function.frame_offset(fn, mop.s.off)
                result = interface.location_t(offset, width), mop.valnum, ()
            elif mop.t == ida_hexrays.mop_l:
                lvar = mcode.vars[mop.l.idx]
                width = lvar.width if lvar.width > 0 else nbytes
                atype, locinfo = interface.tinfo.location_raw(lvar.location)
                if atype == idaapi.ALOC_REG1 and not ida_hexrays.is_kreg(locinfo & 0xFFFF):
                    selected = microarchitecture.by(mcode, locinfo & 0xFFFF)
                    register = microarchitecture.by_partial(selected, 0, width)
                    key = register, mop.valnum, ()
                elif atype == idaapi.ALOC_STACK:
                    offset = interface.function.frame_offset(fn, lvar.get_stkoff())
                    key = interface.location_t(offset, width), mop.valnum, ()
                else:
                    key = ()
                result = key
            elif processor.operand.is_instruction(mop, {ida_hexrays.m_ldx}):
                base, offset = displacement(mop.d.r)
                key = resolve(base)
                base, value, offsets = key if key else (None, idaapi.BADADDR, ())
                result = (base, value, tuple(itertools.chain(offsets, [offset]))) if key else ()
            else:
                result = ()
            return result

        # Record a single access by resolving its base to a pointer and keeping
        # the accessed offset together with its widest observed size.
        result = {}
        def collect(address, width):
            '''Record an access of `width` bytes from the pointer addressed by `address`.'''
            base, offset = displacement(address)
            key = resolve(base)
            if key:
                offsets = result.setdefault(key, {})
                offsets[offset] = max(offsets.get(offset, 0), width)
            return

        # Loads and stores can be an instruction or folded as a subinstruction.
        # So, we visit each one and get the size of the referenced memory.
        for block, index, minsn in snippet.blocks.iterate(mba):
            for subinstruction in processor.instruction.subinstructions(minsn):
                if subinstruction.opcode == ida_hexrays.m_ldx:
                    collect(subinstruction.r, subinstruction.d.size if subinstruction.d.size > 0 else nbytes)
                elif subinstruction.opcode == ida_hexrays.m_stx:
                    collect(subinstruction.d, subinstruction.l.size if subinstruction.l.size > 0 else nbytes)
                continue
            continue
        return result

    @classmethod
    def histogram(cls, mba):
        '''Return a dictionary containing the number of operands used for each operand referenced by the microcode `mba`.'''
        mcode, counts = cls(mba), {}
        def collect(mop):
            '''Count all of the operand types from the operand specified by `mop`.'''
            counts[mop.t] = counts.get(mop.t, 0) + 1

        # Visit every operand in every block to count the number of
        # microoperands of each type.
        cls.apply_operands(mcode, collect)
        return counts

    @classmethod
    def occurrences(cls, mba):
        '''Yield the variable index, opcode, and slot name for every local-variable operands from the microcode specified by `mba`.'''
        processor = processors.hexrays
        for mblock, _, minsn in cls.instructions(mba):
            for index, opcode, slot in processor.instruction.occurrences(minsn):
                yield index, opcode, slot
            continue
        return

    # This table contains the available roles for validating the ones returned.
    __roles__ = frozenset({
        'additive',
        'argument',
        'arithmetic',
        'bitwise',
        'called',
        'casted',
        'compared',
        'complement',
        'condition',
        'copied',
        'dereferenced',
        'floating',
        'loaded',
        'multiplicative',
        'negated',
        'stored',
        'switch',
    })

    # This table is used to define the roles as keyed by the microinstruction
    # opcode and the slot that is being used for the operand.
    __microinstruction_roles__ = {
        (ida_hexrays.m_ldx, 'r'): {'dereferenced', 'loaded'},
        (ida_hexrays.m_stx, 'd'): {'dereferenced', 'stored'},

        # calls and related.
        (ida_hexrays.m_icall, 'r'): {'called'},
        (ida_hexrays.m_call, 'args'): {'argument'},
        (ida_hexrays.m_icall, 'args'): {'argument'},

        # arithmetic w/ addition.
        (ida_hexrays.m_add, 'l'): {'arithmetic', 'additive'},
        (ida_hexrays.m_add, 'r'): {'arithmetic', 'additive'},
        (ida_hexrays.m_sub, 'l'): {'arithmetic', 'additive'},
        (ida_hexrays.m_sub, 'r'): {'arithmetic', 'additive'},

        # arithmetic w/ product.
        (ida_hexrays.m_mul, 'l'): {'arithmetic', 'multiplicative'},
        (ida_hexrays.m_mul, 'r'): {'arithmetic', 'multiplicative'},
        (ida_hexrays.m_udiv, 'l'): {'arithmetic', 'multiplicative'},
        (ida_hexrays.m_udiv, 'r'): {'arithmetic', 'multiplicative'},
        (ida_hexrays.m_sdiv, 'l'): {'arithmetic', 'multiplicative'},
        (ida_hexrays.m_sdiv, 'r'): {'arithmetic', 'multiplicative'},
        (ida_hexrays.m_umod, 'l'): {'arithmetic', 'multiplicative'},
        (ida_hexrays.m_umod, 'r'): {'arithmetic', 'multiplicative'},
        (ida_hexrays.m_smod, 'l'): {'arithmetic', 'multiplicative'},
        (ida_hexrays.m_smod, 'r'): {'arithmetic', 'multiplicative'},

        # bitwise.
        (ida_hexrays.m_and, 'l'): {'bitwise'},
        (ida_hexrays.m_and, 'r'): {'bitwise'},
        (ida_hexrays.m_or, 'l'): {'bitwise'},
        (ida_hexrays.m_or, 'r'): {'bitwise'},
        (ida_hexrays.m_xor, 'l'): {'bitwise'},
        (ida_hexrays.m_xor, 'r'): {'bitwise'},
        (ida_hexrays.m_shl, 'l'): {'bitwise'},
        (ida_hexrays.m_shl, 'r'): {'bitwise'},
        (ida_hexrays.m_shr, 'l'): {'bitwise'},
        (ida_hexrays.m_shr, 'r'): {'bitwise'},
        (ida_hexrays.m_sar, 'l'): {'bitwise'},
        (ida_hexrays.m_sar, 'r'): {'bitwise'},

        # copied (destination).
        (ida_hexrays.m_mov, 'd'): {'copied'},

        # conditional (branch)
        (ida_hexrays.m_jcnd, 'l'): {'condition'},
        (ida_hexrays.m_jz, 'l'): {'condition'},
        (ida_hexrays.m_jz, 'r'): {'condition'},
        (ida_hexrays.m_jnz, 'l'): {'condition'},
        (ida_hexrays.m_jnz, 'r'): {'condition'},
        (ida_hexrays.m_ja, 'l'): {'condition'},
        (ida_hexrays.m_ja, 'r'): {'condition'},
        (ida_hexrays.m_jae, 'l'): {'condition'},
        (ida_hexrays.m_jae, 'r'): {'condition'},
        (ida_hexrays.m_jb, 'l'): {'condition'},
        (ida_hexrays.m_jb, 'r'): {'condition'},
        (ida_hexrays.m_jbe, 'l'): {'condition'},
        (ida_hexrays.m_jbe, 'r'): {'condition'},
        (ida_hexrays.m_jg, 'l'): {'condition'},
        (ida_hexrays.m_jg, 'r'): {'condition'},
        (ida_hexrays.m_jge, 'l'): {'condition'},
        (ida_hexrays.m_jge, 'r'): {'condition'},
        (ida_hexrays.m_jl, 'l'): {'condition'},
        (ida_hexrays.m_jl, 'r'): {'condition'},
        (ida_hexrays.m_jle, 'l'): {'condition'},
        (ida_hexrays.m_jle, 'r'): {'condition'},

        # unary negation and complement.
        (ida_hexrays.m_neg, 'l'): {'arithmetic', 'negated'},
        (ida_hexrays.m_bnot, 'l'): {'bitwise', 'complement'},
        (ida_hexrays.m_lnot, 'l'): {'complement'},

        # width and type casts.
        (ida_hexrays.m_xds, 'l'): {'casted'},
        (ida_hexrays.m_xdu, 'l'): {'casted'},
        (ida_hexrays.m_low, 'l'): {'casted'},
        (ida_hexrays.m_high, 'l'): {'casted'},
        (ida_hexrays.m_f2i, 'l'): {'casted', 'floating'},
        (ida_hexrays.m_f2u, 'l'): {'casted', 'floating'},
        (ida_hexrays.m_i2f, 'l'): {'casted', 'floating'},
        (ida_hexrays.m_u2f, 'l'): {'casted', 'floating'},
        (ida_hexrays.m_f2f, 'l'): {'casted', 'floating'},

        # floating-point arithmetic.
        (ida_hexrays.m_fadd, 'l'): {'arithmetic', 'additive', 'floating'},
        (ida_hexrays.m_fadd, 'r'): {'arithmetic', 'additive', 'floating'},
        (ida_hexrays.m_fsub, 'l'): {'arithmetic', 'additive', 'floating'},
        (ida_hexrays.m_fsub, 'r'): {'arithmetic', 'additive', 'floating'},
        (ida_hexrays.m_fmul, 'l'): {'arithmetic', 'multiplicative', 'floating'},
        (ida_hexrays.m_fmul, 'r'): {'arithmetic', 'multiplicative', 'floating'},
        (ida_hexrays.m_fdiv, 'l'): {'arithmetic', 'multiplicative', 'floating'},
        (ida_hexrays.m_fdiv, 'r'): {'arithmetic', 'multiplicative', 'floating'},

        # comparisons (set-on-condition).
        (ida_hexrays.m_sets, 'l'): {'compared'},
        (ida_hexrays.m_seto, 'l'): {'compared'},
        (ida_hexrays.m_seto, 'r'): {'compared'},
        (ida_hexrays.m_setp, 'l'): {'compared'},
        (ida_hexrays.m_setp, 'r'): {'compared'},
        (ida_hexrays.m_setnz, 'l'): {'compared'},
        (ida_hexrays.m_setnz, 'r'): {'compared'},
        (ida_hexrays.m_setz, 'l'): {'compared'},
        (ida_hexrays.m_setz, 'r'): {'compared'},
        (ida_hexrays.m_setae, 'l'): {'compared'},
        (ida_hexrays.m_setae, 'r'): {'compared'},
        (ida_hexrays.m_setb, 'l'): {'compared'},
        (ida_hexrays.m_setb, 'r'): {'compared'},
        (ida_hexrays.m_seta, 'l'): {'compared'},
        (ida_hexrays.m_seta, 'r'): {'compared'},
        (ida_hexrays.m_setbe, 'l'): {'compared'},
        (ida_hexrays.m_setbe, 'r'): {'compared'},
        (ida_hexrays.m_setg, 'l'): {'compared'},
        (ida_hexrays.m_setg, 'r'): {'compared'},
        (ida_hexrays.m_setge, 'l'): {'compared'},
        (ida_hexrays.m_setge, 'r'): {'compared'},
        (ida_hexrays.m_setl, 'l'): {'compared'},
        (ida_hexrays.m_setl, 'r'): {'compared'},
        (ida_hexrays.m_setle, 'l'): {'compared'},
        (ida_hexrays.m_setle, 'r'): {'compared'},

        # switch (jump table).
        (ida_hexrays.m_jtbl, 'l'): {'condition', 'switch'},
    }

    @classmethod
    def roles(cls, mba):
        '''Return a dictionary mapping each local-variable index to the microcode-occurrence roles for the microcode specified by `mba`.'''
        mcode, result = cls(mba), {}
        for index, opcode, slot in cls.occurrences(mcode):
            if (opcode, slot) not in cls.__microinstruction_roles__:
                continue

            # use the opcode and slot to get the roles and iterate through them.
            for role in cls.__microinstruction_roles__[(opcode, slot)]:
                counts = result.setdefault(index, {})
                counts[role] = counts.get(role, 0) + 1
            continue

        # validate all of the roles that we are returning to the caller.
        used = {role for role in itertools.chain(*(values for _, values in result.items()))}
        if used - cls.__roles__:
            ea, invalid = cls.address(mcode), sorted(used - cls.__roles__)
            iterable = itertools.chain(invalid[:-1], invalid[-1:] if len(invalid) < 2 else ["and {:s}".format(*invalid[-1:])])
            descriptions = [role for role in iterable]
            raise AssertionError(u"{:s}.roles({:#x}) : Aborting resolution of roles for the specified microcode ({:#x}) due to {:d} role{!s} ({!s}) being unavailable.".format('.'.join([__name__, cls.__name__]), ea, ea, len(invalid), '' if len(invalid) == 1 else 's', ' '.join(descriptions) if len(descriptions) <= 2 else ', '.join(descriptions)))
        return result

    @classmethod
    def frame_extents(cls, mba, indices, *widths):
        '''Return the bounds and layout of the frame variables specified by `indices` from the microcode `mba`.'''
        mcode, [widths] = cls(mba), widths if widths else [{}]
        nbytes, _ = divmod(interface.database.bits(), 8)

        # Iterate through all of the specified indices and gather the ones that
        # are stack offsets so that we can track their boundaries.
        layout, minimum, maximum = {}, idaapi.BADADDR, -idaapi.BADADDR
        iterable = ((index, mcode.vars[index]) for index in indices)
        for index, lvar in iterable:
            variable = mcode.vars[index]
            width = variable.width or widths.get(index, 0) or nbytes

            # If it's not a stack variable, then we don't care about it.
            atype, alocinfo = interface.tinfo.location_raw(variable.location)
            if atype != idaapi.ALOC_STACK:
                continue

            # Stash information about location of the stack variable, and then
            # track the upper and lower bounds of all the ones that were chosen.
            location = interface.tinfo.location(width, microarchitecture, atype, alocinfo)
            layout[index] = location
            left, right = location.bounds
            minimum, maximum = min(minimum, left), max(maximum, right)

        # Return the bounds and the layout. If we didn't find a layout, then our
        # boundaries are empty which the caller needs to actually check for.
        if layout:
            return interface.bounds_t(minimum, maximum), layout
        return (), layout

    @classmethod
    def frame_references(cls, mba, variables, arguments):
        '''Set the lowest offset that a pointer can reach in the frame of the microcode `mba` to `variables` for its variables and to `arguments` for its arguments.'''
        mcode = cls(mba)
        lvars = mcode.get_std_region(ida_hexrays.MMIDX_LVARS)
        limit = mcode.fullsize if mcode.common_stkvars_stkargs() else mcode.stacksize
        mcode.minstkref, mcode.minargref = variables, arguments

        # The decompiler keeps what is reachable in four other places, and each
        # of its optimizations only uses some of them. So, they all need to be
        # the same. It never considers a variable for the GOT to be reachable.
        mcode.aliased_vars = ida_hexrays.ivl_t(lvars.off + variables, limit - variables)
        mcode.aliased_args = ida_hexrays.ivl_t(lvars.off + arguments, mcode.fullsize - arguments)
        restricted = list.difference(ida_hexrays.ivl_t(lvars.off, mcode.fullsize), list.union(mcode.aliased_vars, mcode.aliased_args))
        mcode.restricted_memory = list.memory(list.union(restricted, mcode.gotoff_stkvars))
        mcode.aliased_memory = list.memory(list.difference(ida_hexrays.ivl_t(0, idaapi.BADADDR), mcode.restricted_memory))
        return mcode

    @classmethod
    def frame_space(cls, mba, extent):
        '''Return the offset of the highest space in the frame of the microcode `mba` that has `extent` bytes, which is negative if the frame needs to grow for it.'''
        mcode, (nbytes, _) = cls(mba), divmod(interface.database.bits(), 8)

        # Everything from the lowest reference and up has been reserved, or can
        # be reached through a pointer. The space below it is only used by the
        # variables that are in there, so we need to know where they are. One
        # that is scattered can also have only some of its parts in there.
        if cls.immature(mcode):
            used = [(left, left + width) for left, width in cls.immature.stackvars(mcode).items()]
        else:
            used = []
            for lvar in map(functools.partial(operator.getitem, mcode.vars), range(mcode.vars.size())):
                atype, alocinfo = interface.tinfo.location_raw(lvar.location)
                parts = alocinfo if atype == idaapi.ALOC_DIST else [(atype, (alocinfo, 0, lvar.width or nbytes))]
                used.extend((offset, offset + width) for atype, (offset, _, width) in parts if atype == idaapi.ALOC_STACK)

        # Find the highest gap that is large enough, by starting underneath the
        # lowest reference and moving below each variable that is in the way.
        # We stay below the saved registers since the database has names there.
        Faligned = lambda offset: (lambda quotient, remainder: offset - remainder)(*divmod(offset, nbytes))
        stackdelta, stacksize = mcode.minstkref, mcode.tmpstk_size + mcode.frsize
        minimum = min(stackdelta, stacksize)
        base = Faligned(minimum - extent)
        for left, right in sorted(used, key=operator.itemgetter(1), reverse=True):
            if base < right:
                base = min(base, Faligned(left - extent))
            continue
        return base

    @classmethod
    def frame_reserve(cls, mba, extent):
        '''Reserve `extent` bytes in the stack frame of the microcode specified by `mba` and return the offset of the reserved space.'''
        mcode, base = cls(mba), cls.frame_space(mba, extent)

        # If there isn't any space, then we grow the frame at the bottom by
        # whatever is missing. If it grows by more than that, then the rest is
        # below our space, where the next one is able to use it.
        if base < 0:
            base += cls.frame_grow(mcode, -base)

        # Then we lower the lowest reference to the space, so that it does not
        # get handed out more than once. This also makes it reachable. The
        # decompiler removes the assignment to any variable that nothing is
        # able to read, so it needs to know about this.
        cls.frame_references(mcode, base, mcode.minargref)
        return mcode.minstkref

    @classmethod
    def frame_fixed(cls, mba):
        """Return whether the frame of the microcode specified by `mba` has a variable argument list in it.

        The decompiler remembers the offset of each `va_list` until it has
        allocated the variables for a later maturity. Because of that, we are
        unable to move it around (INTERR 51614). So in order to counter that, we
        need to identify whether a frame is fixed or can be relocated.
        """
        mcode, processor = cls(mba), processors.hexrays

        # Store all the function roles that will utilize a `va_list`.
        roles = {
            ida_hexrays.ROLE_VA_ARG,
            ida_hexrays.ROLE_VA_COPY,
            ida_hexrays.ROLE_VA_END,
            ida_hexrays.ROLE_VA_START
        }

        # Iterate through all the subinstructions looking for call information
        # that points at a real address rather than a fictitious address. A
        # fictitious address is something we already grafted, and the decompiler
        # doesn't know about the variadic arguments for any of those.
        instructions = (minsn for _, _, minsn in cls.instructions(mcode))
        subinstructions = itertools.chain(*map(processor.instruction.subinstructions, instructions))
        calls = (minsn for minsn in subinstructions if processor.operand.is_callinfo(minsn.d))
        callinfos = (minsn.d.f for minsn in calls if mcode.map_fict_ea(minsn.ea) == minsn.ea)

        # Now we filter all the calls for any matching a variadic role so that
        # we can collect all of their arguments and check if any of them point
        # at a stack variable address, which would be the `va_list`.
        mops = []
        for callinfo in callinfos:
            if callinfo.role in roles:
                mops.extend(callinfo.args)
            continue
        listed = any(mop.t == ida_hexrays.mop_a and mop.a.t == ida_hexrays.mop_S for mop in mops)

        # Next we figure out the range of the shadow area since a variadic
        # function saves its registers there. So if the address of something in
        # there is taken but not stored to, then this might be variadic.
        start, stop = mcode.inargoff - mcode.shadow_args, mcode.inargoff
        offsets = (minsn.d.s.off for _, _, minsn in cls.instructions(mcode) if minsn.modifies_d() and minsn.d.t == ida_hexrays.mop_S)
        stored = any(mcode.minargref <= offset < stop for offset in offsets)
        saved = cls.immature(mcode) and mcode.minargref != start and mcode.minargref < stop and not stored

        # Now we can use the conditions to identify whether the frame is fixed.
        # If the operands tell us that it's a variadic role, then it's fixed. If
        # the code is immature (everything is a stack offset), the address does
        # not point at the first argument (because of a required parameter), the
        # the address isn't inside a shadow area, and nothing is stored there,
        # then it is also fixed. If the calling convention says it is variadic,
        # then we can also assume that the frame is fixed.
        if listed:
            return True
        elif saved:
            return True
        elif idaapi.is_vararg_cc(mcode.cc):
            return True
        return False

    @classmethod
    def frame_grow(cls, mba, extent):
        '''Grow the stack frame of the microcode specified by `mba` by moving everything in it up by at least `extent` bytes and return how many it was.'''
        mcode, processor, align = cls(mba), processors.hexrays, 0x10

        # The arguments also get moved and the decompiler only cares about it if
        # they have the alignment of their type. Otherwise, it drops them and
        # everything behind it (INTERR 50442). So, we round up to the alignment.
        _, adjustment = divmod(-extent, 0x10)
        extent += adjustment

        # Everything in the frame gets moved, and so does what each call knows
        # about it. This includes the calls that are inside of an instruction.
        callinfos = [mop for mop in cls.operands(mcode, processor.operand.is_callinfo)]

        # If there is something in the frame that has to stay where it is, then
        # we are unable to move it and so we need to bail.
        if cls.frame_fixed(mcode):
            raise exceptions.InvalidParameterError(u"{:s}.frame_grow({:#x}, {:#x}) : Unable to grow the frame of the microcode ({:#x}) due to it using a variable argument list that can not be moved.".format('.'.join([__name__, cls.__name__]), cls.address(mcode), extent, cls.address(mcode)))

        # Get the bounds of the variable region we will need to translate, and
        # then we can grow the region by the extent we were given.
        lvars = mcode.get_std_region(ida_hexrays.MMIDX_LVARS)
        limit = mcode.get_std_region(ida_hexrays.MMIDX_GLBHIGH)
        bounds = interface.bounds_t(lvars.off, limit.off)

        lvars.size += extent
        limit.size -= extent

        # Each of the regions after it is adjusted too so that they're all
        # contiguous, and the last one still ends at the same address.
        for index in [ida_hexrays.MMIDX_RETADDR, ida_hexrays.MMIDX_SHADOW, ida_hexrays.MMIDX_ARGS, ida_hexrays.MMIDX_GLBHIGH]:
            mcode.get_std_region(index).off += extent

        # Next is the frame and its arguments. The size of the temporary part
        # is the distance to the frame in the database. So, by adjusting it,
        # each variable keeps the name and the type that it has in there.
        mcode.tmpstk_size += extent
        mcode.stacksize += extent
        mcode.inargoff += extent
        mcode.fullsize += extent

        # The regions are also named by the lists for the memory that has to be
        # kept, so we move everything that is in them. Nothing is able to reach
        # the new space (INTERR 50975), so the lowest references move as well.
        mcode.nodel_memory = list.translate(mcode.nodel_memory, bounds, extent)
        mcode.gotoff_stkvars = list.memory(list.translate(mcode.gotoff_stkvars, bounds, extent))
        cls.frame_references(mcode, mcode.minstkref + extent, mcode.minargref + extent)

        # Every block has stack references too. So we need to go back through
        # them and adjust them so that they can't be lower than the ones that
        # belong to the frame (INTERR 50853).
        for mblock in map(mcode.get_mblock, range(mcode.qty)):
            mblock.dead_at_start = list.translate(mblock.dead_at_start, bounds, extent)
            mblock.minbstkref += extent
            mblock.minbargref += extent
            mblock.maxbsp += extent

        # Now that we've adjusted the regions, we need to shift the variables so
        # that they're at the same point in the same regions (INTERR 51053). If
        # one is scattered, then only some of its parts might be in the frame.
        for index in range(mcode.vars.size()):
            location = mcode.vars[index].location
            parts = location.scattered() if location.is_scattered() else [location]
            for part in parts:
                if part.is_stkoff():
                    part.set_stkoff(part.stkoff() + extent)
                continue
            continue

        # The same goes for the stack pointer of every call and the memory that
        # it can reach. The known values of a variable are for its old offset,
        # so the decompiler needs to figure those out again.
        for mop in callinfos:
            mop.f.call_spd += extent
            mop.f.stkargs_top += extent

            visible = processor.operand.call.visible(mop)
            processor.operand.call.visible(mop, list.translate(visible, bounds, extent))

            spoiled = processor.operand.call.spoiled(mop)
            processor.operand.call.spoiled(mop, list.translate(spoiled, bounds, extent))
        mcode.clr_mba_flags2(ida_hexrays.MBA2_VALRNG_DONE)

        # Now we can adjust all the blocks in the microcode translating each
        # microoperand so that they point at the right spot in the new frame.
        def relocate(mop):
            '''Move the stack-variable operand specified by `mop` up by the extent that the frame was grown.'''
            if mop.t == ida_hexrays.mop_S and mop.s.mba.this == mcode.this:
                mop.s.off += extent

            parts = mop.scif.scattered() if mop.t == ida_hexrays.mop_sc else []
            for part in parts:
                part.set_stkoff(part.stkoff() + extent) if part.is_stkoff() else None
            return

        cls.apply_operands(mcode, relocate)
        return extent

    @classmethod
    def frame_allocate(cls, mba, bounds, *alignment):
        '''Reserve an area in the frame of the microcode `mba` for the specified `bounds` aligned to the given `alignment` and return its delta for translating it.'''
        BTF_VOID = idaapi.BTF_VOID if hasattr(idaapi, 'BTF_VOID') else getattr(idaapi, 'BT_VOID', 1)
        mcode = cls(mba)

        # First check exactly what it was that we were given.
        if len(alignment) > 1:
            raise exceptions.InvalidParameterError(u"{:s}.frame_allocate({:#x}, {!r}{:s}) : Unable to allocate the specified bounds ({!r}) due to an unsupported number of parameters ({:d}).".format('.'.join([__name__, cls.__name__]), cls.address(mcode), bounds, ''.join(", {!r}".format(item) for item in alignment), bounds, len(alignment)))
        elif any(not isinstance(value, types.integer) for value in alignment):
            raise exceptions.InvalidParameterError(u"{:s}.frame_allocate({:#x}, {!r}{:s}) : Unable to allocate the specified bounds ({!r}) with an alignment ({!r}) that is not an integer.".format('.'.join([__name__, cls.__name__]), cls.address(mcode), bounds, ''.join(", {!r}".format(item) for item in alignment), bounds, *alignment))
        elif not isinstance(bounds, interface.bounds_t):
            raise exceptions.InvalidParameterError(u"{:s}.frame_allocate({:#x}, {!r}{:s}) : Unable to allocate the specified bounds ({!r}) due to them being an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), cls.address(mcode), bounds, ''.join(", {!r}".format(item) for item in alignment), bounds, bounds.__class__))

        # A pointer's size is the alignment when none is provided.
        tif, void = idaapi.tinfo_t(), idaapi.tinfo_t(BTF_VOID)
        tif.create_ptr(void)
        rolfr = tif.get_size()

        # Unpack the bounds and figure out the size we need to align it to.
        left, right = sorted(bounds)
        size = right - left

        # The extent is rounded up to the alignment before it is reserved.
        [scale] = [max(1, value) for value in alignment] if alignment else [rolfr]
        aligned, extra = divmod(size, scale)
        aligned = 1 + aligned if extra else aligned
        extent = scale * aligned
        return cls.frame_reserve(mcode, extent) - left

    @classmethod
    def rewrite_blockref(cls, target, blocks):
        '''Update every block-referenced operand of the given `target` using the map specified by `blocks` to map old blocks to new ones.'''
        mapping = blocks

        # Define a closure for rewriting the blockref operand.
        def rewrite(mop):
            '''Remap the block number for the operand specified by `mop` using the dictionary specified in `mapping`.'''
            if mop.t == ida_hexrays.mop_b and mop.b in mapping:
                bidx = mop.b
                mop.b = mapping[bidx]

            # We also support the targets from the `ida_hexrays.mcases_t`.
            elif mop.t == ida_hexrays.mop_c:
                targets = mop.c.targets
                for index in range(targets.size()):
                    if targets[index] in mapping:
                        targets[index] = mapping[targets[index]]
                    continue
                return
            return
        return cls.apply_operands(target, rewrite)

    @classmethod
    def rewrite_lvar(cls, target, indices):
        '''Update every local-variable operand of the given `target` using the dictionary containing `indices` for mapping a local-variable index to a new one.'''
        mapping = indices
        def rewrite(mop):
            '''Reassign the index of every local-variable operand from the operand specified by `mop`.'''
            if mop.t == ida_hexrays.mop_l and mop.l.idx in mapping:
                mop.assign(mapping[mop.l.idx])
            return
        return cls.apply_operands(target, rewrite)

    @classmethod
    def prune(cls, mba, *locations):
        '''Remove the empty and unreachable blocks from the microcode specified by `mba`, rebuilding it, and re-anchoring the variables at the given `locations`.'''
        mcode = cls(mba)
        lvars, ea = variables(mcode), cls.address(mcode)

        # If we were given more than one parameter, then we have to bail.
        if len(locations) > 1:
            description = ''.join(", {!r}".format(item) for item in locations)
            raise exceptions.InvalidParameterError(u"{:s}.prune({:#x}{:s}) : Unable to prune the given microcode ({:#x}) due to an unsupported number of parameters ({:d}).".format('.'.join([__name__, cls.__name__]), ea, description, ea, len(locations)))

        # Figure out what location types we were given. We specially handle our
        # the integerish types because `bounds_t` and `location_t` are special.
        containers = []
        for location in locations:
            if isinstance(location, interface.integerish):
                containers.append([location])
            elif isinstance(location, types.unordered):
                containers.append(location)
            else:
                containers.append([location])
            continue

        # Resolve each variable to its index before changing the microcode, so
        # that a variable that can't be found leaves the microcode untouched.
        indices = []
        for locator in itertools.chain(*containers):

            # If we were given an integer, then it is already the index.
            if isinstance(locator, types.integer):
                index = locator

            # Otherwise, locate the variable with `variables.by` and then use
            # its location and width to look up its index in the variables.
            else:
                lvar = lvars.find(variables.by(mcode, locator))
                index = lvars.find_lvar(lvar.location, lvar.width) if lvar else -1

            # If the variable does not belong to the microcode, then we bail.
            if not 0 <= index < lvars.size():
                description = ''.join(", {!r}".format(item) for item in locations)
                raise exceptions.InvalidParameterError(u"{:s}.prune({:#x}{:s}) : Unable to find the specified variable ({!r}) within the {:d} variable{:s} of the given microcode ({:#x}).".format('.'.join([__name__, cls.__name__]), ea, description, locator, lvars.size(), '' if lvars.size() == 1 else 's', ea))

            # Otherwise, keep its index so that we can anchor it.
            indices.append(index)

        # Removing the blocks renumbers the remaining, so the caller can't hold
        # onto any of the coordinates from before the pruning. If any are
        # unreachable as a result of a collapse, we just remove them and rebuild
        # in order to avoid complaints (INTERR 51813).
        ok = mcode.remove_empty_and_unreachable_blocks()
        mcode = cls.rebuild(mcode)

        # A goto instruction whose target was collapsed into the following block
        # is left behind as an "m_nop", which is adamantly refused by CTREE
        # generation (INTERR 50409). So, we just remove and rebuild them before.
        stripped = 0
        for mblock in map(mcode.get_mblock, range(mcode.qty)):
            minsn = mblock.head
            if minsn and minsn.next is None and minsn.opcode == ida_hexrays.m_nop:
                mblock.remove_from_block(minsn)
                stripped += 1
            continue

        # If we stripped anything, then go ahead and rebuild the microcode.
        if stripped:
            mcode = cls.rebuild(mcode)

        # Update each of the variables to the block that defines it. If we spill
        # but do not anchor, then the decompiler refuses it (INTERR 50895).
        cls.anchor(mcode, indices)
        return mcode

    @classmethod
    def rebuild(cls, mba):
        '''Rebuild the control-flow graph for the microcode specified by `mba`.'''
        mcode = cls(mba)
        for mblock in map(mcode.get_mblock, range(mcode.qty)):
            if hasattr(mblock, 'mark_lists_dirty'):
                mblock.mark_lists_dirty()
            continue

        # Mark the use-definition chains as dirty and rebuild the entire graph.
        mcode.mark_chains_dirty()
        mcode.build_graph()

        # Rebuild the operand lists for every block since the graph has changed.
        for mblock in map(mcode.get_mblock, range(mcode.qty)):
            mblock.build_lists(False)
        return mcode

    @classmethod
    def widths(cls, mba, callable):
        '''Return a dictionary of the widest access for each key that `callable` selects for an operand of the microcode `mba`.'''
        mcode, result = cls(mba), {}
        nbytes, _ = divmod(interface.database.bits(), 8)

        # Define a closure that keeps the widest access of each operand.
        def collect(mop):
            '''Keep the widest access for the operand specified by `mop`.'''
            item = callable(mop)
            if item is not None:
                size = result.get(item, 0)
                result[item] = max(size, nbytes if mop.size <= 0 else mop.size)
            return

        # Visit every operand of the microcode to collect each key's width.
        cls.apply_operands(mcode, collect)
        return result

    @classmethod
    def operands(cls, target, *predicate):
        '''Yield every nested operand from the instruction, block, or microcode `target` that satisfies the given `predicate`.'''
        mops, [predicate] = [], predicate if predicate else [None]

        # Define a closure that collects each operand satisfying the predicate.
        def collect(mop):
            '''Collect the operand specified by `mop` if it satisfies the given `predicate`.'''
            if predicate and predicate(mop):
                mops.append(mop)
            elif not predicate:
                mops.append(mop)
            return

        # Collect all of the nested operands from the specified target so that
        # we can yield each collected operand at the exact same time.
        applied = cls.apply_operands(target, collect)
        for mop in mops:
            yield mop
        return

    @classmethod
    def origin(cls, mba, ea):
        '''Return the mapped address that the fictitious address `ea` of the microcode `mba` was allocated for.'''
        mcode, origin = cls(mba), ea

        # Follow each fictitious address to the address it was allocated for,
        # until it is a mapped address or it is an address that maps to itself.
        while not idaapi.is_mapped(origin):
            following = mcode.map_fict_ea(origin)

            # An address that maps to itself has no other address to follow.
            if following == origin:
                break

            # Otherwise, continue with the address that it was allocated for.
            origin = following
        return origin

    @classmethod
    def contract(cls, mba, keep):
        '''Redirect each edge leaving the blocks in `keep` from the microcode `mba` to the block that it contracts to and return the rewritten microcode.'''
        mcode = cls(mba)
        exit = mcode.qty - 1

        # Walk every block, rerouting each edge that leaves a block in `keep`
        # to the block that it contracts to without rebuilding the graph.
        for block in range(mcode.qty):
            mblock = mcode.get_mblock(block)

            # The exit block does not have any edges that can be contracted.
            if block == exit:
                continue

            # A block that is not kept is dropped along with each of its edges.
            elif block not in keep:
                continue

            # Reroute each edge leaving the kept block to the block that it
            # contracts to, which is the next kept block or the exit block.
            for target in mblock.succset:
                if target not in keep:
                    destination = cls.contraction(mcode, target, keep)
                    cls.reroute(mcode, block, {target}, destination)
                continue
            continue
        return mcode

    @classmethod
    def opaque(cls, mba, block, size, type=None, *hint, **attributes):
        '''Return an opaque operand of the given `size` and `type` owned by the specified `block` of the microcode `mba`.'''
        mcode, processor = cls(mba), processors.hexrays
        if len(hint) > 1:
            raise exceptions.InvalidParameterError(u"{:s}.opaque({:#x}, {!r}, {!r}, {!r}{:s}) : Unable to create an opaque value within the specified microcode ({:#x}) due to an unsupported number of parameters ({:d}).".format('.'.join([__name__, cls.__name__]), cls.address(mcode), block, size, type, ''.join(", {!r}".format(item) for item in hint), cls.address(mcode), len(hint)))

        # The value is a fresh register before variables are allocated, and a
        # variable owned by the given block is never assigned after that.
        fresh = processor.operand.opaque(mcode, block, size, type, *hint, **attributes)

        # When a temporary register is read, but never defined at the entrypoint
        # of a function, the decompiler treats it as something from the caller.
        # Then, when the variables get allocated, this temporary register gets
        # promoted into a register argument which does not match the prototype
        # and results in the decompiler failing on 32-bit (INTERR 51049) and on
        # 64-bit (INTERR 52368). To avoid it, we create an undefine instruction.
        if cls.immature(mcode):
            address = attributes.get('ea', cls.address(mcode))
            undefined = processor.instruction.undefine(address, fresh)
            return fresh, undefined

        # Otherwise we avoid assigning the variable since you can't have an
        # undefined instruction with mature code (INTERR 50409).
        mcode.vars[fresh.l.idx].set_user_name()
        return fresh, None

    @classmethod
    def storage(cls, mba, width):
        '''Return a location for a temporary of `width` bytes in the microcode `mba` by allocating a temporary register or reserving a spot in the frame.'''
        mcode = cls(mba)
        ea = cls.address(mcode)
        fn = interface.function.by(ea)

        # If it is a valid register width, then return a temporary register.
        if width <= 16:
            return processors.hexrays.register.allocate(mcode, width)

        # If the temporary register is wider than 16 bytes (INTERR 50421), then
        # we reserve a slot for the requested storage in the frame.
        reserved = cls.frame_reserve(mcode, width)
        location = interface.location_t(reserved, width)
        return interface.function.frame_offset(fn, location)

    @classmethod
    def frame_rehome(cls, mba, variables):
        '''Move each of the specified `variables from the microcode `mba` onto a new slot of its frame and return the ones that were moved.'''
        mcode, selected = cls(mba), [index for index in variables]
        nbytes, _ = divmod(interface.database.bits(), 8)

        # Check every index before any of the variables have been moved.
        for index in selected:
            if not isinstance(index, types.integer):
                raise exceptions.InvalidParameterError(u"{:s}.frame_rehome({:#x}, {!r}) : Unable to move the variable at the given index ({!r}) within the microcode ({:#x}) due to it being an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), cls.address(mcode), selected, index, cls.address(mcode), index.__class__))
            elif not 0 <= index < mcode.vars.size():
                raise exceptions.InvalidParameterError(u"{:s}.frame_rehome({:#x}, {!r}) : Unable to move the variable at the given index ({:d}) as it is not within the variable range ({!s}) for the microcode ({:#x}).".format('.'.join([__name__, cls.__name__]), cls.address(mcode), selected, index, "{:d}..{:d}".format(0, mcode.vars.size()), cls.address(mcode)))
            continue

        # Each variable gets a slot of its width that is reserved in the frame.
        for index in selected:
            variable = mcode.vars[index]
            width = variable.width if variable.width > 0 else nbytes
            stkoff = cls.frame_reserve(mcode, width)
            variable.location.set_stkoff(stkoff)
        return selected

    @classmethod
    def materialize_variable(cls, mba, block, instruction, expression, **attributes):
        '''Update the `block` from the microcode in `mba` to spill the result of the given `expression` into a temporary variable or location before the specified `instruction`.'''
        mcode, processor = cls(mba), processors.hexrays
        mblock, block = (block, block.serial) if isinstance(block, ida_hexrays.mblock_t) else (mcode.get_mblock(block), block)
        nbytes, _ = divmod(interface.database.bits(), 8)
        fn = interface.function.by(cls.address(mcode))

        # If the expression is wrapping a call-type, then we need the return
        # type from it so that we can apply it to a temporary variable.
        if expression.t == ida_hexrays.mop_d and processor.instruction.is_call(expression.d):
            details = processor.instruction.callinfo(expression.d)
            ea, (_, ti, _) = expression.d.ea, details[0]
        else:
            ea, ti = instruction.ea, None
        attributes.setdefault('name', "__materialized_{:x}".format(ea))

        # The microcode width must match the value size that we are spilling so
        # that the emitted assignment and reference replaces it consistently.
        if expression.size > 0:
            width = expression.size
        elif ti and ti.is_well_defined():
            width = interface.tinfo.size(ti) or nbytes
        else:
            width = nbytes
        attributes.setdefault('width', width)

        # Only carry the return type for the temporary when the size agrees with
        # the width of the spilled value. Otherwise, the type and register width
        # would disagree resulting in a size mismatch during verification.
        if ti and ti.is_well_defined() and interface.tinfo.size(ti) != width:
            ti = None

        # There is no such thing as a register wider than 16 (INTERR 50421). So,
        # we avoid that by reserving space for the variable in the frame so that
        # we can create an instruction to contain the expression result.
        if width > 16:
            reserved = cls.frame_reserve(mcode, width)
            location = interface.function.frame_offset(fn, interface.location_t(reserved, width))

        # Otherwise, we can allocate space for the variable using a register.
        else:
            location = processor.register.allocate(mcode, width)
        attributes.setdefault('ea', ea)

        # If the microcode is immature then the decompiler has not allocated
        # its variables which means the optimizer will need to renumber its
        # `lvar_t.defblk` (INTERR 51231), the `ida_hexrays.MBA2_LVARNAMES_OK`
        # flag will remain during the advance (INTERR 51504), and an unknown
        # cause will error (INTERR 50322). So, when we spill large values they
        # need a stackvar to avoid the optimizer complaining (INTERR 50291).
        if cls.immature(mcode) and width > 16:
            res = interface.location_t(reserved, width)
            target = processor.operand.stackvar(mcode, reserved, width)

        # ...or we spill the result into a reserved register since you can't
        # resize stackvars while allocating due to maturation (INTERR 52368).
        elif cls.immature(mcode):
            res = location
            target = processor.operand.register(location.id, width)

        # If the microcode is mature, then we just shovel it into a variable.
        else:
            res = cls.new_variable(mcode, location, ti, **attributes)
            target = processor.operand.variable(mcode, res, 0, width)

        # Now we can create an instruction that assigns the result of our
        # expression into the temporary location and inserts it into the block.
        source = processor.operand.copy(expression)
        assignment = processor.instruction.move(ea, source, target)

        # Then we insert the assignment in front of the instruction, and assign
        # the materialized location returning it and the new instruction. If it
        # had to be marked as a structure, then what we replace has to be, too.
        cls.block.insert(mblock, assignment, instruction)
        assignment.d.is_udt() and target.set_udt()
        expression.assign(target)
        return res, assignment

    __graftable_maturities__ = frozenset({ida_hexrays.MMAT_LVARS, idaapi.MMAT_GLBOPT2})
    @classmethod
    def graftable(cls, mba, target):
        '''Return whether the `target` microcode can be spliced into `mba` at their current maturity levels.'''
        return mba.maturity == target.maturity and mba.maturity in cls.__graftable_maturities__

    @classmethod
    def discard(cls, mba, variable):
        '''Update the microcode specified by `mba` to collapse each call result discarding the specified `variable`.'''
        processor = processors.hexrays
        if variable is None:
            return {}
        elif hasattr(variable, 't') and variable.t == ida_hexrays.mop_l:
            index = variable.l.idx
        else:
            index = variable

        # go through each instruction and collapse an assigned call into a
        # regular call whenever it is writing to the specified variable.
        mcode, callmap = cls(mba), {}
        for id in range(mcode.qty):
            for minsn in cls.block(mba, id):
                destination = minsn.d
                if minsn.opcode != ida_hexrays.m_mov:
                    pass
                elif not processor.instruction.is_call(minsn):
                    pass
                elif not destination:
                    pass
                elif destination.t == ida_hexrays.mop_l and destination.l.idx == index:
                    minsn = processor.instruction.bare(minsn, minsn)
                    callmap[minsn.ea] = processor.instruction.callee(minsn)
                continue
            continue
        return callmap

    @classmethod
    def hoist(cls, mba, *ea):
        '''Lift each call at the specified addresses or coordinates of the microcode `mba`, along with anything that has to be evaluated before it, into its own temporary variable, and return each temporary keyed by the coordinate of what it holds.'''
        mcode, processor = cls(mba), processors.hexrays

        # Refuse more than one value, since only one can be used to select.
        if len(ea) > 1:
            raise exceptions.InvalidParameterError(u"{:s}.hoist({:#x}, {:s}) : Unable to hoist the calls from the specified microcode ({:#x}) due to an unsupported number of parameters ({:d}).".format('.'.join([__name__, cls.__name__]), cls.address(mcode), ', '.join(map("{!r}".format, ea)), cls.address(mcode), len(ea)))
        [address] = ea if ea else [None]

        # Create a closure that finds an operand that is exactly a call.
        Fcall = lambda mop: processor.operand.is_instruction(mop, {ida_hexrays.m_call, ida_hexrays.m_icall})

        # Sort the value into a single coordinate, a container of coordinates,
        # or the addresses or callable for selecting calls from every block.
        items = [item for item in address] if isinstance(address, (types.unordered, types.dictionary)) and not isinstance(address, types.tuple) else []
        if isinstance(address, types.tuple) and len(address) in {2, 3}:
            coordinates = [address]
        elif isinstance(address, types.tuple):
            raise exceptions.InvalidParameterError(u"{:s}.hoist({:#x}, {!r}) : Unable to hoist the specified microcode ({:#x}) using a coordinate ({!r}) that does not select an instruction or an operand.".format('.'.join([__name__, cls.__name__]), cls.address(mcode), address, cls.address(mcode), address))
        elif items and all(isinstance(item, types.tuple) for item in items):
            coordinates = items
        elif isinstance(address, (types.unordered, types.dictionary)) and all(isinstance(item, types.integer) for item in items):
            coordinates = None
        elif isinstance(address, (types.unordered, types.dictionary)):
            raise exceptions.InvalidParameterError(u"{:s}.hoist({:#x}, {!r}) : Unable to hoist the calls from the specified microcode ({:#x}) using a container whose items are not addresses or coordinates.".format('.'.join([__name__, cls.__name__]), cls.address(mcode), address, cls.address(mcode)))
        elif address is None:
            coordinates = None
        elif isinstance(address, types.integer):
            coordinates = None
        elif callable(address):
            coordinates = None
        else:
            raise exceptions.InvalidParameterError(u"{:s}.hoist({:#x}{!s}) : Unable to hoist the specified microcode ({:#x}) using an unsupported type {!s}.".format('.'.join([__name__, cls.__name__]), cls.address(mcode), ", {!r}".format(*ea) if ea else '', cls.address(mcode), address.__class__))

        # A coordinate selects the calls and nested calls of one instruction
        # which get resolved before any of the calls are hoisted.
        selected = {}
        if coordinates:
            # Iterate through every coordinate. If it's an operand coordinate,
            # then ensure that it's a string and that its path is well-formed.
            # If it doesn't have a path, then it's not a nested instruction.
            for coordinate in coordinates:
                if len(coordinate) not in {2, 3}:
                    raise exceptions.InvalidParameterError(u"{:s}.hoist({:#x}, {!r}) : Unable to hoist the specified microcode ({:#x}) using a coordinate ({!r}) that does not select an instruction or an operand.".format('.'.join([__name__, cls.__name__]), cls.address(mcode), address, cls.address(mcode), coordinate))
                elif len(coordinate) == 3 and isinstance(coordinate[2], types.string) and not coordinate[2]:
                    raise exceptions.InvalidParameterError(u"{:s}.hoist({:#x}, {!r}) : Unable to hoist the instruction at the specified coordinate ({!r}) as it is not nested inside another instruction.".format('.'.join([__name__, cls.__name__]), cls.address(mcode), address, coordinate))
                elif len(coordinate) == 3 and isinstance(coordinate[2], types.string) and processor.operand.has(coordinate[2]):
                    pass
                elif len(coordinate) == 3:
                    raise exceptions.InvalidParameterError(u"{:s}.hoist({:#x}, {!r}) : Unable to hoist the specified microcode ({:#x}) using a coordinate ({!r}) with a path that is not well-formed.".format('.'.join([__name__, cls.__name__]), cls.address(mcode), address, cls.address(mcode), coordinate))

                # Normalize the coordinate into the indices for its block and
                # its instruction, since nothing else selects an instruction.
                block, index = processor.chain.coordinate(mcode, coordinate)
                if not all(isinstance(item, types.integer) for item in [block, index]):
                    raise exceptions.InvalidParameterError(u"{:s}.hoist({:#x}, {!r}) : Unable to hoist the specified microcode ({:#x}) using a coordinate ({!r}) that does not select an instruction or an operand.".format('.'.join([__name__, cls.__name__]), cls.address(mcode), address, cls.address(mcode), coordinate))

                # Use the block and index to get the top instruction. If it's
                # an operand coordinate, then use it to get the exact operand.
                mblock = mcode.get_mblock(cls.blocks.id(mcode, coordinate[0]))
                top = cls.block(mcode, mblock, index)
                item = processor.operand(top, coordinate[2]) if len(coordinate) == 3 else top

                # If an instruction coordinate is specified and it's lifted,
                # then everything except for the assignment source is selected.
                lifted = top.opcode == ida_hexrays.m_mov and top.d.t == ida_hexrays.mop_l
                if len(coordinate) == 2:
                    paths = [path for path, mop in processor.operand.paths(top, Fcall) if not lifted or path != u'l']

                # If an operand coordinate was specified, then we make sure
                # that the path actually pointed at a valid microoperand.
                elif item is None:
                    raise exceptions.InvalidParameterError(u"{:s}.hoist({:#x}, {!r}) : Unable to hoist from the specified coordinate ({!r}) as its path does not select a call.".format('.'.join([__name__, cls.__name__]), cls.address(mcode), address, coordinate))

                # If the operand coordinate points at a call operand, then
                # select just the microoperand containing the call.
                elif processor.operand.is_call(item):
                    paths = [] if lifted and coordinate[2] == u'l' else [coordinate[2]]

                # Otherwise, it doesn't select a call and we need to abort.
                else:
                    raise exceptions.InvalidParameterError(u"{:s}.hoist({:#x}, {!r}) : Unable to hoist from the specified coordinate ({!r}) as its path does not select a call.".format('.'.join([__name__, cls.__name__]), cls.address(mcode), address, coordinate))

                # Collect each selected path once for its instruction, which is
                # keyed by the block and the instruction position.
                key = processor.chain.coordinate(mcode, (mblock, top))
                mblock, top, chosen = selected.setdefault(key, (mblock, top, {path for path in []}))
                chosen.update(paths)

        # Otherwise we figure out the caller's intentions by checking the
        # predicate we were given, and use it to create a closure to filter.
        else:
            if address is None:
                Fkeep = lambda call: True
            elif isinstance(address, (types.integer, types.unordered, types.dictionary)):
                iterable = {address} if isinstance(address, types.integer) else address
                Fkeep = lambda call, addresses={ea for ea in iterable}: call.ea in addresses
            else:
                Fkeep = address

            # Iterate through the calls of each instruction and select all of
            # the nested ones that we've decided to keep.
            for key, iterable in itertools.groupby(cls.calls(mcode), operator.itemgetter(0, 1)):
                block, index = key
                mblock = mcode.get_mblock(block)
                top = cls.block(mcode, mblock, index)

                # If the instruction is an already lifted assignment, then skip
                # it since we will be doing the work for that ourselves.
                lifted = top.opcode == ida_hexrays.m_mov and top.d.t == ida_hexrays.mop_l
                paths = [coordinate[2] for coordinate in iterable if len(coordinate) == 3]
                filtered = (path for path in paths if not lifted or path != u'l')

                # Now we select the paths for the operands that we want to keep.
                chosen = {path for path in filtered if Fkeep(processor.operand(top, path).d)}
                if chosen:
                    selected[key] = mblock, top, chosen
                continue

        # Define a closure that is used to order the chosen by a ranking.
        def Fordered(rank):
            def Fsorted(path):
                ranked = (rank[path[:count]] for count in range(1, 1 + len(path)))
                return [ranking for ranking in itertools.chain(ranked, [len(rank)])]
            return Fsorted

        # Define a closure for checking whether the operand at a path is used
        # by the instruction, and is not a location that is assigned by it or
        # by any of the calls inside of it. The arguments of a call are used,
        # but they are in the operand that is assigned by anything else.
        def Fused(top, item):
            assigned = item[:1] == u'd' and top.modifies_d() and not processor.operand.is_callinfo(top.d)
            return not assigned and ord(item[-1:]) < processor.operand.__path_retregs__

        # Go through each instruction and hoist the calls that were selected
        # from it. The temporary of each call is kept by the coordinate that
        # selected it, which is where it was before anything was hoisted.
        results = {}
        for key in sorted(selected):
            mblock, top, chosen = selected[key]
            rank = {path : index for index, (path, mop) in enumerate(processor.operand.paths(top))}
            calls = {path : mop for path, mop in processor.operand.paths(top, Fcall)}
            Forder = Fordered(rank)

            # Hoisting a call moves it in front of everything else in its top.
            # So any call that was evaluated before it needs to be hoisted too,
            # if it has side effects or uses anything that is changed by what
            # we hoist. We go backwards so that when we get to a call, we
            # already know about everything that gets evaluated after it.
            hoisted = {}
            for callpath in sorted(calls, key=Forder)[::-1]:
                call, owner = calls[callpath], u''

                # Find the innermost call we've chosen that contains this one,
                # since hoisting that one will take this call along with it.
                for chpath in chosen:
                    if callpath.startswith(chpath) and len(chpath) > len(owner):
                        owner = chpath
                    continue

                # Collect everything that is hoisted out of the owner, since
                # all of it will run before whatever is still inside of it.
                moved = []
                for hpath, instructions in hoisted.items():
                    if hpath != owner and hpath.startswith(owner):
                        moved.extend(instructions)
                    continue

                # If this call was already chosen, then leave it alone.
                if callpath == owner:
                    pass

                # If nothing gets moved in before it, then also leave it alone.
                elif not moved:
                    pass

                # If it has side-effects, then we need to choose it since moving
                # something in front of it is unsafe.
                elif call.d.has_side_effects():
                    chosen.add(callpath)
                    owner = callpath

                # If anything that gets moved in front of it can change what it
                # uses, then that's also unsafe and so we need to choose it.
                elif not processor.chain.stable(mcode, moved, call):
                    chosen.add(callpath)
                    owner = callpath
                hoisted.setdefault(owner, []).append(call.d)

            # Now we can hoist them in the order that they are evaluated.
            for chpath in sorted(chosen, key=Forder):
                operand, moves = processor.operand(top, chpath), []

                # An instruction reads its memory after its calls no matter
                # where they are, so there is nothing to do for it. But each of
                # its registers has the value from before the instruction, so
                # any other register that the call can change has to be kept.
                for rpath, mop in processor.operand.paths(top, lambda mop: mop.t == ida_hexrays.mop_r):
                    if rpath.startswith(chpath):
                        pass
                    elif not Fused(top, rpath):
                        pass
                    elif not processor.chain.stable(mcode, operand.d, mop):
                        moves.append((rpath, mop))
                    continue

                # Add the call last so that the registers are kept before it.
                moves.append((chpath, operand))
                for mpath, mop in moves:
                    limit = mcode.inargoff
                    temporary, _ = cls.materialize_variable(mcode, mblock, top, mop)

                    # If the frame had to grow for this one, then each location
                    # that we already have was moved.
                    grown = mcode.inargoff - limit
                    for coord, location in results.items() if grown else []:
                        if isinstance(location, interface.location_t):
                            results[coord] = location + grown
                        continue

                    # Append the path to our coordinate, and use it to stash the
                    # temporary variable that we just materialized.
                    iterable = itertools.chain(key, [mpath])
                    results[tuple(iterable)] = temporary
                continue
            continue
        return results

    @classmethod
    def splice(cls, mba, location, target, *hint):
        """Splice the `target` microcode into the microcode specified by `mba` at the coordinate selected by `location`.

        This function returns a tuple containing the scratch registers and a
        dictionary mapping each call that was spliced into `mba` to the address
        of its callee. The scratch is a dictionary with the index of every
        variable that was created in order to catch any results, arguments, or
        locals while performing the splice. If the microcode is immature, then
        it has registers and frame locations instead of variables indices.
        """
        mcode, processor = cls(mba), processors.hexrays
        nbytes, _ = divmod(interface.database.bits(), 8)
        entry, calls = 1, {ida_hexrays.m_call, ida_hexrays.m_icall}
        description = ''.join(", {!r}".format(item) for item in hint)

        # Define some closures that we can use for identifying calls.
        Fis_call = lambda minsn: minsn.opcode in calls
        Fop_call = lambda mop: processor.operand.is_instruction(mop, calls)

        # The hint is a single optional flag, so we bail if we got more.
        if len(hint) > 1:
            raise exceptions.InvalidParameterError(u"{:s}.splice({:#x}, {!r}, {:#x}{:s}) : Unable to splice the microcode for {:#x} due to an unsupported number of parameters ({:d}).".format('.'.join([__name__, cls.__name__]), cls.address(mcode), location, cls.address(target), description, cls.address(target), len(hint)))

        # If the microcode is immature, then it does not have any variables and
        # we need to dispatch to the immature splice that uses registers.
        elif cls.immature(mcode):
            return cls.immature.splice(mcode, location, target)

        # Validate the target to make sure that it has something to splice.
        elif target.qty < 3:
            raise exceptions.InvalidParameterError(u"{:s}.splice({:#x}, {!r}, {:#x}{:s}) : Unable to splice the microcode for {:#x} as it has no interior microblocks ({:d}) that can be spliced.".format('.'.join([__name__, cls.__name__]), cls.address(mcode), location, cls.address(target), description, cls.address(target), target.qty))

        # A location pairs a block with one of its instructions, and also has a
        # path when it selects an operand of that instruction.
        elif not isinstance(location, types.tuple) or len(location) not in {2, 3} or not isinstance(location[0], (types.integer, ida_hexrays_types.mblock_t)):
            raise exceptions.InvalidParameterError(u"{:s}.splice({:#x}, {!r}, {:#x}{:s}) : Unable to splice the microcode for {:#x} at a location ({!r}) that is not the coordinate of an instruction or an operand.".format('.'.join([__name__, cls.__name__]), cls.address(mcode), location, cls.address(target), description, cls.address(target), location))

        # An instruction without a path can be nested in an instruction of its
        # block, so we search for the operand that contains it.
        block, selected = cls.blocks.id(mcode, location[0]), location[1]
        mblock, path = mcode.get_mblock(block), location[2] if len(location) == 3 else u''
        identities = {int(minsn.this) for minsn in cls.block(mcode, mblock)}

        # If the selected instruction is an instruction but not in our block,
        # then we search through for the operand that contains it.
        if len(location) == 2 and isinstance(selected, ida_hexrays_types.minsn_t) and int(selected.this) not in identities:
            iterable = (coordinate for coordinate, item in cls.site(mcode, selected) if len(coordinate) == 3 and coordinate[0] == block and int(item.d.this) == int(selected.this))
            _, instruction, path = builtins.next(iterable, (block, None, path))

        # Otherwise it's an instruction index which only needs to be normalized.
        elif len(location) == 2:
            _, instruction = processor.chain.coordinate(mcode, (mblock, selected))

        # Anything else is an operand coordinate that we can use as-is.
        else:
            _, instruction = processor.chain.coordinate(mcode, location)

        # Figure out exactly what the coordinate selects. A branch closes its
        # block, and a call can be the instruction, the value that is assigned
        # by the instruction, or the call nested anywhere in the instruction.
        # The result of the callee can only be mapped onto a variable, so a call
        # that is assigned to anything else is treated as if it was nested.
        top = cls.block(mcode, mblock, instruction) if isinstance(instruction, types.integer) and 0 <= instruction < len(identities) else None
        edge = processor.instruction.edge(top) if top and not path and not top.next else None
        if top is None:
            call, nested = None, u''
        elif edge:
            call, nested = None, u''
        elif not path or path == u'l' and top.opcode == ida_hexrays.m_mov:
            call = processor.instruction.call(top)
            nested = u'' if Fis_call(top) or top.d.t == ida_hexrays.mop_l else u'l'
        else:
            operand = processor.operand(top, path)
            call, nested = operand.d if Fop_call(operand) else None, path

        # If we didn't find a branch or a call, then there is nothing to do.
        if not edge and not call:
            raise exceptions.InvalidParameterError(u"{:s}.splice({:#x}, {!r}, {:#x}{:s}) : Unable to splice the microcode for {:#x} at a location ({!r}) that does not select a call or a branch.".format('.'.join([__name__, cls.__name__]), cls.address(mcode), location, cls.address(target), description, cls.address(target), location))

        # An argument without a variable in the callee, such as a variadic one,
        # can only be read through the address of the ones in front of it, and
        # there is no way to pass it there.
        located = [] if edge else cls.arguments(target, call)
        if [] in located and target.minargref < target.fullsize:
            raise exceptions.InvalidParameterError(u"{:s}.splice({:#x}, {!r}, {:#x}{:s}) : Refusing to splice the call at {:#x} because one of its arguments can not be passed to the microcode for {:#x}.".format('.'.join([__name__, cls.__name__]), cls.address(mcode), location, cls.address(target), description, call.ea, cls.address(target)))

        # An external instruction is an instruction of the processor, so it
        # uses the same registers no matter which variables its operands name.
        # So we need to keep each of these variables in the register it is in.
        # One that is on the stack gets a new place like any other variable.
        targetvars, external = variables(target), {}
        iterable = (minsn for id in cls.blocks.interior(target) for minsn in cls.block(target, id))
        for minsn in iterable:
            if minsn.contains_opcode(ida_hexrays.m_ext):
                for _, mop in processor.operand.paths(minsn, lambda mop: mop.t == ida_hexrays.mop_l):
                    lvar = targetvars[mop.l.idx]
                    atype, alocinfo = interface.tinfo.location_raw(lvar.location)
                    atypes = {part for part, _ in alocinfo} if atype == idaapi.ALOC_DIST else {atype}
                    external[mop.l.idx] = None if idaapi.ALOC_STACK in atypes else variable.new_locator(lvar.defea, (atype, alocinfo))
                continue
            continue

        # If the coordinate that was given to us has specified a call, then grab
        # the variables for all of its arguments.
        arguments = []
        if call:
            arguments = cls.arguments(target)

        # Find the operand with the call we're looking for.
        source = None
        if nested:
            source = processor.operand(top, nested)

        elif call and not Fis_call(top):
            source = processor.operand(top, u'l')

        # The result will need its own variable if it's also an argument, if it
        # has to keep a register due to being external, or if it is wider than
        # the call. Otherwise, it can go directly to the destination.
        returnidx = target.retvaridx
        if returnidx in arguments:
            returned = True
        elif returnidx in external:
            returned = True
        elif source and 0 <= returnidx < targetvars.size():
            returned = targetvars[returnidx].width > source.size
        else:
            returned = False

        # If we are branching, then there is nothing to reserve. Otherwise if it
        # is a call instruction, then we reserve the locals that we skip over.
        if edge:
            reserved = {index for index in []}
        elif returned:
            reserved = {index for index in arguments}
        else:
            reserved = {index for index in itertools.chain([target.retvaridx], arguments)}

        # Select all of the local variables that are reachable so that we can
        # get their boundaries. We will use this to reserve space in the frame.
        stack_map, locals = {}, cls.locals(target)
        iterable = ((index, packed) for index, packed in locals.items() if index not in reserved)
        filtered = ((index, size) for index, (size, taken, used) in iterable if any([taken, used, index in external]))
        frame_sizes = {index : size for index, size in filtered}
        bounds, layout = cls.frame_extents(target, sorted(frame_sizes), frame_sizes)

        # Collect all of the sizes from each nested call, each of the arguments,
        # and any variables from the callee that's outside of its layout.
        sizes = []
        if call:
            sizes.extend(mop.size for _, mop in processor.operand.paths(top, Fop_call))
            sizes.extend(mop.size for mop in processor.instruction.arguments(call))
        sizes.extend(targetvars[index].width for index in range(targetvars.size()) if index not in layout)

        # Select all of the sizes that are too wide for a register so that we
        # can store it in a frame (INTERR 50421).
        sizes = [size for size in sizes if size > 16]

        # Every live temporary is always stored in a frame (INTERR 50920).
        if call and top.next:
            live = cls.block.live_temporaries(mblock, top)
            filtered = (mop for mop in live if mop.t == ida_hexrays.mop_l)
            iterable = (mop.l.idx for mop in filtered)
            sizes.extend(mcode.vars[index].width for index in iterable)

        # Gather the required sizes and align all of them up to processor size
        # so that we can sum them up in order to get the size of the extents.
        # If there isn't enough space and the frame is fixed, then we need to
        # refuse the call entirely before we try to change any microcode.
        required = itertools.chain([bounds.size] if bounds else [], sizes)
        iterable = ((size, divmod(-size, nbytes)) for size in required)
        aligned = (size + adjustment for size, (_, adjustment) in iterable)
        extent = sum(aligned)
        if extent and cls.frame_space(mcode, extent) < 0 and cls.frame_fixed(mcode):
            raise exceptions.InvalidParameterError(u"{:s}.splice({:#x}, {!r}, {:#x}{:s}) : Refusing to splice the microcode for {:#x} at {:#x} because it needs space in a frame that can not grow due to its variable argument list.".format('.'.join([__name__, cls.__name__]), cls.address(mcode), location, cls.address(target), description, cls.address(target), top.ea))

        # Anything that runs before the call is under the path for the call.
        if nested:
            prefix = nested
        elif edge or Fis_call(top):
            prefix = u''
        else:
            prefix = u'l'

        # Collect the operand-coordinate of each call that needs to be lifted.
        lifted = []
        paths = processor.operand.paths(top, Fop_call) if call else []
        for path, mop in paths:
            if path == prefix:
                pass
            elif not path.startswith(prefix):
                pass
            elif mop.d.has_side_effects():
                lifted.append((block, instruction, path))
            elif not processor.instruction.overwrites(mcode, mop.d).empty():
                lifted.append((block, instruction, path))
            continue

        # Add the nested path last since everything else needs to run before it.
        nested and lifted.append((block, instruction, nested))

        # Now we can proceed to lift them. If the call was nested, then it's now
        # in a statement of its own right in front of the original instruction.
        scratch, statement = {}, top
        if lifted:
            scratch = cls.hoist(mcode, lifted)

        if nested:
            statement = cls.block(mcode, mblock, instruction + len(scratch) - 1)

        # If it's a branch with an edge, then we need the block it's targeting.
        if edge:
            ea, edgeblock = statement.ea, mcode.get_mblock(edge.b)
        else:
            ea, edgeblock = statement.ea, None

        # Figure if the callee has a result and figure out where to place it.
        lvar_map, captured = {}, not edge and statement.opcode == ida_hexrays.m_mov
        if captured and not returned:
            lvar_map[target.retvaridx] = processor.operand.copy(statement.d)

        # If the callee's result is not caught by the caller, then allocate a
        # throwaway scratch variable that is responsible for absorbing it.
        discarded, returnidx = None, target.retvaridx
        if not edge and not captured and not returned and 0 <= target.retvaridx < targetvars.size():
            returnvar = targetvars[returnidx]
            returnwidth = returnvar.width or nbytes
            returntype = returnvar.tif

            # Come up with a name, copy the result type, and allocate storage. A
            # register cannot be wider than 16 bytes. So if the result width is
            # larger, then we go ahead and store it in the frame (INTERR 50421).
            name = "__discard_register_{:x}".format(ea)
            ti = interface.tinfo.copy(returntype)
            storage = cls.storage(mcode, returnwidth)

            # Now we can create a variable for the result and store it away.
            discarded = cls.new_variable(mcode, storage, ti, width=returnwidth, name=name, ea=ea)
            lvar_map[returnidx] = processor.operand.variable(mcode, discarded, 0, returnwidth)
            scratch[returnidx] = discarded

        # If an argument does not fit into the variable that it is located in,
        # then we need to take it apart. Only a variable has pieces, so we give
        # it one of its own first.
        for position, pieces in enumerate(located):
            source = processor.instruction.call(statement)
            argument = source.d.f.args[position]

            # Check if any of its variables are missing a part of the argument,
            # either from starting after it or ending before it does. If both
            # start at the same place, then the variable gets widened.
            divided = False
            for index, distance in pieces:
                if distance > 0:
                    divided = True
                elif distance < 0 and argument.size - distance > targetvars[index].width:
                    divided = True
                continue

            # If nothing is missing, then we can use the argument as it is.
            if not divided:
                continue

            # Otherwise, find its path and move it into a variable of its own.
            Fmatch = lambda mop: int(mop.this) == int(argument.this)
            [path] = (path for path, mop in processor.operand.paths(source, Fmatch))
            temporary, _ = cls.materialize_variable(mcode, mblock, statement, argument)
            scratch[block, instruction, prefix + path]= temporary

        # Create a variable in the caller for each argument of the callee, so
        # that the arguments of the call have somewhere to be stored.
        sitearguments = [] if edge else processor.instruction.arguments(statement)
        for index in arguments:
            targetvar = targetvars[index]

            # Grab each argument of the call that is only located in this
            # variable, and that starts at the same place as it does.
            iterable = ((arg, pieces) for arg, pieces in zip(sitearguments, located))
            filtered = (arg for arg, pieces in iterable if pieces == [(index, 0)])

            # Use the width of the callee's variable. If the call passes more
            # than that, then we widen it to keep the entirety of the argument.
            passed = [arg.size for arg in filtered]
            width = max(itertools.chain([targetvar.width or nbytes], passed))

            # Use the register that the variable has to keep, or allocate a new
            # location for it. Then we can create a new variable there using the
            # type from the callee.
            ti = interface.tinfo.copy(targetvar.tif)
            name = "__inlined_argument_{:x}_{:d}".format(ea, index)
            attributes = {'width': width, 'name': name, 'ea': ea}
            location = external.get(index) or cls.storage(mcode, width)

            # Add the new variable to our scratch and then we can map the
            # variable from the callee into it.
            new = cls.new_variable(mcode, location, ti, *hint, **attributes)
            scratch[index] = new
            lvar_map[index] = processor.operand.variable(mcode, new, 0, width)

        # Now we can coerce each argument that the call has into the variables
        # that it is located in, which get the bytes that they have in common.
        loads = []
        for argument, pieces in zip(sitearguments, located):
            for index, distance in pieces:
                offset, position = max(0, distance), max(0, -distance)
                size = min(argument.size - offset, lvar_map[index].size - position)
                if size == argument.size:
                    value = argument
                else:
                    value = processor.operand.piece(argument, offset, size)
                destination = processor.operand.variable(mcode, scratch[index], position, size)
                loads.append(processor.instruction.move(ea, value, destination))
            continue

        # If we got any boundaries, then there's some frame variables we need to
        # allocate for. So we reserve enough space so that we can create them.
        if bounds:
            fn = interface.function.by(cls.address(mcode))
            delta = cls.frame_allocate(mcode, bounds)

        # If we got any boundaries, then we can proceed to create each variable
        # translated into the reserved space.
        # Now we can create each variable translated to the reserved space.
        indices = layout if bounds else []
        for index in sorted(indices):
            translated = layout[index] + delta

            # Assign the name, type, and storage that we will be using.
            name = "__inlined_stack_{:x}_{:d}".format(ea, index)
            ti = interface.tinfo.copy(targetvars[index].tif)
            user = interface.function.frame_offset(fn, translated)

            # Now we can allocate a new variable and stash away its index.
            new = cls.new_variable(mcode, user, ti, name=name, ea=ea)
            stack_map[index] = new
            scratch[index] = new

        # Allocate a location for every local we enumerated, ignoring the
        # reserved ones, and then store it inside our local-variable map.
        for index, (size, taken, used) in locals.items():
            if index in reserved:
                continue
            elif index in stack_map:
                continue

            # Assign the location and type for creating a new variable.
            width = size if size > 0 else nbytes
            ti = interface.tinfo.copy(targetvars[index].tif)
            name = "__inlined_local_{:x}_{:d}".format(ea, index)
            location = external.get(index) or cls.storage(mcode, width)

            # Now we can create it and assign to our scratch and variable map.
            new = cls.new_variable(mcode, location, ti, width=width, name=name, ea=ea)
            scratch[index] = new
            lvar_map[index] = processor.operand.variable(mcode, new, 0, width)

        # If the result was returned in an argument, used by an external
        # instruction, or is too wide, then its variable gets copied to where
        # the caller keeps it. The call can expect more bytes than the variable
        # has, and then there are only that many that need to be copied.
        epilogue, returnidx = [], target.retvaridx
        if captured and returned:
            returnvar = scratch[returnidx]
            size = min(statement.d.size, mcode.vars[returnvar].width)
            source = processor.operand.variable(mcode, returnvar, 0, size)
            epilogue.append(processor.instruction.move(ea, source, processor.operand.piece(statement.d, 0, size)))

        # Next we figure out where to resume after the splice. We do this by
        # finding the following instruction and collecting all the successors.
        following, iterable = statement.next, map(mcode.get_mblock, mblock.succset)
        successors = [successor for successor in iterable]

        # The cloned blocks get added in front of the exit, so any block that
        # falls into the exit will fall into the cloned blocks instead. This can
        # result in skipping the call along with code that sets up the
        # temporaries so that when the cloned blocks tries to read them, it will
        # fail on 32-bit (INTERR 51049), and 64-bit (INTERR 52368). To avoid
        # this, we seal the exit so that the block has a path to the exit.

        # A branch keeps its block, so it resumes at the block that its edge was
        # originally targeting.
        if edge:
            cls.blocks.seal_exit(mcode)
            continuation = edgeblock

        # A call with instructions after it gets cut out of its block so that
        # whatever comes after it becomes its own tail. A temporary cannot be
        # live across that cut, so we move each one that is into the frame first
        # (INTERR 50920). Only then we can detach the tail, sealing the exit.
        elif following:
            cls.block.spill_temporaries(mblock, statement)
            continuation = cls.block.detach(mblock, statement)
            cls.block.insert(continuation, epilogue, following)

        # If the call closes its block, then there is nothing to cut and we can
        # resume at its only successor. If the result still needs to be copied,
        # then we do it in a new block that continues to the successor.
        elif successors:
            cls.blocks.seal_exit(mcode, mblock)
            [continuation] = successors
            if epilogue:
                last = mcode.get_mblock(mcode.qty - 2)
                continuation = cls.block.trampoline(last, continuation, ea)
                cls.block.insert(continuation, epilogue)

        # Otherwise the call does not return, and we use the exit block since
        # there isn't anything for us to resume executing at.
        else:
            cls.blocks.seal_exit(mcode, mblock)
            continuation = mcode.get_mblock(mcode.qty - 1)

        # Now we can clone each of the interior blocks belonging to the callee.
        cloned = cls.blocks.clone(mcode, target, ea, continuation)

        # Create a closure that we will use to remap variables in a microblock.
        # Each operand is visited once, and that includes the variable inside
        # of an address. So the address itself is left alone, as otherwise we
        # would end up remapping the variable twice.
        def substitute(mop, lvar_map=lvar_map, stack_map=stack_map):
            if mop.t == ida_hexrays.mop_l and mop.l.idx in stack_map:
                processor.operand.variable_reference(mop, mcode, stack_map[mop.l.idx], mop.l.off)

            elif mop.t == ida_hexrays.mop_l and mop.l.idx in lvar_map:
                src = lvar_map[mop.l.idx]
                processor.operand.variable_reference(mop, mcode, src.l.idx, src.l.off + mop.l.off, size=mop.size)

            elif mop.t == ida_hexrays.mop_S and mop.s.mba.this != mcode.this:
                res, stkvar_ref = mop.size, mop.s
                mop.make_stkvar(mcode, stkvar_ref.off)
                mop.size = res
            return

        # Iterate through all of the cloned blocks, and remap the variables of
        # the callee onto the ones that we created for them.
        for _, clone in cloned:
            cls.apply_operands(clone, substitute)

        # Wire the target site into the clone's entrypoint. A branch does this
        # by retargeting its edge, and a call is rewritten into a goto that goes
        # to the entry block. Each argument is coerced into the variable that
        # was allocated for it in front of the call since the entry block can
        # also be a loop.
        entry = builtins.next(clone for id, clone in cloned if id == entry)
        if edge:
            edge.b = entry.serial

        else:
            cls.block.insert(mblock, loads, statement)
            minsn = processor.instruction.goto(entry.serial)
            processor.instruction.copy(minsn, statement, ea=ea)

        # Now we can retarget all of the blocks we cloned to a fictitious
        # address which maps to a real in-range address. Then we go through all
        # of the ones we touched to reclassify their control-flow type.
        origin = cls.origin(mcode, ea)
        for _, clone in cloned:
            cls.block.retarget(clone, lambda minsn: mcode.alloc_fict_ea(origin))
            clone.start = clone.end

        for current in itertools.chain([mblock], (clone for _, clone in cloned)):
            current.type = cls.block.classify(current)

        # If we hit an external block, we need to preserve the type and its
        # target address so that it doesn't become empty (INTERR 51813).
        for id, clone in cloned:
            original = target.get_mblock(id)
            if original.type == ida_hexrays.BLT_XTRN:
                clone.type = original.type
                clone.start = original.start
                clone.end = original.end
            continue

        # Define a closure that can be used to go through the lvar operands in
        # order to grab their extents.
        extents = {}
        def reach(mop):
            '''Find all the ``ida_hexrays.mop_l`` operands and track their referenced extent.'''
            handle = processor.operand.variable_extents(mop)
            if handle:
                inner, index, offset = handle
                size = 0 if mop.t == ida_hexrays.mop_a else max(0, inner.size)

                # Then we need to figure out the extents of the variable.
                left, right = offset, offset + size
                if index in extents:
                    minimum, maximum = extents[index]
                    left = min(minimum, left)
                    right = max(maximum, right)
                extents[index] = [left, right]
            return

        # Now we can grab the extents from each available matching operand.
        gather_extents = cloned
        for id, clone in gather_extents:
            cls.apply_operands(clone, reach)

        # Grow each lvar to cover the referenced extent so that if it is
        # invalid, then we can widen it to the full span and adjust it so that
        # offset 0 is the true base. This is so the verifier will approve of it.
        shift = {index : -left for index, (left, right) in extents.items() if left < 0}
        for index, (left, right) in extents.items():
            width = (right - left) if left < 0 else right
            lvar = mcode.vars[index]
            if width > lvar.width:
               lvar.set_width(width)
            continue

        # Define a closure that corrects the address reference for a variable.
        def rebase(mop):
            '''Find all ``ida_hexrays.mop_l`` operands and modify their variable reference.'''
            if mop.t == ida_hexrays.mop_l and mop.l.idx in shift:
                processor.operand.variable_reference(mop, mcode, mop.l.idx, mop.l.off + shift[mop.l.idx], size=mop.size)
            return

        # Go through the selected operands and rebase their address references.
        rebase_operands = cloned if shift else []
        for id, clone in rebase_operands:
            cls.apply_operands(clone, rebase)

        # In order to keep the verifier calm, we need to check if a microoperand
        # needs the UDT flag set. The verifier only supports the bare integer
        # types, and so anything else needs to have its UDT flag set.
        def mark_udt(mop):
            size = mop.size
            if size <= 0 or size in processor.operand.representable:
                return mop
            elif mop.t == ida_hexrays.mop_l and 0 <= mop.l.idx < mcode.vars.size():
                lvar = mcode.vars[mop.l.idx]
            else:
                return [mop.set_udt(), None][-1]

            # Get the type of the variable so we can check it it's a small UDT.
            ti = lvar.tif
            if ti and not ti.empty():
                if ida_hexrays.is_small_udt(ti):
                    return mop
                mop.set_udt()
            return mop

        # Go through and mark all the microoperands unless they are a small UDT.
        for id, clone in cloned:
            cls.apply_operands(clone, mark_udt)

        # Rebuild the microcode before returning our results.
        mcode, callmap = cls.rebuild(mcode), {}

        # If this is a branch or nothing at the call takes the result, then the
        # variable that the callee returns might not be used.
        unused = None
        if edge or discarded is not None:
            unused = lvar_map.get(target.retvaridx)

        # Check if anything reads that variable. Every operand that uses it is a
        # read, unless it's the destination of an instruction that assigns it.
        used = False
        Fmatch = lambda mop: mop.t == ida_hexrays.mop_l and mop.l.idx == unused.l.idx
        instructions = cls.instructions(mcode) if unused else []
        for _, _, minsn in instructions:
            for path, _ in processor.operand.paths(minsn, Fmatch):
                if path != u'd':
                    used = True
                elif not minsn.modifies_d():
                    used = True
                continue
            continue

        # If nothing reads it, then we can go ahead and discard it.
        if not used:
            cls.discard(mcode, unused)

        # Go through the coordinates for every call and collect the callee for
        # each one that belongs to a block that we spliced..
        spliced = {clone.serial for _, clone in cloned}
        for coordinate in cls.calls(mcode):
            block, index = coordinate[:2]
            if block in spliced:
                minsn = cls.block(mcode, block, index)
                call = processor.operand(minsn, coordinate[2]).d if len(coordinate) == 3 else minsn
                callmap[coordinate] = processor.instruction.callee(call)
            continue
        return scratch, callmap

    @classmethod
    def keep(cls, mba, blocks):
        '''Return the required block indices from the microcode specified by `mba` to select the given `blocks`.'''
        mcode, Fblock = cls(mba), lambda block: block.serial if isinstance(block, ida_hexrays.mblock_t) else int(block)
        if callable(blocks):
            result = {block for block, mblock in cls.blocks(mcode) if blocks(block, mblock)}
        else:
            result = {block for block in map(Fblock, blocks) if 0 <= block < mcode.qty}
        return result | {0, mcode.qty - 1}

    @classmethod
    def reroute(cls, mba, block, leaving, destination):
        '''Redirect the exit edges specified by `leaving` of the `block` from the microcode `mba` to the given `destination`.'''
        mcode, id = cls(mba), block.serial if isinstance(block, ida_hexrays.mblock_t) else block
        return cls.block.reroute(mcode.get_mblock(id), leaving, destination)

    @classmethod
    def reachable(cls, mba, *block):
        '''Return the blocks from the microcode `mba` that are reachable from the specified or default entry `block`.'''
        mcode, unordered_only = cls(mba), (types.set, types.frozenset, types.dictionary)
        Fblock = lambda block: block.serial if isinstance(block, ida_hexrays.mblock_t) else block

        # If we were given an unordered type, then sort it by block id.
        [iterable] = block if block else [[0]]
        if isinstance(iterable, types.integer):
            selected = [iterable]
        elif isinstance(iterable, ida_hexrays.mblock_t):
            selected = [iterable.serial]
        elif isinstance(iterable, unordered_only):
            selected = sorted(map(Fblock, iterable))
        else:
            selected = map(Fblock, iterable)

        # Preserve the order of the blocks that were selected.
        used, ordered = {block for block in []}, []
        for block in selected:
            if block not in used:
                ordered.append(block), used.add(block)
            continue

        # Walk forward from the ordered entries, collecting each block in the
        # order that it is first discovered.
        seen, result, queue = {serial for serial in []}, [], [block for block in ordered]
        while queue:
            serial = queue.pop(0)

            # If we already processed this microblock, then skip it.
            if serial in seen:
                continue

            # Otherwise collect it and queue each of its successors.
            elif 0 <= serial < mcode.qty:
                seen.add(serial)
                result.append(serial)
                mblock = mcode.get_mblock(serial)
                iterable = sorted(successor for successor in mblock.succset)
                queue.extend(iterable)
            continue
        return result

    @classmethod
    def contraction(cls, mba, block, keep):
        '''Return the only block in `keep` that the specified `block` reaches through the blocks of the microcode in `mba`.'''
        mcode = cls(mba)
        Fblock = lambda block: block.serial if isinstance(block, ida_hexrays.mblock_t) else block
        block, exit, frontier = Fblock(block), mcode.qty - 1, {block for block in []}

        # Normalize all of the blocks we will be retaining.
        retained = {block for block in map(Fblock, keep)}

        # Start with the first block in our queue, and continue to collect all
        # of its successors that are in the blocks we're supposed to retain.
        seen, queue = {block for block in []}, [block]
        while queue:
            block = queue.pop(0)
            mblock = mcode.get_mblock(block)

            # Check if we've already processed the successors of this block.
            successors = [] if block in seen else mblock.succset
            seen.add(block)

            # Iterate through all of the successors collecting what to keep.
            for successor in successors:
                if successor in retained:
                    frontier.add(successor)
                elif successor == exit:
                    frontier.add(successor)
                else:
                    queue.append(successor)
                continue
            continue

        # A unique retained target contracts the dropped path to it. If we
        # couldn't find one, then return the exit block which we already reach.
        iterable = (block for block in frontier)
        if len(frontier) == 1:
            return next(iterable)
        return exit

    @classmethod
    def isolate(cls, mba, blocks, preserve=False):
        """Modify the microcode in `mba` so that only the region specified by `blocks` is reachable`.

        If `preserve` is true, then preserve the structure of the microcode.
        If `preserve` is false, then linearize the microcode to a single forward path.
        """
        mcode = cls(mba)
        selection, exit = cls.keep(mcode, blocks), mcode.qty - 1
        keep = {block for block in cls.slice.closed(mcode, sorted(selection))}

        # If we're supposed to preserve the microcode structure, then
        # a block whose edges all stay in the kept set is left untouched.
        if preserve:
            mcode = cls.contract(mcode, keep)
            collapsible = ()

        # If we don't need to preserve the structure, then collapse it.
        else:
            collapsible = range(mcode.qty)

        # If we were given blocks to collapse, then go ahead and do it.
        for block in collapsible:
            if block == exit:
                continue
            elif block not in keep:
                continue
            else:
                mblock = mcode.get_mblock(block)

            # Get the successors of the current microblock so that we can
            # find the first kept block after it that it collapses into.
            successors = sorted(mblock.succset)

            # If there are any successors, then collapse the block into the
            # first of them that we're supposed to be keeping.
            if successors:
                forward = (target for target in successors if target in keep and target > block)
                connected = cls.block.collapse(mblock, next(forward, exit))
            continue

        # Recompute the graph from the rewritten edges, then let the decompiler
        # merge the passthroughs and remove the unreachable dropped blocks.
        mcode = cls.rebuild(mcode)
        mcode.combine_blocks()
        return mcode

class code(snippet):
    """
    This namespace is for interacting with the microcode produced by the
    decompiler as an ``ida_hexrays.mba_t`` belonging to a completely decompiled
    function. It provides utilities for extracting said microcode using either
    an ``ida_hexrays.cfunc_t``, ``ida_hexrays.cfuncptr_t``, or another type that
    can be used with the `function` namespace. Some of the functionality inside
    this namespace can be used for extracting the basic blocks containing the
    microcode used by the decompiler, accessing variables that are used when
    building the tree, and converting frame offsets between the disassembler and
    the decompiler.

    The functions within this namespace are intended to be used with complete
    functions. If the given parameter is not a proper ``ida_hexrays.cfunc_t`` or
    similar, the function will attempt to extract an address and decompile it
    in order to return the ``ida_hexrays.mba_t`` for it. This is also done if a
    function is given an already existing ``ida_hexrays.mba_t``.
    """

    def __new__(cls, func, cached=True):
        '''Return the ``ida_hexrays.mba_t`` for the function specified by `func`.'''
        if isinstance(func, (ida_hexrays_types.cfunc_t, ida_hexrays_types.cfuncptr_t)):
            return func.mba if cached else cls(func.mba.entry_ea, cached=cached)
        elif isinstance(func, ida_hexrays_types.mba_t):
            return func if cached else cls(func.entry_ea, cached=cached)
        elif isinstance(func, ida_hexrays_types.vdui_t):
            return func.mba if cached else cls(func.mba.entry_ea, cached=cached)
        elif isinstance(func, (types.integer, idaapi.func_t)):
            cfunc = function.cached(func) if function.has(func) and cached else function.by(func)
            return cls(cfunc, cached=cached)
        elif isinstance(func, ida_hexrays_types.lvar_locator_t):
            return cls(func.defea, cached=cached)
        elif isinstance(func, (ida_hexrays_types.var_ref_t, ida_hexrays_types.lvar_ref_t, ida_hexrays_types.stkvar_ref_t)):
            return cls(func.mba.entry_ea, cached=cached)
        raise exceptions.InvalidTypeOrValueError(u"{:s}({!r}) : Unable to fetch the microcode from a decompiled function using an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), func, func.__class__))

    @classmethod
    def ready(cls, func):
        '''Return the microcode from the function `func` with its dataflow chains built and ready to be accessed.'''
        mba = func if isinstance(func, ida_hexrays_types.mba_t) else cls.address(func)
        mcode = mba if isinstance(mba, ida_hexrays_types.mba_t) else cls.maturity(mba, ida_hexrays.MMAT_LVARS)

        # Now that the microcode is at the right maturity, make its lists. We
        # make sure to not dirty the lists like `snippet.ready` so that we avoid
        # discarding any local variable information that we will be using.
        changes = 0
        for mblock in map(mcode.get_mblock, range(mcode.qty)):
            changes += mblock.make_lists_ready()

        # Now we can get the use-def and def-use chains from the graph.
        graph = cls.graph(mcode)
        graph.get_ud(ida_hexrays.GC_REGS_AND_STKVARS)
        graph.get_du(ida_hexrays.GC_REGS_AND_STKVARS)
        return mcode

    @classmethod
    def address(cls, func):
        '''Return the address of the entry point for the microcode from the function `func`.'''
        mba = func if isinstance(func, ida_hexrays_types.mba_t) else cls(func)
        return super(code, cls).address(mba)

    @classmethod
    def error(cls, func, code):
        '''Return the description for the specified error `code` from the function described by `func`.'''
        mba = func if isinstance(func, ida_hexrays_types.mba_t) else cls(func)
        return super(code, cls).error(mba, code)

    @classmethod
    def by(cls, func, *flags):
        '''Decompile the function `func` with the given `flags` and return an ``idaapi.mba_t``.'''
        if isinstance(func, (ida_hexrays_types.cfunc_t, ida_hexrays_types.cfuncptr_t)):
            func = func.entry_ea
        cfunc = function(func, *flags)
        return cls(cfunc)

    @classmethod
    def prologue(cls, func):
        '''Return the bounds containing the detected prologue for the function described by `func`.'''
        mba = func if isinstance(func, ida_hexrays_types.mba_t) else cls(func)
        start, stop = mba.entry_ea, mba.last_prolog_ea
        return interface.bounds_t(start, stop)

    @classmethod
    def epilogue(cls, func):
        '''Return the bounds containing the detected epilogue for the function described by `func`.'''
        mba = func if isinstance(func, ida_hexrays_types.mba_t) else cls(func)
        fn, ea = mba.mbr.pfn, mba.first_epilog_ea
        area = interface.function.chunk(fn, ea)
        if not area:
            raise exceptions.ItemNotFoundError(u"{:s}.epilogue({:#x}) : Unable to determine the chunk from the function at {:#x} containing the specified address ({:#x}).".format('.'.join([__name__, cls.__name__]), mba.entry_ea, mba.entry_ea, ea))
        start, stop = ea, interface.range.stop(area)
        return interface.bounds_t(start, stop)

    @classmethod
    def dead(cls, function):
        '''Return a list of tuples containing the block number, instruction index, and locations for each instruction from the specified `function` that defines a dead value.'''
        mcode = cls.ready(function)
        Flocation = lambda item: variables.by(mcode, item) if isinstance(item, types.integer) else item

        # First enumerate all the variable-related chain information.
        extent, information = {}, variables.chains.enumerate(mcode)
        for location, mlist, span in information:
            extent.setdefault(location, {item for item in []}).update(span)

        # Next iterate through all the instructions looking for matches.
        exit, unused, result = mcode.qty - 1, {}, []
        for mblock, index, minsn in cls.instructions(mcode):
            block = mblock.serial
            if block == exit:
                continue

            # Cache the defined but unused memory the first time this block is
            # seen, rather than recomputing it for each instruction.
            elif block not in unused:
                unused[block] = cls.block.unused(mblock)

            # Skip the whole block when nothing in it is defined but unused,
            # as none of its instructions could then produce a dead value.
            dnu = unused[block]
            if dnu.empty():
                continue

            # Keep instructions whose definitions overlap the unused memory of
            # the block since the none of the others are are dead stores.
            defined = cls.block.defs(mblock, minsn, ida_hexrays.MUST_ACCESS)
            if defined.empty() or not defined.has_common(dnu):
                continue

            # Reduce the chains this instruction defines to the locations
            # whose values never live past this block and are truly dead.
            iterable = ((location, mlist) for location, mlist, _ in information)
            common = ((location, mlist) for location, mlist in iterable if defined.has_common(mlist))
            scoped = ((location, extent.get(location) or {block}) for location, mlist in common)
            selected = (location for location, widths in scoped if max(widths) <= block)

            # Record the coordinate for this instruction and its dead locations
            # once duplicates are removed, as long one of them remains.
            locations = variables.chains.unique(selected)
            if locations:
                result.append((block, index, [Flocation(item) for item in locations]))
            continue
        return result

    class chain(snippet.chain):
        """
        This namespace exposes the def-use and use-def dataflow chains for the
        microcode of an ``ida_hexrays.mba_t``. These chains require a coherent
        decompiled microcode and is primarily used for querying. As such it only
        returns block serials for the chains.
        """

        @classmethod
        def apply(cls, mba, callable, *args, **kwds):
            '''Apply the given `callable` to every def-use and use-def chain of the blocks from the microcode specified by `mba`.'''
            visitor = chain_visitor_t(callable, *args, **kwds)

            # Take the chains directly when we were given a graph of them.
            # Otherwise collect both directions from the ready microcode.
            if isinstance(mba, ida_hexrays.graph_chains_t):
                mcode, directions = mba, [mba]
            else:
                mcode = code.ready(mba)
                graph, category = code.graph(mcode), ida_hexrays.GC_REGS_AND_STKVARS
                directions = (Fgraph_get(category) for Fgraph_get in [graph.get_du, graph.get_ud])

            # Now we can just dispatch to our visitor to visit all the chains.
            for direction in directions:
                direction.acquire()
                try:
                    ok = not direction.for_all_chains(visitor, ida_hexrays.GCA_EMPTY | ida_hexrays.GCA_SPEC)
                finally:
                    direction.release()
                if not ok:
                    break
                continue
            return mcode

        @classmethod
        def requires(cls, function, *criteria):
            '''Return the blocks that the locations in `criteria` depend on and follow the use-def chains of the specified decompiled `function`.'''
            mcode = code.maturity(function, ida_hexrays.MMAT_GLBOPT2)
            seeds = snippet.chain.seeds(mcode, *criteria)

            # Seed the result with each block in the order we were given.
            seen, blocks = {id for id in []}, []
            for mlist, block in seeds:
                if block not in seen:
                    blocks.append(block), seen.add(block)
                continue

            # Build the use-def chains for the function, collated by block so
            # they can be looked up by serial.
            graph = snippet.graph(mcode)
            usedef = graph.get_ud(ida_hexrays.GC_REGS_AND_STKVARS)
            collated = cls.collate(mcode, usedef)

            # Walk each needed set backward along the chains to its
            # definitions, continuing from what each kept block still needs.
            queue, processed = [item for item in seeds], {}
            while queue:
                needed, block = queue.pop()
                for mlist, chains in collated.get(block, []):
                    if not needed.has_common(mlist):
                        continue

                    # Keep every block the overlapping chain passes through.
                    for id in chains:
                        mblock = mcode.get_mblock(id)
                        if id not in seen:
                            blocks.append(id), seen.add(id)

                        # Start from everything still needed at this block.
                        needs = ida_hexrays.mlist_t()
                        needs.add(needed)

                        # Remove whatever this block definitely defines.
                        defined = snippet.block.mustdefs(mblock)
                        needs.sub(defined)

                        # Add what the block uses, which feed its definitions.
                        used = snippet.block.mayuses(mblock)
                        needs.add(used)

                        # Queue the block when it still needs something new.
                        accumulated = processed.setdefault(id, ida_hexrays.mlist_t())
                        if not accumulated.includes(needs):
                            accumulated.add(needs)
                            queue.append((needs, id))
                        continue
                    continue
                continue
            return blocks

        @classmethod
        def affects(cls, function, *criteria):
            '''Return the blocks that use what the locations in `criteria` produce and follow the def-use chains of the specified decompiled `function`.'''
            mcode = code.maturity(function, ida_hexrays.MMAT_GLBOPT2)
            seeds = snippet.chain.seeds(mcode, *criteria)

            # Seed the result with each seed block, preserving the order in
            # which they were given.
            seen, blocks = {id for id in []}, []
            for mlist, block in seeds:
                if block not in seen:
                    blocks.append(block), seen.add(block)
                continue

            # Build the def-use chains for the function, collated by block so
            # they can be looked up by serial.
            graph = snippet.graph(mcode)
            defuse = graph.get_du(ida_hexrays.GC_REGS_AND_STKVARS)
            collated = cls.collate(mcode, defuse)

            # Walk each produced set forward along the chains to its uses,
            # continuing from whatever each kept block then defines.
            queue, processed = [item for item in seeds], {}
            while queue:
                produced, block = queue.pop()
                for mlist, chains in collated.get(block, []):
                    if not produced.has_common(mlist):
                        continue

                    # Keep every block the overlapping chain passes through.
                    for id in chains:
                        if id not in seen:
                            blocks.append(id), seen.add(id)

                        # Grab the blocks that produce whatever it may define,
                        # and queue the block when it produces something new.
                        produces = snippet.block.maydefs(mcode.get_mblock(id))
                        accumulated = processed.setdefault(id, ida_hexrays.mlist_t())
                        if not accumulated.includes(produces):
                            accumulated.add(produces)
                            queue.append((produces, id))
                        continue
                    continue
                continue
            return blocks

        @classmethod
        def reaching(cls, function, anchor, *locations):
            '''Return the blocks that define any of the `locations` reaching `anchor` and follow the use-def chains of the specified decompiled `function`.'''
            mcode = code.maturity(function, ida_hexrays.MMAT_GLBOPT2)
            region, [storage] = mcode.get_lvars_region(), locations if locations else [()]

            # First we need to normalize the anchor we are reaching for.
            block, index = processors.hexrays.chain.coordinate(mcode, anchor)

            # Resolve the single storage or collection argument into a flat
            # list of individual locations.
            if isinstance(storage, (types.unordered, types.dictionary)):
                iterable = [item for item in storage]
            else:
                iterable = [storage]

            # Translate each stack location to its region address, then encode
            # the whole selection into one query.
            selection = []
            for location in iterable:
                if isinstance(location, interface.location_t):
                    location += region.off
                selection.append(location)
            query = list.encode(selection)

            # Build the use-def chains for the function, collated by block.
            graph = snippet.graph(mcode)
            usedef = graph.get_ud(ida_hexrays.GC_REGS_AND_STKVARS)
            collated = cls.collate(mcode, usedef)

            # Collect the blocks of each use-def chain anchored at this block
            # whose locations overlap the query.
            seen, result = {id for id in []}, []
            for mlist, chains in collated.get(block, []):
                if query.has_common(mlist):
                    for id in chains:
                        if id not in seen:
                            result.append(id), seen.add(id)
                        continue
                    continue
                continue
            return result

        @classmethod
        def reached(cls, function, anchor, *locations):
            '''Return the blocks that use any of `locations` from `anchor`, following the def-use chains of the decompiled `function`.'''
            mcode = code.maturity(function, ida_hexrays.MMAT_GLBOPT2)
            region, [storage] = mcode.get_lvars_region(), locations if locations else [()]

            # First we need to normalize the anchor we are trying to reach.
            block, index = processors.hexrays.chain.coordinate(mcode, anchor)

            # Resolve the single storage or collection argument into a flat
            # list of individual locations.
            if isinstance(storage, (types.unordered, types.dictionary)):
                iterable = [item for item in storage]
            else:
                iterable = [storage]

            # Translate each stack location to its region address, then encode
            # the whole selection into one query.
            selection = []
            for location in iterable:
                if isinstance(location, interface.location_t):
                    location += region.off
                selection.append(location)
            query = list.encode(selection)

            # Build the def-use chains for the function, collated by block.
            graph = snippet.graph(mcode)
            defuse = graph.get_du(ida_hexrays.GC_REGS_AND_STKVARS)
            collated = cls.collate(mcode, defuse)

            # Collect the blocks of each def-use chain anchored at this block
            # whose locations overlap the query.
            seen, result = {id for id in []}, []
            for mlist, chains in collated.get(block, []):
                if query.has_common(mlist):
                    for id in chains:
                        if id not in seen:
                            result.append(id), seen.add(id)
                        continue
                    continue
                continue
            return result

    @classmethod
    def graft_calls(cls, func, *calls):
        '''Graft the target for each address of a call instruction specified by `calls` onto the microcode for the function `func`.'''
        attributes = ['DECOMP_NO_WAIT', 'DECOMP_NO_CACHE', 'DECOMP_ALL_BLKS']
        flags = functools.reduce(operator.or_, (getattr(ida_hexrays, attribute, 0) for attribute in attributes), 0)
        BTF_VOID = idaapi.BTF_VOID if hasattr(idaapi, 'BTF_VOID') else getattr(idaapi, 'BT_VOID', 1)
        nbytes, _ = divmod(interface.database.bits(), 8)

        # Use the parameter type to figure out how we are supposed to graft
        # these functions together. If it is ordered, then we assume the first.
        if isinstance(func, types.ordered):
            iterable = (item for item in func)
            filtered = (item for item in iterable if isinstance(item, (idaapi.func_t, types.integer)))
            func, remaining = next(iterable), [item for item in filter(interface.function.has, filtered)]

        # If we weren't given an order, then we figure out the root ourselves from
        # the members of the group that we were able to resolve into functions.
        elif isinstance(func, (types.unordered, types.dictionary)):
            filtered = (item for item in func if isinstance(item, (idaapi.func_t, types.integer)))
            remaining = [item for item in filter(interface.function.has, filtered)]
            roots = [ea for ea in interface.function.source(remaining)]
            if len(roots) != 1:
                what = 'specified function' if len(remaining) == 1 else "{:d} functions together".format(len(remaining))
                raise exceptions.InvalidParameterError(u"{:s}.graft_calls({!s}) : Unable to graft the {!s} because {!s} not share a unique call-graph root ({:d} candidate{:s} found).".format('.'.join([__name__, cls.__name__]), "{!r}".format(func), what, 'it does' if len(remaining) == 1 else 'they do', len(roots), '' if len(roots) == 1 else 's'))
            func = roots.pop(0)

        # If we were given a single function to copy, then there's no remaining.
        elif isinstance(func, ida_hexrays_types.hexrays_func_types):
            func, remaining = func, []

        # Otherwise we have no possible way to figure out the root.
        else:
            raise exceptions.InvalidParameterError(u"{:s}.graft_calls({!s}) : Unable to graft the specified function ({!s}) because it is of an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), "{!r}".format(func), func, func.__class__))

        # Pack the remaining functions to graft into a set of candidates.
        iterable = map(interface.function.by, remaining)
        candidates = {ea for ea, _ in map(interface.range.unpack, iterable)}

        # A request with values that only take effect below LVARS needs the
        # microcode at a lower maturity, which we can only generate ourselves.
        processor, [request] = processors.hexrays, calls if calls else [None]
        values = [value for _, value in request.items()] if isinstance(request, types.dictionary) else []
        lowered = not any(isinstance(value, types.bool) for value in values) and any(value is types.frozenset or isinstance(value, types.ellipsis) for value in values)

        # A function can be generated at any maturity, so a lowered request
        # gets its microcode at GLBOPT2 instead of a copy of it at LVARS.
        if lowered and isinstance(func, (types.integer, idaapi.func_t)):
            mba = cls.maturity(func, ida_hexrays.MMAT_GLBOPT2)
            logging.warning(u"{:s}.graft_calls({:#x}, {!r}) : Generating the microcode at maturity {:d} because the requested values ({!s}) only take effect below a specific maturity ({:d}).".format('.'.join([__name__, cls.__name__]), cls.address(mba), request, ida_hexrays.MMAT_GLBOPT2, ' or '.join(map(utils.pycompat.fullname, [types.frozenset, types.ellipsis])), ida_hexrays.MMAT_LVARS))

        # Otherwise we use a copy of the microcode at its own maturity.
        else:
            mba = cls.copy(func)

        fn = interface.function.by(cls.address(mba))
        address, _ = interface.range.unpack(fn)

        # Figure out what the caller is intending for us to do. If we weren't
        # given a parameter, then select every call. If we were given addresses,
        # then only graft calls to them. If we were given a dictionary, then map
        # each call-site address to the value from the dictionary. If we were
        # given a callable, the use it to select and target each call-site.
        [target] = calls if calls else [None]
        if not calls:
            callers = None
        elif isinstance(target, types.ellipsis):
            callers = None
        elif isinstance(target, types.dictionary):
            callers = {ea for ea in target}
        elif isinstance(target, (types.integer, types.unordered)):
            callees = {target} if isinstance(target, types.integer) else {ea for ea in target}
            callers = lambda call, callees=callees: processor.instruction.callee(call) in callees
        elif callable(target):
            callers = target
        else:
            ea = cls.address(mba)
            raise exceptions.InvalidParameterError(u"{:s}.graft_calls({:#x}{!s}) : Unable to graft the microcode for {:#x} using an unsupported type {!s}.".format('.'.join([__name__, cls.__name__]), address, ", {!r}".format(target) if calls else '', ea, target.__class__))

        # Now we can do the actual grafting of the callers, verify it, then
        # return the decompilation. We wrap this in a try-finally so that we can
        # clean up any registers that have been de-scoped due to a failure.
        try:
            with cls.flags(mba, flags2=ida_hexrays.MBA2_DONT_VERIFY) as mcode:
                grafted = cls.__graft_calls(mcode, callers, target, candidates)

            # We need to tweak some flags to get the verifier to decompile our
            # grafted microcode. So, we first check if the grafted code carries
            # any passthrough registers. We clear the check for lvar names since
            # we haven't named any of them.
            destinations = [] if grafted.has_passregs() else (minsn.d for _, _, minsn in cls.subcalls(grafted))
            callinfos = (destination.f for destination in destinations if destination.t == ida_hexrays.mop_f and destination.f)
            if any(not mcallinfo.pass_regs.empty() for mcallinfo in callinfos):
                grafted.set_mba_flags(ida_hexrays.MBA_PASSREGS)
            grafted.clr_mba_flags2(ida_hexrays.MBA2_LVARNAMES_OK)

            # Now we should be able to verify the microcode and be good to go.
            grafted.verify(True)

        # If we got some kind of exception, then we need to release any of the
        # temporary microregisters that we allocated for the graph and reraise.
        except Exception as exception:
            reclaimed = processor.register.reclaim(mba)
            raise exception
        return grafted

    @classmethod
    def __graft_calls(cls, mba, callers, targets, candidates):
        '''Splice the specified `callers` in the microcode `mba` onto the given `targets` and return the grafted microcode.'''
        attributes = ['DECOMP_NO_WAIT', 'DECOMP_NO_CACHE', 'DECOMP_ALL_BLKS']
        flags = functools.reduce(operator.or_, (getattr(ida_hexrays, attribute, 0) for attribute in attributes), 0)
        BTF_VOID = idaapi.BTF_VOID if hasattr(idaapi, 'BTF_VOID') else getattr(idaapi, 'BT_VOID', 1)
        register_types = {1: idaapi.BT_INT8, 2: idaapi.BT_INT16, 4: idaapi.BT_INT32, 8: idaapi.BT_INT64}
        compiler_types = {1: idaapi.BT_INT8, 2: idaapi.BT_INT16, 4: idaapi.BT_INT32, 8: idaapi.BT_INT64, 16: idaapi.BT_INT128}
        ctypes_types = (ctypes._SimpleCData, ctypes._Pointer, ctypes._CFuncPtr, ctypes.Array, ctypes.Structure, ctypes.Union)
        processor, (nbytes, _), frame = processors.hexrays, divmod(interface.database.bits(), 8), mba.get_lvars_region()

        # Now we will create a closure for mapping the call-target to the
        # function being grafted. If the target is true, then the original
        # target is grafted. If an address is returned, then that function
        # is grafted in its place.
        def Fgraft(minsn, instruction=processor.instruction):
            '''Return a tuple for the instruction specified by `minsn` containing the source and target addresses.'''
            call = minsn.l.d if minsn.opcode == ida_hexrays.m_mov else minsn
            target = True if callers is None else callers(call)
            if not target:
                return ()
            source = instruction.callee(call)
            if target is True:
                return source, source
            elif isinstance(target, types.integer):
                return source, target
            return ()

        # Define a closure for producing a readable description of a target.
        def Fdescribe_target(value):
            '''Return a readable description of the specified `value`.'''
            if isinstance(value, (types.bool, types.none, types.ellipsis)):
                return "value ({!s})".format(value)
            elif isinstance(value, types.integer):
                return "value ({:#x})".format(value)
            elif isinstance(value, idaapi.func_t):
                return "function ({:#x})".format(interface.range.start(value))
            elif isinstance(value, types.type) or value is builtins.callable or value is builtins.id:
                return "value ({!s})".format(utils.pycompat.fullname(value))
            elif isinstance(value, idaapi.tinfo_t):
                return "type ({!s})".format(interface.tinfo.quoted(value))
            elif isinstance(value, types.string):
                return "value ({!s})".format(utils.string.repr(value))
            elif isinstance(value, types.ordered):
                items = [utils.pycompat.fullname(item) if isinstance(item, types.type) else "{!r}".format(item) for item in value]
                format = "({:s})".format if isinstance(value, types.tuple) else "[{:s}]".format
                return "value ({!s})".format(format(', '.join(items)))
            elif isinstance(value, ida_hexrays_types.mba_t):
                return "microcode ({:#x}/{:d})".format(cls.address(value), value.maturity)
            elif isinstance(value, ida_hexrays_types.hexrays_func_types):
                return "pseudocode ({:#x})".format(cls.address(value))
            return "value ({!r})".format(value)

        # Every warning about a site of the request begins with the same text.
        caller_format = u"{:s}.graft_calls({:#x}, {!r})".format('.'.join([__name__, cls.__name__]), cls.address(mba), targets)

        # Resolve each key of the dictionary to the top-level instruction that
        # it claims, and to the call or the branch that is inside of it.
        if isinstance(targets, types.dictionary):
            opcodes, claimed = {ida_hexrays.m_call, ida_hexrays.m_icall}, {}
            explicits = [(key, value) for key, value in targets.items() if not isinstance(key, (types.none, types.ellipsis))]
            for key, value in explicits:
                if isinstance(key, types.integer):
                    description = "{:#x}".format(key)
                elif isinstance(key, types.tuple) and len(key) in {1, 2}:
                    description = "{!s}/{!s}".format(*[integer for integer in itertools.chain(key, [None])][:2])
                elif isinstance(key, types.tuple) and len(key) == 3:
                    description = "{!s}/{!s}:{!r}".format(*key)
                else:
                    description = "{!r}".format(key)

                # A key has to be an address or a coordinate to name a site. If
                # the key is an address, then we can use it to find the site.
                if isinstance(key, types.integer):
                    logging.debug(u"{:s} : Using the given {!s} for resolving the call site at the specified address ({!s}).".format(caller_format, Fdescribe_target(value), description))
                elif isinstance(key, types.tuple) and len(key) == 1 and isinstance(key[0], (types.integer, ida_hexrays_types.mblock_t)):
                    logging.debug(u"{:s} : Using the given {!s} for resolving the call site at the specified coordinate ({!s}).".format(caller_format, Fdescribe_target(value), description))
                elif isinstance(key, types.tuple) and len(key) == 2 and isinstance(key[0], types.integer) and isinstance(key[1], types.integer):
                    logging.debug(u"{:s} : Using the given {!s} for resolving the call site at the specified coordinate ({!s}).".format(caller_format, Fdescribe_target(value), description))
                elif isinstance(key, types.tuple) and len(key) == 2 and isinstance(key[0], ida_hexrays_types.mblock_t) and isinstance(key[1], (types.integer, ida_hexrays_types.minsn_t)):
                    logging.debug(u"{:s} : Using the given {!s} for resolving the call site at the specified coordinate ({!s}).".format(caller_format, Fdescribe_target(value), description))
                elif isinstance(key, types.tuple) and len(key) == 3 and isinstance(key[0], types.integer) and isinstance(key[1], types.integer) and isinstance(key[2], types.string) and processor.operand.has(key[2]):
                    logging.debug(u"{:s} : Using the given {!s} for resolving the call site at the specified coordinate ({!s}).".format(caller_format, Fdescribe_target(value), description))
                elif isinstance(key, types.tuple) and len(key) == 3 and isinstance(key[0], ida_hexrays_types.mblock_t) and isinstance(key[1], (types.integer, ida_hexrays_types.minsn_t)) and isinstance(key[2], types.string) and processor.operand.has(key[2]):
                    logging.debug(u"{:s} : Using the given {!s} for resolving the call site at the specified coordinate ({!s}).".format(caller_format, Fdescribe_target(value), description))
                else:
                    logging.warning(u"{:s} : Abandoning the {!s} because its key ({:s}) is not an address or a coordinate.".format(caller_format, Fdescribe_target(value), description))
                    continue

                # Split the candidates at the key into its calls and branches,
                # keeping the path of each one so that it can be claimed by it.
                found = [(coordinate[0], coordinate[1], coordinate[2] if len(coordinate) == 3 else u'', item if len(coordinate) == 2 else item.d) for coordinate, item in cls.site(mba, key)]
                called = [(block, index, steps, minsn) for block, index, steps, minsn in found if minsn.opcode in opcodes]
                branches = [(block, index, steps, minsn) for block, index, steps, minsn in found if minsn.opcode not in opcodes]
                conditionals = [(block, index, steps, minsn) for block, index, steps, minsn in branches if processor.instruction.is_conditional(minsn)]

                # A branch value prefers a conditional, then a branch.
                if isinstance(value, types.bool):
                    ok = any([conditionals, branches, called])
                    preferred = itertools.chain(conditionals, branches, called)

                # A none value prioritizes a conditional, and then a call to remove.
                elif isinstance(value, types.none):
                    ok = any([conditionals, called, branches])
                    preferred = itertools.chain(conditionals, called, branches)

                # Every other value prefers a call, and follows with a branch.
                else:
                    ok = any([called, branches])
                    preferred = itertools.chain(called, branches)

                # If there is nothing at the key, then there is nothing to do.
                if not ok:
                    logging.warning(u"{:s} : Abandoning the {!s} because there is no call or branch at the given location ({!s}).".format(caller_format, Fdescribe_target(value), description))
                    continue

                # Now we can grab the preferred coordinate using the target type.
                (serial, index, steps, minsn) = builtins.next(preferred)

                # A call nested in the conditional that the key also names is used
                # for the value, so we warn that the key is ambiguous.
                if minsn.opcode in opcodes and any(block == serial and position == index for block, position, _, _ in branches):
                    logging.warning(u"{:s} : Using the call at {:#x} for the {!s} because the key ({!s}) also names the conditional branch that contains it.".format(caller_format, minsn.ea, Fdescribe_target(value), description))

                # Each top-level instruction can only be claimed by one value. If
                # the coordinate was already claimed, then there's nothing to do.
                if (serial, index) in claimed:
                    other, _, _, _ = claimed[serial, index]
                    logging.warning(u"{:s} : Abandoning the {!s} at {!s} because its instruction is already claimed by the specified key ({!s}).".format(caller_format, Fdescribe_target(value), description, other))

                # Otherwise, we claim the instruction with the path of the site
                # so that the site can be found again by its path afterwards.
                else:
                    claimed[serial, index] = description, value, steps, minsn.ea
                continue

            # Now we need to do our wilds. The none value is a reference to every
            # indirect call, and the ellipsis claims everything that is remaining.
            quantifiers = [(key, targets[key]) for key in [None, Ellipsis] if key in targets]
            for key, value in quantifiers:
                tops = {(mblock.serial, index) : minsn for mblock, index, minsn in cls.instructions(mba)}

                # Visit each call in the order of `site`, so that the first one
                # accepted within an instruction is the one that claims it.
                for coordinate in cls.calls(mba):
                    (serial, index), steps = coordinate[:2], coordinate[2] if len(coordinate) == 3 else u''
                    call = processor.operand(tops[serial, index], steps).d if steps else tops[serial, index]

                    # If the instruction coordinate is already claimed, then skip.
                    if (serial, index) in claimed:
                        pass

                    # The none type is only used for claiming indirect calls.
                    elif isinstance(key, types.none) and not processor.instruction.is_indirect(call):
                        pass

                    # Otherwise, we can go ahead and claim the current coordinate.
                    else:
                        claimed[serial, index] = "{!s}".format(key), value, steps, call.ea
                    continue
                continue

            # Now we build our queue in ascending order so that we can process each
            # site in reverse. This is for preserving the microblock index and
            # the coordinate for any nested calls that we will be grafting.
            queue, ordered = [], ((coordinate, claimed[coordinate]) for coordinate in sorted(claimed))
            for (block, index), (description, value, steps, ea) in ordered:
                address, minsn = cls.address(mba), cls.block(mba, block, index)

                # Store all the information related to the claimed location. Then,
                # we assign the current function (the origin) to the path. Each of
                # the calls we encounter are top-level, so we store that too.
                location = block, int(minsn.this), steps, ea
                is_toplevel, path, pair = True, {address}, (None, value)

                # Now we can append our record into the queue.
                item = ea, pair, is_toplevel, path, location
                queue.append(item)

        # Otherwise, we need to gather the callers ourselves while silently
        # filtering out any values that are not addresses or functions.
        else:
            iterable = ((minsn.ea, Fgraft(minsn)) for mblock, _, minsn in cls.subcalls(mba))
            paired = ((ea, pair) for ea, pair in iterable if pair)
            addressed = ((ea, caller, target) for ea, (caller, target) in paired if isinstance(target, types.integer))
            calling = ((ea, (caller, target)) for ea, caller, target in addressed if interface.function.has(target))
            callsites = {ea : pair for ea, pair in calling}
            queue = [(ea, pair, True, {cls.address(mba)}, None) for ea, pair in callsites.items()]

        # Store whether the user specified an explicit callsite so that we can
        # determine whether we should abort a graft if we detect one that
        # crashes the decompiler, or if the user wants us to patch it anyways.
        explicit = isinstance(targets, types.dictionary) or callable(targets)

        # FIXME: added collapsed
        # Now we process the queue. We preserve the registers from each splice
        # for anchoring or determining whether the branch was collapsed.
        anchors, spilled, branched, collapsed, framesize = [], [], False, {ea for ea in []}, frame.size
        while queue:
            ea, (caller, target), is_toplevel, path, located = queue.pop()

            # A site from the dictionary was resolved before anything changed,
            # so we find its instruction again by its identity, then its call.
            if located:
                block, key, steps, callea = located
                mblock = mba.get_mblock(block) if block < mba.qty else None

                # Grab all the instructions from the block and build an index
                # for each position so that we can look up each instruction.
                instructions = cls.block(mba, mblock) if mblock else []
                positions = {int(minsn.this) : position for position, minsn in enumerate(instructions)}

                # Use the instruction key from the location to get the
                # instruction index for the call, and then use the path to
                # get the exact site from the instruction with `site`.
                index = positions.get(key, -1)
                top = None if index < 0 else instructions[index]
                items = [item if len(coordinate) == 2 else item.d for coordinate, item in cls.site(mba, (mblock, top, steps))] if top else []
                call = items[0] if items and items[0].ea == callea else None

            # Otherwise multiple calls can have the same address, so we find
            # the first one that can also target the requested caller.
            else:
                point = None, -1, None, None

                # Walk the calls for the first one at the address and caller.
                for mblock, index, minsn in cls.subcalls(mba):
                    current = cls.block(mba, mblock, index)
                    matches_address = ea in {minsn.ea, current.ea}
                    matches_caller = caller is None or processor.instruction.callee(minsn) == caller
                    if matches_address and matches_caller:
                        point = mblock, index, current, minsn
                        break
                    continue
                mblock, index, top, call = point

            # If we have a location, but it didn't point to a call instruction,
            # we can process, then we skip ahead to the next item in the queue.
            if located and isinstance(call, types.none):
                logging.warning(u"{:s} : Abandoning the {!s} for the specified site ({:#x}) because its instruction was changed or removed before it could be processed.".format(caller_format, Fdescribe_target(target), ea))
                continue

            # If we had a location, it's not toplevel, and it's still not a call
            # instruction then we might've processed it already and we can skip.
            elif not call and not is_toplevel:
                continue

            # If it's neither a call nor a branch, then it's definitely an error.
            elif not call:
                logging.warning(u"{:s} : Abandoning the graft for the call at the specified address ({:#x}) due to there being no call or branch microinstruction in the microcode for {:#x}.".format(caller_format, ea, cls.address(mba)))
                continue

            # Gather all of the facts we require for gating our targeted values.
            immature = cls.immature(mba)
            branching = not ida_hexrays.is_mcode_call(call.opcode)
            holder = None if branching else processor.instruction.call(top)
            whole = holder and int(holder.this) == int(call.this)
            nested = not branching and not whole

            # Grab the call information about the target of the grafting site.
            callee = None if branching else processor.instruction.callee(call)
            mcallinfo = call.d.f if processor.operand.is_callinfo(call.d) else None
            arity = mcallinfo.args.size() if mcallinfo else 0
            floating = mcallinfo and mcallinfo.return_type.is_floating()

            # Next we grab any information we might need about the call result.
            sourced = top.l.t == ida_hexrays.mop_d and int(top.l.d.this) == int(call.this)
            assigned = sourced and top.opcode == ida_hexrays.m_mov
            converted = sourced and top.opcode == ida_hexrays.m_f2f and mcallinfo is not None
            replaceable = assigned or converted

            # Now we extract information about the value of the return type.
            result_type = interface.tinfo.copy(mcallinfo.return_type) if converted else None
            result_size = interface.tinfo.size(result_type) if converted else top.d.size
            result_lvar = mba.vars[top.d.l.idx] if not immature and replaceable and top.d.t == ida_hexrays.mop_l else None

            # Only the branch values and explicit bodies can be applied to a
            # branch, so anything else at a branch is skipped with a warning.
            if branching and not isinstance(target, (types.bool, types.none, ida_hexrays_types.hexrays_func_types)):
                logging.warning(u"{:s} : Abandoning the {!s} at {:#x} because the site is a branch, which only accepts {!s}, {!s}, {!s} or a body to inline.".format(caller_format, Fdescribe_target(target), ea, True, False, None))
                continue

            # A value that chooses an edge cannot be applied to a call.
            elif not branching and isinstance(target, types.bool):
                logging.warning(u"{:s} : Abandoning the {!s} at {:#x} because it requires a conditional branch and the site is a call.".format(caller_format, Fdescribe_target(target), ea))
                continue

            # Check if the target hints that we're dealing with a branch. We
            # need to handle immature microcode because collapsing a branch
            # within microcode can make the decompiler complain (INTERR 52368).
            elif isinstance(target, types.bool) or isinstance(target, types.none) and branching:
                branch = call

                # If the code is immature, then we can't really mess with it.
                if immature:
                    logging.warning(u"{:s} : Abandoning the {!s} at {:#x} because it is only supported at a certain maturity ({:d}) and the microcode is at maturity {:d}.".format(caller_format, Fdescribe_target(target), ea, ida_hexrays.MMAT_LVARS, mba.maturity))
                    continue

                # Verify that the branch has more than one edge that we can
                # collapse based on the target sentinel specified by the user.
                elif not processor.instruction.is_conditional(branch):
                    logging.warning(u"{:s} : Abandoning the {!s} for the branch at {:#x} because it is not a conditional branch.".format(caller_format, Fdescribe_target(target), branch.ea))
                    continue

                # If the target is true, then we go ahead and take the branch.
                elif target is True:
                    destination = branch.d.b

                # If the target is false, then we fall through the branch.
                elif target is False:
                    destination = mblock.serial + 1

                # If the target is none, then we skip the conditional entirely
                # by figuring out the post-dominator for the block and using it.
                else:
                    postdominator = cls.blocks.postdominator(mba, mblock.serial)

                    # However, we need to identify any variables that would be
                    # defined by the branch we are going to be skipping over.
                    defined = processor.chain.joined(mba, mblock.serial)
                    iterable = (memory for _, memory in cls.stackvars(mba).items())
                    stack = functools.reduce(list.union, iterable, ida_hexrays.mlist_t())
                    local = list.union(list.registers(defined), list.intersection(defined, stack))

                    # If we found a location defined in both conditions, then we
                    # have to log a warning that it will remain uninitialized.
                    if not local.empty():
                        logging.warning(u"{:s} : Skipping the branch at {:#x} results in a defined variable ({!s}) that will become uninitialized.".format(caller_format, branch.ea, list.repr(local)))

                    # Now we can assign the post-dominator as the destination.
                    destination = mba.qty - 1 if postdominator is None else postdominator

                # The calls in the condition would vanish with the branch, so
                # we spill each of them into a variable before collapsing it.
                identities = {int(mop.d.this) for mop in processor.instruction.operands(branch, processor.operand.is_call) if mop.d.opcode in {ida_hexrays.m_call, ida_hexrays.m_icall}}
                Fspilled = lambda minsn, identities=identities: int(minsn.this) in identities
                spilled.extend(temporary for _, temporary in (cls.hoist(mba, Fspilled) if identities else {}).items())

                # FIXME
                # A collapse to any block but the next one leaves a `goto` at
                # the start of the block. Pruning can make its target the next
                # block, which leaves the `goto` as a lone `m_nop` (INTERR 50409).
                if destination != mblock.serial + 1:
                    collapsed.add(mblock.start)

                # Collapse the block to the destination we chose, and remember
                # to prune the blocks that are left unreachable afterwards.
                cls.block.collapse(mblock, destination)
                cls.rebuild(mba)
                branched = True
                continue

            # If we received none for the call, then we're supposed to elide it.
            elif isinstance(target, types.none):

                # If it is a nested call, then we can just complain about it.
                if not whole:
                    logging.warning(u"{:s} : Abandoning the {!s} for the call at {:#x} because it is nested inside another instruction.".format(caller_format, Fdescribe_target(target), call.ea))

                # If the whole instruction is a call, then we can just remove it
                # and then rebuild the control-flow-graph for the microcode.
                else:
                    processor.instruction.remove(mba, top)
                    cls.rebuild(mba)
                continue

            # If the user specified `object`, which makes its result opaque,
            # then we need to ensure that it makes sense to dirty the result.
            elif target is types.object:

                # Verify that the result from the instruction is assigned.
                if not replaceable:
                    logging.warning(u"{:s} : Abandoning the {!s} for the call at {:#x} because it has no result to replace.".format(caller_format, Fdescribe_target(target), call.ea))
                    continue

                # A register can only hold a result of 1, 2, 4, or 8 bytes. If
                # we use anything else, it will INTERR. So we skip before that.
                elif result_size not in register_types:
                    logging.warning(u"{:s} : Abandoning the {!s} for the call at {:#x} because the size of its result ({:d}) is unsupported.".format(caller_format, Fdescribe_target(target), call.ea, result_size))
                    continue

                # Use the type of the destination when it is the same size, or
                # otherwise an integer type of the same size as the result.
                ti = result_type if converted else interface.tinfo.copy(result_lvar.type()) if result_lvar else idaapi.tinfo_t(idaapi.BT_VOID)
                ti = ti if interface.tinfo.size(ti) == result_size else idaapi.tinfo_t(register_types[result_size])

                # Make a fresh value that is never written to, and name the
                # variable so that it shows up properly in the pseudocode.
                fresh = processor.operand.opaque(mba, mblock, result_size, ti, name="__opaque_{:x}".format(top.ea), ea=top.ea)

                # If the microcode is immature, then the register is defined
                # before the call instruction that we are grafting onto.
                if immature:
                    mop = processor.operand.copy(fresh)
                    undefined = processor.instruction.undefine(top.ea, mop)
                    cls.block.insert(mblock, undefined, top)

                # Otherwise, we name the variable so the pseudocode shows it.
                else:
                    mba.vars[fresh.l.idx].set_user_name()

                # Copy the call from the instruction and create an instruction
                # that assigns it before rebuilding the control flow graph.
                minsn = processor.instruction.copy(top, left=fresh, iprops=top.iprops & ida_hexrays.IPROP_FPINSN)
                processor.instruction.copy(processor.instruction.copy(top.l.d), top)
                mblock = cls.block.append(mblock, minsn, top)
                cls.rebuild(mba)
                continue

            # If the user specified `callable`, then we just inline the callee.
            elif target is builtins.callable:

                # Without a function at the callee there is no body to inline.
                if callee in {None, idaapi.BADADDR} or not interface.function.has(callee):
                    logging.warning(u"{:s} : Abandoning the {!s} at {:#x} because its callee could not be resolved to a function.".format(caller_format, Fdescribe_target(target), ea))
                    continue

                # Grab the function from the callee address and use it to get
                # its microcode at the same maturity as our root microcode.
                fn = interface.function.by(callee)
                res, candidate, failure = cls.get(fn, flags, mba.maturity)
                if failure:
                    description = "error {:#x} at address {!s}".format(res, "{:#x} ({:s})".format(*failure) if failure[-1] else "{:#x}".format(*failure[:-1]))
                    logging.warning(u"{:s} : Abandoning the {!s} at {:#x} because the microcode for its callee ({:#x}) could not be generated due to {:s}.".format(caller_format, Fdescribe_target(target), ea, callee, description))
                    continue
                supplied, target = False, candidate

            # If the target is `slice`, then we will need to inline a view of
            # the callee at the site. The slice parameters are the criteria.
            elif target is types.slice or isinstance(target, types.slice):

                # Without a function at the callee there is no body to view.
                if callee in {None, idaapi.BADADDR} or not interface.function.has(callee):
                    logging.warning(u"{:s} : Abandoning the {!s} at {:#x} because its callee could not be resolved to a function.".format(caller_format, Fdescribe_target(target), ea))
                    continue

                # The bare type views the result of the callee.
                elif target is types.slice:
                    criteria, blocks = (), ()

                # Both bounds are the criteria and the blocks, in that order.
                elif target.start is not None and target.stop is not None:
                    criteria, blocks = target.start, target.stop

                # A start alone is the criteria for the view.
                elif target.start is not None:
                    criteria, blocks = target.start, ()

                # A stop alone is also the criteria for the view.
                elif target.stop is not None:
                    criteria, blocks = target.stop, ()

                # A slice without bounds views the result like the bare type.
                else:
                    criteria, blocks = (), ()

                # Now we can get the function and slice the specified criteria.
                fn = interface.function.by(callee)
                res, code, failure = cls.get(fn, flags, ida_hexrays.MMAT_GLBOPT2)
                if failure:
                    description = "error {:#x} at address {!s}".format(res, "{:#x} ({:s})".format(*failure) if failure[-1] else "{:#x}".format(*failure[:-1]))
                    logging.warning(u"{:s} : Abandoning the {!s} at {:#x} because the microcode for its callee ({:#x}) could not be generated due to {:s}.".format(caller_format, Fdescribe_target(target), ea, callee, description))
                    continue

                # Next we need to check the criteria we were given to see if it
                # results in there being no body remaining to be grafted.
                iterable = [blocks] if isinstance(blocks, (types.integer, ida_hexrays.mblock_t)) else blocks
                keep = cls.slice.requires(code, variables.criteria.result(code))
                keep = cls.slice.union(keep, cls.slice(code, criteria)) if criteria else keep
                keep = cls.slice.union(keep, [block.serial if isinstance(block, ida_hexrays.mblock_t) else block for block in iterable])

                # Check all the blocks we're keeping and remove the entry and
                # exit from them. If nothing was left, then abandon the graft.
                entryexit = {0, code.qty - 1}
                available = [block for block in keep if block not in entryexit]
                if not available:
                    logging.warning(u"{:s} : Abandoning the {!s} at {:#x} because its criteria select none of the blocks from its callee ({:#x}).".format(caller_format, Fdescribe_target(target), ea, callee))
                    continue

                # Now we will try to view the blocks at the callee maturity,
                # while advancing it to our own unless the decompiler bitches.
                view = cls.view(code, (), keep)
                res, code = cls.immature.attempt(view, mba.maturity)
                if res != ida_hexrays.MERR_OK:
                    logging.warning(u"{:s} : Abandoning the {!s} at {:#x} because the view of its callee ({:#x}) could not be advanced to the required maturity ({:d}) due to an error ({:#x}).".format(caller_format, Fdescribe_target(target), ea, callee, mba.maturity, res))
                    continue
                supplied, target = True, code

            # If the target is `staticmethod`, then we're basically telling the
            # decompiler that the function is pure and side-effect free.
            elif target is types.staticmethod:
                if immature and not processor.operand.is_callinfo(call.d):
                    logging.warning(u"{:s} : Abandoning the {!s} for the call at {:#x} because it has no call information.".format(caller_format, Fdescribe_target(target), call.ea))
                    continue

                # The decompiler deletes or folds a pure call by itself if the
                # code is immature, so we update the information of the call.
                elif immature:
                    iterable = (item for block, _, item in cls.subcalls(mba) if block.serial == mblock.serial)
                    identical = [item for item in iterable if processor.operand.is_callinfo(item.d) and processor.instruction.equal(call, item)]
                    for mop in (item.d for item in identical):
                        spoiled = processor.operand.call.spoiled(mop, list.copy(mop.f.return_regs))
                        passed = processor.operand.call.passthrough(mop, ida_hexrays.mlist_t())
                        visible = processor.operand.call.visible(mop, ida_hexrays.ivlset_t())
                        res = processor.operand.call.flags(mop, processor.operand.call.flags(mop) | ida_hexrays.FCI_PURE | ida_hexrays.FCI_NOSIDE | ida_hexrays.FCI_FINAL | ida_hexrays.FCI_SPLOK)
                    continue

                # If we're dealing with a nested call, then we skip because we
                # don't have the ability to fold a nested call into another.
                elif nested:
                    logging.warning(u"{:s} : Abandoning the {!s} for the call at {:#x} because it is nested inside another instruction.".format(caller_format, Fdescribe_target(target), call.ea))
                    continue

                # Grab all the instructions from the current block up to the
                # index for the current instruction so that we can scan it for
                # instructions that are an identical call in the same block.
                instructions = cls.block(mba, mblock)[:index]
                filtered = ((minsn, processor.instruction.call(minsn)) for minsn in filter(processor.instruction.call, instructions[::-1]))
                selected = (minsn for minsn, mcall in filtered if processor.instruction.equal(mcall, call))
                if assigned:
                    iterable = (minsn for minsn in selected if minsn.opcode == ida_hexrays.m_mov)
                else:
                    iterable = selected
                prior = next(iterable, None)

                # If we couldn't find an identical call, there's nothing to do.
                if prior is None:
                    continue

                # If the call has a result, then try to fold it together.
                elif assigned and processor.chain.fold(mba, prior, top):
                    pass

                # Otherwise, we couldn't fold it and so we can just skip it.
                elif assigned:
                    logging.warning(u"{:s} : Abandoning the {!s} for the call at {:#x} because the result of the identical call at {:#x} cannot be reused safely.".format(caller_format, Fdescribe_target(target), call.ea, prior.ea))
                    continue

                # Otherwise it's a bare duplicate that doesn't do anything with
                # the result that it returns and we can straight-up remove it.
                else:
                    processor.instruction.remove(mba, top)

                # Now we can rebuild the control-flow-graph with our changes.
                cls.rebuild(mba)
                continue

            # If `frozenset` was specified as a target, then the user is asking
            # us to drop any of the side effects for the grafted function.
            elif target is types.frozenset:
                if immature and processor.operand.is_callinfo(call.d):
                    mop = call.d
                    spoiled = processor.operand.call.spoiled(mop, list.copy(mop.f.return_regs))
                    passed = processor.operand.call.passthrough(mop, ida_hexrays.mlist_t())
                    visible = processor.operand.call.visible(mop, ida_hexrays.ivlset_t())
                    res = processor.operand.call.flags(mop, processor.operand.call.flags(mop) | ida_hexrays.FCI_SPLOK)

                # Without call information there are no side effects to drop.
                elif immature:
                    logging.warning(u"{:s} : Abandoning the {!s} for the call at {:#x} because it has no call information.".format(caller_format, Fdescribe_target(target), call.ea))

                # We can only manipulate side effects with immature microcode.
                else:
                    logging.warning(u"{:s} : Abandoning the {!s} for the call at {:#x} because it only takes effect below a specific maturity ({:d}) and the microcode is at maturity {:d}.".format(caller_format, Fdescribe_target(target), call.ea, ida_hexrays.MMAT_LVARS, mba.maturity))
                continue

            # If the target is an ellipsis, then the user is basically telling
            # us that the call spoils/clobbers all of its available outputs.
            elif isinstance(target, types.ellipsis):
                if immature and processor.operand.is_callinfo(call.d):
                    mop = call.d
                    processor.operand.call.spoiled(mop, list.union(processor.operand.call.spoiled(mop), processor.register.processor('sp')))
                    processor.operand.call.flags(mop, (processor.operand.call.flags(mop) & ~(ida_hexrays.FCI_PURE | ida_hexrays.FCI_NOSIDE)) | ida_hexrays.FCI_SPLOK)

                # Without call information there are no registers to clobber.
                elif immature:
                    logging.warning(u"{:s} : Abandoning the {!s} for the call at {:#x} because it has no call information.".format(caller_format, Fdescribe_target(target), call.ea))

                # Mature microcode already has registers assigned to variables.
                else:
                    logging.warning(u"{:s} : Skipping the register half of the {!s} for the call at {:#x} because the microcode is at maturity {:d}.".format(caller_format, Fdescribe_target(target), call.ea, mba.maturity))

                # The stores for the call result will always follow it, so we
                # ignore any nested ones since we can't really handle them.
                if nested:
                    logging.warning(u"{:s} : Skipping the memory half of the {!s} for the call at {:#x} because it is nested inside another instruction.".format(caller_format, Fdescribe_target(target), call.ea))
                    continue

                # If the microcode is immature, then it is the stack offsets
                # that are being addressed and need to be collected.
                elif immature:
                    Ftaken = lambda mop: mop.t == ida_hexrays.mop_a and mop.a and mop.a.t == ida_hexrays.mop_S

                    # Iterate through the micro instructions for each microblock and
                    # collect the offset of each stack variable that is taken.
                    taken = {offset for offset in []}
                    for _, _, minsn in cls.blocks.iterate(mba):
                        mopped = processor.instruction.operands(minsn, Ftaken)
                        addressed = map(operator.attrgetter('a'), mopped)
                        stacked = map(operator.attrgetter('s'), addressed)
                        taken.update(mop.off for mop in stacked)

                    # Get the minimum stack offset that would be addressed.
                    offsets = [offset for offset in taken if 0 <= offset < framesize]
                    minimum = min(offsets or [framesize])

                    # Iterate through all the stack-variables and collect all of
                    # the ones that are referencing a taken stack offset.
                    mops, stackvars = [], cls.immature.stackvars(mba)
                    for offset, width in sorted(stackvars.items()):
                        if width not in register_types:
                            pass

                        elif offset in taken or minimum <= offset < framesize:
                            mop = processor.operand.stackvar(mba, offset, width)
                            ti = idaapi.tinfo_t(register_types[width])
                            mops.append((mop, None))
                        continue

                    # Assign our microoperands into our list of stack variables.
                    stack = mops

                # If the microcode is mature, then the stack candidates are the
                # local-variables whose stack address has been taken.
                else:
                    iterable = (local for local, (_, taken, _) in cls.locals(mba).items() if taken)
                    addressed = {local for local in iterable if mba.vars[local].is_stk_var()}

                    # Get the minimum stack offset that would be addressed.
                    stackoffsets = (mba.vars[local].get_stkoff() for local in addressed)
                    offsets = [offset for offset in stackoffsets if 0 <= offset < framesize]
                    minimum = min(offsets or [framesize])

                    # Iterate through the locals and identify all of the ones
                    # that are scalars, since we can actually store them.
                    iterable = ((local, mba.vars[local]) for local in range(mba.vars.size()) if mba.vars[local].is_stk_var())
                    iterable = ((local, variable) for local, variable in iterable if local in addressed or minimum <= variable.get_stkoff() < framesize)
                    typed = [(local, variable, variable.type()) for local, variable in iterable if variable.width > 0]
                    scalars = [(local, variable, ti) for local, variable, ti in typed if variable.width in register_types and not ti.is_udt() and not ti.is_array()]
                    aggregates = [(local, variable) for local, variable, ti in typed if variable.width not in register_types or ti.is_udt() or ti.is_array()]

                    # Iterate through the collected scalars and create a
                    # microoperand that references each scalar as a variable.
                    mops = []
                    for scalar, variable, ti in scalars:
                        size = interface.tinfo.size(ti)
                        if size == variable.width:
                            ti = interface.tinfo.copy(ti)
                        else:
                            ti = idaapi.tinfo_t(register_types[variable.width])
                        mop = processor.operand.variable(mba, scalar, 0, variable.width)
                        mops.append((mop, ti))

                    # Next we split each aggregate into the largest pieces that are
                    # still aligned to their offset so each fits a register.
                    for location, variable in aggregates:
                        offset, register_sizes = 0, sorted(register_types)[::-1]
                        while offset < variable.width:
                            iterable = ((size, divmod(offset, size)) for size in register_sizes if offset + size <= variable.width)
                            size = next(size for size, (_, padding) in iterable if padding == 0)
                            mop = processor.operand.variable(mba, location, offset, size)
                            mops.append((mop, idaapi.tinfo_t(register_types[size])))
                            offset += size
                        continue

                    # Now we assign our microoperands into our stack variables.
                    stack = mops

                # Then we iterate through the globals with the intention of
                # finding all of the static ones that are sized for us.
                statics, globals = [], cls.globals(mba)
                for ea, size in sorted(globals.items()):
                    if size in register_types:
                        mop = processor.operand.globalvar(ea, size)
                        ti = idaapi.tinfo_t(register_types[size])
                        statics.append((mop, ti))
                    continue

                # Keep only the candidates that are certainly read after the
                # call, before anything else might get to overwrite them.
                considered = [moptype for moptype in itertools.chain(stack, statics)]
                locations = [processor.operand.reads(mba, mop) for mop, _ in considered]
                reachable = cls.blocks.reachable(mba, mblock.serial)
                reached = processor.chain.reached(mba, reachable, (mblock.serial, index), locations)
                requested = (selected for _, selected in reached.items())
                used = processor.instruction.mustuses(mba, [minsn for minsn in itertools.chain(*requested)])
                clobber = [candidate for candidate, location in zip(considered, locations) if list.overlaps(used, location)]

                # Store a fresh value into each location after the call, with
                # each store following the one that was added before it.
                anchor = top
                for number, (destination, ti) in enumerate(clobber):
                    fresh = processor.operand.opaque(mba, mblock, destination.size, ti, name="__clobber_{:x}_{:d}".format(top.ea, number), ea=top.ea)

                    # If the microcode is immature, then the register is defined
                    # before the store instructions.
                    if immature:
                        mop = processor.operand.copy(fresh)
                        undefined = processor.instruction.undefine(top.ea, mop)
                        mblock, anchor = cls.block.append(mblock, undefined, anchor), undefined

                    # Otherwise, name the variable so the pseudocode shows it.
                    else:
                        lvar = mba.vars[fresh.l.idx]
                        lvar.set_user_name()

                    # Store the fresh value into the location after the anchor.
                    # Create a store instruction for storing the fresh value
                    # into the location after the anchor instruction at the top.
                    left, destination = processor.operand.copy(fresh), destination
                    store = processor.instruction.move(top.ea, left, destination)
                    mblock, anchor = cls.block.append(mblock, store, anchor), store

                # If we clobbered anything while the microcode is immature, then
                # we just need to mark the lists and the chains as dirty.
                if clobber and immature:
                    mblock.mark_lists_dirty(), mba.mark_chains_dirty()

                # If we clobbered anything, then we need to rebuild the graph.
                elif clobber:
                    cls.rebuild(mba)
                continue

            # If the user specified `id` as the target, then we're going to
            # assume that the callee is an identity-function for its parameter.
            elif target is builtins.id:

                # We only care about these function if it assigns its results.
                if not replaceable:
                    logging.warning(u"{:s} : Abandoning the {!s} for the call at {:#x} because it has no result to replace.".format(caller_format, Fdescribe_target(target), call.ea))
                    continue

                # Grab the the avaialble arguments from the call instruction.
                else:
                    index, arguments = 0, processor.instruction.arguments(call)

                # If there are no arguments, then there is nothing to return.
                if not arguments:
                    logging.warning(u"{:s} : Abandoning the {!s} for the call at {:#x} because it has no arguments.".format(caller_format, Fdescribe_target(target), call.ea))

                # The argument has to be convertible to the size of the result.
                elif arguments[index].size <= 0:
                    logging.warning(u"{:s} : Abandoning the {!s} for the call at {:#x} because its argument ({:d}) cannot be converted to the size of its result ({:d}).".format(caller_format, Fdescribe_target(target), call.ea, index, result_size))
                elif result_size not in compiler_types:
                    logging.warning(u"{:s} : Abandoning the {!s} for the call at {:#x} because its argument ({:d}) cannot be converted to the size of its result ({:d}).".format(caller_format, Fdescribe_target(target), call.ea, index, result_size))
                elif arguments[index].t == ida_hexrays.mop_fn and arguments[index].size != result_size:
                    logging.warning(u"{:s} : Abandoning the {!s} for the call at {:#x} because its argument ({:d}) cannot be converted to the size of its result ({:d}).".format(caller_format, Fdescribe_target(target), call.ea, index, result_size))

                # Grab the operand and resize it to fit so that we can assign.
                else:
                    type = mcallinfo.args[index].type if index < arity else None
                    mop = processor.operand.resize(top.ea, arguments[index], -result_size if type and type.is_signed() else +result_size)
                    top.l.assign(mop)
                    cls.rebuild(mba)
                continue

            # A type keeps the call and makes its result opaque with that type,
            # unless the microcode is immature which is unsupported.
            elif any([isinstance(target, types.type) and issubclass(target, ctypes_types), isinstance(target, (idaapi.tinfo_t, types.ordered))]):

                # If we were given a target type for the callee result, then we
                # make a copy of it so it is not shared with any variables.
                if isinstance(target, idaapi.tinfo_t):
                    ti = interface.tinfo.copy(target)

                # If we were given a tuple, then unpack its size so that we can
                # return an unsigned integer for the type.
                elif isinstance(target, types.tuple) and len(target) == 2 and target[0] is int and target[1] in register_types:
                    ti = idaapi.tinfo_t(idaapi.BTMT_UNSIGNED | register_types[target[1]])

                # If we were given a ctype, then just resolve the target.
                elif isinstance(target, types.type) and issubclass(target, ctypes_types):
                    ti = interface.typemap.resolvectype(target)

                # If we were given a list of ctypes, then try to resolve it too.
                elif isinstance(target, types.list) and len(target) == 2 and isinstance(target[0], types.type) and issubclass(target[0], ctypes_types):
                    ti = interface.typemap.resolvectype(target)

                # If given a list of ctypes instances, then resolve those too.
                elif isinstance(target, types.list) and len(target) == 2 and isinstance(target[0], ctypes_types):
                    ti = interface.typemap.resolvectype(target)

                # Any other list should be pythonic or a ctype.
                elif isinstance(target, types.list):
                    ti = interface.typemap.resolvectype(target)

                # Whatever is remaining should definitely be pythonic.
                else:
                    ti = interface.typemap.resolvetype(target)

                # If it's not an assignment for the result, then abandon since
                # there's nothing available for us to actually make opaque.
                if not replaceable:
                    logging.warning(u"{:s} : Abandoning the {!s} for the call at {:#x} because it has no result to replace.".format(caller_format, Fdescribe_target(target), call.ea))
                    continue

                # A register can only hold a result of 1, 2, 4 or 8 bytes.
                elif result_size not in register_types:
                    logging.warning(u"{:s} : Abandoning the {!s} for the call at {:#x} because the size of its result ({:d}) is unsupported.".format(caller_format, Fdescribe_target(target), call.ea, result_size))
                    continue

                # If the type is not the same size, then abandon this value.
                elif interface.tinfo.size(ti) != result_size:
                    logging.warning(u"{:s} : Abandoning the {!s} for the call at {:#x} because its type {!s} is {:d} byte{:s} and the result is {:d} byte{:s}.".format(caller_format, Fdescribe_target(target), call.ea, interface.tinfo.quoted(ti), interface.tinfo.size(ti), '' if interface.tinfo.size(ti) == 1 else 's', result_size, '' if result_size == 1 else 's'))
                    continue

                # This way we can make an opaque value that is never written to.
                fresh = processor.operand.opaque(mba, mblock, result_size, ti, name="__opaque_{:x}".format(top.ea), ea=top.ea)

                # In immature microcode, the register's defined before the call.
                if immature:
                    mop = processor.operand.copy(fresh)
                    minsn = processor.instruction.undefine(top.ea, mop)
                    cls.block.insert(mblock, minsn, top)

                # Otherwise, name the variable so the pseudocode shows it.
                else:
                    lvar = mba.vars[fresh.l.idx]
                    lvar.set_user_name()

                # Now we copy the top instruction that moves an opaque value
                # into the destination, append the block, and rebuild the graph.
                minsn = processor.instruction.copy(top, left=fresh, iprops=top.iprops & ida_hexrays.IPROP_FPINSN)
                top = processor.instruction.copy(processor.instruction.copy(top.l.d), top)
                mblock = cls.block.append(mblock, minsn, top)
                cls.rebuild(mba)
                continue

            # If we were given a ctypes instance with a value, then we replace
            # the result of the call with the value from the ctype instance.
            elif isinstance(target, ctypes._SimpleCData):

                # Only an assignment has a result to replace with a constant.
                if not replaceable:
                    logging.warning(u"{:s} : Abandoning the {!s} for the call at {:#x} because it has no result to replace.".format(caller_format, Fdescribe_target(target), call.ea))
                    continue

                # If the constant size does not fit in the available register
                # sizes, then we just skip it beforehand (INTERR 51617).
                elif result_size not in register_types:
                    logging.warning(u"{:s} : Abandoning the {!s} for the call at {:#x} because the size of its result ({:d}) is unsupported.".format(caller_format, Fdescribe_target(target), call.ea, result_size))
                    continue

                # If the ctypes value is floating-point, then abort because we
                # can't replace the integer result with it.
                elif not floating and isinstance(target.value, types.float):
                    logging.warning(u"{:s} : Abandoning the {!s} for the call at {:#x} because a floating-point value cannot be assigned to its integer result.".format(caller_format, Fdescribe_target(target), call.ea))
                    continue

                # A floating-point result needs a floating-point constant, so
                # an integer value is converted into a double for it instead.
                if floating and target._type_ in frozenset('bBhHiIlLqQ?'):
                    value = ctypes.c_double(types.float(target.value))
                else:
                    value = target

                # The constant is the size of the value used by the top
                # instruction. Make a copy of that instruction that assigns it.
                constant = processor.operand.constant(value, result_size)
                minsn = processor.instruction.copy(top, left=constant, iprops=top.iprops & ida_hexrays.IPROP_FPINSN)
                mblock = cls.block.append(mblock, minsn, top)
                cls.rebuild(mba)
                continue

            # A string labels the call as a call to the helper of that name. We
            # avoid rebuilding because if we rebuild a bare call that returns a
            # value, then it would fail miserably (INTERR 51974).
            elif isinstance(target, types.string):

                # If the user gave us a string for the target, then that string
                # will contain the helper that we will update the callee to.
                if target:
                    processor.instruction.helper(call, target)

                # Refuse empty names to avoid a decompiler error (INTERR 50782).
                else:
                    logging.warning(u"{:s} : Abandoning the {!s} at {:#x} because the name of a helper cannot be empty.".format(caller_format, Fdescribe_target(target), ea))
                continue

            # If the user gave us a set of some sort, then we will proceed to
            # write opaque values to all of the indices we were given.
            elif isinstance(target, (types.set, types.frozenset)):

                # If there were no indices specified as the target, then abort.
                if not target:
                    logging.warning(u"{:s} : Abandoning the {!s} for the call at {:#x} because no slots were specified for any of the arguments ({:d}).".format(caller_format, Fdescribe_target(target), call.ea, arity))
                    continue

                # If any the indices are not an integer or within the number of
                # arguments, then abort. We have to explicitly test the boolean.
                elif not all(isinstance(item, types.integer) and not isinstance(item, types.bool) and 0 <= item <= arity for item in target):
                    logging.warning(u"{:s} : Abandoning the {!s} for the call at {:#x} because its slots are not argument numbers between 0 and {:d}.".format(caller_format, Fdescribe_target(target), call.ea, arity))
                    continue

                # If slot 0 was specified but the result isn't assigned, then
                # we can just let it go without and skip the result slot.
                elif 0 in target and not replaceable:
                    logging.warning(u"{:s} : Skipping the specified slot ({:d}) of the {!s} for the call at {:#x} because it has no result to replace.".format(caller_format, 0, Fdescribe_target(target), call.ea))

                # We can only store a result in a register of a specific size.
                elif 0 in target and result_size not in register_types:
                    logging.warning(u"{:s} : Skipping the specified slot ({:d}) of the {!s} for the call at {:#x} because the size of its result ({:d}) is unsupported.".format(caller_format, 0, Fdescribe_target(target), call.ea, result_size))

                # If the result was specified as an opaque target, then do it.
                elif 0 in target:

                    # A converted value just uses the return type of the call.
                    if converted:
                        ti = result_type

                    # If there is a variable and the size matches, then copy it.
                    elif result_lvar and interface.tinfo.size(result_lvar.type()) == result_size:
                        ti = interface.tinfo.copy(result_lvar.type())

                    # Otherwise we can just use the register size for the type.
                    else:
                        ti = idaapi.tinfo_t(register_types[result_size])

                    # Make a fresh value that is opaque and never written to.
                    fresh = processor.operand.opaque(mba, mblock, result_size, ti, name="__opaque_{:x}".format(top.ea), ea=top.ea)

                    # If the code is immature, the register is defined before.
                    if immature:
                        minsn = processor.instruction.undefine(top.ea, processor.operand.copy(fresh))
                        cls.block.insert(mblock, minsn, top)

                    # Otherwise, name the variable so the pseudocode shows it.
                    else:
                        lvar = mba.vars[fresh.l.idx]
                        lvar.set_user_name()

                    # Use the call to assign an opaque value to a move so that
                    # we can append it to the block and rebuild the graph.
                    opaque = processor.instruction.copy(top, left=fresh, iprops=top.iprops & ida_hexrays.IPROP_FPINSN)
                    top = processor.instruction.copy(processor.instruction.copy(top.l.d), top)
                    mblock = cls.block.append(mblock, opaque, top)
                    cls.rebuild(mba)

                    # The call is now the instruction that we kept at the site.
                    call = top

                # Write a fresh value through each argument of the slots.
                slots, anchor, saved, stored = sorted(item for item in target if item), top, None, False
                for slot in slots:
                    argument = call.d.f.args[slot - 1]
                    ti, pointer = argument.type, argument.type.is_ptr()
                    pointee = ti.get_pointed_object() if pointer else None
                    size = interface.tinfo.size(pointee) if pointer else 0

                    # Only a pointer to a scalar can have a value stored to it.
                    if not pointer or size not in register_types:
                        Fchoices = lambda sizes: itertools.chain(map("{:d}".format, sizes[:-1]), map("or {:d}".format, sizes[-1:]))
                        logging.warning(u"{:s} : Skipping the specified slot ({:d}) of the {!s} for the call at {:#x} because its argument is not a pointer to {:s} bytes.".format(caller_format, slot, Fdescribe_target(target), call.ea, ', '.join(Fchoices(sorted(register_types)))))
                        continue

                    # Make a fresh value of the pointed type for the store.
                    fresh = processor.operand.opaque(mba, mblock, size, pointee, name="__opaque_parameter_{:x}_{:d}".format(call.ea, slot), ea=call.ea)

                    # If the microcode is immature, then the register is defined
                    # before the call. If it doesn't have an address, but it
                    # reads from a spoiled register, then we undefine it.
                    if immature and argument.t != ida_hexrays.mop_a and list.overlaps(processor.operand.reads(mba, argument), call.d.f.spoiled):
                        mop = processor.operand.copy(fresh)
                        undefined = processor.instruction.undefine(call.ea, mop)
                        mblock = cls.block.insert(mblock, undefined, top)

                        # Allocate a scratch register, and assign it to the mop.
                        allocated = processor.register.allocate(mba, argument.size)
                        saved = processor.operand.register(allocated, argument.size)
                        left, mop = map(processor.operand.copy, [argument, saved])
                        minsn = processor.instruction.move(call.ea, left, mop)
                        mblock = cls.block.insert(mblock, minsn, top)

                    # If the microcode is immature, then the register is defined
                    # before the call and we just need to undefine it.
                    elif immature:
                        mop = processor.operand.copy(fresh)
                        undefined = processor.instruction.undefine(call.ea, mop)
                        cls.block.insert(mblock, undefined, top)

                    # Otherwise, name the variable so the pseudocode shows it.
                    else:
                        lvar = mba.vars[fresh.l.idx]
                        lvar.set_user_name()

                    # An address argument is stored to the location it takes.
                    if argument.t == ida_hexrays.mop_a:
                        left, mop = map(processor.operand.copy, [fresh, argument.a])
                        mop.size = size
                        minsn = processor.instruction.move(call.ea, left, mop)

                    # If it's another pointer, then create the store for it.
                    else:
                        minsn = processor.instruction.store(call.ea, *map(processor.operand.copy, [fresh, saved if saved else argument]))

                    # Append the new store to the end of the microblock.
                    mblock = cls.block.append(mblock, minsn, anchor)
                    anchor, saved, stored = minsn, None, True
                    continue

                # If we created any store instructions then rebuild the graph.
                if stored:
                    cls.rebuild(mba)
                continue

            # If the user gave us an address or a function, then just inline it.
            elif isinstance(target, (types.integer, idaapi.func_t)):

                callee, _ = (target, target) if isinstance(target, types.integer) else interface.range.unpack(target)

                # Without a function at the address there is no body to inline.
                if not interface.function.has(callee):
                    logging.warning(u"{:s} : Abandoning the {!s} at {:#x} because it could not be resolved to a function.".format(caller_format, Fdescribe_target(target), ea))
                    continue

                # Grab the function and then use it to get the microcode.
                fn = interface.function.by(callee)
                res, candidate, failure = cls.get(fn, flags, mba.maturity)
                if failure:
                    description = "error {:#x} at address {!s}".format(res, "{:#x} ({:s})".format(*failure) if failure[-1] else "{:#x}".format(*failure[:-1]))
                    logging.warning(u"{:s} : Abandoning the {!s} at {:#x} because its microcode could not be generated due to {:s}.".format(caller_format, Fdescribe_target(target), ea, description))
                    continue
                supplied, target = False, candidate

            # Microcode or a decompilation is copied and inlined at the site.
            elif isinstance(target, ida_hexrays_types.hexrays_func_types):

                # Grab the target address and microcode from the pseudocode.
                supplied, callee, target = True, cls.address(target), cls.copy(target)

            # Anything else is not a supported sentinel, so we skip it entirely.
            else:
                logging.warning(u"{:s} : Abandoning the graft for the site at {:#x} because its target is an unsupported type ({!s}).".format(caller_format, ea, target.__class__))
                continue

            # Follow any external block types so that we can find a JUMPOUT
            # stub and extract the region of code that starts there. We avoid
            # building a frame since a mid-function region cannot build one.
            res, visited, cyclic, outside, noframe = ida_hexrays.MERR_OK, {ea for ea in []}, False, idaapi.BADADDR, flags | getattr(ida_hexrays, 'DECOMP_NO_FRAME', 0)
            while res == ida_hexrays.MERR_OK and not supplied and target.qty == 3:
                interior = target.get_mblock(1)
                if interior.type != ida_hexrays.BLT_XTRN:
                    break

                # If we already visited this address, then the function is
                # cyclic and we can just mark it and abort this entire loop.
                elif interior.start in visited:
                    cyclic = True
                    break

                # If the external branch does not go into a function, then
                # there are no boundaries that we can generate microcode for.
                elif not interface.function.has(interior.start):
                    outside = interior.start
                    break

                # Otherwise, we can add it to our set of visited addresses.
                else:
                    visited.add(interior.start)

                # Use the interior address to grab the function boundaries, and
                # then use those boundaries to grab the target microcode.
                fn, address = interface.function.by(interior.start), interior.start
                bounds = {(address, interface.range.end(fn))}
                res, code, failure = cls.get(bounds, noframe, mba.maturity)

                # If we couldn't get the microcode for the target, then preserve
                # the failure and avoid following this external branch.
                target = code if res == ida_hexrays.MERR_OK else target

            # If the stub is cyclic and loops back onto a region we already
            # visited, then we need to abort the graft with a warning.
            if cyclic:
                logging.warning(u"{:s} : Abandoning the graft for the call at {:#x} because its callee ({:#x}) contains an external branch that forms a cycle and cannot be resolved to a region of code.".format(caller_format, ea, callee))
                continue

            # If the external branch leaves every function, then there is no
            # region of code to graft, so we abandon the graft with a warning.
            elif outside != idaapi.BADADDR:
                logging.warning(u"{:s} : Abandoning the graft for the call at {:#x} because its callee ({:#x}) contains an external branch to an address ({:#x}) that is not within a function.".format(caller_format, ea, callee, outside))
                continue

            # If the microcode for the region could not be generated, then we
            # abandon the graft with a warning that describes the failure.
            elif res != ida_hexrays.MERR_OK:
                description = "error {:#x} at address {!s}".format(res, "{:#x} ({:s})".format(*failure) if failure[-1] else "{:#x}".format(*failure[:-1]))
                logging.warning(u"{:s} : Abandoning the graft for the call at {:#x} because the microcode for the region ({:#x}) being branched to ({:#x}) could not be generated due to {:s}.".format(caller_format, ea, address, callee, description))
                continue

            # If the callee has under 3 microblocks, then it has no interior
            # blocks and cannot be inlined, So, we abandon the graft for splice.
            elif target.qty < 3:
                logging.warning(u"{:s} : Abandoning the graft for the call at {:#x} because the callee microcode for ({:#x}) has no interior microblocks ({:d}) that can be grafted.".format(caller_format, ea, callee, target.qty))
                continue

            # Check if we are trying to graft a mature function onto an immature
            # one. The decompiler doesn't like that stuff, so we just skip it.
            elif cls.immature(mba) and not cls.immature.graftable_call(call):
                logging.warning(u"{:s}.graft_calls({:#x}, {!r}) : Abandoning the graft for the call at {:#x} because the callee ({:#x}) uses an unsupported location for an argument or result that cannot be grafted below the required maturity ({:d}).".format('.'.join([__name__, cls.__name__]), cls.address(mba), targets, ea, callee, ida_hexrays.MMAT_LVARS))
                continue

            # If the target function cannot be grafted, then try to advance the
            # maturity up to our root function. If we can't, then we abort.
            elif not cls.graftable(mba, target):
                advanceable = explicit and {mba.maturity, target.maturity} <= cls.__graftable_maturities__ and target.maturity < mba.maturity
                if not advanceable:
                    logging.warning(u"{:s}.graft_calls({:#x}, {!r}) : Abandoning the graft for the call at {:#x} because the callee microcode for ({:#x}/{:d}) cannot be grafted into the caller at its maturity ({:d}).".format('.'.join([__name__, cls.__name__]), cls.address(mba), targets, ea, callee, target.maturity, mba.maturity))
                    continue

                # FIXME
                # The control-flow guard pass of the decompiler skips only the
                # guard calls whose addresses it holds, and generating any
                # microcode replaces these addresses. As the callee microcode
                # might not be the last one generated (such as when the caller
                # had to be decompiled), we regenerate the microcode for the
                # function that the callee belongs to far enough for that pass
                # to run (preoptimized), and discard it. Otherwise advancing it
                # turns its resolved guard calls again, which then call through
                # a register that nothing assigns.
                origin = cls.address(target)
                if interface.function.has(origin):
                    res, regenerated, failure = cls.get(interface.function.by(origin), flags, ida_hexrays.MMAT_PREOPTIMIZED)
                    if failure:
                        description = "error {:#x} at address {!s}".format(res, "{:#x} ({:s})".format(*failure) if failure[-1] else "{:#x}".format(*failure[:-1]))
                        logging.warning(u"{:s} : Advancing the callee microcode for ({:#x}/{:d}) without regenerating the microcode for its function at {:#x} due to {:s}.".format(caller_format, callee, target.maturity, origin, description))
                    del regenerated

                # If the decompiler refuses to advance the callee, then there is
                # no body at the maturity of the caller that is graftable.
                res, code = cls.immature.attempt(target, mba.maturity)
                if res != ida_hexrays.MERR_OK:
                    logging.warning(u"{:s} : Abandoning the graft for the call at {:#x} because the callee microcode for ({:#x}/{:d}) could not be advanced to the caller maturity ({:d}) due to an error ({:#x}).".format(caller_format, ea, callee, target.maturity, mba.maturity, res))
                    continue
                target = code

            # Now we can just splice the target function onto the coordinate of
            # the instruction and save any scratch registers as anchors.
            scratch, callmap = cls.splice(mba, mblock, call, target)
            anchors.extend(scratch)

            # Hoist the result of each inlined call into a temporary variable,
            # and then queue them if they're in our set but not in our path.
            iterable = ((ea, fn) for ea, fn in callmap.items() if fn in candidates)
            filtered = ((ea, fn) for ea, fn in iterable if fn not in path)
            scheduled = {ea : fn for ea, fn in filtered}
            if scheduled:
                anchors.extend(temporary for _, temporary in cls.hoist(mba, {ea for ea in scheduled}).items())
                queue.extend((ea, (None, fn), False, path | {callee}, None) for ea, fn in scheduled.items())
            continue

        # Removing the blocks left behind by a collapsed branch renumbers the
        # blocks, so it has to wait until every site has been processed.
        if branched and not cls.immature(mba):
            cls.prune(mba, spilled)

            # FIXME
            # Remove each lone `m_nop` that pruning left where we collapsed a
            # branch, because ctree generation refuses it (INTERR 50409).
            stripped = 0
            for mblock in map(mba.get_mblock, range(mba.qty)):
                minsn = mblock.head
                if minsn and minsn.next is None and minsn.opcode == ida_hexrays.m_nop and minsn.ea in collapsed:
                    mblock.remove_from_block(minsn)
                    stripped += 1
                continue
            cls.rebuild(mba) if stripped else mba

        # If the code is immature, then spills are not anchored variables.
        elif branched:
            cls.prune(mba)

        # Next we anchor each scratch and hoisted variable to their defblk.
        for local in anchors:
            if not cls.immature(mba):
                cls.anchor(mba, local)
            continue

        # FIXME
        #misc/hexrays.py, `code.__graft_calls`: the splice already marks each `m_ext`
        #instruction that it copies from the callee with IPROP_DONT_PROP. But it was the
        #callee's addresses for those instructions that kept the callee's optimizer from
        #folding the values that they use into their operands. The caller does not have
        #them, so after the immature splice its optimizer folds those values into the
        #`m_ext` and the verifier rejects the result (INTERR 50808, and 50807 for one
        #request). Before the final `immature.advance`, every definition that reaches
        #the inputs of a marked `m_ext` is now marked with IPROP_DONT_PROP as well. The
        #walk is transitive, because the optimizer can see through a copy. It goes
        #backward from the instruction before each `m_ext` (or from the end of each
        #predecessor when the `m_ext` opens its block) with
        #`processors.hexrays.chain.reaching`, and keeps a visited set.

        # When processing immature microcode, external instructions have address
        # information that we can't extract from the caller. So, we figure out
        # what reaches them and mark them to not propagate (INTERR 50808).
        if cls.immature(mba):
            mcode, coordinates, pending, opcode = cls(mba), {}, [], ida_hexrays.m_ext
            for block in range(mcode.qty):
                for _, index, minsn in cls.blocks.iterate(mcode, block):
                    identity = int(minsn.this)
                    coordinates[identity] = block, index
                    if minsn.iprops & ida_hexrays.IPROP_DONT_PROP and minsn.contains_opcode(opcode):
                        pending.append((block, index, minsn))
                    continue
                continue

            # FIXME
            # Walk transitively, because the optimizer can see through a copy
            # and fold the value into the operand (INTERR 50808 or 50807).
            protected = {int(minsn.this) for _, _, minsn in pending}
            while pending:
                block, index, minsn = pending.pop()
                uses, mblock = ida_hexrays.mlist_t(), mcode.get_mblock(block)
                used = snippet.block.uses(mblock, minsn)
                uses.add(used)

                if uses.empty():
                    continue
                elif index > 0:
                    origins = [(block, index - 1)]
                else:
                    origins = [predecessor for predecessor in snippet.blocks.predecessors(mcode, block)]

                # Walk from each origin to every definition that reaches it.
                for origin in origins:
                    chains = processor.chain.reaching(mcode, snippet.chain.reaching, origin, uses)
                    for _, definitions in chains.items():
                        for definition in definitions:
                            identity = int(definition.this)
                            if identity in protected:
                                continue

                            # FIXME
                            definition.iprops |= ida_hexrays.IPROP_DONT_PROP
                            container, place = coordinates[identity]
                            pending.append((container, place, definition))
                            protected.add(identity)
                        continue
                    continue
                continue
            # FIXME: meh

        ## Generating the microcode for a target discards the state that the
        ## decompiler kept for the caller, and advancing without it undoes the
        ## values that it propagated into calls (an import that is called
        ## through a register). So we restore it by generating the microcode of
        ## the caller at the same maturity, and then discarding it.
        # The control-flow guard pass of the decompiler turns each call to a
        # guard dispatch into an indirect call, and keeps the address of each
        # call that it turned so that it skips them later. Generating the
        # microcode for any function (such as a target) clears these addresses,
        # so advancing the caller afterwards turns its calls again after they
        # were resolved, and an import is then called through a register that
        # nothing assigns. So we restore the addresses by generating the
        # microcode of the caller far enough for that pass to run
        # (preoptimized), and then discarding it.
        # FIXME: this needs research, and it doesn't seem right. I want to see
        #        proof of how this affects accuracy and more importantly I want
        #        proof that it affects the decompiler state more than passively.
        ea = cls.address(mba)
        if cls.immature(mba) and interface.function.has(ea):
            #res, regenerated, failure = cls.get(interface.function.by(ea), flags, mba.maturity)
            res, regenerated, failure = cls.get(interface.function.by(ea), flags, ida_hexrays.MMAT_PREOPTIMIZED)
            if failure:
                description = "error {:#x} at address {!s}".format(res, "{:#x} ({:s})".format(*failure) if failure[-1] else "{:#x}".format(*failure[:-1]))
                logging.warning(u"{:s} : Advancing the grafted microcode without regenerating the microcode for the caller at {:#x} due to {:s}.".format(caller_format, ea, description))
            del regenerated

        # Advance the microcode maturity so it is a little more responsible.
        cls.immature.advance(mba) if cls.immature(mba) else mba

        # Define a closure to gather the block references for addressable
        # variables found in the microoperands from each grafted block.
        temporaries, referenced = ida_hexrays.get_temp_regs(), {}
        def collect(mop, *args):
            '''Collect the specified `block` if there is an addressable variable being referenced by the operand in `mop`.'''
            [block], inner = args, mop.a if mop.t == ida_hexrays.mop_a and mop.a else mop
            if inner and inner.t == ida_hexrays.mop_l:
                referenced.setdefault(inner.l.idx, {id for id in []}).add(block)
            return

        # Now we can perform the actual collection of the block references.
        for id, mblock in cls.blocks(mba):
            cls.apply_operands(mblock, collect, id)

        # Go through all of the referenced blocks and rebase variables that
        # reference a temporary register onto a slack slot for use-def.
        rebased, is_temporary = [], temporaries.reg.has
        for index, serials in referenced.items():
            variable = mba.vars[index]
            if len(serials) > 1 and variable.location.is_reg1() and is_temporary(variable.location.reg1()):
                width = variable.width if variable.width > 0 else nbytes
                stkoff = cls.frame_reserve(mba, width)
                variable.location.set_stkoff(int(stkoff))
                mba.minstkref = min(mba.minstkref, int(stkoff))
                rebased.append(index)
            continue

        # If we had something to rebase, then we can go ahead and rebuild.
        rebased and cls.rebuild(mba)

        # Now we need to go ahead and fix all of the decompiler errors (INTERR)
        # that we encountered before the verifier gets ahold it.
        void = idaapi.tinfo_t(BTF_VOID | idaapi.BTMT_SIZE0)
        representable = {1, 2, 4, 8, 16, 32}

        # Define a closure to add a minimal `ida_hexrays.mcallinfo_t` when its
        # destination is actually missing one (INTERR 50403).
        def attach_callinfo(minsn):
            '''Assign a a minimal `ida_hexrays.mcallinfo_t` to the instruction specified by `minsn` when its destination is missing one.'''
            callinfo, return_type = ida_hexrays.mcallinfo_t(), interface.tinfo.copy(void)
            callinfo.cc, callinfo.return_type = idaapi.CM_CC_FASTCALL, return_type
            callinfo.solid_args = 0
            minsn.d._make_callinfo(callinfo)
            callinfo.thisown, minsn.d.size = False, 0

        # Define a closure for partitioning the specified width into chunks that
        # are powers-of-2 so that we can compose them as decompiler integers.
        def partition(width):
            '''Partition `width` into representable power-of-two chunks as a list of (offset, size).'''
            chunks, offset = [], 0
            for size in [32, 16, 8, 4, 2, 1]:
                while width >= size:
                    chunks.append((offset, size))
                    offset, width = offset + size, width - size
                continue
            return chunks

        # Split stores and loads for the given block and instruction into a move
        # that aggregates the width as powers-of-2. (INTERR 50708/50757).
        def split_move(mblock, minsn):
            '''Split an aggregate move of unrepresentable width for the instruction specified by `minsn` from the microblock `mblock` into power-of-two chunks.'''
            source = minsn.l and minsn.l.t == ida_hexrays.mop_l and minsn.l.l
            destination = minsn.d and minsn.d.t == ida_hexrays.mop_l and minsn.d.l

            if not all([source, destination]):
                logging.warning(u"{:s}.graft_calls({:#x}, {!r}) : Unable to split an aggregate move of an unrepresentable width ({:d}) at {:#x} because its operands are not both variables.".format('.'.join([__name__, cls.__name__]), cls.address(mba), targets, minsn.d.size, minsn.ea))
                return

            # Clone a template of the move, resize the original to the first
            # chunk, and append a resized clone for each remaining chunk.
            template = ida_hexrays.minsn_t(minsn)
            lbase, dbase, chunks = source.off, destination.off, partition(minsn.d.size)

            # Resize the assignment to the first chunk, and rebase its operands.
            (offset, size), rest = chunks[0], chunks[1:]
            minsn.l.size = minsn.d.size = size
            source.off, destination.off = lbase + offset, dbase + offset

            # Append the resized clone from the assignment for remaining chunks.
            previous = minsn
            for offset, size in rest:
                clone = ida_hexrays.minsn_t(template)
                clone.l.size = clone.d.size = size
                clone.l.l.off, clone.d.l.off = lbase + offset, dbase + offset
                mblock.insert_into_block(clone, previous)
                previous = clone
            return

        # Define a closure for expressing an unrepresentable-width for a stack
        # variable as a stack reference (INTERR 50708/50757).
        def reexpress_stack(mop):
            '''Re-express the stack-based operand specified by `mop` as a stack reference for a variable.'''
            if not mop:
                return
            elif mop.size in representable or mop.size <= 0:
                return
            elif mop.t == ida_hexrays.mop_l and mop.l:
                reference, variable = ida_hexrays.mop_t(), mba.vars[mop.l.idx]
            else:
                return

            # If it's a stack-variable, fix its size and set its UDT flag.
            if variable and variable.is_stk_var():
                reference._make_stkvar(mba, variable.get_stkoff() + mop.l.off)
                reference.size = mop.size
                reference.set_udt(), mop.assign(reference)
            else:
                logging.warning(u"{:s}.graft_calls({:#x}, {!r}) : Unable to re-express an aggregate load or store operand of an unrepresentable width ({:d}) because it is not stack-based.".format('.'.join([__name__, cls.__name__]), cls.address(mba), targets, mop.size))
            return

        # Now we can iterate through all of the blocks for all of the
        # instructions and fix each of the errors produced by the decompiler.
        for id, mblock in cls.blocks(mba):
            for minsn in cls.block(mba, mblock):

                # (INTERR 51974)
                # Remove any value-range assertions that we carried across the
                # graft since the decompiler will add them back anyways.
                if minsn.iprops & ida_hexrays.IPROP_ASSERT:
                    mblock.remove_from_block(minsn)

                # (INTERR 50403)
                # Ensure each call carries an `ida_hexrays.mcallinfo_t` in its
                # destination operand before attaching any call information.
                elif minsn.opcode in {ida_hexrays.m_call, ida_hexrays.m_icall}:
                    if minsn.d and minsn.d.t == ida_hexrays.mop_z:
                        attach_callinfo(minsn)
                    continue

                # (INTERR 50708/50757)
                # An aggregate operand whose width has no scalar or vector
                # representation (1, 2, 4, 8, 16, 32) becomes an illegal array
                # lvalue. so, we split it into power-of-2 chunks and re-express
                # the oversized operand as a stack reference instead.
                elif minsn.opcode == ida_hexrays.m_mov and minsn.d and minsn.d.size > 0 and minsn.d.size not in representable:
                    split_move(mblock, minsn)
                elif minsn.opcode == ida_hexrays.m_ldx:
                    reexpress_stack(minsn.d)
                elif minsn.opcode == ida_hexrays.m_stx:
                    reexpress_stack(minsn.l)
                continue
            continue

        # (INTERR 50895)
        # Last thing to do is to anchor each missed scratch and hoisted variable
        # to their definition block so that the verifier doesn't bitch about it.
        for index in range(mba.vars.size()):
            lvar = mba.vars[index]
            if 0 <= lvar.defblk < mba.qty:
                block = lvar.defblk
            else:
                block = cls.anchor(mba, index)
            continue
        return mba

    @classmethod
    def maturity(cls, function, *maturity, **flags):
        '''Return the microcode for the `function` matured to the requested `maturity` level.'''
        iterable = (getattr(ida_hexrays, attribute, 0) for attribute in ['DECOMP_NO_WAIT', 'DECOMP_NO_CACHE'])
        default = functools.reduce(operator.or_, iterable, 0)

        # a whole function can be regenerated at any maturity, so build it directly.
        if isinstance(function, (types.integer, idaapi.func_t)):
            res = flags.get('flags', default) | ida_hexrays.DECOMP_ALL_BLKS
            return cls.of(interface.function.by(function), res, *maturity if maturity else [ida_hexrays.MMAT_LVARS])
        return super(code, cls).maturity(cls(function), *maturity)

    @classmethod
    def regenerate(cls, function, *maturity):
        '''Apply the side effects for generating the microcode belonging to the specified `function` up to the given maturity and return its error code with failure.

        Claude ended up proving that the microcode generation has some state
        when doing a pass for the control-flow-guard since it preserves the
        address of each one so that it can be skipped later. If we generate the
        microcode for it, it ends up clearing that state. So, we generate that
        the microcode preoptimized and then discard it immediately afterwards.
        '''
        fn = interface.function.by(function)

        # Verify that we didn't receive an odd number of maturities.
        if len(maturity) > 1:
            raise exceptions.InvalidParameterError(u"{:s}.regenerate({!r}{:s}) : Unable to regenerate the microcode of the given function due to an unsupported number of parameters ({:d}).".format('.'.join([__name__, cls.__name__]), function, ''.join(", {!r}".format(item) for item in maturity), len(maturity)))

        # The control-flow guard pass turns each call to a guard dispatch into
        # an indirect call, and keeps the address of each one to skip it later.
        # Generating microcode clears them, so generating `func` far enough for
        # the pass to run (preoptimized) and discarding it restores them. We
        # delete the result afterwards, because only wanted it for its effect.
        [mmat] = maturity if maturity else [ida_hexrays.MMAT_PREOPTIMIZED]
        attributes = ['DECOMP_NO_WAIT', 'DECOMP_NO_CACHE', 'DECOMP_ALL_BLKS']
        flags = functools.reduce(operator.or_, (getattr(ida_hexrays, attribute, 0) for attribute in attributes), 0)
        res, mcode, failure = cls.get(fn, flags, mmat)
        del(mcode)
        return res, failure

    @classmethod
    def view(cls, function, criteria=(), blocks=(), *maturity):
        '''Return the microcode for the `blocks` from the specified `function` producing its result and any locations in `criteria`.'''
        mcode = cls.maturity(function, ida_hexrays.MMAT_GLBOPT2)
        if mcode.maturity > ida_hexrays.MMAT_GLBOPT2:
            ea = cls.address(mcode)
            raise exceptions.InvalidParameterError(u"{:s}.view({:#x}, {!r}{:s}) : Unable to view the microcode for the specified function ({:#x}) because its maturity ({:d}) is greater than the required maturity ({:d}).".format('.'.join([__name__, cls.__name__]), ea, criteria, ", {:d}".format(*maturity) if maturity else '', ea, mcode.maturity, ida_hexrays.MMAT_GLBOPT2))

        def Frequires(mcode, selection):
            writers = snippet.chain.writers(mcode, selection)
            requires = code.chain.requires(mcode, selection)
            unioned = cls.slice.union(requires, writers)
            return cls.slice.closed(mcode, unioned)

        def Faffects(mcode, selection):
            readers = snippet.chain.readers(mcode, selection)
            affects = code.chain.affects(mcode, selection)
            controlled = cls.slice.controlled(mcode, affects)
            unioned = cls.slice.union(controlled, readers)
            return cls.slice.closed(mcode, unioned)

        # always keep the blocks producing the result for the given microcode.
        result = variables.criteria.result(mcode)
        keep = {id for id in Frequires(mcode, result)}

        # each criterion contributes its definition and its forward slice.
        if criteria:
            seed = criteria if isinstance(criteria, types.dictionary) else variables.criteria(mcode, criteria)
            keep |= {id for id in Frequires(mcode, seed)}
            keep |= {id for id in Faffects(mcode, seed)}

        # keep any blocks that the user is requiring us to keep. if there is
        # nothing left, then there's no body and we raise an exception.
        keep |= {block for block in cls.blocks.ordered(mcode, blocks)}
        if not cls.blocks.interior(mcode, keep):
            ea = cls.address(mcode)
            raise exceptions.InvalidParameterError(u"{:s}.view({:#x}, {!r}{:s}) : Unable to view the microcode for function {:#x} because the given criteria select nothing reachable between the entry and exit blocks.".format('.'.join([__name__, cls.__name__]), ea, criteria, ", {:d}".format(*maturity) if maturity else '', ea))

        # now we can go through and contract each of the blocks that we are
        # supposed to keep so that we can exclude everything that is irrelevant.
        cls.contract(mcode, cls.keep(mcode, keep))

        # now we can set the decompiler off to drop all of the unreachable
        # blocks and merge all of the ones that we contracted.
        result = cls.rebuild(mcode)
        result.combine_blocks()

        # advance only when a greater maturity was requested.
        [target] = maturity if maturity else [ida_hexrays.MMAT_GLBOPT2]
        if target > ida_hexrays.MMAT_GLBOPT2:
            cls.immature.advance(result, target)

        # verify the result before returning a graftable body.
        result.verify(True)
        return result

    class slice(snippet.slice):
        """
        This namespace realizes a program slice of a whole function from its
        decompiled microcode. It mirrors `snippet.slice` and returns the block
        serials of a slice, but where that namespace walks the use-def lists,
        this one follows the decompiler use-def chains for a precise result.

        The functions here return the blocks of a slice for the microcode of a
        function that matches the given criteria. To render a slice, hand its
        blocks to `code.view` or `code.isolate`.
        """

        def __new__(cls, function, *criteria):
            '''Return the blocks of the decompiled `function` both required by and affected by the locations in `criteria`.'''
            required = cls.requires(function, *criteria)
            affected = cls.affects(function, *criteria)
            return cls.union(required, affected)

        @classmethod
        def requires(cls, function, *criteria):
            '''Return the blocks of the decompiled `function` that the locations in `criteria` depend upon, following the use-def chains.'''
            mba = code.maturity(function, ida_hexrays.MMAT_GLBOPT2)

            # Grab the memory writers and the blocks that require the given
            # criteria, then union them to get the backward dataflow region.
            writers = snippet.chain.writers(mba, *criteria)
            requires = code.chain.requires(mba, *criteria)
            unioned = cls.union(requires, writers)
            return cls.closed(mba, unioned)

        @classmethod
        def affects(cls, function, *criteria):
            '''Return the blocks of the decompiled `function` that depend upon the locations in `criteria`, following the def-use chains.'''
            mba = code.maturity(function, ida_hexrays.MMAT_GLBOPT2)

            # Grab the memory readers and the blocks that are affected by the
            # criteria, then spread them through the blocks they control.
            readers = snippet.chain.readers(mba, *criteria)
            affects = code.chain.affects(mba, *criteria)
            controlled = cls.controlled(mba, affects)
            unioned = cls.union(controlled, readers)
            return cls.closed(mba, unioned)

        @classmethod
        def connects(cls, function, source, sink):
            '''Return the blocks of the decompiled `function` that connect the `source` locations to the `sink` locations.'''
            mba = code.maturity(function, ida_hexrays.MMAT_GLBOPT2)

            # Get the affected blocks, spread them through the blocks they
            # control, then intersect with the blocks the sink requires.
            affects = code.chain.affects(mba, source)
            dependents = cls.controlled(mba, affects)
            dependencies = code.chain.requires(mba, sink)
            available = {block for block in dependencies}
            connected = [block for block in dependents if block in available]
            return cls.closed(mba, connected)

        @classmethod
        def controlled(cls, mba, blocks):
            '''Spread the condition `blocks` through the blocks they control for the microcode `mba`, following the decompiler chains.'''
            mcode, Fblock = snippet(mba), lambda block: block.serial if isinstance(block, ida_hexrays.mblock_t) else block

            # Use the graph to get all the def-use chains as a dictionary.
            graph = snippet.graph(mcode)
            defuse = graph.get_du(ida_hexrays.GC_REGS_AND_STKVARS)
            collated = code.chain.collate(mcode, defuse)

            # Now we need to uniqueify the given blocks, preserving their order.
            current, ordered = {block for block in []}, []
            for block in map(Fblock, blocks):
                if block not in current:
                    ordered.append(block), current.add(block)
                continue
            blocks = ordered

            # Get the microblocks and find the ones that are associated with
            # conditionals by counting the successors.
            iterable = ((block, mcode.get_mblock(block)) for block in range(mcode.qty))
            conditionals = [block for block, mblock in iterable if mblock.nsucc() > 1]

            # Next we use the postdominators to get the controlling blocks.
            relation = snippet.blocks.postdominators(mcode)
            iterable = ((block, snippet.blocks.controls(mcode, block, relation)) for block in conditionals)
            controlled = {block : {item for item in controls} for block, controls in iterable}

            # Then we loop, reducing the blocks until no changes can be made.
            snapshot = not blocks
            while blocks != snapshot:
                snapshot = [block for block in blocks]
                for block in conditionals:
                    if block not in current:
                        continue

                    # Take the blocks this condition controls that are not
                    # already part of the slice.
                    affected = sorted(controlled[block] - current)
                    if not affected:
                        continue

                    # Fold the controlled blocks in, recording what each of
                    # them may define.
                    maybe_defined = [(snippet.block.maydefs(mcode.get_mblock(id)), id) for id in affected]
                    for id in affected:
                        if id not in current:
                            blocks.append(id), current.add(id)
                        continue

                    # Seed the forward chain walk from the definitions of the
                    # controlled blocks, noting which are already kept.
                    seen, processed = {id for id in []}, {}
                    for mlist, id in maybe_defined:
                        seen.add(id)

                    # Follow the def-use chains forward from those definitions.
                    queue = [item for item in maybe_defined]
                    while queue:
                        produced, at = queue.pop()
                        for found, chains in collated.get(at, []):
                            if not produced.has_common(found):
                                continue

                            # Keep every block the chain passes through.
                            for id in chains:
                                if id not in current:
                                    blocks.append(id), current.add(id)

                                # Grab what this block may define, and then add
                                # the block if it produces something new.
                                produces = snippet.block.maydefs(mcode.get_mblock(id))
                                accumulated = processed.setdefault(id, ida_hexrays.mlist_t())
                                if not accumulated.includes(produces):
                                    accumulated.add(produces)
                                    queue.append((produces, id))
                                continue
                            continue
                    continue
                continue
            return blocks

        @classmethod
        def closed(cls, mba, blocks):
            '''Return the specified `blocks` closed into a connected, control-dependent region of the microcode `mba`, reseeding branch conditions through the decompiler chains.'''
            mcode, Fblock = snippet(mba), lambda block: block.serial if isinstance(block, ida_hexrays.mblock_t) else block
            graph = snippet.graph(mcode)
            collated = code.chain.collate(mcode, graph.get_ud(ida_hexrays.GC_REGS_AND_STKVARS))
            relations = snippet.blocks.postdominators(mcode)

            # First grab all the conditionals by counting the successors.
            iterable = ((block, mcode.get_mblock(block)) for block in range(mcode.qty))
            conditionals = [block for block, mblock in iterable if mblock.nsucc() > 1]

            # Now we spread that to get the controlling blocks for conditionals.
            iterable = ((block, snippet.blocks.controls(mcode, block, relations)) for block in conditionals)
            controlled = {block : {item for item in controls} for block, controls in iterable}

            # Seed the region with the given blocks, then keep closing over
            # it until a full pass makes no further change.
            region = [block for block in map(Fblock, blocks)]
            seen = {block for block in region}
            snapshot = not seen
            while seen != snapshot:
                snapshot = {block for block in seen}

                # Keep every conditional that controls a block already kept.
                for block in conditionals:
                    if block not in seen and block in controlled and controlled[block] & seen:
                        region.append(block), seen.add(block)
                    continue

                # Keep connecting blocks that are unable to reach the entry
                # while dropping any that have no path until it stabilizes.
                entry, connected = 0, None
                while seen != connected:
                    connected = {block for block in seen}

                    # Recompute which blocks the entry point can reach, and take
                    # those it cannot whilst preserving the order.
                    reaching = {block for block in cls.reachable(mcode, region)}
                    unreachable = (block for block in region if block not in reaching)
                    for block in sorted(unreachable):
                        path = snippet.blocks.shortest(mcode, entry, block)
                        additions = (id for id in path if id not in seen)
                        removals = (id for id in [block] if id in seen)
                        if path:
                            [(region.append(id), seen.add(id)) for id in additions]
                        else:
                            [(region.remove(id), seen.discard(id)) for id in removals]
                        continue
                    continue

                # Collect the branch condition of each kept conditional so its
                # inputs can be reseeded into the region.
                conditions = []
                for block in region:
                    mblock = mcode.get_mblock(block)
                    if mblock.nsucc() < 2:
                        continue

                    # A block's branch condition is carried by its terminator.
                    terminator = snippet.block.terminator(mblock)
                    if not terminator:
                        continue

                    # Reseed whatever the terminator reads so the condition's
                    # inputs stay in the slice.
                    used = snippet.block.uses(mblock, terminator)
                    if not used.empty():
                        conditions.append((used, block))
                    continue

                # Seed the backward chain walk from each kept branch condition.
                reseeded, visited = [], {id for id in []}
                for mlist, id in conditions:
                    if id not in visited:
                        reseeded.append(id)
                        visited.add(id)
                    continue

                # Walk the use-def chains backward to the blocks that define
                # each condition.
                queue, processed = [item for item in conditions], {}
                while queue:
                    needed, at = queue.pop()
                    for mlist, chains in collated.get(at, []):
                        if not needed.has_common(mlist):
                            continue

                        # Keep every block the chain passes through.
                        for id in chains:
                            mblock = mcode.get_mblock(id)
                            if id not in visited:
                                reseeded.append(id), visited.add(id)

                            # What the block must-define and what it uses.
                            defined = snippet.block.mustdefs(mblock)
                            used = snippet.block.mayuses(mblock)

                            # Carry what is still needed: drop the must-defined
                            # and add what the block uses.
                            needs = ida_hexrays.mlist_t()
                            needs.add(needed)
                            needs.sub(defined)
                            needs.add(used)

                            # Queue the block onward only when it still needs
                            # something new.
                            accumulated = processed.setdefault(id, ida_hexrays.mlist_t())
                            if not accumulated.includes(needs):
                                accumulated.add(needs), queue.append((needs, id))
                            continue
                        continue
                    continue

                # Fold the blocks that define those conditions into the region.
                for id in reseeded:
                    if id not in seen:
                        region.append(id), seen.add(id)
                    continue
                continue
            return region

        class instruction(object):
            """
            This namespace realizes an instruction-granular program slice of a
            whole function as decompiled microcode. It mirrors `code.slice`, but
            where that namespace keeps whole blocks, this one keeps only the
            individual microinstructions selected by `processors.hexrays.chain`
            before decompiling. Calling it returns the union of the instructions
            required by and affected by the `criteria`.
            """

            def __new__(cls, function, criteria, *maturity):
                '''Return the microcode of the decompiled `function` for the instructions both required by and affected by the locations in `criteria`.'''
                mba, processor = code.maturity(function, *maturity if maturity else [ida_hexrays.MMAT_GLBOPT2]), processors.hexrays

                # a selector, collection, or dictionary becomes criteria.
                if not isinstance(criteria, types.dictionary):
                    criteria = variables.criteria(mba, criteria)

                # keep the selected instructions and decompile.
                requires = processor.chain.requires(mba, snippet.slice.requires, criteria)
                affects = processor.chain.affects(mba, snippet.slice.affects, criteria)
                blocks = processor.chain.union(requires, affects)
                if blocks:
                    mcode = processor.slice.isolate(mba, blocks)
                    return code.immature.advance(mcode)
                return None

            @classmethod
            def requires(cls, function, criteria, *maturity):
                '''Return the microcode of the decompiled `function` for the instructions that the locations in `criteria` depend upon.'''
                mba, processor = code.maturity(function, *maturity if maturity else [ida_hexrays.MMAT_GLBOPT2]), processors.hexrays

                # a selector, collection, or dictionary becomes criteria.
                if not isinstance(criteria, types.dictionary):
                    criteria = variables.criteria(mba, criteria)

                # keep the backward instructions and decompile.
                blocks = processor.chain.requires(mba, snippet.slice.requires, criteria)
                if blocks:
                    mcode = processor.slice.isolate(mba, blocks)
                    return code.immature.advance(mcode)
                return None

            @classmethod
            def affects(cls, function, criteria, *maturity):
                '''Return the microcode of the decompiled `function` for the instructions that depend upon the locations in `criteria`.'''
                mba, processor = code.maturity(function, *maturity if maturity else [ida_hexrays.MMAT_GLBOPT2]), processors.hexrays

                # a selector, collection, or dictionary becomes criteria.
                if not isinstance(criteria, types.dictionary):
                    criteria = variables.criteria(mba, criteria)

                # keep the forward instructions and decompile.
                blocks = processor.chain.affects(mba, snippet.slice.affects, criteria)
                if blocks:
                    mcode = processor.slice.isolate(mba, blocks)
                    return code.immature.advance(mcode)
                return None

            @classmethod
            def reaching(cls, function, locations, point, *maturity):
                '''Return the microcode of the decompiled `function` for the instructions defining `locations` that reach the given block `point`.'''
                mba, processor = code.maturity(function, *maturity if maturity else [ida_hexrays.MMAT_GLBOPT2]), processors.hexrays

                # keep the instructions reaching the point and decompile.
                locs = [locations] if isinstance(locations, ida_hexrays_types.hexrays_mlist_types) else locations
                blocks = processor.chain.reaching(mba, snippet.chain.reaching(mba, point, locations), point, *locs)
                if blocks:
                    mcode = processor.slice.isolate(mba, blocks)
                    return code.immature.advance(mcode)
                return None

            @classmethod
            def reached(cls, function, locations, point, *maturity):
                '''Return the microcode of the decompiled `function` for the instructions using `locations` from the given block `point`.'''
                mba, processor = code.maturity(function, *maturity if maturity else [ida_hexrays.MMAT_GLBOPT2]), processors.hexrays

                # keep the instructions reached from the point and decompile.
                locs = [locations] if isinstance(locations, ida_hexrays_types.hexrays_mlist_types) else locations
                blocks = processor.chain.reached(mba, snippet.chain.reached(mba, point, locations), point, *locs)
                if blocks:
                    mcode = processor.slice.isolate(mba, blocks)
                    return code.immature.advance(mcode)
                return None

            @classmethod
            def connects(cls, function, source, sink, *maturity):
                '''Return the microcode of the decompiled `function` for the instructions that connect the `source` locations to the `sink` locations.'''
                mba, processor = code.maturity(function, *maturity if maturity else [ida_hexrays.MMAT_GLBOPT2]), processors.hexrays

                # resolve the source selector or collection into its criteria.
                if not isinstance(source, types.dictionary):
                    source = variables.criteria(mba, source)

                # resolve the sink the same way so both ends are criteria.
                if not isinstance(sink, types.dictionary):
                    sink = variables.criteria(mba, sink)

                # keep the chop instructions and decompile.
                blocks = processor.chain.connects(mba, snippet.slice.affects, snippet.slice.requires, source, sink)
                if blocks:
                    mcode = processor.slice.isolate(mba, blocks)
                    return code.immature.advance(mcode)
                return None

class hierarchy_visitor_t(ida_hexrays.ctree_visitor_t):
    """
    This class is a helper based on the ``ida_hexrays.ctree_visitor_t``
    class that executes a callable for every treeitem it visits. Its purpose
    is specifically to assist with understanding the hierarchy of the items.

    If the specified callable has a minimum of two explicit parameters, it
    will be called with the expression and the current ancestor stack. If it
    is called with one parameter, then only the expression will be used.
    """
    def __init__(self, callable, *args, **kwds):
        function = utils.pycompat.function.extract(callable)
        code = utils.pycompat.function.code(function)

        # count the number of parameters from the code type so that we can
        # figure out if we should be including the ancestor stack.
        defaults = utils.pycompat.function.defaults(function)
        count = utils.pycompat.code.argcount(code)
        count -= len(defaults) if defaults else 0
        count -= 1 if isinstance(callable, types.method) else 0

        # use the parameter count to figure out the flags we should use.
        flags = ida_hexrays.CV_FAST if count < 2 else ida_hexrays.CV_PARENTS
        super(hierarchy_visitor_t, self).__init__(flags)

        # build an anonymous closure that packs the user-specified
        # parameters and parents to dispatch them the provided callable.
        if count < 2:
            F = lambda item, parents: callable(item, *args, **kwds)
        else:
            F = lambda item, parents: callable(item, parents, *args, **kwds)
        self.callable = F

    def visit_insn(self, insn):
        return 0 if self.callable(insn, self.parents) else 1

    def visit_expr(self, expr):
        return 0 if self.callable(expr, self.parents) else 1

class ctree(object):
    """
    This namespace provides basic utility functions for the elements that
    are exposed to the user via the CTREE api. These elements can be found under
    the "treeitems" property of an instance of the ``ida_hexrays.cfunc_t`` or
    ``ida_hexrays.cfuncptr_t`` objects from the decompiler.

    The namespace supports both expressions and instructions from the CTREE api,
    and exists primarily to support navigating between both element types from
    the decompiler output. To guard against situations where an expression or
    instruction type has been deallocated by the decompiler, the functions in
    this namespace return indices into the `cfunc_t.treeitems` array.
    """

    @classmethod
    def down(cls, func, item):
        '''Return the indices of each ``ida_hexrays.citem_t`` from the function `func` that are used by the specified `item`.'''
        cfunc = function(func)

        # grab the index and check that it actually references a cfunc treeitem.
        index = item.index if isinstance(item, ida_hexrays_types.citem_t) else item
        if not(0 <= index < cfunc.treeitems.size()):
            raise exceptions.IndexOutOfBoundsError(u"{:s}.down({:#x}, {:d}) : Unable to locate the specified item due to the index ({:d}) being out of bounds ({:s}).".format('.'.join([__name__, cls.__name__]), function.address(cfunc), index, index, "{:d}..{:d}".format(0, cfunc.treeitems.size()) if cfunc.treeitems.size() else '0'))
        results, citem = [], cfunc.treeitems[index]

        # iterate forward from the index of the current item while looking for
        # items that our current item is the parent of.
        if not hasattr(ida_hexrays, 'ctree_visitor_t'):
            for index in range(index, cfunc.treeitems.size()):
                if citem.find_parent_of(cfunc.treeitems[index]):
                    results.append(index)
                continue
            return results

        # define a visitor class that we will instantiate.
        class subtree(ida_hexrays.ctree_visitor_t):
            def __init__(self):
                ida_hexrays.ctree_visitor_t.__init__(self, ida_hexrays.CV_FAST)
            def visit_insn(self, insn):
                results.append(insn.index)
                return 0
            def visit_expr(self, expr):
                results.append(expr.index)
                return 0

        # gather everything and then return our results.
        error = subtree().apply_to(citem, None)
        if error:
            raise exceptions.DecompilerError(u"{:s}.down({:#x}, {:d}) : Unable to gather the subtree of the specified item at index {:d} of the decompiled function ({:#x}).".format('.'.join([__name__, cls.__name__]), function.address(cfunc), index, index, function.address(cfunc)))
        elif results[0] == citem.index:
            return sorted(results[1:])
        listable = [index for index in results if index != citem.index]
        return sorted(listable)

    @classmethod
    def up(cls, func, item):
        '''Return the indices of each ``ida_hexrays.citem_t`` from the function `func` that uses the specified `item` as one of its children.'''
        cfunc = function(func)
        count = cfunc.treeitems.size()

        # set the current item using the starting index.
        index = item.index if isinstance(item, ida_hexrays_types.citem_t) else item
        if not(0 <= index < count):
            raise exceptions.IndexOutOfBoundsError(u"{:s}.up({:#x}, {:d}) : Unable to locate the specified item due to the index ({:d}) being out of bounds ({:s}).".format('.'.join([__name__, cls.__name__]), function.address(cfunc), index, index, "{:d}..{:d}".format(0, count) if count else "{:d}".format(0)))
        citem = cfunc.treeitems[index]

        # now we can start traversing upward from the item we're starting with.
        results, cindex = [], citem.index
        while citem.is_expr():
            cexpr = citem.cexpr

            # traverse backwards until we find an item that is a parent of the
            # expression that we're currently at.
            for index in range(1, cexpr.index + 1)[::-1]:
                citem = cfunc.treeitems[index - 1]
                if cexpr.is_child_of(citem):
                    cindex = index - 1
                    break
                continue

            # if we got all the way to the first node (instruction), then add
            # its index and return. this should _never_ happen unless the first
            # treeitem is not an instruction.
            else:
                results.append(0)
                break

            # use the index to get the item type and append it to our results
            # before continuing onto the next parent.
            citem = cfunc.treeitems[cindex]
            results.append(citem.index)
        return results

    @classmethod
    def climb(cls, func, item, *predicate):
        '''Yield the indices of each ``ida_hexrays.citem_t`` from the specified `item` of the function `func`.'''
        cfunc, [Fpredicate] = function(func), predicate if predicate else [utils.fidentity]
        body, count = cfunc.treeitems[0], cfunc.treeitems.size()

        # start with the specified item using the starting index.
        index = item.index if isinstance(item, ida_hexrays_types.citem_t) else item
        if not(0 <= index < count):
            raise exceptions.IndexOutOfBoundsError(u"{:s}.climb({:#x}, {:d}) : Unable to locate the specified item due to the index ({:d}) being out of bounds ({:s}).".format('.'.join([__name__, cls.__name__]), function.address(cfunc), index, index, "{:d}..{:d}".format(0, count) if count else "{:d}".format(0)))
        citem = cfunc.treeitems[index]

        # now we can start traversing upward from the item we're starting with.
        parent = body.find_parent_of(citem)
        while parent:
            citem = parent
            if Fpredicate(citem):
                yield citem.index
            parent = body.find_parent_of(citem)
        return

    @classmethod
    def requires(cls, func, *criteria):
        '''Return the indices for the statements from the decompiled function specified by `func` that compute the given `criteria`.'''
        cfunc = function(func)
        discarded = cfunc.get_pseudocode()
        mba, intervals = cfunc.mba, function.intervals(cfunc)

        # Figure out what the caller has given us as their criteria.
        [selection] = criteria if criteria else [()]
        if isinstance(selection, (ida_hexrays_types.citem_t, interface.register_t, interface.location_t, interface.bounds_t, types.string, ida_hexrays_types.hexrays_func_types, ida_hexrays_types.hexrays_varloc_types)):
            criteria = [selection]
        elif isinstance(selection, (types.unordered, types.dictionary)):
            criteria = [item for item in selection]
        else:
            criteria = selection

        # Iterate through the criteria we were given and figure things out.
        indices = {item for item in []}
        for criterion in criteria:
            if isinstance(criterion, (types.integer, ida_hexrays_types.vdui_t)):
                selected = [criterion]
            elif isinstance(criterion, ida_hexrays_types.hexrays_func_types):
                ea = function.address(criterion)
                iterable = (cfunc.treeitems[index] for index in range(cfunc.treeitems.size()))
                iterable = (candidate for candidate in iterable if candidate.op == ida_hexrays.cot_call)
                iterable = (candidate for candidate in iterable if candidate.cexpr.x.op == ida_hexrays.cot_obj)
                selected = [candidate for candidate in iterable if candidate.cexpr.x.obj_ea == ea]
            else:
                selected = [criterion]

            # Now we iterate through the selection and gather the locators.
            for chosen in selected:
                reference = cfunc.treeitems[chosen] if isinstance(chosen, types.integer) else chosen
                if isinstance(reference, ida_hexrays_types.citem_t) and reference.op == ida_hexrays.cot_call:
                    iterable = (cfunc.treeitems[index] for index in cls.down(cfunc, reference.index))
                    iterable = (descendant for descendant in iterable if descendant.op == ida_hexrays.cot_var)
                    locators = [variable.get_locator(descendant) for descendant in iterable]
                elif isinstance(reference, ida_hexrays_types.citem_t) and reference.op == ida_hexrays.cot_var:
                    locators = [variable.get_locator(reference)]
                elif isinstance(reference, ida_hexrays_types.citem_t):
                    raise exceptions.InvalidParameterError(u"{:s}.requires({:#x}, ...) : Unable to slice the ctree item of type ({:d}) because conditions and stores are not supported.".format('.'.join([__name__, cls.__name__]), function.address(cfunc), reference.op))
                elif isinstance(chosen, interface.register_t):
                    mreg = microarchitecture.select(chosen).id
                    iterable = (mba.vars[index] for index in range(mba.vars.size()))
                    iterable = (lvar for lvar in iterable if lvar.location.is_reg1())
                    iterable = (lvar for lvar in iterable if lvar.location.reg1() == mreg)
                    locators = [variable.get_locator(lvar) for lvar in iterable]
                elif isinstance(chosen, interface.location_t):
                    offset, size = chosen
                    iterable = (mba.vars[index] for index in range(mba.vars.size()))
                    iterable = (lvar for lvar in iterable if lvar.location.is_stkoff())
                    iterable = (lvar for lvar in iterable if lvar.location.stkoff() == offset)
                    locators = [variable.get_locator(lvar) for lvar in iterable]
                elif isinstance(chosen, interface.bounds_t):
                    locators = [chosen]
                elif isinstance(chosen, ida_hexrays_types.hexrays_varloc_types):
                    locators = [variable.get_locator(chosen)]
                elif isinstance(chosen, types.string):
                    locators = [variables.by_string(cfunc, chosen)]
                else:
                    raise exceptions.InvalidParameterError(u"{:s}.requires({:#x}, {!r}) : Unable to slice the specified item due to its type ({!s}) being unsupported.".format('.'.join([__name__, cls.__name__]), function.address(cfunc), chosen, chosen.__class__))

                # Then we iterate through the locators looking for tree indices.
                for locator in locators:
                    blocks = snippet.slice.requires(mba, locator)
                    selection = processors.hexrays.chain.requires(mba, blocks, locator)
                    for serial, instructions in selection.items():
                        for minsn in instructions:
                            if minsn.ea != idaapi.BADADDR:
                                indices |= {index for (left, right), index in intervals if left <= minsn.ea < right}
                            continue
                        continue
                    continue
                continue
            continue
        return sorted(indices)

    @classmethod
    def affects(cls, func, *criteria):
        '''Return the indices for the statements from the decompiled function specified by `func` that are affected by the given `criteria`.'''
        cfunc = function(func)
        discarded = cfunc.get_pseudocode()
        mba, intervals = cfunc.mba, function.intervals(cfunc)

        # Figure out what the caller has given us as their criteria.
        [selection] = criteria if criteria else [()]
        if isinstance(selection, (ida_hexrays_types.citem_t, interface.register_t, interface.location_t, interface.bounds_t, types.string, ida_hexrays_types.hexrays_func_types, ida_hexrays_types.hexrays_varloc_types)):
            criteria = [selection]
        elif isinstance(selection, (types.unordered, types.dictionary)):
            criteria = [item for item in selection]
        else:
            criteria = selection

        # Iterate through the criteria we were given and figure things out.
        indices = {item for item in []}
        for criterion in criteria:
            if isinstance(criterion, (types.integer, ida_hexrays_types.vdui_t)):
                selected = [criterion]
            elif isinstance(criterion, ida_hexrays_types.hexrays_func_types):
                ea = function.address(criterion)
                iterable = (cfunc.treeitems[index] for index in range(cfunc.treeitems.size()))
                iterable = (candidate for candidate in iterable if candidate.op == ida_hexrays.cot_call)
                iterable = (candidate for candidate in iterable if candidate.cexpr.x.op == ida_hexrays.cot_obj)
                selected = [candidate for candidate in iterable if candidate.cexpr.x.obj_ea == ea]
            else:
                selected = [criterion]

            # Now we iterate through the selection and gather the locators.
            for chosen in selected:
                reference = cfunc.treeitems[chosen] if isinstance(chosen, types.integer) else chosen
                if isinstance(reference, ida_hexrays_types.citem_t) and reference.op == ida_hexrays.cot_call:
                    candidates = []
                    for ancestor in cls.up(cfunc, reference.index):
                        if cfunc.treeitems[ancestor].op == ida_hexrays.cot_asg:
                            lhs = cfunc.treeitems[ancestor].cexpr.x
                            candidates = [variable.get_locator(lhs)] if lhs.op == ida_hexrays.cot_var else []
                            break
                        continue
                    locators = candidates
                elif isinstance(reference, ida_hexrays_types.citem_t) and reference.op == ida_hexrays.cot_var:
                    locators = [variable.get_locator(reference)]
                elif isinstance(reference, ida_hexrays_types.citem_t):
                    raise exceptions.InvalidParameterError(u"{:s}.affects({:#x}, ...) : Unable to slice the ctree item of type ({:d}) because conditions and stores are not supported.".format('.'.join([__name__, cls.__name__]), function.address(cfunc), reference.op))
                elif isinstance(chosen, interface.register_t):
                    mreg = microarchitecture.select(chosen).id
                    iterable = (mba.vars[index] for index in range(mba.vars.size()))
                    iterable = (lvar for lvar in iterable if lvar.location.is_reg1())
                    iterable = (lvar for lvar in iterable if lvar.location.reg1() == mreg)
                    locators = [variable.get_locator(lvar) for lvar in iterable]
                elif isinstance(chosen, interface.location_t):
                    offset, size = chosen
                    iterable = (mba.vars[index] for index in range(mba.vars.size()))
                    iterable = (lvar for lvar in iterable if lvar.location.is_stkoff())
                    iterable = (lvar for lvar in iterable if lvar.location.stkoff() == offset)
                    locators = [variable.get_locator(lvar) for lvar in iterable]
                elif isinstance(chosen, interface.bounds_t):
                    locators = [chosen]
                elif isinstance(chosen, ida_hexrays_types.hexrays_varloc_types):
                    locators = [variable.get_locator(chosen)]
                elif isinstance(chosen, types.string):
                    locators = [variables.by_string(cfunc, chosen)]
                else:
                    raise exceptions.InvalidParameterError(u"{:s}.affects({:#x}, {!r}) : Unable to slice the specified item due to its type ({!s}) being unsupported.".format('.'.join([__name__, cls.__name__]), function.address(cfunc), chosen, chosen.__class__))

                # Then we iterate through the locators looking for tree indices.
                for locator in locators:
                    blocks = snippet.slice.affects(mba, locator)
                    selection = processors.hexrays.chain.affects(mba, blocks, locator)
                    for serial, instructions in selection.items():
                        for minsn in instructions:
                            if minsn.ea != idaapi.BADADDR:
                                indices |= {index for (left, right), index in intervals if left <= minsn.ea < right}
                            continue
                        continue
                    continue
                continue
            continue
        return sorted(indices)

    @classmethod
    def connects(cls, func, source, sink):
        '''Return the sorted treeitems indices of the statements of the decompiled function `func` on the dataflow path between the `source` and `sink` items.'''
        affected = {index for index in cls.affects(func, source)}
        return sorted(index for index in cls.requires(func, sink) if index in affected)

    @classmethod
    def repr(cls, *args):
        '''Return the canonical string representation for the specified CTREE item.'''
        func, item = itertools.chain([None] if len(args) < 2 else [], args)

        # If we weren't given a function for the item, then we need the address
        # so that we can figure it out. If there is no address (BADADDR), then
        # we just ask the citem_t to try and render itself without it.
        if func is None:
            if isinstance(item, ida_hexrays_types.ctree_item_t):
                ea = item.get_ea()
            elif isinstance(item, ida_hexrays_types.citem_t) and item.ea == idaapi.BADADDR:
                c = item.cexpr if item.is_expr() else item.cinsn
                return utils.string.of(c.dstr())
            elif isinstance(item, (ida_hexrays_types.citem_t, ida_hexrays_types.treeloc_t)):
                ea = item.ea
            elif isinstance(item, ida_hexrays_types.hexrays_var_types):
                return variables.repr(item)
            elif isinstance(item, (ida_hexrays_types.cfunc_t, ida_hexrays_types.cfuncptr_t)):
                return cls.repr(item, item)
            else:
                raise exceptions.InvalidTypeOrValueError(u"{:s}.repr({!r}) : Unable to render the specified item using an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), item, func.__class__))
            cfunc = function(ea)

        # We've got a function, so use it to get an `ida_hexrays.cfunc_t`.
        else:
            cfunc = function(func)

        # FIXME: The following instances of the "mvar" property have been
        #        deprecated. Their original intention is to grab the comment
        #        that might be associated with a specific item or variable and
        #        include it in the string that gets returned. The correct thing
        #        to do here is to check the cache to identify which "precisers"
        #        associated with the item or lvar have a comment attached.

        # If the item is a citem_t, then we can use it to render itself.
        if isinstance(item, ida_hexrays_types.citem_t):
            res = idaapi.tag_remove(item.print1(cfunc))
            mvar = item.mvar if hasattr(item, 'mvar') else ''
            return "{!s}{:s}".format(utils.string.of(res), " // {:s}".format(mvar) if mvar else '')

        # If it is an lvar_t, then we can chain into `variables` to render it.
        elif isinstance(item, ida_hexrays_types.hexrays_var_types):
            return variables.repr(cfunc, item)

        # Otherwise, if it's a cree_item_t then we need its item type so that we
        # can figure out which union member that we need to render.
        elif isinstance(item, ida_hexrays_types.ctree_item_t):
            citype = item.citype
            if citype == ida_hexrays.VDI_LVAR:
                c = lvar = item.l
            elif citype == ida_hexrays.VDI_FUNC:
                c = cfunc = item.f
            elif citype == ida_hexrays.VDI_EXPR:
                citem = item.it
                cexpr, cinsn = item.e, item.i
                return cls.repr(cexpr if citem.is_expr() else cinsn)
            elif citype == ida_hexrays.VDI_TAIL and item.loc in cfunc.user_cmts:
                c = treeloc = item.loc
            else:
                ea = function.address(cfunc)
                raise exceptions.InvalidTypeOrValueError(u"{:s}.repr({:#x}, {!r}) : Unable to render the specified CTREE item as a \"{:s}\" due to its item type ({:d}) being unsupported.".format('.'.join([__name__, cls.__name__]), ea, item, utils.string.escape(utils.pycompat.fullname(ida_hexrays_types.ctree_item_t), '"'), citype))
            return cls.repr(cfunc, c)

        # If we were given a `treeloc_t`, then render the comment if it exists.
        elif isinstance(item, ida_hexrays_types.treeloc_t):
            cmt = cfunc.user_cmts.get(item)
            string = utils.string.of('' if cmt is None else cmt.c_str())
            lines = string.split('\n') if '\n' in string else [string]
            return '\n'.join(map("// {:s}".format, lines))

        # If we were given an entire function, then render its pseudocode.
        elif isinstance(item, (ida_hexrays_types.cfunc_t, ida_hexrays_types.cfuncptr_t)):
            lines = item.get_pseudocode()
            iterable = (lines[index] for index in range(lines.size()))
            taggedlines = (utils.string.of(item.line) for item in iterable)
            untagged = (idaapi.tag_remove(item) for item in taggedlines)
            return '\n'.join(untagged)

        # If we were not given an index, then we need to abort due to the item
        # type being completely unsupported.
        elif not isinstance(item, types.integer):
            ea = function.address(cfunc)
            raise exceptions.InvalidTypeOrValueError(u"{:s}.repr({:#x}, {!r}) : Unable to render the specified CTREE item due to its type ({!s}) being unsupported.".format('.'.join([__name__, cls.__name__]), ea, item, item.__class__))

        # Use the index we were given the grab the specific tree item and then
        # recurse into ourselves to do the actual rendering.
        treeitem = cfunc.treeitems[item]
        return cls.repr(cfunc, treeitem)

    @classmethod
    def iterate(cls, func):
        '''Yield each index and tree item as a ``ida_hexrays.citem_t`` from the decompiled function `func`.'''
        cfunc = function(func)
        iterable = ((index, cfunc.treeitems[index]) for index in range(cfunc.treeitems.size()))
        for index in range(cfunc.treeitems.size()):
            yield cfunc, index, cfunc.treeitems[index]
        return

    @classmethod
    def address(cls, item):
        '''Return the address of the expression specified by the given CTREE `item`.'''
        if item.op <= ida_hexrays.cot_last or item.is_expr():
            return -1 if item.ea == idaapi.BADADDR else item.ea
        cinsn = item.cinsn
        if item.op == ida_hexrays.cit_empty:
            return -1 if item.ea == idaapi.BADADDR else item.ea
        elif item.op == ida_hexrays.cit_block:
            return item.ea
        elif item.op == ida_hexrays.cit_expr:
            if cinsn.cexpr:
                return cinsn.cexpr.ea
            return -1 if item.ea == idaapi.BADADDR else item.ea
        elif item.op == ida_hexrays.cit_if:
            if cinsn.cif and cinsn.cif.expr:
                return cinsn.cif.expr.ea
            return -1 if item.ea == idaapi.BADADDR else item.ea
        elif item.op == ida_hexrays.cit_for:
            if cinsn.cfor and cinsn.cfor.expr:
                return cinsn.cfor.expr.ea
            elif cinsn.cfor and cinsn.cfor.init:
                return cinsn.cfor.init.ea
            return -1 if item.ea == idaapi.BADADDR else item.ea
        elif item.op == ida_hexrays.cit_while:
            if cinsn.cwhile and cinsn.cwhile.expr:
                return cinsn.cwhile.expr.ea
            return -1 if item.ea == idaapi.BADADDR else item.ea
        elif item.op == ida_hexrays.cit_do:
            if cinsn.cdo and cinsn.cdo.expr:
                return cinsn.cdo.expr.ea
            return -1 if item.ea == idaapi.BADADDR else item.ea
        elif item.op == ida_hexrays.cit_switch:
            if cinsn.cswitch and cinsn.cswitch.expr:
                return cinsn.cswitch.expr.ea
            return -1 if item.ea == idaapi.BADADDR else item.ea
        elif item.op == ida_hexrays.cit_break:
            return -1 if item.ea == idaapi.BADADDR else item.ea
        elif item.op == ida_hexrays.cit_continue:
            return -1 if item.ea == idaapi.BADADDR else item.ea
        elif item.op == ida_hexrays.cit_return:
            if cinsn.creturn and cinsn.creturn.expr:
                return cinsn.creturn.expr.ea
            return -1 if item.ea == idaapi.BADADDR else item.ea
        elif item.op == ida_hexrays.cit_asm:
            return item.ea
        return -1 if item.ea == idaapi.BADADDR else item.ea

    @classmethod
    def identity(cls, item):
        '''Return a tuple containing the identity for the CTREE expression specified by `item`.'''
        # if it's not an expression, then we don't need its identity.
        if not item.is_expr():
            return None

        cexpr = item if isinstance(item, ida_hexrays.cexpr_t) else item.cexpr
        op, tinfo = cexpr.op, cexpr.type

        # a variable routes through the owner lvar identity.
        if op == ida_hexrays.cot_var:
            locator = variable.get_locator(cexpr)
            return op, variable.identity(locator)

        # a global object is identified by its address.
        elif op == ida_hexrays.cot_obj:
            return op, cexpr.obj_ea

        # a number is identified by its value and size
        elif op == ida_hexrays.cot_num:
            value = cexpr.n.value(tinfo)
            return op, value, interface.tinfo.size(tinfo)

        # a floating-point constant is identified by its value and size.
        elif op == ida_hexrays.cot_fnum:
            fnum = cexpr.fpc.fnum
            return op, fnum.float, interface.tinfo.size(tinfo)

        # a string literal is identified by its contents.
        elif op == ida_hexrays.cot_str:
            return op, utils.string.of(cexpr.string)

        # a helper intrinsic is identified by its name.
        elif op == ida_hexrays.cot_helper:
            return op, utils.string.of(cexpr.helper)

        # anything else is a compound node with no leaf identity.
        return None

    @classmethod
    def uses_variable(cls, locator, item):
        '''Return whether the specified CTREE `item` uses the variable `locator` as one of its operands.'''
        iterable = map(variable.get_locator, locator if isinstance(locator, types.unordered) else [locator])
        vars = {(locator if isinstance(locator, types.tuple) else variable.identity(locator)) for locator in iterable}

        # If it's actually a variable, then we just need to compare.
        if item.op == idaapi.cot_var:
            ref = variable.get_locator(item.cexpr.v)
            var = variable.identity(ref)
            if var in vars:
                return True
            return False

        # If it's not an expression, then it's not a direct user.
        elif not item.is_expr():
            return False

        # Now we can convert it to an actual expression object.
        else:
            cexpr = item.cexpr

        # First check the "x" operand to see if it's a variable to compare.
        if getattr(cexpr, 'x', None):
            if cexpr.x.op == idaapi.cot_var:
                ref = variable.get_locator(cexpr.x.v)
                var = variable.identity(ref)
                if var in vars:
                    return True
                pass
            pass

        # Then check the "y" operand to see if it's a variable to compare.
        if getattr(cexpr, 'y', None):
            if cexpr.y.op == idaapi.cot_var:
                ref = variable.get_locator(cexpr.y.v)
                var = variable.identity(ref)
                if var in vars:
                    return True
                pass
            pass

        # And finally we can check the "y" operand to see if it's a variable.
        if hasattr(cexpr, 'z') and cexpr.z:
            if cexpr.z.op == idaapi.cot_var:
                ref = variable.get_locator(cexpr.z.v)
                var = variable.identity(ref)
                if var in vars:
                    return True
                pass
            pass

        # Otherwise, we didn't find a parent with our variable as a child.
        return False

    @classmethod
    def recurses_variable(cls, locator, item):
        '''Return whether the specified CTREE `item` uses the variable `locator` as any of its operands recursively.'''
        iterable = map(variable.get_locator, locator if isinstance(locator, types.unordered) else [locator])
        vars = {(locator if isinstance(locator, types.tuple) else variable.identity(locator)) for locator in iterable}

        # If recursing got us to a variable, then we just compare the locators.
        if item.op == idaapi.cot_var:
            ref = variable.get_locator(item.cexpr.v)
            var = variable.identity(ref)
            if var in vars:
                return True
            return False

        # If we didn't find an expression, then we can't really descend at all.
        elif not item.is_expr():
            return False

        # Chew up a `ida_hexrays.citem_t` and spit out an `ida_hexrays.cexpr_t`.
        else:
            cexpr = item.cexpr

        # Recursively check for the "x" operand if it exists.
        try:
            if getattr(cexpr, 'x', None) and cls.recurses_variable(vars, cexpr.x):
                return True
            pass
        except (AttributeError, TypeError): pass

        # Recursively check for the "y" operand if it exists.
        try:
            if getattr(cexpr, 'y', None) and cls.recurses_variable(vars, cexpr.y):
                return True
            pass
        except (AttributeError, TypeError): pass

        # Recursively check for the "z" operand if it exists.
        try:
            if hasattr(cexpr, 'z') and cls.recurses_variable(vars, cexpr.z):
                return True
            pass
        except (AttributeError, TypeError): pass

        # We hit a leaf expression of some sort without any operands.
        return False

    @classmethod
    def at(cls, func, ea):
        '''Return the indices for the instructions at the address `ea` from the decompiled function `func`.'''
        cfunc = function(func)
        if ea in cfunc.eamap:
            instructions = cfunc.eamap[ea]
            return [instructions[idx].index for idx in range(instructions.size())]
        return []

    @classmethod
    def precise(cls, func, item, position='after'):
        '''Return the address and ``ida_hexrays.item_preciser_t`` for the the specified CTREE `item` from the decompiled function `func`.'''
        cfunc = function(func)
        return internal.declaration.preciser.resolve(cfunc, item, position)

    @classmethod
    def where(cls, func, ea, itp):
        '''Return the CTREE item at the address `ea` and location `itp` of the decompiled function `func`.'''
        cfunc = function(func)
        return internal.declaration.preciser.where(cfunc, ea, itp)

    @classmethod
    def get_comment(cls, func, item, position, *always):
        '''Return the comment from the decompiled function `func` at the given `position` for the specified CTREE `item`.'''
        cfunc = function(func)
        ea, itp = internal.declaration.preciser.resolve(cfunc, item, position)
        return function.get_comment(cfunc, ea, itp, *always)

    @classmethod
    def set_comment(cls, func, item, position, comment):
        '''Apply the `comment` to the decompiled function `func` at the specified `position` of the given CTREE `item`.'''
        cfunc = function(func)
        ea, itp = internal.declaration.preciser.resolve(cfunc, item, position)
        return function.set_comment(cfunc, ea, itp, comment)

    @classmethod
    def arguments(cls, func, item):
        '''Return the indices of the argument expressions of the call expression `item` from the function `func`.'''
        cfunc = function(func)
        count = cfunc.treeitems.size()

        index = item.index if isinstance(item, ida_hexrays_types.citem_t) else item
        if 0 <= index < count:
            citem = cfunc.treeitems[index]
        else:
            raise exceptions.IndexOutOfBoundsError(u"{:s}.arguments({:#x}, {:d}) : Unable to locate the specified item due to the index ({:d}) being out of bounds ({:s}).".format('.'.join([__name__, cls.__name__]), function.address(cfunc), index, index, "{:d}..{:d}".format(0, count) if count else "{:d}".format(0)))

        # only a call expression has arguments.
        if citem.is_expr() and citem.cexpr.op == ida_hexrays.cot_call:
            arglist = citem.cexpr.a
            listable = [] if arglist is None else [arglist[position].index for position in range(arglist.size())]
            return sorted(listable)
        return []

    @classmethod
    def callee(cls, func, item):
        '''Return the index of the callee expression of the call expression `item` from the function `func`.'''
        cfunc = function(func)
        count = cfunc.treeitems.size()

        index = item.index if isinstance(item, ida_hexrays_types.citem_t) else item
        if 0 <= index < count:
            citem = cfunc.treeitems[index]
        else:
            raise exceptions.IndexOutOfBoundsError(u"{:s}.callee({:#x}, {:d}) : Unable to locate the specified item due to the index ({:d}) being out of bounds ({:s}).".format('.'.join([__name__, cls.__name__]), function.address(cfunc), index, index, "{:d}..{:d}".format(0, count) if count else "{:d}".format(0)))

        # only a call expression that has a callee object.
        if citem.is_expr() and citem.cexpr.op == ida_hexrays.cot_call and citem.cexpr.x is not None:
            return [citem.cexpr.x.index]
        return []

    @classmethod
    def instruction(cls, func, item):
        '''Return the index of the ``ida_hexrays.cinsn_t`` from the function `func` that the expression `item` is a part of.'''
        cfunc = function(func)
        count = cfunc.treeitems.size()

        index = item.index if isinstance(item, ida_hexrays_types.citem_t) else item
        if 0 <= index < count:
            citem = cfunc.treeitems[index]
        else:
            raise exceptions.IndexOutOfBoundsError(u"{:s}.instruction({:#x}, {:d}) : Unable to locate the specified item due to the index ({:d}) being out of bounds ({:s}).".format('.'.join([__name__, cls.__name__]), function.address(cfunc), index, index, "{:d}..{:d}".format(0, count) if count else "{:d}".format(0)))

        # only expressions are part of an instruction.
        if not citem.is_expr():
            return []

        # traverse upward exactly like cls.up, but stop at the
        # very first parent that is an instruction and return it.
        cindex = citem.index
        while citem.is_expr():
            cexpr = citem.cexpr
            for index in range(1, cexpr.index + 1)[::-1]:
                citem = cfunc.treeitems[index - 1]
                if cexpr.is_child_of(citem):
                    cindex = index - 1
                    break
                continue
            else:
                return [0]
            citem = cfunc.treeitems[cindex]
        return [citem.index]

    @classmethod
    def expressions(cls, func, item):
        '''Return the indices of each ``ida_hexrays.cexpr_t`` from the function `func` that belong to the instruction `item` (pruned at any nested instructions).'''
        cfunc = function(func)
        count = cfunc.treeitems.size()

        index = item.index if isinstance(item, ida_hexrays_types.citem_t) else item
        if 0 <= index < count:
            citem = cfunc.treeitems[index]
        else:
            raise exceptions.IndexOutOfBoundsError(u"{:s}.expressions({:#x}, {:d}) : Unable to locate the specified item due to the index ({:d}) being out of bounds ({:s}).".format('.'.join([__name__, cls.__name__]), function.address(cfunc), index, index, "{:d}..{:d}".format(0, count) if count else "{:d}".format(0)))

        # only instructions can own an expression.
        if citem.is_expr():
            return []

        # gather the subtree and keep the expressions whose nearest enclosing
        # instruction is this one (prunes expressions owned by nested instructions).
        listable = [position for position in cls.down(cfunc, index) if cfunc.treeitems[position].is_expr() and cls.instruction(cfunc, position) == [index]]
        return sorted(listable)

    @classmethod
    def select(cls, func, predicate, *args, **kwds):
        '''Yield the index of every item matching `predicate` from the function `func`.'''
        cfunc = function(func)
        for index in range(cfunc.treeitems.size()):
            if predicate(cfunc.treeitems[index], *args, **kwds):
                yield index
            continue
        return

    @classmethod
    def apply_items(cls, func, callable, *args, **kwds):
        '''Apply the given `callable` to every tree item of the function `func`.'''
        cfunc = function(func)
        visitor = hierarchy_visitor_t(callable, *args, **kwds)
        error = visitor.apply_to(cfunc.body, None)
        return None if error else cfunc

    @classmethod
    def label(cls, parent, index):
        '''Return the item type and attribute of the item specified by `parent` that contains the child at the given `index`.'''
        citem = parent

        # if the parent is an expression, then go through each of its attributes
        # while looking for the child index that was being requested.
        if citem.is_expr():
            cexpr = citem.cexpr
            for slot in 'xyz':
                child = getattr(cexpr, slot, None)
                if child is not None and child.index == index:
                    return cexpr.op, slot
                continue

            # if our expression is a call, then we need to check its arguments.
            if cexpr.op == ida_hexrays.cot_call and cexpr.a is not None:
                carglist = cexpr.a
                for aindex in range(carglist.size()):
                    if carglist[aindex].index == index:
                        return cexpr.op, ('a', aindex)
                    continue
                return cexpr.op, None

            # otherwise, there is no attribute we can use.
            return cexpr.op, None

        # otherwise we are looking at an instruction type and so we will use a
        # table to return the instruction name so the caller can figure it out.
        statements = {
            ida_hexrays.cit_block: 'cblock',
            ida_hexrays.cit_expr: 'cexpr',
            ida_hexrays.cit_if: 'cif',
            ida_hexrays.cit_for: 'cfor',
            ida_hexrays.cit_while: 'cwhile',
            ida_hexrays.cit_do: 'cdo',
            ida_hexrays.cit_switch: 'cswitch',
            ida_hexrays.cit_return: 'creturn',
            ida_hexrays.cit_goto: 'cgoto',
            ida_hexrays.cit_asm: 'casm',
        }

        # if we're processing an instruction, then check if we are interacting
        # with a `ida_hexrays.cit_for` instruction. this is because it has 4
        # different clauses that we need to distinguish the child from.
        cinsn = citem.cinsn
        if cinsn.op == ida_hexrays.cit_for:
            for clause in ['init', 'expr', 'step', 'body']:
                child = getattr(cinsn.cfor, clause, None)
                if child is not None and child.index == index:
                    return cinsn.op, ('cfor', clause)
                continue
            return cinsn.op, statements.get(cinsn.op)
        return cinsn.op, statements.get(cinsn.op)

    @classmethod
    def slot(cls, func, index, *parent):
        '''Return the parent index and slot name for the child at the specified `index` of the function `func`.'''
        cfunc = function(func)

        # if we were handed the parent, then go ahead and use it directly.
        if parent:
            [item] = parent
            parentindex = item.index if isinstance(item, ida_hexrays_types.citem_t) else item

        # otherwise climb upward to find the first parent of the child index.
        else:
            parents = cls.up(cfunc, index)
            parentindex = parents[0] if parents else -1

        # if we couldn't find the parent, then abort with an error.
        if parentindex < 0:
            return ()

        # grab the parent item, and then check if we received a `cfor` label. if
        # so, then we need to collapse it so that the caller can simply test for
        # a tuple in order to identify a call-argument position.
        parentitem = cfunc.treeitems[parentindex]
        _, slot = cls.label(parentitem, index)
        if isinstance(slot, tuple) and slot:
            label, clause = slot
            if label == 'cfor':
                return parentitem.index, 'cfor'
            return parentitem.index, slot
        return parentitem.index, slot

    @classmethod
    def enclosing(cls, ancestors, item):
        '''Return the item index, type, and attribute for the nearest enclosing instruction from the specified `item` using the given stack of `ancestors`.'''
        child = item.index
        for position in range(ancestors.size())[::-1]:
            ancestor = ancestors.at(position)
            if not ancestor.is_expr():
                op, slot = cls.label(ancestor, child)
                return ancestor.index, op, slot
            child = ancestor.index
        return ()

    @classmethod
    def occurrences(cls, func):
        '''Yield the variable index, the treeitem opcode, and attribute name for every local-variable occurrence in the function specified by `func`.'''
        Fis_var = lambda citem: citem.is_expr() and citem.cexpr.op == ida_hexrays.cot_var

        # iterate through every treeitem that is a `ida_hexrays.cot_var`, and
        # then grab the index of the variable being accessed by it.
        cfunc = function(func)
        for index in cls.select(cfunc, Fis_var):
            citem = cfunc.treeitems[index]
            cexpr = citem.cexpr
            variable = cexpr.v.idx

            # try to figure out its relationship to its parent treeitem.
            relation = cls.slot(cfunc, index)
            if not relation:
                continue

            # unpack the index of the parent and the attribute to use, and then
            # get the citem type for the parent treeitem.
            parentindex, label = relation
            parent = cfunc.treeitems[parentindex]
            opcode = parent.cexpr.op if parent.is_expr() else parent.cinsn.op

            # if the label is a tuple, then we were given an argument index that
            # we will need to unpack to get the attribute from.
            if isinstance(label, internal.types.tuple):
                slot, index = label
                yield variable, opcode, slot

            # otherwise, we can just yield the slot we received.
            else:
                yield variable, opcode, label
            continue
        return

    # define all of the available roles to allow verifying them.
    __roles__ = frozenset({
        'accumulator',
        'additive',
        'addressof',
        'arithmetic',
        'base',
        'bitwise',
        'called',
        'casted',
        'compared',
        'condition',
        'dereferenced',
        'literal',
        'loopvariable',
        'member',
        'multiplicative',
        'output',
        'recurrent',
        'returned',
        'subscript',
        'switch',
    })

    # define the roles for each microoperand and the slot which contains it.
    __mop_roles__ = {
        (ida_hexrays.cot_idx, 'x'): {'base'},
        (ida_hexrays.cot_idx, 'y'): {'subscript'},
        (ida_hexrays.cot_memptr, 'x'): {'member'},
        (ida_hexrays.cot_memref, 'x'): {'member'},
        (ida_hexrays.cot_cast, 'x'): {'casted'},
        (ida_hexrays.cot_ptr, 'x'): {'dereferenced'},
        (ida_hexrays.cot_call, 'x'): {'called'},
        (ida_hexrays.cot_ref, 'x'): {'addressof'},
        (ida_hexrays.cot_add, 'x'): {'arithmetic', 'additive'},
        (ida_hexrays.cot_add, 'y'): {'arithmetic', 'additive'},
        (ida_hexrays.cot_sub, 'x'): {'arithmetic', 'additive'},
        (ida_hexrays.cot_sub, 'y'): {'arithmetic', 'additive'},
        (ida_hexrays.cot_mul, 'x'): {'arithmetic', 'multiplicative'},
        (ida_hexrays.cot_mul, 'y'): {'arithmetic', 'multiplicative'},
        (ida_hexrays.cot_sdiv, 'x'): {'arithmetic', 'multiplicative'},
        (ida_hexrays.cot_sdiv, 'y'): {'arithmetic', 'multiplicative'},
        (ida_hexrays.cot_udiv, 'x'): {'arithmetic', 'multiplicative'},
        (ida_hexrays.cot_udiv, 'y'): {'arithmetic', 'multiplicative'},
        (ida_hexrays.cot_smod, 'x'): {'arithmetic', 'multiplicative'},
        (ida_hexrays.cot_smod, 'y'): {'arithmetic', 'multiplicative'},
        (ida_hexrays.cot_umod, 'x'): {'arithmetic', 'multiplicative'},
        (ida_hexrays.cot_umod, 'y'): {'arithmetic', 'multiplicative'},
        (ida_hexrays.cot_band, 'x'): {'bitwise'},
        (ida_hexrays.cot_band, 'y'): {'bitwise'},
        (ida_hexrays.cot_bor, 'x'): {'bitwise'},
        (ida_hexrays.cot_bor, 'y'): {'bitwise'},
        (ida_hexrays.cot_xor, 'x'): {'bitwise'},
        (ida_hexrays.cot_xor, 'y'): {'bitwise'},
        (ida_hexrays.cot_shl, 'x'): {'bitwise'},
        (ida_hexrays.cot_shl, 'y'): {'bitwise'},
        (ida_hexrays.cot_sshr, 'x'): {'bitwise'},
        (ida_hexrays.cot_sshr, 'y'): {'bitwise'},
        (ida_hexrays.cot_ushr, 'x'): {'bitwise'},
        (ida_hexrays.cot_ushr, 'y'): {'bitwise'},

        # comparison operands.
        (ida_hexrays.cot_eq, 'x'): {'compared'},
        (ida_hexrays.cot_eq, 'y'): {'compared'},
        (ida_hexrays.cot_ne, 'x'): {'compared'},
        (ida_hexrays.cot_ne, 'y'): {'compared'},
        (ida_hexrays.cot_sge, 'x'): {'compared'},
        (ida_hexrays.cot_sge, 'y'): {'compared'},
        (ida_hexrays.cot_uge, 'x'): {'compared'},
        (ida_hexrays.cot_uge, 'y'): {'compared'},
        (ida_hexrays.cot_sle, 'x'): {'compared'},
        (ida_hexrays.cot_sle, 'y'): {'compared'},
        (ida_hexrays.cot_ule, 'x'): {'compared'},
        (ida_hexrays.cot_ule, 'y'): {'compared'},
        (ida_hexrays.cot_sgt, 'x'): {'compared'},
        (ida_hexrays.cot_sgt, 'y'): {'compared'},
        (ida_hexrays.cot_ugt, 'x'): {'compared'},
        (ida_hexrays.cot_ugt, 'y'): {'compared'},
        (ida_hexrays.cot_slt, 'x'): {'compared'},
        (ida_hexrays.cot_slt, 'y'): {'compared'},
        (ida_hexrays.cot_ult, 'x'): {'compared'},
        (ida_hexrays.cot_ult, 'y'): {'compared'},

        # compound assignments.
        (ida_hexrays.cot_asgadd, 'x'): {'accumulator'},
        (ida_hexrays.cot_asgsub, 'x'): {'accumulator'},
        (ida_hexrays.cot_asgmul, 'x'): {'accumulator'},
        (ida_hexrays.cot_asgsdiv, 'x'): {'accumulator'},
        (ida_hexrays.cot_asgudiv, 'x'): {'accumulator'},
        (ida_hexrays.cot_asgsmod, 'x'): {'accumulator'},
        (ida_hexrays.cot_asgumod, 'x'): {'accumulator'},
        (ida_hexrays.cot_asgband, 'x'): {'accumulator'},
        (ida_hexrays.cot_asgbor, 'x'): {'accumulator'},
        (ida_hexrays.cot_asgxor, 'x'): {'accumulator'},
        (ida_hexrays.cot_asgshl, 'x'): {'accumulator'},
        (ida_hexrays.cot_asgsshr, 'x'): {'accumulator'},
        (ida_hexrays.cot_asgushr, 'x'): {'accumulator'},
    }

    # define the roles for the enclosing microinstruction along with the slot
    # that contains it.
    __cinsn_roles__ = {
        (ida_hexrays.cit_if, 'cif'): {'condition'},
        (ida_hexrays.cit_while, 'cwhile'): {'condition'},
        (ida_hexrays.cit_do, 'cdo'): {'condition'},
        (ida_hexrays.cit_switch, 'cswitch'): {'switch'},
        (ida_hexrays.cit_return, 'creturn'): {'output'},
        (ida_hexrays.cit_for, ('cfor', 'expr')): {'condition'},
        (ida_hexrays.cit_for, ('cfor', 'init')): {'loopvariable'},
        (ida_hexrays.cit_for, ('cfor', 'step')): {'loopvariable'},
    }

    # define the roles for the expression object.
    __asg_cexpr_roles__ = {
        ida_hexrays.cot_call: {'returned'},
        ida_hexrays.cot_num: {'literal'},
        ida_hexrays.cot_str: {'literal'},
        ida_hexrays.cot_fnum: {'literal'},
        ida_hexrays.cot_obj: {'literal'},
    }

    @classmethod
    def roles(cls, func):
        '''Return a dictionary mapping each local-variable index to a dictionary of the ctree-recovered roles for the function specified by `func`.'''
        cfunc, result = function(func), {}

        # define a closure for stashing the role for a variable to the results.
        def add(index, role):
            '''Update the results to add the given `role` for the variable specified by `index`.'''
            if role:
                counts = result.setdefault(index, {})
                counts[role] = counts.get(role, 0) + 1
            return

        # define a closure for detecting recursive assignments.
        def recurrent(ancestors, item, index):
            '''Return whether the variable `index` occurs on the right-hand side of its own assignment.'''
            child = item.index
            for position in range(ancestors.size())[::-1]:
                ancestor = ancestors.at(position)
                if not ancestor:
                    continue
                elif not ancestor.is_expr():
                    slot, child = '', ancestor.index
                elif ancestor.cexpr.op != ida_hexrays.cot_asg:
                    slot, child = '', ancestor.index
                else:
                    (_, slot), child = cls.label(ancestor, child), ancestor.index

                # next we check the expression operands for the variable index.
                x = ancestor.cexpr.x
                if slot == 'y' and x and x.op == ida_hexrays.cot_var and x.v.idx == index:
                    return True
                continue
            return False

        # define a closure for visiting each item and tracking its ancestors.
        def visit(item, parents):
            '''Determine the roles using the given `parents` for any variable microoperands in the specified `item`.'''
            if not all([item.is_expr(), item.op == ida_hexrays.cot_var, not parents.empty()]):
                return True

            index, parent = item.v.idx, parents.back()

            # fetch the slot for the current item and add every matching role.
            op, label = cls.label(parent, item.index)
            for role in cls.__mop_roles__.get((op, label), {}):
                add(index, role)

            # if it's an assignment, check the righthand side is in our table.
            if op == ida_hexrays.cot_asg and label == 'x' and parent.cexpr.y:
                y, roles = parent.cexpr.y, []
                for role in cls.__asg_cexpr_roles__.get(y.op, {}):
                    roles.append(role)
                [ add(index, role) for role in roles ]

            # if it's on right side of its own assignment, its recurrent.
            if recurrent(parents, item, index):
                add(index, 'recurrent')

            # find the instruction that encloses the current item, and then
            # add the variable index and the role from the instruction.
            enclosing = cls.enclosing(parents, item)
            if not enclosing:
                return True

            # go through all the instructions adding any matching roles.
            ancestor, op, clause = enclosing
            for role in cls.__cinsn_roles__.get((op, clause), {}):
                add(index, role)
            return True

        # apply the closure to the tree items for `cfunc` and get the results.
        cls.apply_items(cfunc, visit)

        # get all of the roles being used and then verify they are valid.
        used = {role for role in itertools.chain(*(values for _, values in result.items()))}
        if used - cls.__roles__:
            ea, invalid = function.address(cfunc), sorted(used - cls.__roles__)
            iterable = itertools.chain(invalid[:-1], invalid[-1:] if len(invalid) < 2 else ["and {:s}".format(*invalid[-1:])])
            descriptions = [role for role in iterable]
            raise AssertionError(u"{:s}.roles({:#x}) : Aborting resolution of roles for the specified function ({:#x}) due to {!s} ({!s}) being unavailable.".format('.'.join([__name__, cls.__name__]), ea, ea, 'a role' if len(invalid) == 1 else "{:d} roles".format(len(invalid)), ' '.join(descriptions) if len(descriptions) <= 2 else ', '.join(descriptions)))
        return result

    @classmethod
    def casts(cls, func):
        '''Return a dictionary mapping each local-variable index to a list of the types it is cast to within the function specified by `func`.'''
        cfunc, serializations, typemap = function(func), {}, {}

        # define a closure for stashing a unique cast target for a variable.
        def add(index, type):
            '''Update the results to add the cast `type` for the variable specified by `index`.'''
            ti = interface.tinfo.concretize(type)
            serialized, collection = ti.serialize(), serializations.setdefault(index, {item for item in []})
            typemap[serialized] = interface.tinfo.copy(type)
            if serialized not in collection:
                collection.add(serialized)
            return

        # define a closure for visiting each ctree expression for variables.
        def visit(item, parents):
            '''Record the cast target type for any variable microoperand in `item` that is the operand of an enclosing cast expression.'''
            if not all([item.is_expr(), item.op == ida_hexrays.cot_var, not parents.empty()]):
                return True

            # a variable in the "x" slot of a cast is the target type. so, we
            # stash the target type from the parent expression.
            parent = parents.back()
            op, label = cls.label(parent, item.index)
            if op == ida_hexrays.cot_cast and label == 'x':
                add(item.v.idx, parent.cexpr.type)
            return True

        # apply the closure to the tree items for `cfunc`.
        cls.apply_items(cfunc, visit)

        # now we need to transform the collected serializations into a
        # dictionary of the variable index and its types from the typemap.
        result = {}
        for index, byteses in serializations.items():
            types = result.setdefault(index, [])
            for bytes in byteses:
                types.append(typemap[bytes])
            continue
        return result

class ctext(object):
    """
    This namespace provides various tools that can be used with the CTEXT
    produced when decompiling a function and fetching the pseudocode. It
    contains functionality for lexing the decompiled text, or finding the
    position of an item within the text. The functions within this namespace are
    primarily used with the decompiled function type or the lines from the
    pseudocode.
    """

    @classmethod
    def has(cls, func):
        '''Return whether the decompiled function specified by `func` has generated its text.'''
        if not isinstance(func, (idaapi.cfunc_t, idaapi.cfuncptr_t)):
            raise exceptions.InvalidParameterError(u"{:s}.has({!r}) : Unable access the state of the given parameter due to it being of an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), func, func.__class__))
        res = func.statebits & idaapi.CFS_TEXT
        return True if res else False

    @classmethod
    def xy(cls, func, item):
        '''Return the column and line of the specified CTREE `item` from the decompilation of the function `func`.'''
        cfunc, index = func, item.index if isinstance(item, ida_hexrays.citem_t) else item
        if not isinstance(func, (idaapi.cfunc_t, idaapi.cfuncptr_t)):
            raise exceptions.InvalidParameterError(u"{:s}.xy({!r}, {:d}) : Unable access the state of the given parameter due to it being of an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), cfunc, index, func.__class__))
        elif not cfunc.statebits & ida_hexrays.CFS_TEXT:
            return ()
        citem = cfunc.treeitems[index]
        xy = cfunc.find_item_coords(citem)
        if all(item is not None for item in xy):
            return xy
        if citem.op == ida_hexrays.cit_block and citem.cinsn.cblock.size():
            return cls.xy(cfunc, citem.cinsn.cblock.front())
        return None

    escape_codes = str().join([idaapi.COLOR_ON, idaapi.COLOR_OFF, idaapi.COLOR_ESC, idaapi.COLOR_INV])
    COLOR_ON, COLOR_OFF, COLOR_ESCAPE, COLOR_INVERT = escape_codes.encode('latin1')
    del(escape_codes)

    @classmethod
    def columns(cls, simpleline):
        '''Yield the visible columns for each anchor point in the given `simpleline`.'''
        cstring = simpleline.line if isinstance(simpleline, idaapi.simpleline_t) else simpleline
        cline = bytearray(cstring.encode('latin1'))

        index, anchor = 0, None
        while index < len(cline):
            code = cline[index]

            # this is a code byte for the items that we are looking for.
            if code == cls.COLOR_ON:
                tag = cline[1 + index]
                if tag == idaapi.COLOR_ADDR:
                    short = cline[2 + index : 2 + index + idaapi.COLOR_ADDR_SIZE]
                    value = int(short, 16) & 0xFFFFFFFF
                    anchor = None if value & idaapi.ANCHOR_MASK else value & idaapi.ANCHOR_INDEX
                    index += idaapi.COLOR_ADDR_SIZE
                index += 2
                continue

            # these are code bytes that we need to skip.
            elif code == cls.COLOR_INVERT:
                index += 1
                continue
            elif code == cls.COLOR_OFF:
                index += 2
                continue

            # now we're at a real character...
            bytes = bytearray([cline[1 + index if code == cls.COLOR_ESCAPE else index]])
            yield anchor, index, 2 + index if code == cls.COLOR_ESCAPE else 1 + index, bytes.decode('latin1')
            code, skip = (cline[1 + index], 2) if code == cls.COLOR_ESCAPE else (code, 1)
            index += skip
        return

    @classmethod
    def spantree(cls, ctext, branch, start):
        '''Return a span for the entire CTREE `branch` from the pseudocode in `ctext` starting at the line number given by `start`.'''
        citems = {(citem.index if isinstance(citem, ida_hexrays.citem_t) else citem) for citem in branch}

        # check the given parameter type and get the CTEXT out of it.
        if isinstance(ctext, (ida_hexrays.cfunc_t, ida_hexrays.cfuncptr_t)) and cls.has(ctext):
            ctext = ctext.get_pseudocode()
        elif isinstance(ctext, (ida_hexrays.cfunc_t, ida_hexrays.cfuncptr_t)):
            raise exceptions.MissingTypeOrAttribute(u"{:s}.spantree({:#x}, {!r}, {:d}) : Unable to use the specified function ({:#x}) as there is no pseudocode available.".format('.'.join([__name__, cls.__name__]), function.address(ctext), citems, start, function.address(ctext)))

        # define a closure that will expand the current span until we encompass
        # all of the columns for our set of CTREE items.
        def expand(span, line):
            columns = [column for column in cls.columns(ctext[line])]
            points = [index for index, (anchor, _, _, _) in enumerate(columns) if anchor in citems]
            if not points:
                return span
            xy1, xy2 = span
            leftside, rightside = (min(points), line), (max(points), line)
            return leftside if xy1 is None else xy1, rightside

        # start with nothing, and then expand our span to include all items.
        xy = xy1, xy2 = functools.reduce(expand, range(start, ctext.size()), (None, None))
        if not any(xy):
            return None

        # now we just need to trim our second point to finish the span.
        (x1, y1), (x2, y2) = xy1, xy2
        trailing = [column for column in cls.columns(ctext[y2])]
        left = x1 if y1 == y2 else 0
        while x2 >= left and trailing[x2][3] in ' \t':
            x2 -= 1
        columns = trailing if y1 == y2 else [column for column in cls.columns(ctext[y1])]
        left = columns[x1][1]
        right = trailing[x2][2] if x2 >= 0 else left
        return (left, y1), (right, y2)

    @classmethod
    def spanitem(cls, func, item):
        '''Return the span from the pseudocode of the decompiled function `func` for the specified CTREE `item`.'''
        cfunc, index = func, item.index if isinstance(item, ida_hexrays.citem_t) else item
        if isinstance(cfunc, (ida_hexrays.cfunc_t, ida_hexrays.cfuncptr_t)) and cls.has(cfunc):
            ctext = cfunc.get_pseudocode()
        elif isinstance(cfunc, (ida_hexrays.cfunc_t, ida_hexrays.cfuncptr_t)):
            raise exceptions.MissingTypeOrAttribute(u"{:s}.spanitem({:#x}, {:d}) : Unable to use the specified function ({:#x}) as there is no pseudocode available.".format('.'.join([__name__, cls.__name__]), function.address(cfunc), index, function.address(cfunc)))
        else:
            raise exceptions.InvalidParameterError(u"{:s}.spanitem({!r}, {:d}) : Unable access the state of the given parameter due to it being of an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), cfunc, index, func.__class__))

        # gather all of the children of the CTREE item in the parameters, and
        # then get the starting coordinate for the item.
        items = {item} | {index for index in ctree.down(cfunc, item)}
        xy = cls.xy(cfunc, index)
        x, y = (0, 0) if xy is None else xy

        # now we can just return the span for all the children.
        res = cls.spantree(ctext, items, y)
        if not res:
            return None
        xy1, xy2 = res
        return xy1, xy2

    @classmethod
    def span(cls, func, items):
        '''Return the span from the pseudocode of the decompiled function `func` for all of the specified CTREE `items`.'''
        iterable = items if isinstance(items, types.unordered) else [items]
        cfunc, citems = func, {(citem.index if isinstance(citem, ida_hexrays.citem_t) else citem) for citem in iterable}
        if isinstance(cfunc, (ida_hexrays.cfunc_t, ida_hexrays.cfuncptr_t)) and cls.has(cfunc):
            ctext = cfunc.get_pseudocode()
        elif isinstance(cfunc, (ida_hexrays.cfunc_t, ida_hexrays.cfuncptr_t)):
            description = ', '.join(map("{:d}".format, citems))
            raise exceptions.MissingTypeOrAttribute(u"{:s}.span({:#x}, {!s}) : Unable to use the specified function ({:#x}) as there is no pseudocode available.".format('.'.join([__name__, cls.__name__]), function.address(cfunc), "[{:s}]".format(description), function.address(cfunc)))
        else:
            description = ', '.join(map("{:d}".format, citems))
            raise exceptions.InvalidParameterError(u"{:s}.span({!r}, {!s}) : Unable access the state of the given parameter due to it being of an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), cfunc, "[{:s}]".format(description), func.__class__))

        # gather all of the spans for the items that were selected.
        iterable = (cls.spanitem(cfunc, index) for index in citems)
        results = [span for span in iterable if span is not None]

        # now we need to get.
        Freverse = operator.itemgetter(slice(None, None, -1))
        if results:
            iterable = (xy1 for xy1, xy2 in results)
            start = min(iterable, key=Freverse)
            iterable = (xy2 for xy1, xy2 in results)
            stop = max(iterable, key=Freverse)
            return start, stop
        return None

    @classmethod
    def get(cls, ctext, x1, y1, x2, y2):
        '''Return the text spanning `x1` and `y1` to `x2` and `y2` from the specified `ctext`.'''
        if isinstance(ctext, (ida_hexrays.cfunc_t, ida_hexrays.cfuncptr_t)) and cls.has(ctext):
            ctext = ctext.get_pseudocode()
        elif isinstance(ctext, (ida_hexrays.cfunc_t, ida_hexrays.cfuncptr_t)):
            raise exceptions.MissingTypeOrAttribute(u"{:s}.get({:#x}, x1={:d}, y1={:d}, x2={:d}, y2={:d}) : Unable to use the specified function ({:#x}) as there is no pseudocode available.".format('.'.join([__name__, cls.__name__]), function.address(ctext), x1, y1, x2, y2, function.address(ctext)))

        # same line.
        if y1 == y2:
            line = ctext[y1].line
            return line[x1 : x2]

        # let's get slicing...
        first = [ctext[y1].line[x1:]]
        lines = (ctext[line].line for line in range(y1 + 1, y2))
        last = [ctext[y2].line[:x2]]
        return '\n'.join(itertools.chain(first, lines, last))

class cache_module(object):
    """
    This module is a utility class that is responsible for maintaining a variety
    of caches for information calculated and exposed by the decompiler. This
    includes caches for looking up a microblock, identifying microinstructions,
    or enumerating the microinstructions associated with a single address. The
    module upgrades many types of queries to constant or logarithmic time
    lookups.

    Another aspect of the cache is that many coordinates, used for pinpointing
    variables, globals, constants, loads/stores, and others are lazily cached
    whenever a function is decompiled into microcode or CTREE. These coordinates
    are intended to be used to bridge the disassembler, the microcode, and the
    final CTREE decompilation. These capabilities are intended to improove the
    performance of many of the intra-functional analyses provided by the plugin.

    These same coordinates and locations are also cached as a graph that can be
    used to support many of the inter-functional analyses that are provided by
    the plugin.

    As a result of being cache-centric there are also some methods exposed that
    can be used to manage the lifecycle of the different items being cached.
    """

    def __init__(self, processor=None):
        self.__processor__ = processor

    @property
    def processor(self):
        return self.__processor__
