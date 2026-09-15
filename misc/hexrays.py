r"""
Hexrays module (internal)

This module wraps a number of features provided by the Hex-Rays decompiler
so that it can be dumbed down a bit. This module is used internally and thus
doesn't provide anything that a user should find useful. Nonetheless, we
document this to allow curious individuals to determine how it all works.
"""

import functools, operator, itertools, logging
import idaapi, internal, microarchitecture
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
        '''Yield the ``ida_hexrays.lvar_locator_t`` for each variable in the function `func`.'''
        lvars = cls(func)
        for index in range(lvars.size()):
            lvar = lvars[index]
            yield variable.new_locator(lvar.defea, lvar.location)
        return

    @classmethod
    def get(cls, *args):
        '''Return an ``ida_hexrays.lvar_t`` for the variable identified by the given `args`.'''
        if len(args) > 1 and isinstance(args[0], ida_hexrays_types.mba_t):
            fn = args[0]
        elif len(args) > 1:
            fn = function(*args[:1])
        else:
            fn = None

        # Get the variable locator so that we can use it to find the function if
        # we weren't given one. We complain if its address is not in a function.
        locator = cls.by(*itertools.chain(args if fn is None else [fn], args[1:]))
        if fn is None and not variable.has_location(locator):
            description = variable.repr_locator(locator)
            raise exceptions.DecompilerError(u"{:s}.get({!s}) : Unable to access the location for the specified variable due it using an invalid address ({:#x}).".format('.'.join([__name__, cls.__name__]), description, idaapi.as_signed(locator.defea, interface.database.bits())))

        # Now we can use the locator to grab the function, or use the parameter
        # if we were actually given one. With that, we can grab its variables.
        cfunc = function(locator.defea) if fn is None else fn
        ea, lvars = cfunc.entry_ea, cls(cfunc)

        # Search through the list of variables for the specified locator.
        lvar = lvars.find(locator)
        if lvar is None:
            description = variable.repr_locator(locator)
            raise exceptions.ItemNotFoundError(u"{:s}.get({:#x}, {:s}) : Unable to find the variable for the specified locator in the function at {:#x}.".format('.'.join([__name__, cls.__name__]), ea, description, ea))
        return lvar

    @classmethod
    def by_offset(cls, func, offset):
        '''Return an ``ida_hexrays.lvar_locator_t`` for the variable at the given `offset` in the frame for the function `func`.'''
        bounds = offset.bounds if isinstance(offset, interface.location_t) else offset
        owner = func if isinstance(func, ida_hexrays_types.mba_t) else function(func)

        # grab the storage location for each variable and filter them for only
        # locations which implies that it is being stored within the frame.
        iterable = ((item, cls.storage(owner, item)) for item in cls.iterate(owner))
        filtered = ((item, storage) for item, storage in iterable if isinstance(storage, interface.location_t))

        # now we will search for any variables that overlap the bounds that we
        # were given and try to return the first one that we find.
        matched = (item for item, storage in filtered if storage.bounds.overlaps(bounds))

        res = next(matched, None)
        if res is None:
            ea, description = owner.entry_ea, "{:#x}".format(offset) if isinstance(offset, types.integer) else bounds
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
        ea = func.entry_ea if isinstance(func, ida_hexrays_types.mba_t) else function.address(func)

        # if we were given a locator, then we can just return it.
        locator = ida_hexrays.lvar_locator_t()
        if hasattr(ida_hexrays, 'locate_lvar') and ida_hexrays.locate_lvar(locator, ea, name):
            return locator

        # otherwise we have to do the search linearly.
        owner = func if isinstance(func, ida_hexrays_types.mba_t) else function(func)
        lvars = cls(owner)
        for locator in cls.iterate(owner):
            lvar = lvars.find(locator)
            if utils.string.of(lvar.name) == name:
                return locator
            continue
        ea = owner.entry_ea
        raise exceptions.ItemNotFoundError(u"{:s}.by_string({:#x}, {!r}) : Unable to find a variable with the given name in the variables for the chosen function ({:#x}).".format('.'.join([__name__, cls.__name__]), ea, name, ea))

    ### Wildcard argument functions...
    @classmethod
    def by(cls, *args):
        '''Return an ``ida_hexrays.lvar_locator_t`` for the variable identified by the given `args`.'''
        if len(args) > 1:
            [func, arg] = args
            if isinstance(arg, (ida_hexrays_types.lvar_locator_t, ida_hexrays_types.lvar_t)):
                locator = variable.get_locator(arg)
            elif isinstance(arg, (ida_hexrays_types.var_ref_t, ida_hexrays_types.lvar_ref_t, ida_hexrays_types.stkvar_ref_t)):
                return cls.by(arg)
            elif isinstance(arg, types.string):
                locator = cls.by_string(func, arg)
            elif isinstance(arg, (idaapi.member_t, internal.structure.member_t)):
                locator = cls.by_member(func, arg)
            elif isinstance(arg, (interface.bounds_t, interface.location_t, types.integer)):
                locator = cls.by_offset(func, arg)
            else:
                ea = function.address(func)
                raise exceptions.InvalidTypeOrValueError(u"{:s}.by({:#x}, {!r}) : Unable to locate a variable in the given function ({:#x}) using an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), ea, arg, ea, arg.__class__))
            return locator

        [locator] = args
        if isinstance(locator, (ida_hexrays_types.var_ref_t, ida_hexrays_types.lvar_ref_t)):
            ea, lvar = locator.mba.entry_ea, locator.mba.vars[locator.idx]
            return variable.get_locator(lvar)

        elif isinstance(locator, ida_hexrays_types.stkvar_ref_t):
            ea, lvars, stkoff = locator.mba.entry_ea, locator.mba.vars, locator.off
            mptr = locator.get_stkvar()
            if not mptr:
                raise exceptions.MemberNotFoundError(u"{:s}.by({:#x}, {!r}) : Unable to locate a member at the given offset ({:+#x}) of the frame for the specified function ({:#x}).".format('.'.join([__name__, cls.__name__]), ea, locator, stkoff, ea))
            msize = internal.structure.member.size(mptr)
            lvar = mba.vars.find_stkvar(locator.off, msize)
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

        cfunc = function(locator.defea)
        lvars = cls(locator.defea)
        lvar = lvars.find(locator)
        if lvar is None:
            ea, description = cfunc.entry_ea, variable.repr_locator(locator)
            raise exceptions.ItemNotFoundError(u"{:s}.by({:#x}, {:s}) : Unable to find a variable for the specified locator in the function at {:#x}.".format('.'.join([__name__, cls.__name__]), ea, description, ea))
        return locator

    @classmethod
    def has(cls, *args):
        '''Return whether the variable identified by the specified `args` can be found in the given or determined function.'''
        if len(args) == 1:
            [locator] = args
            if isinstance(locator, (ida_hexrays_types.var_ref_t, ida_hexrays_types.lvar_ref_t)):
                fn, locator = locator.mba.entry_ea, locator.mba.vars[locator.idx]
            elif isinstance(locator, ida_hexrays_types.stkvar_ref_t):
                fn, lvars, stkoff = locator.mba.entry_ea, locator.mba.vars, locator.off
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
                lvars = cls(locator.defea)
                locator = locator if lvars.find(locator) else None
            else:
                fn, locator = idaapi.BADADDR, None

            # If we couldn't find a locator, then we can just return false.
            if not locator or fn == idaapi.BADADDR:
                return False
            func, locator = function(fn), locator

        # Otherwise, we can just unpack the function from the arguments.
        else:
            [func, locator] = args

        if isinstance(locator, (ida_hexrays_types.lvar_locator_t, ida_hexrays_types.lvar_t)):
            ea = function.address(func)
            chunks = map(interface.range.unpack, interface.function.chunks(ea))
            if not any(left <= locator.defea < right for left, right in chunks):
                return False
            lvars = cls(func)
            return lvars.find(locator) is not None

        # XXX: it might be a better idea to check `func` directly for the mba.
        elif isinstance(locator, (ida_hexrays_types.var_ref_t, ida_hexrays_types.lvar_ref_t)):
            lvar = locator.mba.vars[locator.idx]
            locator = variable.get_locator(lvar)
            return cls.has(func, locator)

        # XXX: it might be a better idea to check `func` directly for the mba.
        elif isinstance(locator, ida_hexrays_types.stkvar_ref_t):
            lvars, stkoff = arg.mba.vars, arg.off
            mptr, lvar = arg.get_stkvar(), None
            if mptr:
                msize = internal.structure.member.size(mptr)
                lvar = mba.vars.find_stkvar(arg.off, msize)
            if lvar:
                locator = variable.get_locator(lvar)
                return cls.has(func, locator)
            return False

        elif isinstance(locator, types.string):
            ea, lvars, name = function.address(func), cls(func), locator
            iterable = (lvars.find(locator) for locator in cls.iterate(lvars))
            filtered = (lvar for lvar in iterable if lvar is not None)
            return any(utils.string.of(lvar.name) == name for lvar in filtered)

        elif isinstance(locator, (idaapi.member_t, internal.structure.member_t)):
            mid = member.id if isinstance(member, idaapi.member_t) else member.ptr.id
            mptr, _, sptr = idaapi.get_member_by_id(mid)
            fn = interface.function.by_frame(sptr)
            offset = interface.function.frame_offset(fn, mptr.soff)
            loc = interface.location_t(offset, internal.structure.member.size(mptr))
            return cls.has(func, loc)

        elif isinstance(locator, (interface.bounds_t, interface.location_t, types.integer)):
            bounds = locator.bounds if isinstance(locator, interface.location_t) else locator
            ea, lvars = function.address(func), cls(func)
            iterable = ((item, cls.storage(func, item)) for item in cls.iterate(lvars))
            filtered = ((item, storage) for item, storage in iterable if isinstance(storage, interface.location_t))
            matched = (item for item, storage in filtered if storage.bounds.overlaps(bounds))
            return next(matched, None) is not None

        ea = function.address(func)
        raise exceptions.InvalidTypeOrValueError(u"{:s}.has({:#x}, {!r}) : Unable to locate a variable in the given function ({:#x}) with an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), ea, arg, ea, arg.__class__))

    @classmethod
    def storage(cls, *args):
        '''Return the storage location for the variable identified by the given `locator` and `size` in the function `func`.'''
        if len(args) > 2:
            fn, locator, size, count = itertools.chain(args, [2])
        elif len(args) > 1 and isinstance(args[1], types.integer):
            fn, locator, size, count = itertools.chain([None], args, [1])
        elif len(args) > 1:
            fn, locator, size, count = itertools.chain(args, [0], [-1])
        else:
            fn, locator, size, count = itertools.chain([None], args, [0, -1])

        # Get the variable locator so that we can use it to find the function if
        # we weren't given one. We complain if its address is not in a function.
        locator = cls.by(locator) if fn is None else cls.by(fn, locator)
        if fn is None and not variable.has_location(locator):
            description = variable.repr_locator(locator)
            raise exceptions.DecompilerError(u"{:s}.storage({!s}{:s}) : Unable to determine the function for the variable `{!s}` due to its usage of an invalid address ({:#x}).".format('.'.join([__name__, cls.__name__]), description, ", {:d}".format(size) if count > 0 else '', variable.repr_locator(locator), idaapi.as_signed(locator.defea, interface.database.bits())))
        elif fn is None:
            owner = function(locator.defea)
        elif isinstance(fn, (ida_hexrays.cfuncptr_t, ida_hexrays.cfunc_t, ida_hexrays_types.mba_t)):
            owner = fn
        else:
            owner = function(fn)

        # Now we can use the locator to grab the function, or use the parameter
        # if we were actually given one. With that, we can grab its variables.
        ea, lvars = owner.entry_ea, cls(owner)
        iterable = itertools.chain(["{:#x}".format(ea), variable.repr_locator(locator)], ["{:d}".format(size)] if count > 0 else [])
        descriptions = [description for description in iterable]

        # Search through the list of variables for the specified locator, and
        # figure out what the variable size is so we can find a register later.
        lvar = lvars.find(locator)
        if lvar is None:
            raise exceptions.ItemNotFoundError(u"{:s}.storage({!s}) : Unable to find the variable for the locator `{!s}` in the function at {:#x}.".format('.'.join([__name__, cls.__name__]), ', '.join(descriptions), variable.repr_locator(locator), ea))
        width = size if count > 0 else lvar.width

        # Use the cached bytecode to copy out the stacksize for the frame, so
        # that our vantage point is from the perspective of the function
        # entrypoint. Essentially, offset 0 should be pointing directly at our
        # return address which requires us to translate it by this stacksize.
        mba = owner if isinstance(owner, ida_hexrays_types.mba_t) else owner.mba
        tmpstk_size = mba.tmpstk_size
        stacksize = mba.stacksize
        delta = -stacksize

        # Now we can return the location information translated by our delta if
        # it is actually a variable in the stack frame.
        alocinfo = interface.tinfo.location_raw(locator.location)
        location = interface.tinfo.location(width, microarchitecture, *alocinfo)
        return location + delta if isinstance(location, interface.integerish) else location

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
    def index(cls, func, locator):
        '''Return the index of the specified `variable` into the vector of variables from the function `func`.'''
        owner = func if isinstance(func, ida_hexrays_types.mba_t) else function(func)
        locator = cls.by(owner, locator)
        lvar = cls.get(owner, locator)
        type = variable.get_type(lvar)
        width = interface.tinfo.size(type)
        return cls(owner).find_lvar(locator.location, width)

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
        mcode = code(mba)
        cfunc = ida_hexrays.create_cfunc(mcode)
        cfunc.build_c_tree()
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

class code(object):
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
    def address(cls, func):
        '''Return the address of the entry point for the microcode from the function `func`.'''
        mba = func if isinstance(func, ida_hexrays_types.mba_t) else cls(func)
        return mba.entry_ea

    @classmethod
    def error(cls, func, code):
        '''Return the description for the specified error `code` from the function described by `func`.'''
        merror = idaapi.as_signed(code, 32)
        mba = func if isinstance(func, ida_hexrays_types.mba_t) else cls(func)
        res = ida_hexrays.get_merror_desc(merror, mba)
        return utils.string.of(res)

    @classmethod
    def by(cls, func, *flags):
        '''Decompile the function `func` with the given `flags` and return an ``idaapi.mba_t``.'''
        if isinstance(func, (ida_hexrays_types.cfunc_t, ida_hexrays_types.cfuncptr_t)):
            func = func.entry_ea
        cfunc = function(func, *flags)
        return cfunc.mba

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
    def blocks(cls, func):
        '''Yield the index (serial) and block for each basic block from the microcode for function `func`.'''
        mba = cls(func)

        # We could just iterate through all of the blocks, but instead we build
        # a graph so that we can use it for getting each microcode block.
        ok = mba.build_graph()
        if ok != ida_hexrays.MERR_OK:
            raise exceptions.DecompilerError(u"{:s}.blocks({:#x)) : Unable to build a control flow graph for the microcode at address {:#x} due to an error ({:d}).".format('.'.join([__name__, cls.__name__]), mba.entry_ea, mba.entry_ea, ok))

        # Now we use it and yield each serial and its block to the caller.
        G = mba.get_graph()
        for index in range(G.size()):
            blk = mba.get_mblock(index)
            yield blk.serial, blk
        return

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
    def warnings(cls, mba):
        '''Yield each warning that resulted from generating the microcode specified by `mba`.'''
        mblockarray = cls(mba)
        warns = mblockarray.notes
        copied = [(warns[index].ea, warns[index].id, warns[index].text) for index in range(warns.size())]
        for ea, id, text in copied:
            yield ea, id, utils.string.of(text)
        return

    @classmethod
    def blocks(cls, mba):
        '''Yield each block and its serial from the microcode specified by `mba`.'''
        mblockarray = cls(mba)

        # We gather each block as a list before returning the iterator for them
        # since they appear pretty fucking fragile.
        blocks = []
        for index in range(mblockarray.qty):
            mblock = mblockarray.get_mblock(index)
            blocks.append((mblock.serial, mblock))
        return ((serial, mblock) for serial, mblock in blocks)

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
            for index in range(cexpr.index, 0, -1):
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
