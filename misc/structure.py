"""
Structure module (internal)

This internal module contains the definitions for each of the
classes that are required to wrap a structure or a union from
the database. This allows access to all of the structure types
and their members from each of the available modules. Thus
allowing us to hide away any complicated functionality needed
for processing an instance of a structure and avoiding the
definitions of these classes having to reside in a base module.
"""

import builtins, six, operator, functools, itertools, logging, math
import re, fnmatch, pickle, heapq, bisect
logging = logging.getLogger(__name__)

import idaapi, internal, internal.tags
from internal import utils, interface, types, exceptions as E

def new(identifier, offset):
    '''Create a new instance of the structure identified by `identifier` at the specified offset.'''

    # This function isn't really too necessary, but it gives us a single
    # point to identify when structures get created when either deserializing,
    # or crawling down a structure path looking for something.
    return structure_t(identifier, offset)

def create(string, union):
    '''Create a new structure or `union` type using the name specified by `string` and return it.'''
    make_union = union
    ordinal = idaapi.get_struc_qty() if idaapi.__version__ < 8.5 else interface.tinfo.quantity()

    # figure out the correct formatter to use depending on the specified name.
    if string:
        formatter = "{:s}_{:s}".format(string, '{:s}').format
    elif make_union:
        formatter = "union_{:s}".format
    else:
        formatter = "struc_{:s}".format

    # if a structure already exists with that name, and suffixing the ordinal is
    # not enough, then we increment a counter until we get a unique name.
    if has(string) and has(formatter("{:d}".format(ordinal))):
        count, formatter = 0, formatter("{:s}_{:s}".format('{:d}', "{:d}".format(ordinal))).format
        while has(formatter(count)):
            count += 1
        realname = formatter(count)

    # if there's a duplicate name, then suffix the ordinal and be good to go.
    elif has(string):
        realname = formatter("{:d}".format(ordinal))

    # otherwise, we can just use the name as-is and be good to go.
    else:
        realname = string or formatter("{:d}".format(ordinal))

    # add a structure with the specified name on older versions.
    if idaapi.__version__ < 8.5:
        sid = idaapi.add_struc(idaapi.BADADDR, utils.string.to(realname), make_union)
        return None if sid == idaapi.BADADDR else idaapi.get_struc(sid)

    # create a new union or structure using `idaapi.tinfo_t.create_udt`.
    tinfo, utd = idaapi.tinfo_t(), idaapi.udt_type_data_t()
    utd.is_union = make_union
    return tinfo if tinfo.create_udt(utd) else None

def has(id):
    '''Return whether a structure with the specified `id` or name exists within the database.'''
    tinfo = idaapi.tinfo_t()
    if isinstance(id, idaapi.tinfo_t):
        return id.is_udt()
    elif isinstance(id, types.integer) and hasattr(idaapi, 'get_struc'):
        return True if interface.node.identifier(id) and idaapi.get_struc(id) else False
    elif isinstance(id, types.string) and hasattr(idaapi, 'get_struc_id'):
        return idaapi.get_struc_id(utils.string.to(id)) != idaapi.BADADDR
    elif isinstance(id, types.integer) and interface.node.identifier(id) and tinfo.get_type_by_tid(id):
        return tinfo.is_udt()
    elif isinstance(id, types.string) and interface.tinfo.has_name(id):
        return interface.tinfo.for_name(id).is_udt()
    elif isinstance(id, structuretypes):
        sptr = getattr(id, 'ptr', id)
        if isinstance(sptr, idaapi.tinfo_t):
            return has(id.ptr)
        return has(id.id)
    return False

def has_member(id):
    '''Return whether a structure member with the specified `id` exists within the database.'''
    tinfo, utd, udm_t = idaapi.tinfo_t(), idaapi.udt_type_data_t(), idaapi.udt_member_t if idaapi.__version__ < 8.4 else idaapi.udm_t
    Fhas_type_identifier = tinfo.get_type_by_tid if hasattr(tinfo, 'get_type_by_tid') else has
    if not interface.node.identifier(id):
        return False
    elif hasattr(idaapi, 'is_member_id') and idaapi.is_member_id(id):
        return True
    elif hasattr(idaapi, 'get_struc') and idaapi.get_struc(id):
        return False
    elif hasattr(idaapi, 'get_member_by_id') and idaapi.get_member_by_id(id):
        return True
    elif not Fhas_type_identifier(id) or not tinfo.is_udt() or not tinfo.get_udt_details(utd):
        return False
    elif 0 <= tinfo.get_udm_by_tid(udm_t(), id) < utd.size():
        return True
    return False

def by_index_or_identifier(index_or_identifier):
    '''Return the structure at the specified `index_or_identifier` from the database.'''
    tinfo = idaapi.tinfo_t()
    if interface.node.identifier(index_or_identifier):
        if idaapi.__version__ < 8.5:
            return idaapi.get_struc(index_or_identifier)
        elif tinfo.get_type_by_tid(index_or_identifier):
            return interface.tinfo.copy(tinfo)
        raise E.StructureNotFoundError(u"{:s}.by_index_or_identifier({:#x}) : Unable to locate a structure with the specified identifier ({:#x}).".format(__name__, index_or_identifier, index_or_identifier))

    # otherwise, the index is definitely an index and we'll use it to grab the sptr.
    elif idaapi.__version__ < 8.5:
        sid = idaapi.get_struc_by_idx(index_or_identifier)
        return None if sid == idaapi.BADADDR else idaapi.get_struc(sid)

    tinfo = interface.tinfo.for_ordinal(index_or_identifier)
    if tinfo and not tinfo.is_udt():
        raise E.StructureNotFoundError(u"{:s}.by_index_or_identifier({:d}) : Unable to locate a structure at the specified index ({:d}).".format(__name__, index_or_identifier, index_or_identifier))
    return tinfo

def by_index(index):
    '''Return the structure at the specified `index` from the database.'''
    return by_index_or_identifier(index)

def by_identifier(identifier):
    '''Return the structure at the specified `identifier` from the database.'''
    return by_index_or_identifier(identifier)

def by_name(name):
    '''Return the structure with the specified `name` from the database.'''
    Fis_typedef = operator.methodcaller('is_typedef') if hasattr(idaapi.tinfo_t, 'is_typedef') else operator.methodcaller('get_next_type_name')
    string = utils.string.to(name)

    # the structures and unions with the name in each base library. we only
    # search them if needed, using each library so that the type stays in it.
    til = interface.tinfo.library()
    bases = ((til.base(index), idaapi.tinfo_t()) for index in builtins.range(til.nbases))
    structures = (ti for base, ti in bases if ti.get_named_type(base, string) and ti.is_udt() and not Fis_typedef(ti))

    # try and find the structure id according to its name. if we couldn't find
    # it, then we check the base type libraries for the structure instead.
    if idaapi.__version__ < 8.5:
        sid = idaapi.get_struc_id(string)
        return next(structures, None) if sid == idaapi.BADADDR else idaapi.get_struc(sid)

    # otherwise we return a type that references the ordinal, aborting if it's
    # not a structure. if there's no type, then we check the base libraries.
    ordinal = interface.tinfo.by_name(name)
    tinfo = interface.tinfo.for_ordinal(ordinal)
    if tinfo and not tinfo.is_udt():
        raise E.StructureNotFoundError(u"{:s}.by_name(\"{:s}\") : The type for the specified ordinal ({:d}) is not a structure or union.".format(__name__, utils.string.escape(name, '"'), ordinal))
    return tinfo or next(structures, None)

def union(type):
    '''Return whether the structure in `type` is defined as a union.'''
    ti, SF_UNION = idaapi.tinfo_t(), getattr(idaapi, 'SF_UNION', 0x2)
    if isinstance(type, structure_t):
        return union(type.ptr)
    elif isinstance(type, idaapi.tinfo_t):
        return type.is_union()
    elif hasattr(idaapi, 'get_struc') and isinstance(type, types.integer):
        sptr = idaapi.get_struc(type)
        if sptr is None:
            raise E.StructureNotFoundError(u"{:s}.union({:#x}) : Unable to locate a structure with the specified identifier ({:#x}).".format(__name__, type, type))
        return True if sptr.props & SF_UNION else False
    elif isinstance(type, types.integer) and ti.get_type_by_tid(type):
        return ti.is_union()
    elif hasattr(type, 'props'):
        return True if type.props & SF_UNION else False
    return False

def frame(type):
    '''Return whether the structure in `type` belongs to a function as a frame.'''
    ti, SF_FRAME = idaapi.tinfo_t(), getattr(idaapi, 'SF_FRAME', 0x40)
    if isinstance(type, idaapi.tinfo_t):
        return False if idaapi.__version__ < 8.5 else type.is_frame()
    elif not hasattr(idaapi, 'get_struc') and isinstance(type, types.integer) and ti.get_type_by_tid(type):
        return False if idaapi.__version__ < 8.5 else ti.is_frame()
    elif not hasattr(idaapi, 'get_member_by_id') and isinstance(type, types.integer):
        udm = idaapi.udt_member_t() if idaapi.__version__ < 8.4 else idaapi.udm_t()
        return False if idaapi.__version__ < 8.5 else ti.get_udm_by_tid(udm, type) >= 0 and ti.is_frame()
    elif isinstance(type, types.integer) and idaapi.get_struc(type):
        sptr = idaapi.get_struc(type)
        if sptr is None:
            raise E.StructureNotFoundError(u"{:s}.frame({:#x}) : Unable to locate a structure with the specified identifier ({:#x}).".format(__name__, type, type))
        return True if sptr.props & SF_FRAME else False
    elif isinstance(type, types.integer) and idaapi.get_member_by_id(type):
        mptr, fullname, sptr = idaapi.get_member_by_id(type)
        return True if sptr.props & SF_FRAME else False
    elif hasattr(type, 'props'):
        return True if type.props & SF_FRAME else False
    return False

def iterate():
    '''Iterate through the structures defined in the database.'''
    iterable = interface.tinfo.iterate()

    # If we're using a newer version of the disassembler, then the iterating
    # through the structures is the exact same as iterating through the local
    # types, just with some additional filtering for structures and unions.
    # XXX: We use the ordinal to generate a reference type because the target
    #      type doesn't actually have an identifier attached to it. So, since
    #      all of our functionality comes from assuming that there's a unique
    #      identifier we avoid using the target type for anything other than
    #      verifying its well-formedness and that it's a structure/union.
    if not hasattr(idaapi, 'get_first_struc_idx'):
        for ordinal, name, ti in iterable:
            if ti and not ti.empty() and ti.is_udt():
                yield ordinal, interface.tinfo.for_ordinal(ordinal)
            continue
        return

    # Otherwise we can just use the old structure interface to yield each one.
    res = idaapi.get_first_struc_idx()
    if res == idaapi.BADADDR: return

    while res not in { idaapi.get_last_struc_idx(), idaapi.BADADDR }:
        sid = idaapi.get_struc_by_idx(res)
        yield res, idaapi.get_struc(sid)
        res = idaapi.get_next_struc_idx(res)

    res = idaapi.get_last_struc_idx()
    if res != idaapi.BADADDR:
        yield res, idaapi.get_struc(idaapi.get_struc_by_idx(res))
    return

class address(object):
    """
    This namespace is a placeholder for some of the functions that
    are needed for getting information about an address or identifier.
    """
    flags = utils.alias(interface.address.flags, 'interface.address')
    reference = utils.alias(interface.instruction.reference, 'interface.instruction')

    @classmethod
    def code(cls, ea):
        '''Return if the address specified by `ea` is marked as code.'''
        return interface.address.flags(ea, idaapi.MS_CLS) == idaapi.FF_CODE

    @utils.multicase(ea=types.integer)
    @classmethod
    def type(cls, ea):
        '''Return the type information for the address `ea` as an ``idaapi.tinfo_t``.'''
        get_tinfo = (lambda ti, ea: idaapi.get_tinfo2(ea, ti)) if idaapi.__version__ < 7.0 else idaapi.get_tinfo
        guess_tinfo = (lambda ti, ea: idaapi.guess_tinfo2(ea, ti)) if idaapi.__version__ < 7.0 else idaapi.guess_tinfo

        # Try super hard to get the type information, first doing it the official way
        # and then guessing it. If none of that worked, then return None for no type.
        ti = idaapi.tinfo_t()
        return interface.tinfo.concretize(ti) if get_tinfo(ti, ea) or guess_tinfo(ti, ea) != idaapi.GUESS_FUNC_FAILED else None
    @utils.multicase(ea=types.integer, none=types.none)
    @classmethod
    def type(cls, ea, none):
        '''Remove the type information from the address `ea`.'''
        del_tinfo = idaapi.del_tinfo2 if idaapi.__version__ < 7.0 else idaapi.del_tinfo
        result, _ = cls.type(ea), del_tinfo(ea)
        return result
    @utils.multicase(ea=types.integer, string=types.string)
    @classmethod
    @utils.string.decorate_arguments('string')
    def type(cls, ea, string):
        '''Parse the type information in `string` into an ``idaapi.tinfo_t`` and apply it to the address `ea`.'''
        info = interface.tinfo.parse(None, string, idaapi.PT_SIL)
        if info is None:
            raise E.InvalidTypeOrValueError(u"{:s}.type({:#x}, {!r}) : Unable to parse the specified type declaration ({!s}).".format('.'.join([__name__, cls.__name__]), ea, string, utils.string.repr(string)))
        return cls.type(ea, info)
    @utils.multicase(ea=types.integer, info=idaapi.tinfo_t)
    @classmethod
    def type(cls, ea, info):
        '''Apply the ``idaapi.tinfo_t`` in `info` to the address `ea`.'''
        info_s = "{!s}".format(info)

        # All we need to do is to use idaapi to apply our tinfo_t to the address.
        result, ok = cls.type(ea), idaapi.apply_tinfo(ea, info, idaapi.TINFO_DEFINITE)
        if not ok:
            raise E.DisassemblerError(u"{:s}.type({:#x}, {!r}) : Unable to apply typeinfo ({!s}) to the address ({:#x}).".format('.'.join([__name__, cls.__name__]), ea, info_s, utils.string.repr(info_s), ea))
        return result

    @classmethod
    def structure(cls, ea):
        '''Return the identifier of the structure at address `ea`.'''
        FF_STRUCT = idaapi.FF_STRUCT if hasattr(idaapi, 'FF_STRUCT') else idaapi.FF_STRU
        ea = interface.address.head(ea, warn=True)

        flags = cls.flags(ea)
        if flags & idaapi.DT_TYPE != FF_STRUCT:
            raise E.MissingTypeOrAttribute(u"{:s}.structure({:#x}) : The type at specified address is not an FF_STRUCT({:#x}) and is instead {:#x}.".format('.'.join([__name__, cls.__name__]), ea, FF_STRUCT, flags & idaapi.DT_TYPE))
        elif hasattr(idaapi, 'get_strid'):
            return idaapi.get_strid(ea)
        else:
            info = idaapi.opinfo_t()

        ok = idaapi.get_opinfo(ea, idaapi.OPND_ALL, flags, info) if idaapi.__version__ < 7.0 else idaapi.get_opinfo(info, ea, idaapi.OPND_ALL, flags)
        if not ok:
            raise E.DisassemblerError(u"{:s}.structure({:#x}) : The call to `{:s}({:#x}, {:d}, {:#x})` failed for the address at {:#x}.".format('.'.join([__name__, cls.__name__]), ea, utils.pycompat.fullname(idaapi.get_opinfo), ea, idaapi.OPND_ALL, flags, ea))
        return info.tid

    @classmethod
    def operands(cls, ea):
        '''Returns all of the ``idaapi.op_t`` instances for the instruction at the address `ea`.'''
        return tuple(interface.instruction.operands(ea))

    @classmethod
    def access(cls, ea, opnum):
        '''Returns the access for the operand `opnum` belonging to the instruction at the address `ea`.'''
        items = [access for access in interface.instruction.access(ea)]
        return items[opnum]

    @classmethod
    def opinfo(cls, ea, opnum):
        '''Returns the ``idaapi.opinfo_t`` for the operand `opnum` belonging to the instruction at the address `ea`.'''
        info, flags = idaapi.opinfo_t(), cls.flags(ea)
        ok = idaapi.get_opinfo(ea, opnum, flags, info) if idaapi.__version__ < 7.0 else idaapi.get_opinfo(info, ea, opnum, flags)
        return info if ok else None

class naming(object):
    """
    This namespace is just a basic wrapper around the names that can be applied
    to a structure. Since more recent versions of the disassembler (9.0)
    deprecate the structure api and remove it entirely, we copy the name getting
    and setting functionality into its own namespace so that we can swap out its
    implementation for one using the newer type information api.
    """

    @classmethod
    def get(cls, type):
        '''Return the name that has been applied to the structure specified by `type`.'''
        Fget_tid_name = idaapi.get_tid_name if hasattr(idaapi, 'get_tid_name') else utils.fconstant(None)

        # If we were given a type, then grab a copy with its identifier.
        ti = idaapi.tinfo_t()
        if isinstance(type, idaapi.tinfo_t):
            ti, sid = interface.tinfo.copy(type), interface.tinfo.identifier(type)

        # If our type is an identifier, then store and get the type from it.
        elif hasattr(ti, 'get_type_by_tid') and isinstance(type, types.integer) and interface.node.identifier(type) and ti.get_type_by_tid(type):
            ti, sid = ti, type

        # If it's an internal structure, then get its backing type and its id.
        elif isinstance(type, structure_t):
            ti, sid = type.ptr, type.id

        # If it's a `struc_t` from the older api, then store its type and id.
        elif hasattr(idaapi, 'struc_t') and isinstance(type, idaapi.struc_t):
            ti, sid = type, type.id

        # If we have a `struc_t`, but the previous identifier check didn't
        # return anything, then this must be a frame being specified by id.
        elif hasattr(idaapi, 'get_struc') and isinstance(type, types.integer) and interface.node.identifier(type):
            ti, sid = idaapi.get_struc(type), type

        # Otherwise, throw up an exception and bail.
        else:
            raise E.InvalidParameterError(u"{:s}.get({!s}) : Unable to locate the type using an unsupported parameter type ({!s}).".format('.'.join([__name__, cls.__name__]), type, type.__class__))

        # If our structure backing is a local type, then use `get_tid_name`. If
        # we couldn't get a name out of it, then give it the anonymous one.
        if isinstance(ti, idaapi.tinfo_t) and not frame(ti):
            res = Fget_tid_name(sid) or ti.get_type_name()
            if res:
                return utils.string.of(res)
            return "${:s}".format(interface.tinfo.anonymous_name(ti))

        # If it's still a `tinfo_t`, then it's a frame where we need to name it
        # according to the function that owns it. For compatibility purposes, we
        # simulate the name given by older versions of the disassembler.
        elif isinstance(ti, idaapi.tinfo_t):
            fn = interface.function.by_frame(ti)
            ea = interface.range.start (fn)
            return "$ F{:X}".format(ea)

        # Otherwise, this is a `struc_t` and we need to use `get_struc_name`.
        res = idaapi.get_struc_name(sid)
        return utils.string.of(res)

    @classmethod
    def set(cls, type, string):
        '''Apply the specified `string` to the structure in `type` as its name.'''
        ti = idaapi.tinfo_t()
        Fhas_type_identifier = ti.get_type_by_tid if hasattr(ti, 'get_type_by_tid') else has
        if isinstance(type, idaapi.tinfo_t):
            ti, sid = interface.tinfo.copy(type), interface.tinfo.identifier(type)

        # If our type is an identifier, then store and get the type from it.
        elif isinstance(type, types.integer) and interface.node.identifier(type) and Fhas_type_identifier(type):
            ti, sid = ti if hasattr(ti, 'get_type_by_tid') else idaapi.get_struc(type), type

        # If it's an internal structure, then get its backing type and its id.
        elif isinstance(type, structure_t):
            ti, sid = type.ptr, type.id

        # If it's a `struc_t` from the older api, then store its type and id.
        elif hasattr(idaapi, 'struc_t') and isinstance(type, idaapi.struc_t):
            ti, sid = type, type.id

        # If we couldn't fetch the type by its identifier, and we're using the
        # older disassembler api, then the identifier might be for a frame.
        elif hasattr(idaapi, 'get_struc') and isinstance(type, types.integer) and interface.node.identifier(type):
            ti, sid = idaapi.get_struc(type), type

        # Otherwise, throw up the invalid parameter exception and bail.
        else:
            raise E.InvalidParameterError(u"{:s}.set({!s}, {!r}) : Unable to locate the type using an unsupported parameter type ({!s}).".format('.'.join([__name__, cls.__name__]), type, string, type.__class__))

        # A type from a base library would be renamed within that library, so
        # we refuse to rename a type that doesn't belong to the local types.
        if isinstance(ti, idaapi.tinfo_t) and interface.tinfo.library(ti).this != interface.tinfo.library().this:
            raise E.InvalidTypeOrValueError(u"{:s}.set({!s}, {!r}) : Refusing to rename the type as it belongs to the type library {!s} instead of the local types.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(ti), string, interface.tinfo.format_library(interface.tinfo.library(ti))))

        # If we don't have an easy way of renaming the type, then abort here.
        elif isinstance(ti, idaapi.tinfo_t) and not hasattr(ti, 'rename_type'):
            raise E.UnsupportedVersion(u"{:s}.set({!s}, {!r}) : Renaming a local type is not supported by your version of the disassembler ({!s}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(ti), string, idaapi.__version__))

        # If we are a `struc_t` (not a local type), then use the older api.
        elif not isinstance(ti, idaapi.tinfo_t):
            res, ok = idaapi.get_struc_name(sid), idaapi.set_struc_name(sid, utils.string.to(string))
            if not ok:
                raise E.DisassemblerError(u"{:s}.set({:#x}, {!r}) : Unable to set the name of the specified structure ({:#x}) to \"{:s}\".".format(__name__, sid, string, sid, utils.string.escape(string, '"')))
            return utils.string.of(res)

        # Otherwise, we are a local type, and we'll need to use the newer api.
        res, ok = idaapi.get_tid_name(sid), ti.rename_type(utils.string.to(string), idaapi.NTF_TYPE | idaapi.NTF_FIXNAME)
        if ok != idaapi.TERR_OK:
            errname, errdesc = interface.tinfo.format_type_error(ok)
            description = "{:s} ({:s})".format(errname, errdesc) if errname and errdesc else errname if errname else "({:d})".format(ok)
            raise E.DisassemblerError(u"{:s}.set({:#x}, {!r}) : Unable to set the name of the specified structure ({:#x}) to \"{:s}\" due to error {!s}.".format(__name__, sid, string, sid, utils.string.escape(string, '"'), description))
        return utils.string.of(res)

    @classmethod
    def remove(cls, type):
        '''Remove the name from the structure specified by `type`.'''
        ti = idaapi.tinfo_t()
        Fhas_type_identifier = ti.get_type_by_tid if hasattr(ti, 'get_type_by_tid') else has
        if isinstance(type, idaapi.tinfo_t):
            ti, sid = interface.tinfo.copy(type), interface.tinfo.identifier(type)
        elif isinstance(type, types.integer) and interface.node.identifier(type) and Fhas_type_identifier(type):
            ti, sid = ti if hasattr(ti, 'get_type_by_tid') else idaapi.get_struc(type), type
        elif isinstance(type, structure_t):
            ti, sid = type.ptr, type.id
        elif hasattr(idaapi, 'struc_t') and isinstance(type, idaapi.struc_t):
            ti, sid = type, type.id
        elif hasattr(idaapi, 'get_struc') and isinstance(type, types.integer) and interface.node.identifier(type):
            ti, sid = idaapi.get_struc(type), type
        elif isinstance(type, types.integer):
            raise E.ItemNotFoundError(u"{:s}.remove({:#x}) : Unable to locate the type with the specified identifier ({:#x}).".format('.'.join([__name__, cls.__name__]), type, type))
        else:
            raise E.InvalidParameterError(u"{:s}.remove({!s}) : Unable to locate the type using an unsupported parameter type ({!s}).".format('.'.join([__name__, cls.__name__]), type, type.__class__))

        # A type from a base library would lose its name within that library,
        # so we refuse to do this to a type that isn't from the local types.
        if isinstance(ti, idaapi.tinfo_t) and interface.tinfo.library(ti).this != interface.tinfo.library().this:
            raise E.InvalidTypeOrValueError(u"{:s}.remove({!s}) : Refusing to remove the name of the type as it belongs to the type library {!s} instead of the local types.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(ti), interface.tinfo.format_library(interface.tinfo.library(ti))))

        # If we don't have an easy way of renaming the type, then abort here.
        elif isinstance(ti, idaapi.tinfo_t) and not hasattr(ti, 'rename_type'):
            raise E.UnsupportedVersion(u"{:s}.remove({!s}) : Removing the name of a local type is not supported by your version of the disassembler ({!s}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(ti), idaapi.__version__))

        # Otherwise, we need to use the type to figure out what its default name
        # could be. To do this, we need both its index (ordinal) and its type.
        ordinal = interface.tinfo.ordinal(ti) if isinstance(ti, idaapi.tinfo_t) else idaapi.get_struc_idx(sid) if idaapi.get_enum_idx(sid) == idaapi.BADADDR else idaapi.get_enum_idx(sid)
        if union(ti):
            erasedname = "union_{:d}".format(ordinal)
        elif frame(ti): # FIXME: is this right, how many zeroes do we pad?
            ea = interface.range.start(interface.function.by_frame(ti))
            erasedname = "$ F{:#0{:d}X}".format(interface.database.bits() // 8, ea)
        elif isinstance(ti, idaapi.tinfo_t) and ti.is_enum():
            erasedname = "enum_{:d}".format(ordinal)
        elif isinstance(ti, idaapi.tinfo_t) and ti.is_struct():
            erasedname = "struc_{:d}".format(ordinal)
        elif isinstance(ti, idaapi.tinfo_t):
            erasedname = "type{:s}_{:d}".format('ref' if ti.is_typeref() else '', ordinal)

        # Now we need to handle the older naming for the older structure api.
        elif idaapi.get_enum_idx(sid) == idaapi.BADADDR:
            erasedname = "struc_{:d}".format(ordinal)
        else:
            erasedname = "enum_{:d}".format(ordinal)

        # If our type is a `struc_t`, then use the old api to apply the erased
        # name to the structure type.
        if not isinstance(ti, idaapi.tinfo_t):
            res, ok = idaapi.get_struc_name(sid), idaapi.set_struc_name(sid, utils.string.to(erasedname))
            if not ok:
                raise E.DisassemblerError(u"{:s}.remove({:#x}) : Unable to remove the name from the specified structure ({:#x}).".format(__name__, sid, sid))
            return utils.string.of(res)

        # Otherwise, we use the new API to apply the erased name to the type.
        res, ok = idaapi.get_tid_name(sid), ti.rename_type(utils.string.to(erasedname), idaapi.NTF_TYPE | idaapi.NTF_FIXNAME)
        if ok != idaapi.TERR_OK:
            errname, errdesc = interface.tinfo.format_type_error(ok)
            description = "{:s} ({:s})".format(errname, errdesc) if errname and errdesc else errname if errname else "({:d})".format(ok)
            raise E.DisassemblerError(u"{:s}.remove({:#x}) : Unable to set the name of the specified structure ({:#x}) to \"{:s}\" due to error {!s}.".format(__name__, sid, sid, utils.string.escape(erasedname, '"'), description))
        return utils.string.of(res)

    @classmethod
    def default(cls, type, **ordinal):
        '''Return the default name of the specified `type` using the given `ordinal` if provided.'''
        return interface.name.default(type, **ordinal)

    @classmethod
    def has(cls, type, *name, **ordinal):
        '''Return whether the `name` of the specified `type` has a non-default name using the `ordinal` if provided.'''
        return interface.name.has(type, *name, **ordinal)

    @classmethod
    def netnode(cls, type):
        '''Return the name of the netnode for the specified structure by `type`.'''
        ti = idaapi.tinfo_t()
        Fhas_type_identifier = ti.get_type_by_tid if hasattr(ti, 'get_type_by_tid') else has
        if isinstance(type, idaapi.tinfo_t):
            ti, sid = interface.tinfo.copy(type), interface.tinfo.identifier(type)
        elif isinstance(type, types.integer) and interface.node.identifier(type) and Fhas_type_identifier(type):
            ti, sid = ti if hasattr(ti, 'get_type_by_tid') else idaapi.get_struc(type), type
        elif isinstance(type, structure_t):
            ti, sid = type.ptr, type.id
        elif hasattr(idaapi, 'struc_t') and isinstance(type, idaapi.struc_t):
            ti, sid = type, type.id
        elif hasattr(idaapi, 'get_struc') and isinstance(type, types.integer) and interface.node.identifier(type) and idaapi.get_struc(type):
            ti, sid = idaapi.get_struc(type), type
        else:
            raise E.InvalidParameterError(u"{:s}.netnode({!s}) : Unable to locate the type using an unsupported parameter type ({!s}).".format('.'.join([__name__, cls.__name__]), type, type.__class__))

        if not internal.netnode.name.has(sid):
            raise E.DisassemblerError(u"{:s}.netnode({:#x}) : Unable to return the name of the netnode for the specified structure ({:#x}).".format(__name__, sid, sid))
        return internal.netnode.name.get(sid)

class comment(object):
    """
    This namespace is just a wrapper around the comments for a structure. Since
    more recent versions of the disassembler (9.0) deprecate the structure api
    and remove it entirely, we capture the comment functionality in its own
    namespace so that we can exchange its implementation for one using the more
    recent type information api.
    """

    @classmethod
    def get(cls, type, repeatable=True):
        '''Return the `repeatable` or non-repeatable comment for the specified structure `type`.'''
        ti = idaapi.tinfo_t()
        Fhas_type_identifier = ti.get_type_by_tid if hasattr(ti, 'get_type_by_tid') else has
        if isinstance(type, idaapi.tinfo_t):
            ti, sid = interface.tinfo.copy(type), interface.tinfo.identifier(type)
        elif isinstance(type, types.integer) and interface.node.identifier(type) and Fhas_type_identifier(type):
            ti, sid = ti if hasattr(ti, 'get_type_by_tid') else idaapi.get_struc(type), type
        elif isinstance(type, structure_t):
            ti, sid = type.ptr, type.id
        elif hasattr(idaapi, 'struc_t') and isinstance(type, idaapi.struc_t):
            ti, sid = type, type.id
        elif hasattr(idaapi, 'get_struc') and isinstance(type, types.integer) and interface.node.identifier(type):
            ti, sid = idaapi.get_struc(type), type
        else:
            raise E.InvalidParameterError(u"{:s}.get({!s}, repeatable={!s}) : Unable to locate the type using an unsupported parameter type ({!s}).".format('.'.join([__name__, cls.__name__]), type, repeatable, type.__class__))

        # If the user gave us anything else other than a local type, then we
        # assume its a structure which requires us to the older structure API.
        if not isinstance(ti, idaapi.tinfo_t):
            res = idaapi.get_struc_cmt(sid, True if repeatable else False)
            return utils.string.of(res)

        # Otherwise, we need to go ahead and get the comment using the new API.
        if ti.get_type_rptcmt():
            res = ti.get_type_cmt() if repeatable else None
        else:
            res = ti.get_type_cmt() if not repeatable else None
        return utils.string.of(res)

    @classmethod
    def set(cls, type, string, repeatable=True):
        '''Apply the specified `string` as a `repeatable` or non-repeatable comment to the specified structure `type`.'''
        ti = idaapi.tinfo_t()
        Fhas_type_identifier = ti.get_type_by_tid if hasattr(ti, 'get_type_by_tid') else has
        if isinstance(type, idaapi.tinfo_t):
            ti, sid = interface.tinfo.copy(type), interface.tinfo.identifier(type)
        elif isinstance(type, types.integer) and interface.node.identifier(type) and Fhas_type_identifier(type):
            ti, sid = ti if hasattr(ti, 'get_type_by_tid') else idaapi.get_struc(type), type
        elif isinstance(type, structure_t):
            ti, sid = type.ptr, type.id
        elif hasattr(idaapi, 'struc_t') and isinstance(type, idaapi.struc_t):
            ti, sid = type, type.id
        elif hasattr(idaapi, 'get_struc') and isinstance(type, types.integer) and interface.node.identifier(type):
            ti, sid = idaapi.get_struc(type), type
        else:
            raise E.InvalidParameterError(u"{:s}.set({!s}, {!r}, repeatable={!s}) : Unable to locate the type using an unsupported parameter type ({!s}).".format('.'.join([__name__, cls.__name__]), type, string, repeatable, type.__class__))

        # Check which type we determined from the parameter. If it's not a local
        # type, then we need to use the older structure API.
        if not isinstance(ti, idaapi.tinfo_t):
            res, ok = idaapi.get_struc_cmt(sid, True if repeatable else False), idaapi.set_struc_cmt(sid, utils.string.to(string), True if repeatable else False)
            if not ok:
                raise E.DisassemblerError(u"{:s}.set({:#x}, {!r}, repeatable={!s}) : Unable to set the {:s} of the specified structure ({:#x}) to \"{:s}\".".format(__name__, sid, string, True if repeatable else False, 'repeatable comment' if repeatable else 'comment', sid, utils.string.escape(string, '"')))
            return utils.string.of(res)

        # If we don't have the easy way for modifying a comment, then we abort.
        elif not hasattr(ti, 'set_type_cmt'):
            raise E.UnsupportedVersion(u"{:s}.set({!s}, {!r}, repeatable={!s}) : Modifying the comment of a local type is not supported by your version of the disassembler ({!s}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(ti), string, repeatable, idaapi.__version__))

        # Otherwise, we need apply the given comment using the new API.
        res = ti.get_type_rptcmt() if repeatable else ti.get_type_cmt()
        ok = ti.set_type_cmt(utils.string.to(string), False if repeatable else True, 0)
        if ok != idaapi.TERR_OK:
            errname, errdesc = interface.tinfo.format_type_error(ok)
            description = "{:s} ({:s})".format(errname, errdesc) if errname and errdesc else errname if errname else "({:d})".format(ok)
            raise E.DisassemblerError(u"{:s}.set({:#x}, {!r}, repeatable={!s}) : Unable to set the {:s} of the specified structure ({:#x}) to \"{:s}\" due to error {!s}.".format(__name__, sid, string, True if repeatable else False, 'repeatable comment' if repeatable else 'comment', sid, utils.string.escape(string, '"'), description))
        return utils.string.of(res)

    @classmethod
    def remove(cls, type, repeatable=True):
        '''Removed the `repeatable` or non-repeatable comment from the specified structure `type`.'''
        ti = idaapi.tinfo_t()
        Fhas_type_identifier = ti.get_type_by_tid if hasattr(ti, 'get_type_by_tid') else has
        if isinstance(type, idaapi.tinfo_t):
            ti, sid = interface.tinfo.copy(type), interface.tinfo.identifier(type)
        elif isinstance(type, types.integer) and interface.node.identifier(type) and Fhas_type_identifier(type):
            ti, sid = ti if hasattr(ti, 'get_type_by_tid') else idaapi.get_struc(type), type
        elif isinstance(type, structure_t):
            ti, sid = type.ptr, type.id
        elif hasattr(idaapi, 'struc_t') and isinstance(type, idaapi.struc_t):
            ti, sid = type, type.id
        elif hasattr(idaapi, 'get_struc') and isinstance(type, types.integer) and interface.node.identifier(type):
            ti, sid = idaapi.get_struc(type), type
        else:
            raise E.InvalidParameterError(u"{:s}.remove({!s}, repeatable={!s}) : Unable to locate the type using an unsupported parameter type ({!s}).".format('.'.join([__name__, cls.__name__]), type, repeatable, type.__class__))

        # If we didn't get a type, then we're supposed to use the old api.
        if not isinstance(ti, idaapi.tinfo_t):
            res, ok = idaapi.get_struc_cmt(sid, True if repeatable else False), idaapi.set_struc_cmt(sid, utils.string.to(u''), True if repeatable else False)
            if not ok:
                raise E.DisassemblerError(u"{:s}.remove({:#x}, {!s}) : Unable to remove the {:s} from the specified structure ({:#x}).".format(__name__, sid, True if repeatable else False, 'repeatable comment' if repeatable else 'comment', sid))
            return utils.string.of(res)

        # If we don't have the easy way for removing a comment, then we abort.
        elif not hasattr(ti, 'set_type_cmt'):
            raise E.UnsupportedVersion(u"{:s}.remove({!s}, repeatable={!s}) : Removing the comment of a local type is not supported by your version of the disassembler ({!s}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(ti), repeatable, idaapi.__version__))

        # Otherwise, we need clear the existing comment using the new API.
        res = ti.get_type_rptcmt() if repeatable else ti.get_type_cmt()
        ok = ti.set_type_cmt(utils.string.to(''), False if repeatable else True, 0)
        if ok != idaapi.TERR_OK:
            errname, errdesc = interface.tinfo.format_type_error(ok)
            description = "{:s} ({:s})".format(errname, errdesc) if errname and errdesc else errname if errname else "({:d})".format(ok)
            raise E.DisassemblerError(u"{:s}.remove({:#x}, repeatable={!s}) : Unable to clear the {:s} of the specified structure ({:#x}) due to error {!s}.".format(__name__, sid, True if repeatable else False, 'repeatable comment' if repeatable else 'comment', sid, description))
        return utils.string.of(res)

class xref(object):
    """
    This namespace is a placeholder for some of the functions that
    are needed for returning and navigating any cross-references
    to addresses, structures, or their members.
    """
    @classmethod
    def up(cls, ea):
        '''Return all of the addresses that reference the address `ea`.'''
        ea, xiterate = interface.address.inside(ea), interface.xref.to
        for xr, iscode, xrtype in xiterate(ea):
            if not(iscode and xrtype == idaapi.fl_F):
                yield xr
            continue
        return

    @classmethod
    def down(cls, ea):
        '''Return all of the addresses that are referred by the address `ea`.'''
        ea, xiterate = interface.address.inside(ea), interface.xref.of
        for xr, iscode, xrtype in xiterate(ea):
            if not(iscode and xrtype == idaapi.fl_F):
                yield xr
            continue
        return

    @classmethod
    def structure(cls, type):
        '''Yield each structure member or reference that uses the specified structure `type`.'''
        ti = idaapi.tinfo_t()
        Fhas_type_identifier = ti.get_type_by_tid if hasattr(ti, 'get_type_by_tid') else has
        if isinstance(type, idaapi.tinfo_t):
            ti, sid = interface.tinfo.copy(type), interface.tinfo.identifier(type)
        elif isinstance(type, types.integer) and interface.node.identifier(type) and Fhas_type_identifier(type):
            ti, sid = ti if hasattr(ti, 'get_type_by_tid') else idaapi.get_struc(type), type
        elif isinstance(type, structure_t):
            ti, sid = type.ptr, type.id
        elif hasattr(idaapi, 'struc_t') and isinstance(type, idaapi.struc_t):
            ti, sid = type, type.id
        elif hasattr(idaapi, 'get_struc') and isinstance(type, types.integer) and interface.node.identifier(type) and idaapi.get_struc(type):
            ti, sid = idaapi.get_struc(type), type
        else:
            raise E.InvalidParameterError(u"{:s}.structure({!s}) : Unable to locate the type using an unsupported parameter type ({!s}).".format('.'.join([__name__, cls.__name__]), type, type.__class__))

        # Use the type to figure which function to use. This returns a generator
        # that we can use to iterate through and collect all the references.
        v9, iterable = (True, interface.xref.typeinfo(ti)) if isinstance(ti, idaapi.tinfo_t) else (False, interface.xref.structure(ti))
        for offset, reference_or_member in iterable:
            if isinstance(reference_or_member, interface.refbase_t):
                reference = reference_or_member
                yield reference

            # If we're using a type, then this is a tuple containing the
            # information needed to select the specified type member. However,
            # if the tuple length is less than 4, then frames are still using
            # the old structure api. So, we pass these through to the last case.
            elif v9:
                tinfo, mindex, udm = reference_or_member
                owner = structure_t(tinfo, offset=offset) if offset else structure_t(tinfo)
                yield owner.members[mindex] if v9members.has_index(tinfo, mindex) else owner

            # Otherwise it is a tuple for a structure alias or a member, and we
            # need to use it to yield a structure_t or member_t with the index.
            else:
                mowner, mcandidate = reference_or_member
                mindex = -1 if mcandidate is None else members.index(mowner, mcandidate)
                owner = structure_t(mowner, offset=offset) if offset else structure_t(mowner)
                yield owner if mcandidate is None else owner.members[mindex]
            continue
        return

class v9member(object):
    """
    This preliminary namespace is similar to the `member` namespace with the
    primary difference being that this uses the v9 api. The other difference is
    that since v9 changes the meaning of the member offset and size from bytes
    to bits, we also calculate everything using bits.
    """

    # FIXME: Of course, the udt_type_data_t and udm_t are not referenced counted
    #        properly and can go out of scope. I complained about this and how
    #        certain types can be lost to igor, but he didn't believe me...
    #        pretty much saying that my email was too long and he didn't bother.

    @classmethod
    def format_unknown_args(cls, *args, **caller):
        '''Return the specified caller function rendered as a string that can be used for emitting messages to the user.'''
        prefix = caller.get('caller', [__name__, cls.__name__, 'format'])
        caller_args = caller.get('args', [])
        prefix_format = u"{:s}({{!s}}{{!s}})".format('.'.join(prefix))
        iterable = (("{!r}".format(arg) if isinstance(arg, types.string) else interface.tinfo.quoted(arg) if isinstance(arg, idaapi.tinfo_t) else "{!s}".format(arg)) for arg in args)
        formatted_args = ', '.join(iterable)
        if isinstance(caller_args, types.string):
            return prefix_format.format(formatted_args, ", {:s}".format(caller_args) if caller_args else '')
        extra_args = [("{:d}".format(arg) if isinstance(arg, types.integer) else interface.tinfo.quoted(arg) if isinstance(arg, idaapi.tinfo_t) else "{!s}".format(arg)) for arg in caller_args]
        return prefix_format.format(formatted_args, ", {:s}".format(', '.join(extra_args)) if extra_args else '')

    @classmethod
    def format_args(cls, *args, **caller):
        '''Return the specified caller function and arguments for selecting a member rendered as a string.'''
        udm_t = idaapi.udt_member_t if idaapi.__version__ < 8.4 else idaapi.udm_t
        prefix = caller.get('caller', [__name__, cls.__name__, 'format'])
        caller_args = caller.get('args', '')
        prefix_format = u"{:s}({{!s}}{{!s}})".format('.'.join(prefix))

        # Render any of the extra arguments we were given.
        extra_args = caller_args
        if not isinstance(extra_args, types.string):
            rendered = []
            for arg in extra_args:
                if isinstance(arg, types.integer):
                    string = "{:d}".format(arg)
                elif isinstance(arg, idaapi.tinfo_t):
                    string = interface.tinfo.quoted(arg)
                else:
                    string = "{!s}".format(arg)
                rendered.append(string)
            extra_args = ', '.join(rendered)

        # Get the member information using a member identifier.
        if len(args) == 1:
            [mid] = args
            formatted_args = "{:#x}".format(mid)
            return prefix_format.format(formatted_args, ", {:s}".format(extra_args) if extra_args else '')

        # Try using a type (identifier or `tinfo_t`) and its udm index.
        elif len(args) == 2 and isinstance(args[-1], (types.integer, types.none)):
            [type, mindex] = args
            tinfo = idaapi.tinfo_t()
            Fhas_type_identifier = tinfo.get_type_by_tid if hasattr(tinfo, 'get_type_by_tid') else has
            if isinstance(type, idaapi.tinfo_t):
                tinfo = interface.tinfo.copy(type)
            elif isinstance(type, types.integer) and interface.node.identifier(type) and Fhas_type_identifier(type):
                tinfo = tinfo if hasattr(tinfo, 'get_type_by_tid') else interface.tinfo.for_identifier(type)
            elif isinstance(type, types.integer):
                iterable = ["{:#x}".format(type), "{!s}".format(None) if mindex in {None, idaapi.BADADDR} else "{:d}".format(mindex)]
                raise E.DisassemblerError(u"{:s} : Unable to find the type for the specified identifier ({:#x}).".format(prefix_format.format(', '.join(iterable), ", {:s}".format(extra_args) if extra_args else ''), type))
            else:
                iterable = ["{:#x}".format(type), "{!s}".format(None) if mindex in {None, idaapi.BADADDR} else "{:d}".format(mindex)]
                raise E.InvalidParameterError(u"{:s} : Unable to find the type using an unsupported parameter ({!s}).".format(prefix_format.format(', '.join(iterable), ", {:s}".format(extra_args) if extra_args else ''), "{:#x}".format(type) if isinstance(type, types.integer) else "{!r}".format(type)))
            formatted_args = ', '.join([interface.tinfo.quoted(tinfo), "{!s}".format(mindex) if mindex in {None, idaapi.BADADDR} else "{:d}".format(mindex)])
            return prefix_format.format(formatted_args, ", {:s}".format(extra_args) if extra_args else '')

        # Try using a type and the udm offset for the member.
        elif len(args) == 2 and isinstance(args[-1], udm_t):
            [type, udm] = args
            tinfo = interface.tinfo.copy(type)
            formatted_args = ', '.join([interface.tinfo.quoted(tinfo), "{!r}".format(utils.string.of(udm.name)) if union(tinfo) else "{:#x}".format(udm.offset)])
            return prefix_format.format(formatted_args, ", {:s}".format(extra_args) if extra_args else '')

        # If we couldn't figure out what the arguments mean, then just give up.
        iterable = (("{!r}".format(arg) if isinstance(arg, types.string) else interface.tinfo.quoted(arg) if isinstance(arg, idaapi.tinfo_t) else "{!s}".format(arg)) for arg in args)
        formatted_args = ', '.join(iterable)
        caller_format = prefix_format.format(formatted_args, ", {:s}".format(extra_args) if extra_args else '')
        raise E.InvalidParameterError(u"{:s} : Unable to find the member using the specified parameters.".format(caller_format))

    @classmethod
    def has(cls, mid):
        '''Return whether a member with the specified `mid` exists within the database.'''
        udm_t = idaapi.udt_member_t if idaapi.__version__ < 8.4 else idaapi.udm_t
        tinfo, utd, udm = idaapi.tinfo_t(), idaapi.udt_type_data_t(), udm_t()

        # If we can't get information about the type, then assume that it
        # doesn't exist.
        if not hasattr(tinfo, 'get_type_by_tid'):
            return member.has(mid)
        elif not tinfo.get_type_by_tid(mid):
            return False
        elif not tinfo.is_udt():
            return False
        elif not tinfo.get_udt_details(utd):
            return False

        # Now that we have the type for the identifier, then we can search it
        # for the member identifier. A valid index means that it was found.
        udm = udm_t()
        mindex = tinfo.get_udm_by_tid(udm, mid)
        return 0 <= mindex < utd.size()

    @classmethod
    def index(cls, *args):
        '''Return the index of the specified member.'''
        _, mindex, _ = v9members.by(*args, caller=[__name__, cls.__name__, 'by'])
        return mindex

    @classmethod
    def has_name(cls, *args, **offset):
        '''Return whether the `name` of the specified member is user-defined.'''
        [type] = args[:1]
        if len(args) > 1 and isinstance(type, idaapi.tinfo_t):
            args, names = args[:2], args[2:]
        elif isinstance(type, types.integer) and interface.node.identifier(type):
            args, names = args[:1], args[1:]
        elif isinstance(type, membertypes):
            args, names = args[:1], args[1:]
        else:
            args, names = args, ()

        # Now that we've sliced out our parameters, we can use them to get the
        # member that the caller specified.
        tinfo, mindex, udm = v9members.by(*args, caller=[__name__, cls.__name__, 'has_name'])
        mid, mname = interface.tinfo.member_identifier(tinfo, mindex), utils.string.of(udm.name)
        Fis_gap = operator.methodcaller('is_gap') if hasattr(udm, 'is_gap') else utils.fconstant(False)

        # If we were given an explicit offset, then save it for when we
        # calculate the name. We also pack the member name so we need it.
        iterable = (offset[key] for key in ['offset'] if key in offset)
        moffset = next(iterable, None)
        name = interface.tuplename(*names) if names else (mname or '')

        # If the member is a gap (v9 api), then we act as if there's no name
        # applied. This is different from the disassembler, because in the v9
        # api all the members are contiguous and given a default name.
        if Fis_gap(udm):
            return False

        # If the type is not a function frame, then we only need to check that
        # the name matches directly with "field_%X".
        if not frame(tinfo):
            field, suffix = name.split('_', 1) if '_' in name else (name, '')
            bytes, _ = (moffset, 0) if moffset is not None else (mindex, 0) if union(tinfo) else divmod(udm.offset, 8)
            expected = "{:x}".format(bytes)
            return (field, suffix.lower()) != ('field', expected)

        # If we're using earlier than 8.5, then we can just use the older
        # `member` namespace to figure out whether a frame member is named.
        if idaapi.__version__ < 8.5:
            caller_format = cls.format_args(*args, caller=[__name__, cls.__name__, 'has_name'])
            packed = idaapi.get_member_by_id(mid)
            if not(packed):
                raise E.MemberNotFoundError(u"{:s} : Unable to find the frame member with the specified identifier ({:#x}).".format(caller_format, mid))
            mptr, fullname, sptr = packed
            return member.has_name(mptr, *names, **offset)

        # We can start out by checking that the member name is not one of the
        # names that we can check using the v9 api.
        if idaapi.is_anonymous_member_name(name) or udm.is_special_member() or udm.is_retaddr() or udm.is_savregs():
            return False

        # Now we need to figure out the function and boundaries of the frame so
        # that we can distinguish between variables, args, and preserved regs.
        ea = tinfo.get_frame_func() if hasattr(tinfo, 'get_frame_func') else idaapi.BADADDR

        # If we couldn't get the function or its frame, then do a prefix check
        # to determine if it has a custom name.
        fn = idaapi.get_func(ea)
        if ea == idaapi.BADADDR or not fn:
            return any(name.startswith(prefix) for prefix in {'arg_', 'var_'})

        # Otherwise, we will need to calculate the default name and compare it
        # ourselves using the member offset converted from bits to bytes.
        bytes, _ = divmod(udm.offset, 8) if moffset is None else (moffset, 0)
        args, frsize = idaapi.frame_off_args(fn), fn.frsize
        var, suffix = name.split('_', 1) if '_' in name else (name, '')
        prefix, expected = ('var', "{:x}".format(frsize - bytes)) if bytes < args else ('arg', "{:x}".format(bytes - args))
        return (var, suffix.lower()) != (prefix, expected)

    @classmethod
    def get_name(cls, *args):
        '''Return the name of the specified member as a string.'''
        tinfo, mindex, udm = v9members.by(*args, caller=[__name__, cls.__name__, 'get_name'])
        return utils.string.of(udm.name)

    @classmethod
    def fullname(cls, *args):
        '''Return the full name of the specified member as a string.'''
        tinfo, mindex, udm = v9members.by(*args, caller=[__name__, cls.__name__, 'fullname'])
        tname, mname = naming.get(tinfo), udm.name
        return '.'.join(map(utils.string.of, [tname, mname]))

    @classmethod
    def set_name(cls, *args):
        '''Set the name of the specified member to a string and return the original name.'''
        tinfo, mindex, udm = v9members.by(*args[:-1], caller=[__name__, cls.__name__, 'set_name'], args="{!r}".format(*args[-1:]))
        tname, mname = naming.get(tinfo), udm.name
        fullname = '.'.join(map(utils.string.of, [tname, mname]))

        # Extract the string from the specified parameters.
        mid, res = interface.tinfo.member_identifier(tinfo, mindex), args[-1]
        string = interface.tuplename(*res) if isinstance(res, types.ordered) else res
        caller_format = cls.format_args(*args[:-1], caller=[__name__, cls.__name__, 'set_name'], args=["{!r}".format(string)])

        # If we don't have the easy way for renaming a member, then abort here.
        if not hasattr(tinfo, 'rename_udm'):
            raise E.UnsupportedVersion(u"{:s} : Renaming the member of a local type is not supported by your version of the disassembler ({!s}).".format(caller_format, idaapi.__version__))

        # If this is a special member, then complain since modifying the name
        # changes the member to being non-special for some reason.
        elif frame(tinfo) and (udm.is_special_member() or udm.is_retaddr() or udm.is_savregs()):
            mdescr = "index ({:d})".format(udm.offset) if union(tinfo) else "offset ({:#x})".format(udm.offset)
            logging.warning(u"{:s} : Modifying the name for the special member \"{:s}\" at {:s} will unfortunately demote its special properties.".format(caller_format, utils.string.escape(utils.string.of(fullname), '"'), mdescr))

        # Modify the characters in the name so that they correspond to the
        # character set that is available for a structure/union member.
        ida_string = utils.string.to(string)
        res = interface.name.member(ida_string[:])
        if ida_string and ida_string != res:
            logging.info(u"{:s} : Stripping invalid characters from desired {:s} member name \"{:s}\" resulted in \"{:s}\".".format(caller_format, 'union' if union(tinfo) else 'frame' if frame(tinfo) else 'structure', utils.string.escape(string, '"'), utils.string.escape(utils.string.of(res), '"')))
            ida_string = res

        # Now we can actually rename the member using v9's `tinfo_t.rename_udm`.
        terr = tinfo.rename_udm(mindex, ida_string, getattr(idaapi, 'ETF_FORCENAME', 0x20))
        if terr != idaapi.TERR_OK:
            errname, errdesc = interface.tinfo.format_type_error(terr)
            description = "{:s} ({:s})".format(errname, errdesc) if errname and errdesc else errname if errname else "({:d})".format(terr)
            raise E.DisassemblerError(u"{:s} : Unable to assign the specified name \"{:s}\" to the {:s} member \"{:s}\" due to error {:s}.".format(caller_format, utils.string.escape(utils.string.of(ida_string), '"'), 'union' if union(tinfo) else 'frame' if frame(tinfo) else 'structure', utils.string.escape(fullname, '"'), description))

        # FIXME: Verify that the name was actually assigned by fetching the type
        #        and its members again.
        return mname

    @classmethod
    def remove_name(cls, *args):
        '''Reset the name for the specified member specified by `mid` and return the original name.'''
        tinfo, mindex, udm = v9members.by(*args, caller=[__name__, cls.__name__, 'remove_name'])
        tname, mname = naming.get(tinfo), udm.name
        fullname = '.'.join(map(utils.string.of, [tname, mname]))
        default = cls.default_name(tinfo, mindex)
        return cls.set_name(tinfo, mindex, default)

    @classmethod
    def default_name(cls, *args):
        '''Return the default name for the member given by `mid` at the given byte `offset` if provided.'''
        utd = idaapi.udt_type_data_t()

        # If we were given 3 parameters (type and member index), then check if
        # the user specified an invalid member index so that we can calculate
        # the name without the member.
        if len(args) == 3 and isinstance(args[1], types.integer) and args[1] < 0:
            type, mindex, moffset = args
            tinfo = interface.tinfo.copy(type)
            if not tinfo.get_udt_details(utd):
                caller_format = cls.format_args(*args[:2], caller=[__name__, cls.__name__, 'default_name'], args=["{:+#x}".format(moffset)])
                raise E.DisassemblerError(u"{:s} : Unable to get the details for the specified type ({:#x}).".format(caller_format, interface.tinfo.identifier(tinfo)))
            udm, offset = None, abs(mindex) if union(tinfo) else int(moffset)
            mid, tname, mname = idaapi.BADNODE, naming.get(tinfo), None

        # If we weren't given a member, then we need to figure it out ourselves.
        elif len(args) in {2, 3} and args[1] in {None, idaapi.BADADDR} and isinstance(args[0], (idaapi.tinfo_t, types.integer)):
            tinfo = idaapi.tinfo_t()
            Fhas_type_identifier = tinfo.get_type_by_tid if hasattr(tinfo, 'get_type_by_tid') else has
            if isinstance(args[0], idaapi.tinfo_t):
                tinfo = interface.tinfo.copy(*args[:1])
            elif isinstance(args[0], types.integer) and interface.node.identifier(args[0]) and Fhas_type_identifier(args[0]):
                tinfo = tinfo if hasattr(tinfo, 'get_type_by_tid') else interface.tinfo.for_identifier(args[0])
            elif isinstance(args[0], types.integer):
                caller_format = cls.format_args(*args[:2], caller=[__name__, cls.__name__, 'default_name'], args=["{:+#x}".format(*args[2:])] if len(args) > 2 else [])
                raise E.DisassemblerError(u"{:s} : Unable to find the type for the specified identifier ({:#x}).".format(caller_format, args[0]))
            else:
                caller_format = cls.format_args(*args[:2], caller=[__name__, cls.__name__, 'default_name'], args=["{:+#x}".format(*args[2:])] if len(args) > 2 else [])
                raise E.InvalidParameterError(u"{:s} : Unable to find the type using an unsupported parameter ({!s}).".format(caller_format, "{:#x}".format(args[0]) if isinstance(args[0], types.integer) else "{!r}".format(args[0])))

            if not tinfo.get_udt_details(utd):
                caller_format = cls.format_args(*args[:2], caller=[__name__, cls.__name__, 'default_name'], args=["{:+#x}".format(*args[2:])] if len(args) > 2 else [])
                raise E.DisassemblerError(u"{:s} : Unable to get the details for the specified type ({:#x}).".format(caller_format, interface.tinfo.identifier(tinfo)))

            size = utd.size() if union(tinfo) else interface.tinfo.size(tinfo)
            offset = size if len(args) == 2 else int(args[-1])

        # Otherwise we were only given the type and member information, so we'll
        # need to calculate the member offset ourselves. In case we were given
        # an offset, then cull it out since the member index was specified.
        elif (len(args) == 1 and isinstance(args[0], types.integer) and interface.node.identifier(args[0])) or (len(args) == 2 and isinstance(args[0], idaapi.tinfo_t)):
            tinfo, mindex, udm = v9members.by(*args, caller=[__name__, cls.__name__, 'default_name'])
            offset, _ = (mindex, 0) if union(tinfo) else divmod(udm.offset, 8) if udm else (tinfo.get_size(), 0)
            mid, tname, mname = interface.tinfo.member_identifier(tinfo, mindex), naming.get(tinfo), utils.string.of(udm.name)

        elif (len(args) == 2 and isinstance(args[0], types.integer) and interface.node.identifier(args[0])) or (len(args) == 3 and isinstance(args[0], idaapi.tinfo_t)):
            tinfo, mindex, udm = v9members.by(*args[:-1], caller=[__name__, cls.__name__, 'default_name'], args=["{:#x}".format(*args[-1:])])
            mid, tname, mname = interface.tinfo.member_identifier(tinfo, mindex), naming.get(tinfo), utils.string.of(udm.name)
            [offset] = args[-1:]

        else:
            descriptions = [("{:d}".format(arg) if isinstance(arg, types.integer) else "{!r}".format(arg)) for arg in args]
            caller_format = cls.format_unknown_args(*args, caller=[__name__, cls.__name__, 'default_name'])
            raise E.InvalidParameterError(u"{:s} : An unexpected number of parameters ({:d}) were specified.".format(caller_format, len(descriptions)))

        # Define some format specifiers that we can use for each field type.
        fmtVar, fmtArg, fmtField = (fmt.format for fmt in ["var_{:X}", "arg_{:X}", "field_{:X}"])
        specials = [' s', ' r'] if idaapi.__version__ < 8.5 else ['__saved_registers', '__return_address']
        fmtSpecial_s, fmtSpecial_r = (utils.fconstant(format) for format in specials)

        # Now we can check to see if there's a function associated with this
        # type, because if it isn't then we can just use our formats for it.
        ea = tinfo.get_frame_func() if hasattr(tinfo, 'get_frame_func') else idaapi.BADADDR
        fn, count = idaapi.get_func(ea), utd.size()
        if ea == idaapi.BADADDR or not fn:
            moffset = int(offset)
            return fmtField(abs(moffset) if union(tinfo) else moffset)

        # Now we need to figure out where our member is. If it's within the
        # `func_t.frsize`, then we're a "var_" relative to `func_t.frsize`.
        moff = offset
        if moff < fn.frsize:
            fmt, moffset = fmtVar, fn.frsize - moff

        # If it's within `func_t.frregs`, then we're a special " s" name.
        elif moff < idaapi.frame_off_retaddr(fn):
            fmt, moffset = fmtSpecial_s, None

        # If it's at the saved registers, then we're a special " r" name.
        elif moff < idaapi.frame_off_args(fn):
            fmt, moffset = fmtSpecial_r, None

        # Anything else should be an argument that is relative to the sum
        # of all the segments we chopped out. So we will use "arg_" here.
        elif moff < idaapi.frame_off_args(fn) + fn.argsize:
            fmt, moffset = fmtArg, moff - idaapi.frame_off_args(fn)

        # Anything else though...is a bug, it shouldn't happen unless IDA is not
        # actually populating the fields correctly (looking at you x64). So, lets
        # just be silently pedantic here.
        else:
            fmt, moffset = fmtArg, moff - idaapi.frame_off_args(fn)
            mdescr = "index ({:d})".format(offset) if union(tinfo) else "offset ({:#x})".format(moff)
            caller_format = cls.format_args(*args[:2], caller=[__name__, cls.__name__, 'default_name'], args=["{:+#x}".format(moffset)])
            logging.debug(u"{:s} : Treating the name for the member at {:s} as an argument due to its location ({:#x}) being outside of the frame ({:#x}).".format(caller_format, mdescr, moff, sum([idaapi.frame_off_args(fn), fn.argsize])))

        # We have our formatter and translated offset, so we can simply return it.
        return fmt(moffset)

    @classmethod
    def get_type(cls, *args):
        '''Return the pythonic type of the specified member translated to the given `offset`.'''
        if len(args) in {1, 2} and isinstance(args[0], internal.types.integer):
            args, [offset] = args[:1], [None] if len(args) < 2 else map(int, args[-1:])
        elif len(args) in {2, 3}:
            args, [offset] = args[:2], [None] if len(args) < 3 else map(int, args[-1:])
        else:
            caller_format = cls.format_unknown_args(*args, caller=[__name__, cls.__name__, 'get_type'])
            raise E.InvalidParameterError(u"{:s} : Unable to find the member using an unsupported number of parameters.".format(caller_format))

        # Figure out the member and extract its type so that we can convert it
        # to a pythonic type using the `interface.typemap` namespace.
        tinfo, mindex, udm = v9members.by(*args, caller=[__name__, cls.__name__, 'get_type'], args=[] if offset is None else ["{:#x}".format(offset)])
        mbitoffset, mtype, mid = udm.offset, interface.tinfo.copy(udm.type), interface.tinfo.member_identifier(tinfo, mindex)
        moffset = mbitoffset if offset is None else offset
        return interface.typemap.dissolvetype(mid, mtype, moffset)

    @classmethod
    def set_type(cls, *args):
        '''Apply the pythonic `type` at the given `offset` to the specified member.'''
        if len(args) in {2, 3} and isinstance(args[0], internal.types.integer):
            args, [type, offset] = args[:1], itertools.chain(args[1:], [0]) if len(args) < 3 else args[1:]
        elif len(args) in {3, 4}:
            args, [type, offset] = args[:2], itertools.chain(args[2:], [0]) if len(args) < 4 else args[2:]
        else:
            caller_format = cls.format_unknown_args(*args, caller=[__name__, cls.__name__, 'set_type'])
            raise E.InvalidParameterError(u"{:s} : Unable to find the member using an unsupported number of parameters.".format(caller_format))

        # Get the information about the member prior to modifying its type.
        tinfo, mindex, udm = v9members.by(*args, caller=[__name__, cls.__name__, 'set_type'], args=["{:#x}".format(offset)])
        moffset, mtype, mid = udm.offset, interface.tinfo.copy(udm.type), interface.tinfo.member_identifier(tinfo, mindex)

        # If we don't have a way of setting a type, then throw an exception.
        if not hasattr(tinfo, 'set_udm_type'):
            caller_format = cls.format_args(*args, caller=[__name__, cls.__name__, 'set_type'], args=["{!s}".format(type), "{:#x}".format(offset)])
            raise E.UnsupportedVersion(u"{:s} : Changing the type of a member for a local type is not supported by your version of the disassembler ({!s}).".format(caller_format, idaapi.__version__))

        # Convert the pythonic type that we received into a regular type that we
        # can apply to the structure member being modified. Afterwards, we can
        # dissolve the previous type before its representation is replaced.
        ti = interface.typemap.resolvetype(type)
        result = interface.typemap.dissolvetype(mid, mtype, moffset)

        # A type can't describe a string, so the representation of a member has
        # the string type, which `typemap.resolve` gives us for a string type.
        Fstring = lambda item: Fstring(item[0]) if isinstance(item, types.list) and item else item is not None and getattr(item, '__hash__', None) and item in interface.typemap.stringmap
        representation = idaapi.value_repr_t()

        # If the pythonic type is a string, then use its string type for the
        # representation. Otherwise, the representation that we use is empty.
        if Fstring(type):
            _, strtype, _ = interface.typemap.resolve(type)
            representation.set_vtype(idaapi.FRB_STRLIT)
            representation.strtype = strtype

        # The type keeps the representation, so we update it first while the
        # member index is valid. We only need to clear a string representation.
        terr = tinfo.set_udm_repr(mindex, representation) if Fstring(type) or udm.repr.get_vtype() == idaapi.FRB_STRLIT else idaapi.TERR_OK

        # If we couldn't update the representation, then we can't continue.
        if terr != idaapi.TERR_OK:
            errname, errdesc = interface.tinfo.format_type_error(terr)
            description = "{:s} ({:s})".format(errname, errdesc) if errname and errdesc else errname if errname else "({:d})".format(terr)
            caller_format = cls.format_args(*args, caller=[__name__, cls.__name__, 'set_type'], args=["{!s}".format(type), "{:#x}".format(offset)])
            raise E.DisassemblerError(u"{:s} : Unable to update the representation of the {:s} member \"{:s}\" for the specified type ({!s}) due to error {:s}.".format(caller_format, 'union' if union(tinfo) else 'frame' if frame(tinfo) else 'structure', utils.string.escape(cls.fullname(tinfo, mindex), '"'), type, description))

        # Now we can apply the type to the member and return the previous one.
        cls.set_typeinfo(tinfo, mindex, ti)
        return result

    @classmethod
    def has_typeinfo(cls, *args):
        '''Return whether there is type information applied to the specified member.'''
        tinfo, mindex, udm = v9members.by(*args, caller=[__name__, cls.__name__, 'has_typeinfo'])
        Fis_gap = operator.methodcaller('is_gap') if hasattr(udm, 'is_gap') else utils.fconstant(False)

        # XXX: in later versions of the disassembler, all members will have the
        #      type information unless the member is a gap. so, we only return
        #      true if it is not a gap and not a primitive type.

        ti = interface.tinfo.copy(udm.type)
        return False if Fis_gap(udm) or interface.tinfo.primitive(ti) else True

    @classmethod
    def get_typeinfo(cls, *args):
        '''Return the type information of the specified member.'''
        tinfo, mindex, udm = v9members.by(*args, caller=[__name__, cls.__name__, 'get_typeinfo'])
        ti = interface.tinfo.copy(udm.type)
        return ti

    @classmethod
    def set_typeinfo(cls, *args, **flags):
        '''Apply the type information in `info` to the specified member using the given `flags`.'''
        withflags = flags.pop('flags', getattr(idaapi, 'ETF_COMPATIBLE', 8))
        if len(args) not in {2, 3}:
            iterable = itertools.chain(["flags={:#x}".format(withflags)], [utils.string.kwargs(flags)] if flags else [])
            caller_format = cls.format_unknown_args(*args, caller=[__name__, cls.__name__, 'set_typeinfo'], args=[arg for arg in iterable])
            raise E.InvalidParameterError(u"{:s} : Unable to find the member using an unsupported number of parameters.".format(caller_format))

        # Extract the parameters and the type that we're going to apply.
        [info], args = args[-1:], args[:-1]
        ti = info if isinstance(info, idaapi.tinfo_t) else interface.tinfo.parse(None, info, idaapi.PT_SIL)
        mowner, mindex, udm = v9members.by(*args, caller=[__name__, cls.__name__, 'set_typeinfo'])
        iterable = itertools.chain([interface.tinfo.quoted(info) if isinstance(info, idaapi.tinfo_t) else "{!r}".format(info), "flags={:#x}".format(withflags)], [utils.string.kwargs(flags)] if flags else [])
        caller_format = cls.format_args(*args, caller=[__name__, cls.__name__, 'set_typeinfo'], args=[arg for arg in iterable])

        # If there is no easy way to set a type, then abort everything here.
        if not hasattr(mowner, 'set_udm_type'):
            raise E.UnsupportedVersion(u"{:s} : Changing the type of a member for a local type is not supported by your version of the disassembler ({!s}).".format(caller_format, idaapi.__version__))

        # If we couldn't parse the type we were given, then complain and abort.
        elif not ti:
            raise E.InvalidTypeOrValueError(u"{!s} : Unable to parse the specified type declaration ({!r}) to assign to the {:s} member.".format(caller_format, info, 'union' if union(mowner) else 'frame' if frame(mowner) else 'structure'))

        # Now we can just use the parent type to change the member's type.
        res, terr = interface.tinfo.copy(udm.type), mowner.set_udm_type(mindex, ti, withflags)
        if terr != idaapi.TERR_OK:
            errname, errdesc = interface.tinfo.format_type_error(terr)
            description = "{:s} ({:s})".format(errname, errdesc) if errname and errdesc else errname if errname else "({:d})".format(terr)
            raise E.DisassemblerError(u"{!s} : Unable to assign the specified type {:s} to the {:s} member \"{:s}\" due to error {:s}.".format(caller_format, interface.tinfo.quoted(ti), 'union' if union(mowner) else 'frame' if frame(mowner) else 'structure', utils.string.escape(cls.fullname(mowner, mindex), '"'), description))
        return res

    @classmethod
    def remove_typeinfo(cls, *args):
        '''Remove the type information from the specified type member.'''
        tinfo, mindex, udm = v9members.by(*args, caller=[__name__, cls.__name__, 'remove_typeinfo'])
        caller_format = cls.format_args(*args, caller=[__name__, cls.__name__, 'remove_typeinfo'])

        # If we don't have an easy way of setting the member type, then abort.
        if not hasattr(tinfo, 'set_udm_type'):
            raise E.UnsupportedVersion(u"{:s} : Removing the type of a member for a local type is not supported by your version of the disassembler ({!s}).".format(caller_format, idaapi.__version__))

        # Now that we have the member, we need to extract its type and reduce it
        # down to a disassembler native type. A native type has some different
        # semantics compared to a compiler type.
        ti = interface.tinfo.copy(udm.type)
        reduced = interface.tinfo.reduce(ti)
        mfullname, flags = cls.fullname(tinfo, mindex), 0

        # Finally we can just apply the reduced type back to the member.
        res, terr = ti, tinfo.set_udm_type(mindex, reduced, flags)
        if terr != idaapi.TERR_OK:
            errname, errdesc = interface.tinfo.format_type_error(terr)
            description = "{:s} ({:s})".format(errname, errdesc) if errname and errdesc else errname if errname else "({:d})".format(terr)
            raise E.DisassemblerError(u"{:s} : Unable to remove the type {:s} from the {:s} member \"{:s}\" with type {:s} due to error {:s}.".format(caller_format, interface.tinfo.quoted(ti), 'union' if union(tinfo) else 'frame' if frame(tinfo) else 'structure', utils.string.escape(mfullname, '"'), interface.tinfo.quoted(reduced), description))
        return res

    @classmethod
    def get_comment(cls, *args):
        '''Return the comment from the specified member as a string.'''
        if len(args) in {1, 2} and isinstance(args[0], internal.types.integer):
            args, [repeatable] = args[:1], args[1:] or [None]
        elif len(args) in {2, 3}:
            args, [repeatable] = args[:2], args[2:] or [None]
        else:
            caller_format = cls.format_unknown_args(*args, caller=[__name__, cls.__name__, 'get_comment'], args=[] if repeatable is None else ["{!s}".format(repeatable)])
            raise E.InvalidParameterError(u"{:s} : Unable to find the member using an unsupported number of parameters.".format(caller_format))

        # Now we can grab the specified member and figure out what type of
        # comment it is so that we can return the correct string.
        tinfo, mindex, udm = v9members.by(*args, caller=[__name__, cls.__name__, 'get_comment'], args=[] if repeatable is None else ["{!s}".format(repeatable)])
        if repeatable is None:
            return utils.string.of(udm.cmt)
        elif repeatable and not udm.is_regcmt():
            return utils.string.of(udm.cmt)
        elif not repeatable and udm.is_regcmt():
            return utils.string.of(udm.cmt)
        return utils.string.of('')

    @classmethod
    def set_comment(cls, *args):
        '''Assign the given `string` as a comment to the specified member, giving priority to the repeatable comment, and return the previous one'''
        if len(args) in {2, 3} and isinstance(args[0], internal.types.integer):
            args, [string, repeatable] = args[:1], args[-2:] if isinstance(args[-1], internal.types.bool) else itertools.chain(args[-1:], [True])
        elif len(args) in {3, 4}:
            args, [string, repeatable] = args[:2], args[-2:] if isinstance(args[-1], internal.types.bool) else itertools.chain(args[-1:], [True])
        else:
            caller_format = cls.format_unknown_args(*args, caller=[__name__, cls.__name__, 'set_comment'])
            raise E.InvalidParameterError(u"{:s} : Unable to find the member using an unsupported number of parameters.".format(caller_format))

        caller_format = cls.format_args(*args, caller=[__name__, cls.__name__, 'set_comment'], args=["{!r}".format(string), "{!s}".format(True if repeatable else False)])
        tinfo, mindex, udm = v9members.by(*args, caller=[__name__, cls.__name__, 'set_comment'], args=["{!r}".format(string), "{!s}".format(True if repeatable else False)])

        res, terr = utils.string.of(udm.cmt), tinfo.set_udm_cmt(mindex, utils.string.to(string), not repeatable)
        if terr != idaapi.TERR_OK:
            errname, errdesc = interface.tinfo.format_type_error(terr)
            description = "{:s} ({:s})".format(errname, errdesc) if errname and errdesc else errname if errname else "({:d})".format(terr)
            raise E.DisassemblerError(u"{:s} : Unable to assign the specified {:s} comment {!r} to the {:s} member \"{:s}\" due to error {:s}.".format(caller_format, 'repeatable' if repeatable else 'regular', string, 'union' if union(tinfo) else 'frame' if frame(tinfo) else 'structure', utils.string.escape(cls.fullname(tinfo, mindex), '"'), description))
        return res

    @classmethod
    def contains(cls, *args):
        '''Return whether the given `offset` resides within the specified member.'''
        if len(args) not in {2, 3}:
            caller_format = cls.format_unknown_args(*args, caller=[__name__, cls.__name__, 'contains'])
            raise E.InvalidParameterError(u"{:s} : Unable to find the member using an unsupported number of parameters.".format(caller_format))

        args, [offset] = args[:-1], args[-1:]

        tinfo, mindex, udm = v9members.by(*args, caller=[__name__, cls.__name__, 'contains'], args=["{:#x}".format(offset)])
        if union(tinfo):
            return 0 <= offset < udm.size
        elif tinfo.is_varstruct() and udm.size == 0:
            return udm.offset <= offset
        return False if udm.size == 0 else udm.offset <= offset < udm.offset + udm.size

    @classmethod
    def element(cls, *args):
        '''Return the size for a single element belonging to the specified member.'''
        tinfo, mindex, udm = v9members.by(*args, caller=[__name__, cls.__name__, 'element'])
        if udm.type.is_array():
            type, length = interface.tinfo.array(udm.type)
            return 8 * interface.tinfo.size(type)
        return udm.size

    @classmethod
    def size(cls, *args):
        '''Return the size of the type for the specified member.'''
        tinfo, mindex, udm = v9members.by(*args, caller=[__name__, cls.__name__, 'size'])
        return udm.size

    @classmethod
    def at(cls, *args):
        '''Return the distance of the given `offset` from the member in `mptr` as a tuple composed of an array index and element offset.'''
        if len(args) not in {2, 3}:
            caller_format = cls.format_unknown_args(*args, caller=[__name__, cls.__name__, 'at'])
            raise E.InvalidParameterError(u"{:s} : Unable to find the member using an unsupported number of parameters.".format(caller_format))

        args, [offset] = args[:-1], args[-1:]
        tinfo, mindex, udm = v9members.by(*args, caller=[__name__, cls.__name__, 'at'], args=["{:#x}".format(offset)])
        moffset = 0 if union(tinfo) else udm.offset

        if udm.type.is_array():
            type, _ = interface.tinfo.array(udm.type)
            return divmod(int(offset) - moffset, 8 * type.get_size())

        index, remainder = divmod(int(offset) - moffset, udm.size)
        return index, remainder

    @classmethod
    def packed(cls, offset, *args):
        '''Pack the information about the specified member with its structure at the specified `offset` into a tuple in case it is to be removed.'''
        tinfo, mindex, udm = v9members.by(*args, caller=[__name__, cls.__name__, 'packed'])
        mid = interface.tinfo.member_identifier(tinfo, mindex)
        name = utils.string.of(udm.name)
        mtype = interface.tinfo.copy(udm.type)
        mbitoffset, mbits = 0 if union(tinfo) else udm.offset, udm.size
        ptype = interface.typemap.dissolvetype(mid, mtype, mbitoffset if offset is None else int(offset))
        location = interface.location_t(mbitoffset if offset is None else int(offset), mbits)
        type = interface.tinfo.copy(udm.type)
        comment, regular = utils.string.of(udm.cmt), udm.is_regcmt()
        return mid, name, ptype, location, type, (not regular, comment)

    @classmethod
    def has_references(cls, *args):
        '''Return whether the specified member is referenced by an address within the database.'''
        tinfo, mindex, udm = v9members.by(*args, caller=[__name__, cls.__name__, 'has_references'])
        mid = interface.tinfo.member_identifier(tinfo, mindex)
        fn = interface.function.by_frame(tinfo)
        iterable = (True for ea, opnum, xtype in interface.xref.frame(fn, mindex))
        if fn and next(iterable, False):
            return True
        elif mid == idaapi.BADADDR:
            return False
        elif hasattr(tinfo, 'get_type_by_tid'):
            iterable = (ea for ea, iscode, xtype in interface.xref.to(mid, idaapi.XREF_ALL))
        else:
            return member.has_references(mid)
        return next((True for ea in iterable if not interface.node.identifier(ea)), False)

    @classmethod
    def references(cls, *args):
        '''Return a list of all the operand references in the database for the specified member.'''
        FF_STROFF = idaapi.stroff_flag() if hasattr(idaapi, 'stroff_flag') else idaapi.stroffflag()
        FF_STKVAR = idaapi.stkvar_flag() if hasattr(idaapi, 'stkvar_flag') else idaapi.stkvarflag()
        FF_STRUCT = idaapi.FF_STRUCT if hasattr(idaapi, 'FF_STRUCT') else idaapi.FF_STRU

        owner, mindex, udm = v9members.by(*args, caller=[__name__, cls.__name__, 'references'])
        oid, mid = interface.tinfo.identifier(owner), interface.tinfo.member_identifier(owner, mindex)

        # if the type belongs to a frame, then the stack variables of the
        # function that owns it can reference the member, so we collect them.
        stack, fn = [], interface.function.by_frame(owner)
        if fn:
            stack = [interface.opref_t(ea, opnum, interface.access_t(xtype, True)) for ea, opnum, xtype in interface.xref.frame(fn, mindex)]

        # if the member doesn't have an identifier, then nothing else can
        # reference it, and before 8.4 the structure api owns its identifier.
        if mid == idaapi.BADADDR:
            return stack

        elif not hasattr(owner, 'get_type_by_tid'):
            return member.references(mid)

        # otherwise we just grab all of the references, and then recursively
        # walk through each one to figure out the parent types using our type.
        refs = [packed_frm_iscode_type for packed_frm_iscode_type in interface.xref.to(mid, idaapi.XREF_ALL)]
        parents, children, queue, table = {oid}, {mid}, {oid}, {oid : owner, mid : udm}

        while True:
            work = {item for item in []}

            # iterate through all of the references that belong to the types
            # that we've aggregate into the processed queue.
            iterable = ((idaapi.tinfo_t(), id) for id in queue)
            iterable = ((ti.get_type_by_tid(id), ti) for ti, id in iterable)
            filtered = (ti for ok, ti in iterable if ok)
            for _, item in itertools.chain(*map(interface.xref.typeinfo, filtered)):
                if isinstance(item, interface.ref_t):
                    continue

                # go ahead and grab the type member and number of elements.
                mowner, mindex, mudm = item
                if frame(mowner):
                    continue
                count = v9members.count(mowner)

                # now we need to grab the identifiable information for each type.
                mownerid = interface.tinfo.identifier(mowner)
                mrealoffset = 0 if union(mowner) else mudm.offset
                memberid = interface.tinfo.member_identifier(mowner, mindex)

                table[mownerid] = mowner
                table[memberid] = item

                # if it's a union, then we update our working queue.
                if union(mowner):
                    candidates = [(interface.tinfo.member_identifier(mowner, index), (mowner, index, None)) for index in range(count)]
                    table.update((mcandidateid, mcandidate) for mcandidateid, mcandidate in candidates if mcandidateid != idaapi.BADADDR)
                    children.update(mcandidateid for mcandidateid, mcandidate in candidates if cls.contains(mcandidateid, mrealoffset))

                    iterable = ((cmember.type, (cowner, cindex, cmember)) for _, (cowner, cindex, cmember) in candidates)
                    candidates = [(interface.tinfo.identifier(ctype), ctype) for ctype, packed in iterable if interface.tinfo.identifier(ctype) != idaapi.BADADDR]
                    table.update((ctid, type) for ctid, packed in candidates)
                    work.update(ctid for ctid, _ in candidates)

                work.add(mownerid), children.add(memberid)

            # if we didn't add any new things to our working queue , then we're
            # done. otherwise, we can merge it, reload the queue with more work,
            # and then do it again.
            if work & parents == work:
                break

            parents, queue = parents | work, work - parents

        # okay, now we can convert this set into a set of structures and members to look for
        iterable = (v9members.by(cid) for cid in children)
        candidates = {id for id in itertools.chain(*([interface.tinfo.identifier(mowner), interface.tinfo.member_identifier(mowner, mindex)] for mowner, mindex, mudm in iterable))}

        # now figure out which operand has the structure member applied to it
        results = []
        for ea, iscode, xtype in refs:
            flags, access = interface.address.flags(ea, idaapi.MS_0TYPE|idaapi.MS_1TYPE), [item.access for item in interface.instruction.access(ea)]
            listable = [(opnum, operand, address.opinfo(ea, opnum)) for opnum, operand in enumerate(address.operands(ea)) if address.opinfo(ea, opnum)]

            # if there are some stack operands then figure the correct one out.
            if flags & FF_STKVAR in {FF_STKVAR, idaapi.FF_0STK, idaapi.FF_1STK}:
                logging.debug(u"{:s}.references({:#x}) : Found {:s} reference at {:#x} to member ({:#x}) with flags ({:#x}).".format('.'.join([__name__, cls.__name__]), mid, 'FF_STKVAR', ea, mid, address.flags(ea)))
                masks = [(idaapi.MS_0TYPE, idaapi.FF_0STK), (idaapi.MS_1TYPE, idaapi.FF_1STK)]
                iterable = ((opnum, access[opnum]) for opnum, (mask, ff) in enumerate(masks) if flags & mask == ff)
                results.extend(interface.opref_t(ea, opnum, interface.access_t(xtype, iscode)) for opnum, opaccess in iterable)

            # if there was no operand information, then this was prolly a global
            elif not listable:
                available = {target for target, iscode, xtype in interface.xref.of(ea) if not (iscode and xtype == idaapi.fl_F)}
                addresses = {target for target in available if not interface.node.identifier(target)}

                # Start by verifying that our member is in the reverse-reference,
                # then check that the address that references our member is a
                # structure.
                iterable = (address.flags(target, idaapi.DT_TYPE) == FF_STRUCT for target in map(interface.address.head, addresses))
                if mid not in available - addresses or not any(iterable):
                    logging.debug(u"{:s}.references({:#x}) : Skipping reference at {:#x} to member ({:#x}) with flags ({:#x}) due to the address having no operand information.".format('.'.join([__name__, cls.__name__]), mid, ea, mid, address.flags(ea)))
                    continue

                # Now we need to know which operand is referencing the member.
                logging.debug(u"{:s}.references({:#x}) : Found global reference at {:#x} to member ({:#x}) with flags ({:#x}).".format('.'.join([__name__, cls.__name__]), mid, ea, mid, address.flags(ea)))
                listable = []
                for opnum, operand in enumerate(address.operands(ea)):
                    if operand.type != idaapi.o_mem:
                        continue
                    elif operand.addr not in addresses:
                        continue
                    listable.append((opnum, operand))

                # If we didn't get any operands, then log that we could not find
                # the requested reference and are essentially discarding it.
                if not listable:
                    logging.warning(u"{:s}.references({:#x}) : Could not confirm the operand for instruction {:#x} that is referencing member ({:#x}) of global ({:s}).".format('.'.join([__name__, cls.__name__]), mid, ea, mid, ', '.join(map("{:#x}".format, addresses))))

                iterable = ((opnum, address.reference(ea, opnum)) for opnum, operand in listable)

            # if the flags for the given address represent a structure offset,
            # then we need to figure out which operand contains it to populate
            # the opref_t being returned correctly.
            elif flags & FF_STROFF in {FF_STROFF, idaapi.FF_0STRO, idaapi.FF_1STRO}:
                logging.debug(u"{:s}.references({:#x}) : Found {:s} reference at {:#x} to member ({:#x}) with flags ({:#x}).".format('.'.join([__name__, cls.__name__]), mid, 'FF_STROFF', ea, mid, address.flags(ea)))
                iterable = [(opnum, idaapi.as_signed(op.value if op.type in {idaapi.o_imm} else op.addr), interface.node.get_stroff_path(ea, opnum)) for opnum, op, _ in listable]
                iterable = ((opnum, interface.strpath.of_tids(delta + value, tids)) for opnum, value, (delta, tids) in iterable if tids)
                iterable = ((opnum, {member.id for _, member, _ in path}) for opnum, path in iterable)
                iterable = ((opnum, access[opnum]) for opnum, identifiers in iterable if identifiers & candidates)
                results.extend(interface.opref_t(ea, opnum, interface.access_t(xtype, iscode)) for opnum, opaccess in iterable)

            # otherwise the operand's refinfo_t has the information we need to
            # extract.
            else:
                logging.debug(u"{:s}.references({:#x}) : Found operand reference at {:#x} to member ({:#x}) with flags ({:#x}).".format('.'.join([__name__, cls.__name__]), mid, ea, mid, address.flags(ea)))
                iterable = ((opnum, address.reference(ea, opnum)) for opnum, _, info in listable if info.ri.is_target_optional())

            # next we'll do some math to determine if the operand that
            # references the member is actually pointing directly at it.
            left, right = interface.address.bounds()
            for opnum, integer in iterable:
                offset = interface.address.head(integer, silent=True)
                if not (left <= offset < right): continue

                # if our operand address wasn't valid, then we've bailed. so we just
                # need to align the operand address to the head of the reference.
                offset = interface.address.head(offset, silent=True)

                # all that's left to do is verify that the structure is in our list of
                # candidates that we collected earlier. although, we can totally do a
                # better job here and calculate the boundaries of the exact member to
                # confirm that the offset we resolved actually points at it.
                if address.flags(offset, idaapi.DT_TYPE) == FF_STRUCT and address.structure(offset) in candidates:
                    results.append(interface.opref_t(ea, opnum, interface.access_t(xtype, iscode)))
                continue
            continue

        # merge the stack variable references with the ones that we found,
        # making sure that we don't return the same operand more than once.
        seen = {(int(ref), ref.opnum) for ref in stack}
        iterable = itertools.chain(stack, (ref for ref in results if (int(ref), ref.opnum) not in seen))
        return [ref for ref in iterable]

class member(object):
    """
    This namespace is _not_ the `member_t` class. Its purpose is to
    expose some of the complicated disassembler-specific logic that is
    found within that class to the outside world. It would be expected
    that this type of namespace would be found in `internal.interface`,
    but since the logic is only specific to structure members..it is
    declared here instead. Similar to other namespaces, the functionality
    within this one does not use objects of any kind.
    """

    @classmethod
    def has(cls, mid):
        '''Return whether a member with the specified `mid` exists within the database.'''
        id = mid.id if isinstance(mid, membertypes) else int(mid)
        if hasattr(idaapi, 'is_member_id'):
            return idaapi.is_member_id(id)
        exists = interface.node.identifier(id) and idaapi.get_member_by_id(id) is not None
        return True if exists else False

    @classmethod
    def index(cls, mptr):
        '''Return the index of the member specified by `mptr`.'''
        packed = idaapi.get_member_by_id(mptr if isinstance(mptr, internal.types.integer) else mptr.id)
        if not packed:
            raise E.MemberNotFoundError(u"{:s}.index({:#x}) : Unable to find the member with the specified identifier ({:#x}).".format('.'.join([__name__, cls.__name__]), mptr if isinstance(mptr, types.integer) else mptr.id, mptr if isinstance(mptr, types.integer) else mptr.id))

        # Verify that we have at least one member in the structure for sanity.
        mptr, fullname, sptr = packed
        if not sptr.memqty:
            raise E.MemberNotFoundError(u"{:s}.index({:#x}) : Unable to find the member with the specified identifier ({:#x}) in a {:s} ({:#x}) with {:d} member{:s}.".format('.'.join([__name__, cls.__name__]), mptr.id, mptr.id, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id, sptr.memqty, '' if sptr.memqty == 1 else 's'))

        # If the member is a union member, then we can trust the member_t.soff field.
        elif mptr.props & idaapi.MF_UNIMEM:
            return mptr.soff

        # Otherwise, we need to use the sptr to figure out the index. Newer versions of the
        # disassembler return an index of +1, so we first figure out which one we have.
        base = idaapi.get_prev_member_idx(sptr, sptr.members[0].eoff)

        # If the structure has more than two members, we check the previous index from
        # the end of the current member. This should always succeed in newer versions.
        if base and sptr.memqty > 2:
            prev, next = idaapi.get_prev_member_idx(sptr, mptr.eoff), idaapi.get_next_member_idx(sptr, mptr.soff)
            mindex = prev if prev >= 0 else next
            return mindex - base

        # If the base index is 0, then we only need to subtract one from the next member index.
        elif sptr.memqty > 2:
            next = idaapi.get_next_member_idx(sptr, mptr.soff)
            mindex = sptr.memqty if next < 0 else next
            return mindex - 1

        # If there's only 1 or 2 members in the structure, then we can simply check the
        # first index to see if it matches. If it doesn't, then it is the other index.
        return 0 if mptr.id == sptr.get_member(0).id else 1

    @classmethod
    def has_name(cls, mptr, *name, **offset):
        '''Return whether the `name` of the member specified by `mptr` is user-defined.'''
        mid = getattr(mptr, 'id', mptr)
        packed = idaapi.get_member_by_id(mid)
        if not packed:
            raise E.MemberNotFoundError(u"{:s}.has_name({:#x}) : Unable to find the member with the specified identifier ({:#x}).".format('.'.join([__name__, cls.__name__]), mid, mid))
        mptr, fullname, sptr = packed

        # if we were given an explicit offset, then use it when we calculate the
        # expected name. otherwise, we just use the member's actual offset.
        [moffset] = [offset.pop('offset')] if 'offset' in offset else [mptr.soff]

        # if the user gave us name components to test against the member, then
        # pack them into a name. otherwise, we can just grab it normally.
        res = interface.tuplename(*name) if name else (utils.string.of(idaapi.get_member_name(mptr.id)) or '')
        name = utils.string.of(res)

        # if the sptr is not a function frame, then this is easy and we
        # only have to check to see if the name matches "field_%X".
        if not frame(sptr):
            #return name.startswith('field_')               # XXX: this is how the disassembler does it..
            field, suffix = name.split('_', 1) if '_' in name else (name, '')
            expected = "{:x}".format(moffset)
            return (field, suffix.lower()) != ('field', expected)

        # first we'll check that it's not one of the names we can check with the disassembler api.
        idaname = utils.string.to(name)
        if idaapi.is_anonymous_member_name(idaname) or idaapi.is_special_member(mptr.id):
            return False

        # now we need to figure out the function and the boundaries of the frame
        # so that we can distinguish between variables, args, and preserved regs.
        fn = interface.function.by_frame(sptr)
        if not fn:
            return any(name.startswith(prefix) for prefix in {'arg_', 'var_'})

        # we're now free to figure out which the frame part that this member
        # belongs to. we render the expected offset and do a comparison.
        args, frsize = idaapi.frame_off_args(fn), fn.frsize
        var, suffix = name.split('_', 1) if '_' in name else (name, '')
        prefix, expected = ('var', "{:x}".format(frsize - moffset)) if moffset < args else ('arg', "{:x}".format(moffset - args))
        return (var, suffix.lower()) != (prefix, expected)

    @classmethod
    def get_name(cls, mptr):
        '''Return the name of the member given by `mptr` as a string.'''
        identifier = getattr(mptr, 'id', mptr)
        res = idaapi.get_member_name(identifier) or ''
        return utils.string.of(res)

    @classmethod
    def fullname(cls, mptr):
        '''Return the full name of the member given my `mptr` as a string.'''
        if not hasattr(idaapi, 'get_member_fullname'):
            Fnetnode = getattr(idaapi, 'ea2node', utils.fidentity)
            netnode = Fnetnode(getattr(mptr, 'id', mptr))
            return utils.string.of(internal.netnode.name.get(netnode) if internal.netnode.name.get(netnode) else '')
        res = idaapi.get_member_fullname(getattr(mptr, 'id', mptr))
        return utils.string.of(res)

    @classmethod
    def set_name(cls, mptr, string):
        '''Set the name of the member given by `mptr` to `string` and return the original name.'''
        string = interface.tuplename(*string) if isinstance(string, types.ordered) else string
        if not isinstance(string, types.string):
            raise E.InvalidParameterError(u"{:s}.set_name({:#x}, {!s}) : Unable to assign the unsupported type ({!s}) as the name for the member.".format('.'.join([__name__, cls.__name__]), getattr(mptr, 'id', mptr), string, string.__class__))

        # we need the sptr for the member to rename it. this is likely because the
        # fullname is really a combination of the structure name and member name.
        packed = idaapi.get_member_by_id(getattr(mptr, 'id', mptr))
        if not packed:
            raise E.MemberNotFoundError(u"{:s}.set_name({:#x}, {!r}) : Unable to find the member with the specified identifier ({:#x}).".format('.'.join([__name__, cls.__name__]), getattr(mptr, 'id', mptr), string, getattr(mptr, 'id', mptr)))

        # technically we have the member name here if we extract the netnode name
        # from sptr and subtract it from the beginning of fullname. this'd be how
        # we could support the usage of (potentially) illegal characters.
        mptr, fullname, sptr = packed

        # for the sake of being pedantic here, we check to see if this is a special
        # member, because if we touch it...it becomes non-special for some reason.
        if idaapi.is_special_member(mptr.id):
            mdescr = "index ({:d})".format(mptr.soff) if union(sptr) else "offset ({:#x})".format(mptr.soff)
            logging.warning(u"{:s}.set_name({:#x}, {!r}) : Modifying the name for the special member \"{:s}\" at {:s} will unfortunately demote its special properties.".format('.'.join([__name__, cls.__name__]), mptr.id, string, utils.string.escape(utils.string.of(fullname), '"'), mdescr))

        # convert the specified string into a form that IDA can handle
        ida_string = utils.string.to(string)

        # validate the name using the constraints for a netnode name.
        res = interface.name.member(ida_string[:])
        if ida_string and ida_string != res:
            logging.info(u"{:s}.set_name({:#x}, {!r}) : Stripping invalid characters from desired {:s} member name \"{:s}\" resulted in \"{:s}\".".format('.'.join([__name__, cls.__name__]), mptr.id, string, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', utils.string.escape(string, '"'), utils.string.escape(utils.string.of(res), '"')))
            ida_string = res

        # now we can set the name of the member using its offset. another
        # way that we can do this is to use `internal.netnode.name.set`.
        oldname = cls.get_name(mptr)
        if not idaapi.set_member_name(sptr, mptr.soff, ida_string):
            raise E.DisassemblerError(u"{:s}.set_name({:#x}, {!r}) : Unable to assign the specified name \"{:s}\" to the {:s} member \"{:s}\".".format('.'.join([__name__, cls.__name__]), mptr.id, string, utils.string.escape(utils.string.of(ida_string), '"'), 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', utils.string.escape(fullname, '"')))

        # verify that the name was actually assigned properly
        assigned = idaapi.get_member_name(mptr.id) or ''
        if utils.string.of(assigned) != utils.string.of(ida_string):
            logging.info(u"{:s}.set_name({:#x}, {!r}) : The name ({:s}) that was assigned to the {:s} member does not match what was requested ({:s}).".format('.'.join([__name__, cls.__name__]), mptr.id, string, utils.string.repr(utils.string.of(assigned)), 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', utils.string.repr(ida_string)))
        return oldname

    @classmethod
    def remove_name(cls, mptr):
        '''Reset the user-specified name on the member given by `mptr` and return the original name.'''
        packed = idaapi.get_member_by_id(getattr(mptr, 'id', mptr))

        # we need the sptr for the member to reset its name since the default name
        # actually depends on the type of the structure and where it's used.
        if not packed:
            raise E.MemberNotFoundError(u"{:s}.remove_name({:#x}) : Unable to find the member with the specified identifier ({:#x}).".format('.'.join([__name__, cls.__name__]), getattr(mptr, 'id', mptr), getattr(mptr, 'id', mptr)))

        # again, if we extract the netnode names from these we can combine them to confirm
        # that they match the "fullname". we can support arbitrary characters like this.
        mptr, fullname, sptr = packed

        # if the sptr is a function frame, then this name varies based on which
        # "segment" the offset is located in (lvars, registers, or args).
        fn = interface.function.by_frame(sptr)
        if frame(sptr) and not fn:
            raise E.DisassemblerError(u"{:s}.remove_name({:#x}) : Unable to determine the function from the frame ({:#x}) containing the member \"{:s}\".".format('.'.join([__name__, cls.__name__]), mptr.id, sptr.id, utils.string.escape(internal.netnode.name.get(mptr.id), '"')))

        # otherwise, this is easy as we can just use mptr.soff to get the
        # correct offset, and use it to format the name as "field_%X".
        default = cls.default_name(sptr, mptr, mptr.soff)
        return cls.set_name(mptr, default)

    @classmethod
    def default_name(cls, sptr, mptr, *offset):
        '''Return the default name for the member given by `mptr` belonging to the structure `sptr` at the given `offset` if provided.'''
        fmtVar, fmtArg, fmtField = (fmt.format for fmt in ["var_{:X}", "arg_{:X}", "field_{:X}"])
        fmtSpecial_s, fmtSpecial_r = (utils.fconstant(format) for format in [' s', ' r'])
        sptr = idaapi.get_struc(sptr.id if isinstance(sptr, structuretypes) else sptr)

        # To process the frame, we first need the address of the function
        # to get the func_t and the actual member offset to calculate with.
        fn = interface.function.by_frame(sptr)
        if not fn:
            fmt, moff = fmtField, mptr.soff if mptr else sptr.memqty if union(sptr) else idaapi.get_struc_size(sptr)
            return fmt(*offset) if offset else fmt(moff)

        # Now we need to figure out where our member is. If it's within the
        # `func_t.frsize`, then we're a "var_" relative to `func_t.frsize`.
        [moff] = offset if offset else [mptr.soff if mptr else sptr.memqty if union(sptr) else idaapi.get_struc_size(sptr)]
        if moff < fn.frsize:
            fmt, offset = fmtVar, fn.frsize - moff

        # If it's within `func_t.frregs`, then we're a special " s" name.
        elif moff < idaapi.frame_off_retaddr(fn):
            fmt, offset = fmtSpecial_s, None

        # If it's at the saved registers, then we're a special " r" name.
        elif moff < idaapi.frame_off_args(fn):
            fmt, offset = fmtSpecial_r, None

        # Anything else should be an argument that is relative to the sum
        # of all the segments we chopped out. So we will use "arg_" here.
        elif moff < idaapi.frame_off_args(fn) + fn.argsize:
            fmt, offset = fmtArg, moff - idaapi.frame_off_args(fn)

        # Anything else though...is a bug, it shouldn't happen unless IDA is not
        # actually populating the fields correctly (looking at you x64). So, lets
        # just be silently pedantic here.
        else:
            fmt, offset = fmtArg, moff - idaapi.frame_off_args(fn)
            mdescr = "index ({:d})".format(moff) if union(sptr) else "offset ({:#x})".format(moff)
            logging.debug(u"{:s}.default_name({:#x}, {:#x}) : Treating the name for the member at {:s} as an argument due to its location ({:#x}) being outside of the frame ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, mptr.id if mptr else idaapi.BADNODE, mdescr, moff, sum([idaapi.frame_off_args(fn), fn.argsize])))

        # We have our formatter and translated offset, so we can simply return it.
        return fmt(offset)

    @classmethod
    def get_type(cls, mptr, *offset):
        '''Return the pythonic type of the member specified by `mptr` translated to the given `offset`.'''
        opinfo = idaapi.opinfo_t()

        # First, we'll need to get the structure associated with the member.
        packed = idaapi.get_member_by_id(mptr.id if isinstance(mptr, idaapi.member_t) else mptr)
        if not packed:
            raise E.MemberNotFoundError(u"{:s}.get_type({:#x}{:s}) : Unable to find the member with the specified identifier ({:#x}).".format('.'.join([__name__, cls.__name__]), mptr if isinstance(mptr, types.integer) else mptr.id, ", {:#x}".format(*map(int, offset)) if offset else '', mptr if isinstance(mptr, types.integer) else mptr.id))
        mptr, fullname, sptr = packed
        [moffset] = map(int, offset) if offset else [0 if mptr.props & idaapi.MF_UNIMEM else mptr.soff]

        # Now we can retrieve the information for the member in an opinfo_t.
        flags, size = idaapi.as_uint32(mptr.flag), idaapi.get_member_size(mptr)
        ok = idaapi.retrieve_member_info(mptr, opinfo) if idaapi.__version__ < 7.0 else idaapi.retrieve_member_info(opinfo, mptr)

        # Everything has been populated, so we need it in its pythonic form.
        res = interface.typemap.dissolve(flags, opinfo.tid if ok else None, size, offset=moffset)
        if isinstance(res, structure_t):
            res = new(res.id, moffset)

        elif isinstance(res, types.tuple):
            iterable = (item for item in res)
            item = next(iterable)
            if isinstance(item, structure_t):
                item = new(item.id, moffset)
            elif isinstance(item, types.list) and isinstance(item[0], structure_t):
                item[0] = new(item[0].id, moffset)
            res = tuple(itertools.chain([item], iterable))
        return res

    @classmethod
    def set_type(cls, mptr, type, *offset):
        '''Apply the pythonic `type` at the given `offset` to the member specified by `mptr`.'''
        flag, typeid, nbytes = interface.typemap.resolve(type)

        # A string with a length prefix has to be whole characters, so its size
        # is the size of the type that it resolves to instead of its own bytes.
        Fprefixed = lambda item: Fprefixed(item[0]) if isinstance(item, types.list) and item else isinstance(item, types.tuple) and len(item) == 3 and item in interface.typemap.stringmap
        nbytes = interface.tinfo.size(interface.typemap.resolvetype(type)) if Fprefixed(type) else nbytes

        # First, we'll need to get the structure associated with the member.
        mid = getattr(mptr, 'id', mptr)
        packed = idaapi.get_member_by_id(mid)
        if not packed:
            raise E.MemberNotFoundError(u"{:s}.set_type({:#x}, {!r}{:s}) : Unable to find the member with the specified identifier ({:#x}).".format('.'.join([__name__, cls.__name__]), mid, "{!s}".format(type), ", {:#x}".format(*map(int, offset)) if offset else '', mid))
        mptr, fullname, sptr = packed
        [moffset] = map(int, offset) if offset else [0 if mptr.props & idaapi.MF_UNIMEM else mptr.soff]

        # Grab the previous type from our member so we can return it later.
        opinfo, flags, size = idaapi.opinfo_t(), idaapi.as_uint32(mptr.flag), idaapi.get_member_size(mptr)
        ok = idaapi.retrieve_member_info(mptr, opinfo) if idaapi.__version__ < 7.0 else idaapi.retrieve_member_info(opinfo, mptr)
        result = interface.typemap.dissolve(flags, opinfo.tid if ok else None, size, offset=moffset)
        MS_xTYPE, FF_xOFF = idaapi.MS_0TYPE | idaapi.MS_1TYPE, idaapi.FF_0OFF | idaapi.FF_1OFF

        # Now we have everything we need to apply the type that we resolved
        # and we only need to ensure everything has the right signedness.
        opinfo, unsigned = idaapi.opinfo_t(), idaapi.ea_pointer()
        opinfo.tid, _ = typeid, unsigned.assign(flag)
        if not idaapi.set_member_type(sptr, mptr.soff, unsigned.value(), opinfo, nbytes):
            raise E.DisassemblerError(u"{:s}.set_type({:#x}, {!r}{:s}) : Unable to assign the provided type ({!s}) to the {:s} member \"{:s}\" ({:#x}).".format('.'.join([__name__, cls.__name__]), mid, "{!s}".format(type), ", {:#x}".format(*map(int, offset)) if offset else '', "{!s}".format(type), 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', utils.string.escape(utils.string.of(fullname), '"'), mid))

        # Changing the type can move the members of the structure and free our
        # member, so we fetch it again using the member identifier.
        packed = idaapi.get_member_by_id(mid)
        if not packed:
            raise E.MemberNotFoundError(u"{:s}.set_type({:#x}, {!r}{:s}) : Unable to find the member with the specified identifier ({:#x}) after assigning its type.".format('.'.join([__name__, cls.__name__]), mid, ", {:#x}".format(*map(int, offset)) if offset else '', "{!s}".format(type), mid))
        mptr, fullname, sptr = packed

        # If it is a reference, then replace whatever type was there with the
        # pointer type, so that updating its refinfo can reapply it.
        if flag & MS_xTYPE == FF_xOFF:
            old = cls.set_typeinfo(mid, interface.typemap.resolvetype(type))

        # Otherwise we can completely remove the type from the member.
        elif not cls.remove_typeinfo(mptr):
            logging.debug(u"{:s}.set_type({:#x}, {!r}{:s}) : Skipping the removal of a type from the specified {:s} member \"{:s}\" ({:#x}) due to it being unavailable.".format('.'.join([__name__, cls.__name__]), mid, "{!s}".format(type), ", {:#x}".format(*map(int, offset)) if offset else '', 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', utils.string.escape(utils.string.of(fullname), '"'), mid))

        # If the type is a signed integer, then apply the signed type for each
        # of its elements so that the type information agrees with its flags.
        t, width = interface.typemap.inverted.get(flag & interface.typemap.FF_MASK, (None, 0))
        if flag & idaapi.FF_SIGN and (t, -width) in interface.typemap.typeinfo_inverted:
            ptype = t, -width
            if nbytes > width:
                count, extra = divmod(nbytes, width) if width else (width, 0)
                resolved = interface.typemap.resolvetype([ptype, count])
            else:
                resolved = interface.typemap.resolvetype(ptype)
            old = cls.set_typeinfo(mid, resolved)

        # XXX: On older versions of the disassembler, the structure might not have been "saved" and
        #      required us to race the member out of the database and re-verify.. To be fair, it
        #      only happened when modifying in bulk. However, we're now avoiding that entirely.

        # Update the reference information to handle pointers and return our result.
        interface.address.update_refinfo(mid, flag)
        return result

    @classmethod
    def has_typeinfo(cls, mptr):
        '''Return whether there is type information applied to the member in `mptr`.'''
        get_tinfo = (lambda ti, ea: idaapi.get_tinfo2(ea, ti)) if idaapi.__version__ < 7.0 else idaapi.get_tinfo
        if isinstance(mptr, internal.types.integer):
            ti, mid = idaapi.tinfo_t(), mptr
            return not interface.tinfo.primitive(ti) if get_tinfo(ti, mid) else False
        get_member_tinfo = (lambda ti, mptr: idaapi.get_member_tinfo2(mptr, ti)) if idaapi.__version__ < 7.0 else idaapi.get_member_tinfo
        ti = idaapi.tinfo_t()
        return not interface.tinfo.primitive(ti) if get_member_tinfo(ti, mptr) else False

    @classmethod
    def get_typeinfo(cls, mptr):
        '''Return the type information of the member given by `mptr` guessing it if necessary.'''
        ti = idaapi.tinfo_t()
        mid = getattr(mptr, 'id', mptr)
        packed = idaapi.get_member_by_id(mid)
        if not packed:
            raise E.MemberNotFoundError(u"{:s}.get_typeinfo({:#x}) : Unable to find the member with the specified identifier ({:#x}).".format('.'.join([__name__, cls.__name__]), mid, mid))
        mptr, fullname, sptr = packed

        # Guess the typeinfo for the current member. If we're unable to get the
        # typeinfo then we just return whatever we have. Let IDA figure it out.
        ok = idaapi.get_or_guess_member_tinfo2(mptr, ti) if idaapi.__version__ < 7.0 else idaapi.get_or_guess_member_tinfo(ti, mptr)
        if not ok:
            logging.debug(u"{:s}.get_typeinfo({:#x}) : Returning the guessed type that was determined for member \"{:s}\".".format('.'.join([__name__, cls.__name__]), mptr.id, utils.string.escape(cls.fullname(mptr.id), '"')))

        error = idaapi.replace_ordinal_typerefs(ti.get_til(), ti) if hasattr(idaapi, 'replace_ordinal_typerefs') else 0
        if error < 0:
            logging.debug(u"{:s}.get_typeinfo({:#x}) : Unable to strip the ordinals from the type associated with member \"{:s}\".".format('.'.join([__name__, cls.__name__]), mptr.id, utils.string.escape(cls.fullname(mptr.id), '"')))
        return ti

    @classmethod
    def format_error_typeinfo(cls, code):
        '''Return the specified error `code` as a tuple composed of the error name and its description.'''
        descriptions, names = {}, {getattr(idaapi, attribute) : attribute for attribute in dir(idaapi) if attribute.startswith('SMT_')}
        descriptions[idaapi.SMT_BADARG] = 'bad parameters'
        descriptions[idaapi.SMT_NOCOMPAT] = 'the new type is not compatible with the old type'
        descriptions[idaapi.SMT_WORSE] = 'the new type is worse than the old type'
        descriptions[idaapi.SMT_SIZE] = 'the new type is incompatible with the member size'
        descriptions[idaapi.SMT_ARRAY] = 'arrays are forbidden as function arguments'
        descriptions[idaapi.SMT_OVERLAP] = 'member would overlap with members that cannot be deleted'
        descriptions[idaapi.SMT_FAILED] = 'failed to set new member type'
        descriptions[idaapi.SMT_OK] = 'success: changed the member type'
        descriptions[idaapi.SMT_KEEP] = 'no need to change the member type, the old type is better'
        return names.get(code, ''), descriptions.get(code, '')

    @classmethod
    def set_typeinfo(cls, mptr, info, flags=getattr(idaapi, 'SET_MEMTI_COMPATIBLE', 0x0002)):
        '''Apply the type information in `info` to the member specified by `mptr` using the given `flags`.'''
        if not isinstance(info, (idaapi.tinfo_t, types.string)):
            raise E.InvalidParameterError(u"{:s}.set_typeinfo({:#x}, {!s}) : Unable to assign an unsupported type ({!s}) to the type information for the member.".format('.'.join([__name__, cls.__name__]), mptr.id, info if info is None else utils.string.repr(info), info.__class__))

        # We first need to collect the correct APIs depending on the disassembler version.
        get_member_tinfo = (lambda ti, mptr: idaapi.get_member_tinfo2(mptr, ti)) if idaapi.__version__ < 7.0 else idaapi.get_member_tinfo
        set_member_tinfo = idaapi.set_member_tinfo2 if idaapi.__version__ < 7.0 else idaapi.set_member_tinfo

        # Now we need to forcefully convert our parameter to a `tinfo_t`.
        ti, info_description = (info, utils.string.repr("{!s}".format(info))) if isinstance(info, idaapi.tinfo_t) else (interface.tinfo.parse(None, info, idaapi.PT_SIL), utils.string.repr(info))

        # Then we need the sptr for the member so that we can actually apply the type.
        mid = getattr(mptr, 'id', mptr)
        packed = idaapi.get_member_by_id(mid)
        if not packed:
            raise E.MemberNotFoundError(u"{:s}.set_typeinfo({:#x}, {!s}, {:#x}) : Unable to find the member with the specified identifier ({:#x}).".format('.'.join([__name__, cls.__name__]), mid, info_description, flags, mid))
        mptr, fullname, sptr = packed

        # We want to detect type changes, so we need to get the previous type information of
        # the member so that we can distinguish between an actual SMT_KEEP error or an error
        # that occurred because the previous member type is the same as the new requested type.
        prevti = idaapi.tinfo_t()
        ok = get_member_tinfo(prevti, mptr)
        if not ok:
            logging.info(u"{:s}.set_typeinfo({:#x}, {!s}, {:#x}) : Unable to get the previous type information for the {:s} member \"{:s}\".".format('.'.join([__name__, cls.__name__]), mptr.id, info_description, flags, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', utils.string.escape(cls.fullname(mptr.id), '"')))
        original = prevti if ok else None

        # Now we can pass our tinfo_t along with the member information to the api.
        res = set_member_tinfo(sptr, mptr, mptr.soff, ti, flags)

        # If we got an SMT_OK or we received SMT_KEEP with the previous member type and new
        # member type being the same, then this request was successful and we can return.
        if res == idaapi.SMT_OK or res == idaapi.SMT_KEEP and interface.tinfo.equals(ti, prevti):
            return original

        # We failed, so just raise an exception for the user to comprehend.
        elif res == idaapi.SMT_FAILED:
            raise E.DisassemblerError(u"{:s}.set_typeinfo({:#x}, {!s}, {:#x}) : Unable to assign the provided type information to {:s} member \"{:s}\".".format('.'.join([__name__, cls.__name__]), mptr.id, info_description, flags, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', utils.string.escape(cls.fullname(mptr.id), '"')))

        # If we received an alternative return code, then build a relevant message
        # that we can raise with an exception, so that the user knows what's up.
        error_name, error_description = cls.format_error_typeinfo(res)
        raise E.DisassemblerError(u"{:s}.set_typeinfo({:#x}, {!s}, {:#x}) : Unable to assign the type to {:s} member \"{:s}\" due to error {:s}{:s}.".format('.'.join([__name__, cls.__name__]), mptr.id, info_description, flags, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', utils.string.escape(cls.fullname(mptr.id), '"'), "{:s}({:d})".format(error_name, res) if error_name else "code ({:d})".format(res), ", {:s}".format(error_description) if error_description else ''))

    @classmethod
    def remove_typeinfo(cls, mptr):
        '''Remove the type information from the member specified by `mptr`.'''
        get_member_tinfo = (lambda ti, mptr: idaapi.get_member_tinfo2(mptr, ti)) if idaapi.__version__ < 7.0 else idaapi.get_member_tinfo

        # First we need the structure that owns the member to remove its type,
        # so we use the identifier of the member to fetch both of them.
        ti, mid = idaapi.tinfo_t(), getattr(mptr, 'id', mptr)
        packed = idaapi.get_member_by_id(mid)
        if not packed:
            raise E.MemberNotFoundError(u"{:s}.remove_typeinfo({:#x}) : Unable to find the member with the specified identifier ({:#x}).".format('.'.join([__name__, cls.__name__]), mid, mid))
        mptr, fullname, sptr = packed

        # Then we grab the original type only if it was assigned by the user.
        # Our api always guesses it, so we need to remain honest about it.
        original = ti if get_member_tinfo(ti, mptr) else None

        # If there was no original type associated with the member, then there's
        # nothing for us to do really.
        if original is None:
            return None

        # If the member type is a reference, then we need to figure out the type
        # of reference it is so that we can clear it but retain the reference.
        elif mptr.flag & idaapi.MS_0TYPE == idaapi.FF_0OFF:
            flag, offset, msize = mptr.flag, mptr.soff, idaapi.get_member_size(mptr)

            # Now we figure out the pythonic type with the reference or db size.
            _, size = interface.typemap.inverted[flag & interface.typemap.FF_MASKSIZE]
            nbytes, _ = divmod(interface.database.bits(), 8)
            element = type if size == nbytes else (type, size)

            # Then we can grab the opinfo so that we can reuse it after we apply
            # the pythonic type to the type for the selected member.
            opinfo = idaapi.opinfo_t()
            ok = idaapi.retrieve_member_info(mptr, opinfo) if idaapi.__version__ < 7.0 else idaapi.retrieve_member_info(opinfo, mptr)

            # Start by resolving the pythonic type, and then we can apply it.
            count, _ = divmod(msize, size)
            pointer = interface.typemap.resolvetype([element, count] if msize > size else element)
            result = cls.set_typeinfo(mptr, pointer, 0)

            # Now we can reapply the reference that the pointer type dropped.
            if ok and not idaapi.set_member_type(sptr, offset, flag, opinfo, msize):
                raise E.DisassemblerError(u"{:s}.remove_typeinfo({:#x}) : Unable to reapply the reference information to the {:s} member \"{:s}\" after modifying its type to \"{:s}\".".format('.'.join([__name__, cls.__name__]), mid, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', utils.string.escape(utils.string.of(fullname), '"'), utils.string.escape("{!s}".format(pointer), '"')))
            return result

        # Next we'll need to reduce the specified type to a native type so that
        # way it appears that we've removed the type from the specified member.
        # Once reduced, we just need to apply it and then return the result.
        reduced = interface.tinfo.reduce(interface.tinfo.copy(original))
        return cls.set_typeinfo(mptr, reduced, 0)

    @classmethod
    def get_comment(cls, mptr, *repeatable):
        """Return the comment from the member specified by `mptr` as a string, giving priority to the repeatable comment.

        If `repeatable` is given as a boolean, return only that specific comment type from the member.
        """
        identifier = mptr.id if isinstance(mptr, membertypes) else mptr
        res = idaapi.get_member_cmt(identifier, *repeatable) if repeatable else idaapi.get_member_cmt(identifier, True) or idaapi.get_member_cmt(identifier, False)
        return utils.string.of(res or '')

    @classmethod
    def set_comment(cls, mptr, string, *repeatable):
        """Assign the given `string` to the member specified by `mptr` and return the previous value, giving priority to the repeatable comment.

        If `repeatable` is given as a boolean, then affect only that specific comment type of the member.
        """
        mid = getattr(mptr, 'id', mptr)
        packed = idaapi.get_member_by_id(mid)
        if not packed:
            raise E.MemberNotFoundError(u"{:s}.set_comment({:#x}, {!r}{!s}) : Unable to find the member with the specified identifier ({:#x}).".format('.'.join([__name__, cls.__name__]), mid, string, ", {!s}".format(*repeatable) if repeatable else '', mid))
        mptr, fullname, sptr = packed

        if not repeatable:
            comment_r, comment_n = (utils.string.of(idaapi.get_member_cmt(mptr.id, repeatable)) for repeatable in [True, False])
            prioritized = all([comment_r, comment_n]) or not any([comment_r, comment_n])
            return cls.set_comment(mptr, string, True if prioritized or comment_r else comment_n)

        # Now we should be able to use the repeatable parameter and raise an error if it fails.
        result = idaapi.get_member_cmt(mptr.id, *repeatable)
        if not idaapi.set_member_cmt(mptr, utils.string.to(string or ''), *repeatable):
            [repeat], description = repeatable, cls.fullname(mptr)
            raise E.DisassemblerError(u"{:s}.set_comment({:#x}, {!r}{!s}) : Unable to assign the specified {:s}comment to the given member {:s}.".format('.'.join([__name__, cls.__name__]), mptr.id, string, ", {:s}".format(*repeatable) if repeatable else '', 'repeatable ' if repeat else '', "\"{:s}\"".format(utils.string.escape(description, '"')) if description else "{:#x}".format(mptr.id)))
        return utils.string.of(result or '')

    @classmethod
    def contains(cls, mptr, offset):
        '''Return whether the given `offset` resides within the member specified by `mptr`.'''
        packed, realoffset = idaapi.get_member_by_id(mptr if isinstance(mptr, internal.types.integer) else mptr.id), int(offset)
        if not packed:
            return False

        # Unpack the tuple we received from get_member_by_id, and check the member's boundaries.
        mptr, fullname, sptr = packed
        if mptr.props & idaapi.MF_UNIMEM:
            return 0 <= realoffset < idaapi.get_member_size(mptr)
        elif sptr.props & idaapi.SF_VAR and mptr.soff == mptr.eoff:
            return mptr.eoff <= realoffset
        return False if mptr.soff == mptr.eoff else mptr.soff <= realoffset < mptr.eoff

    @classmethod
    def element(cls, mptr):
        '''Return the size for a single element belonging to the member specified by `mptr`.'''
        get_data_elsize = idaapi.get_full_data_elsize if hasattr(idaapi, 'get_full_data_elsize') else idaapi.get_data_elsize
        opinfo, packed = idaapi.opinfo_t(), idaapi.get_member_by_id(mptr if isinstance(mptr, internal.types.integer) else mptr.id)
        if packed:
            mptr, fullname, sptr = packed
            retrieved = idaapi.retrieve_member_info(mptr, opinfo) if idaapi.__version__ < 7.0 else idaapi.retrieve_member_info(opinfo, mptr)
            return get_data_elsize(mptr.id, mptr.flag, opinfo if retrieved else None)
        description = "{:#x}".format(mptr.id) if hasattr(mptr, 'id') else "{:#x}".format(mptr) if isinstance(mptr, internal.types.integer) else "{!s}".format(mptr)
        identifier = mptr.id if hasattr(mptr, 'id') else mptr if isinstance(mptr, internal.types.integer) else idaapi.BADNODE
        raise E.MemberNotFoundError(u"{:s}.element({:s}) : Unable to find the member with the specified identifier ({:#x}).".format('.'.join([__name__, cls.__name__]), description, identifier))

    @classmethod
    def size(cls, mptr):
        '''Return the size for the member that is specified by `mptr`.'''
        packed = idaapi.get_member_by_id(mptr if isinstance(mptr, internal.types.integer) else mptr.id)
        if packed:
            mptr, fullname, sptr = packed
            return idaapi.get_member_size(mptr)
        description = "{:#x}".format(mptr.id) if hasattr(mptr, 'id') else "{:#x}".format(mptr) if isinstance(mptr, internal.types.integer) else "{!s}".format(mptr)
        identifier = mptr.id if hasattr(mptr, 'id') else mptr if isinstance(mptr, internal.types.integer) else idaapi.BADNODE
        raise E.MemberNotFoundError(u"{:s}.size({:s}) : Unable to find the member with the specified identifier ({:#x}).".format('.'.join([__name__, cls.__name__]), description, identifier))

    @classmethod
    def at(cls, mptr, offset):
        '''Return the distance of the given `offset` from the member in `mptr` as a tuple composed of an array index and element offset.'''
        get_data_elsize = idaapi.get_full_data_elsize if hasattr(idaapi, 'get_full_data_elsize') else idaapi.get_data_elsize

        # Get the member and its owning structure.
        mid = getattr(mptr, 'id', mptr)
        packed = idaapi.get_member_by_id(mid)
        if not packed:
            raise E.MemberNotFoundError(u"{:s}.at({:#x}, {:d}) : Unable to find the member with the specified identifier ({:#x}).".format('.'.join([__name__, cls.__name__]), mid, offset, mid))
        mptr, fullname, sptr = packed

        # Get any information about the member and use it to get the size of the type.
        opinfo, moffset, msize = idaapi.opinfo_t(), 0 if mptr.props & idaapi.MF_UNIMEM else mptr.soff, idaapi.get_member_size(mptr)
        retrieved = idaapi.retrieve_member_info(mptr, opinfo) if idaapi.__version__ < 7.0 else idaapi.retrieve_member_info(opinfo, mptr)
        element = get_data_elsize(mptr.id, mptr.flag, opinfo if retrieved else None)

        index, remainder = divmod(int(offset) - moffset, element)
        return index, remainder

    @classmethod
    def packed(cls, offset, mptr):
        '''Pack the information about the member `mptr` with its structure at the specified `offset` into a tuple in case it is to be removed.'''
        mid = getattr(mptr, 'id', mptr)
        packed = idaapi.get_member_by_id(mid)
        if not packed:
            raise E.MemberNotFoundError(u"{:s}.packed({:d}, {:#x}) : Unable to find the member with the specified identifier ({:#x}).".format('.'.join([__name__, cls.__name__]), offset, mid, mid))
        mptr, fullname, sptr = packed

        # first we'll grab the name and the size. we need the size in order
        # to dissolve the member into an actual type of some sort.
        mname = utils.string.of(idaapi.get_member_name(mptr.id)) or ''
        msize = idaapi.get_member_size(mptr)
        is_union_member = True if mptr.props & idaapi.MF_UNIMEM else False

        # then we'll need to figure out the offset and use it to calculate
        # the location. the member's offset is the parameter unless we're
        # a member of a union. if so, then we just use the parameter as-is.
        if offset is None:
            moffset = 0 if is_union_member else mptr.soff
        else:
            moffset = int(offset)
        location = interface.location_t(moffset, msize)

        # snag both comment types so that we can include them in our result.
        iterable = (idaapi.get_member_cmt(mptr.id, repeatable) for repeatable in [True, False])
        mcomment1, mcomment2 = (utils.string.of(cmt) for cmt in iterable)
        mcomments = mcomment1, mcomment2

        # now we need to grab the type information since we're going to
        # be pythonifying our type information prior to returning it.
        opinfo = idaapi.opinfo_t()
        ok = idaapi.retrieve_member_info(mptr, opinfo) if idaapi.__version__ < 7.0 else idaapi.retrieve_member_info(opinfo, mptr)
        tid = opinfo.tid if ok else idaapi.BADNODE

        # now we can dissolve it the type, grab the type information,
        # and use them to return a tuple containing everything we collected.
        dissolved = interface.typemap.dissolve(mptr.flag, tid, msize, offset=moffset)
        return mptr.id, mname, dissolved, location, cls.get_typeinfo(mptr), mcomments

    @classmethod
    def has_references(cls, mptr):
        '''Return whether the member specified by `mptr` is referenced by an address within the database.'''
        identifier = mptr if isinstance(mptr, types.integer) else mptr.id
        packed = idaapi.get_member_by_id(identifier)
        if not packed:
            return False
        mptr, fullname, owner = packed

        # Figure out whether we need check an xref list for a frame or just use the regular xrefs.
        fn, is_union, is_frame = interface.function.by_frame(owner), union(owner), frame(owner)

        # If it's a function frame, collect an xref list and return true if it's not empty.
        if interface.node.identifier(owner.id) and is_frame and fn:
            iterable = (True for ea, opnum, xtype in interface.xref.frame(fn, mptr))
            return next(iterable, False)

        # Otherwise, we just need an xref that points to a valid address in the database. For
        # performance, we determine this by assuming an address if it's not an identifier.
        iterable = (ea for ea, iscode, xtype in interface.xref.to(mptr.id, idaapi.XREF_ALL))
        return next((True for ea in iterable if not interface.node.identifier(ea)), False)

    @classmethod
    def references(cls, mptr):
        '''Return a list of all the operand references in the database for the member specified by `mptr`.'''
        FF_STRUCT = idaapi.FF_STRUCT if hasattr(idaapi, 'FF_STRUCT') else idaapi.FF_STRU
        Fnetnode, Fidentifier = (getattr(idaapi, api, utils.fidentity) for api in ['ea2node', 'node2ea'])
        FF_STROFF = idaapi.stroff_flag() if hasattr(idaapi, 'stroff_flag') else idaapi.stroffflag()
        FF_STKVAR = idaapi.stkvar_flag() if hasattr(idaapi, 'stkvar_flag') else idaapi.stkvarflag()

        # first we'll need to know the structure that owns the member.
        identifier = mptr if isinstance(mptr, types.integer) else mptr.id
        packed = idaapi.get_member_by_id(identifier)
        if not packed:
            raise E.MemberNotFoundError(u"{:s}.references({:#x}) : Unable to find a member with the specified identifier ({:#x}).".format('.'.join([__name__, cls.__name__]), identifier, identifier))
        mptr, fullname, owner = packed

        # start out by grabbing attributes that we need to know about the structure.
        fn, is_union, is_frame = interface.function.by_frame(owner), union(owner), frame(owner)

        # if structure is a frame, then we need to build an xref list
        # to the member in order to return all of its references.
        #if interface.node.identifier(owner.id) and internal.netnode.name.get(Fnetnode(owner.id)).startswith('$ '):
        if interface.node.identifier(owner.id) and is_frame and fn:
            results = []

            # now we can collect all the xrefs to the member within the function
            for ea, opnum, xtype in interface.xref.frame(fn, mptr):
                access = [item.access for item in interface.instruction.access(ea)]
                results.append(interface.opref_t(ea, opnum, interface.access_t(xtype, True)))

            # include any xrefs too in case the user (or the database) has
            # explicitly referenced the frame variable using a structure path.
            for ea, iscode, xtype in interface.xref.to(mptr.id, idaapi.XREF_ALL):
                flags, access = interface.address.flags(ea, idaapi.MS_0TYPE|idaapi.MS_1TYPE), [item.access for item in interface.instruction.access(ea)]

                # first we need to figure out which operand the reference is
                # referring to. if we couldn't find any, then complain about it.
                listable = [(opnum, operand, address.opinfo(ea, opnum)) for opnum, operand in enumerate(address.operands(ea)) if address.opinfo(ea, opnum)]
                if not listable:
                    logging.debug(u"{:s}.references({:#x}) : Skipping reference at {:#x} to member ({:#x}) with flags ({:#x}) due to the address having no operand information.".format('.'.join([__name__, cls.__name__]), mptr.id, ea, mptr.id, address.flags(ea)))

                # if our flags represent a structure offset (they should), then we
                # use the structure path to find the operand that exists.
                elif flags & FF_STROFF in {FF_STROFF, idaapi.FF_0STRO, idaapi.FF_1STRO}:
                    logging.debug(u"{:s}.references({:#x}) : Found {:s} reference at {:#x} to member ({:#x}) with flags ({:#x}).".format('.'.join([__name__, cls.__name__]), mptr.id, 'FF_STROFF', ea, mptr.id, address.flags(ea)))
                    iterable = [(opnum, idaapi.as_signed(op.value if op.type in {idaapi.o_imm} else op.addr), interface.node.get_stroff_path(ea, opnum)) for opnum, op, _ in listable]
                    iterable = ((opnum, interface.strpath.of_tids(delta + value, tids)) for opnum, value, (delta, tids) in iterable if tids)
                    iterable = ((opnum, {member.id for _, member, _ in path}) for opnum, path in iterable)
                    iterable = ((opnum, access[opnum]) for opnum, identifiers in iterable if mptr.id in identifiers)
                    results.extend(interface.opref_t(ea, opnum, interface.access_t(xtype, iscode)) for opnum, opaccess in iterable)

                # if we couldn't figure it out, then we log a warning and bail.
                # there really shouldn't be any other operand flag for a stkvar.
                else:
                    logging.warning(u"{:s}.references({:#x}) : Skipping reference at {:#x} to member ({:#x}) with flags ({:#x}) due to the operand type being unexpected.".format('.'.join([__name__, cls.__name__]), mptr.id, ea, mptr.id, address.flags(ea)))
                continue
            return results

        # otherwise, it's a structure..which means we need to specify the member to get refs for
        refs = [packed_frm_iscode_type for packed_frm_iscode_type in interface.xref.to(mptr.id, idaapi.XREF_ALL)]

        # collect the identifiers of all of the members (children) that can possibly refer to
        # this same one which means we track unions as well. this requires us to recursively
        # walk through all of the references for each parent until we've collected everything.
        parents, children, queue, table = {owner.id}, {mptr.id}, {owner.id}, {owner.id : owner, mptr.id : mptr}
        while True:
            work = {item for item in []}

            # now that we have our work, we can add it to our list. however, we also
            # need to check if our parent is a union so that we can descend through
            # its members for ones at the same offset of our referring member.
            for _, item in itertools.chain(*map(interface.xref.structure, queue)):
                if isinstance(item, interface.ref_t):
                    continue

                # unpack the item and then check if it's a frame or a structure
                # alias, so that we can skip it to avoid yielding them.
                mowner, mmember = item
                if frame(mowner) or mmember is None:
                    continue
                mrealoffset = 0 if union(mowner) else mmember.soff
                table[mowner.id] = mowner
                table[mmember.id ] = mmember

                # if it's a union, then update the queue and our collection of children.
                if union(mowner):
                    candidates = [mcandidate for _, _, mcandidate in members.iterate(mowner)]
                    table.update((mcandidate.id, mcandidate) for mcandidate in candidates)
                    children.update(mcandidate.id for mcandidate in candidates if member.contains(mcandidate, mrealoffset))

                    candidates = [idaapi.get_sptr(mcandidate) for mcandidate in candidates if idaapi.get_sptr(mcandidate)]
                    table.update((mchild.id, mchild) for mchild in iterable)
                    work.update(mchild.id for mchild in iterable)

                work.add(mowner.id), children.add(mmember.id)

            # If all of our work is already in our results (parents), then exit our loop.
            if work & parents == work:
                break

            # Otherwise we merge it, reload the queue with our new work, and try..try...again.
            parents, queue = parents | work, work - parents

        # okay, now we can convert this set into a set of structures and members to look for
        iterable = (idaapi.get_member_by_id(id) for id in children if idaapi.get_member_by_id(id))
        candidates = {id for id in itertools.chain(*([mowner.id, mchild.id] for mowner, _, mchild in iterable))}

        # now figure out which operand has the structure member applied to it
        results = []
        for ea, iscode, xtype in refs:
            flags, access = interface.address.flags(ea, idaapi.MS_0TYPE|idaapi.MS_1TYPE), [item.access for item in interface.instruction.access(ea)]
            listable = [(opnum, operand, address.opinfo(ea, opnum)) for opnum, operand in enumerate(address.operands(ea)) if address.opinfo(ea, opnum)]

            # If we have any stack operands, then figure out which ones contain it. Fortunately,
            # we don't have to filter it through our candidates because IDA seems to get this right.
            if flags & FF_STKVAR in {FF_STKVAR, idaapi.FF_0STK, idaapi.FF_1STK}:
                logging.debug(u"{:s}.references({:#x}) : Found {:s} reference at {:#x} to member ({:#x}) with flags ({:#x}).".format('.'.join([__name__, cls.__name__]), mptr.id, 'FF_STKVAR', ea, mptr.id, address.flags(ea)))
                masks = [(idaapi.MS_0TYPE, idaapi.FF_0STK), (idaapi.MS_1TYPE, idaapi.FF_1STK)]
                iterable = ((opnum, access[opnum]) for opnum, (mask, ff) in enumerate(masks) if flags & mask == ff)
                results.extend(interface.opref_t(ea, opnum, interface.access_t(xtype, iscode)) for opnum, opaccess in iterable)

            # If we couldn't find an operand information, then this is likely a
            # member reference to a structure applied to a global address. We
            # need to specially handle this situation since we have the reference
            # but do not know the actual operand number.
            elif not listable:
                available = {target for target, iscode, xtype in interface.xref.of(ea) if not (iscode and xtype == idaapi.fl_F)}
                addresses = {target for target in available if not interface.node.identifier(target)}

                # Start by verifying that our member is in the reverse-reference,
                # then check that the address that references our member is a
                # structure.
                iterable = (address.flags(target, idaapi.DT_TYPE) == FF_STRUCT for target in map(interface.address.head, addresses))
                if mptr.id not in available - addresses or not any(iterable):
                    logging.debug(u"{:s}.references({:#x}) : Skipping reference at {:#x} to member ({:#x}) with flags ({:#x}) due to the address having no operand information.".format('.'.join([__name__, cls.__name__]), mptr.id, ea, mptr.id, address.flags(ea)))
                    continue

                # Now we need to know which operand is referencing the member.
                logging.debug(u"{:s}.references({:#x}) : Found global reference at {:#x} to member ({:#x}) with flags ({:#x}).".format('.'.join([__name__, cls.__name__]), mptr.id, ea, mptr.id, address.flags(ea)))
                listable = []
                for opnum, operand in enumerate(address.operands(ea)):
                    if operand.type != idaapi.o_mem:
                        continue
                    elif operand.addr not in addresses:
                        continue
                    listable.append((opnum, operand))

                # If we didn't get any operands, then log that we could not find
                # the requested reference and are essentially discarding it.
                if not listable:
                    logging.warning(u"{:s}.references({:#x}) : Could not confirm the operand for instruction {:#x} that is referencing member ({:#x}) of global ({:s}).".format('.'.join([__name__, cls.__name__]), mptr.id, ea, mptr.id, ', '.join(map("{:#x}".format, addresses))))

                iterable = ((opnum, address.reference(ea, opnum)) for opnum, operand in listable)

            # If our flags mention a structure offset, then we can just get the structure path.
            elif flags & FF_STROFF in {FF_STROFF, idaapi.FF_0STRO, idaapi.FF_1STRO}:
                logging.debug(u"{:s}.references({:#x}) : Found {:s} reference at {:#x} to member ({:#x}) with flags ({:#x}).".format('.'.join([__name__, cls.__name__]), mptr.id, 'FF_STROFF', ea, mptr.id, address.flags(ea)))
                iterable = [(opnum, idaapi.as_signed(op.value if op.type in {idaapi.o_imm} else op.addr), interface.node.get_stroff_path(ea, opnum)) for opnum, op, _ in listable]
                iterable = ((opnum, interface.strpath.of_tids(delta + value, tids)) for opnum, value, (delta, tids) in iterable if tids)
                iterable = ((opnum, {member.id for _, member, _ in path}) for opnum, path in iterable)
                iterable = ((opnum, access[opnum]) for opnum, identifiers in iterable if identifiers & candidates)
                results.extend(interface.opref_t(ea, opnum, interface.access_t(xtype, iscode)) for opnum, opaccess in iterable)

            # Otherwise, we need to extract the information from the operand's refinfo_t. We
            # filter these by only taking the ones which we can use to calculate the target.
            else:
                logging.debug(u"{:s}.references({:#x}) : Found operand reference at {:#x} to member ({:#x}) with flags ({:#x}).".format('.'.join([__name__, cls.__name__]), mptr.id, ea, mptr.id, address.flags(ea)))
                iterable = ((opnum, address.reference(ea, opnum)) for opnum, _, info in listable if info.ri.is_target_optional())

            # now we can do some math to determine if the operands really are pointing
            # to our structure member by checking that the operand value is in-bounds.
            left, right = interface.address.bounds()
            for opnum, integer in iterable:
                offset = interface.address.head(integer, silent=True)
                if not (left <= offset < right): continue

                # if our operand address wasn't valid, then we've bailed. so we just
                # need to align the operand address to the head of the reference.
                offset = interface.address.head(offset, silent=True)

                # all that's left to do is verify that the structure is in our list of
                # candidates that we collected earlier. although, we can totally do a
                # better job here and calculate the boundaries of the exact member to
                # confirm that the offset we resolved actually points at it.
                if address.flags(offset, idaapi.DT_TYPE) == FF_STRUCT and address.structure(offset) in candidates:
                    results.append(interface.opref_t(ea, opnum, interface.access_t(xtype, iscode)))
                continue
            continue
        return results

class v9members(object):
    """
    This preliminary namespace is similar to the other `members` namespace with
    the primary difference being that this implementation uses the v9 api for
    its functionality. The other difference is that due to the v9 changes, the
    offset and sizes used by this namespace are in bits rather than bytes. These
    bits are never translated and it is assumed that all calculations are
    relative to the top of the structure.

    In this namespace, the first `v9members.by` function is an internal function
    that is used to get information about the structure or union member that is
    described by the parameters. It allows the caller to pass a combination of
    parameters in order to select the desired structure or union member.

    When returning an individual member, the functions within this namespace
    will always return it as a triple-tuple composed of the ``idaapi.tinfo_t``,
    an integer for its index, and the ``idaapi.udm_t`` which contains a copy of
    the member's information.
    """

    @classmethod
    def count(cls, type):
        '''Return the number of members for the specified `type`.'''
        tinfo, utd = idaapi.tinfo_t(), idaapi.udt_type_data_t()
        Fhas_type_identifier = tinfo.get_type_by_tid if hasattr(tinfo, 'get_type_by_tid') else has
        if isinstance(type, idaapi.tinfo_t):
            tinfo, sid = interface.tinfo.copy(type), interface.tinfo.identifier(type)
        elif isinstance(type, internal.types.integer) and interface.node.identifier(type) and Fhas_type_identifier(type):
            tinfo, sid = tinfo if hasattr(tinfo, 'get_type_by_tid') else interface.tinfo.for_identifier(type), type
        elif isinstance(type, structuretypes) and Fhas_type_identifier(type.id):
            tinfo, sid = tinfo if hasattr(tinfo, 'get_type_by_tid') else interface.tinfo.for_identifier(type.id), type.id
        elif isinstance(type, internal.types.integer):
            raise E.InvalidParameterError(u"{:s}.count({:#x}) : Unable to determine the type from the specified identifier ({:#x}).".format('.'.join([__name__, cls.__name__]), type, type))
        else:
            raise E.InvalidParameterError(u"{:s}.count({!r}) : Unable to locate the type using an unsupported parameter type ({!s}).".format('.'.join([__name__, cls.__name__]), type, type.__class__))

        # Get the structure/union details if the type has them, and return the
        # size. Otherwise, raise an exception that we couldn't get them.
        if not tinfo.is_udt():
            raise E.InvalidTypeOrValueError(u"{:s}.count({:#x}) : The specified type is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), sid))
        elif tinfo.get_udt_details(utd):
            return utd.size()
        raise E.DisassemblerError(u"{:s}.count({:#x}) : Unable to get the details for the specified type.".format('.'.join([__name__, cls.__name__]), sid))

    @classmethod
    def by(cls, *args, **caller):
        '''Internal function that gets information about a member given an id or a type and an index.'''
        udm_t = idaapi.udt_member_t if idaapi.__version__ < 8.4 else idaapi.udm_t
        Ffind_udm = idaapi.tinfo_t.find_udm if hasattr(idaapi.tinfo_t, 'find_udm') else idaapi.tinfo_t.find_udt_member
        tinfo, utd, udm = idaapi.tinfo_t(), idaapi.udt_type_data_t(), udm_t()

        # Grab the caller name from the parameters and prepare a format string
        # so that the error message accurately displays the caller.
        prefix = caller.get('caller', [__name__, cls.__name__, 'by'])
        caller_args = caller.get('args', [])
        prefix_format = u"{:s}({{!s}}{{!s}})".format('.'.join(prefix))
        iterable = (("{:d}".format(arg) if isinstance(arg, types.integer) else interface.tinfo.quoted(arg) if isinstance(arg, idaapi.tinfo_t) else "{!s}".format(arg)) for arg in caller_args)
        extra_args = ', '.join(iterable)

        # Get the member information using a member identifier for a type.
        if len(args) == 1 and isinstance(*itertools.chain(args, [types.integer])) and (interface.node.identifier(*args) or operator.eq(idaapi.BADADDR, *args)) and hasattr(tinfo, 'get_type_by_tid'):
            [mid] = args
            formatted_args = "{:#x}".format(mid)
            caller_format = prefix_format.format(formatted_args, ", {:s}".format(extra_args) if extra_args else '')

            # Now we can try and figure out the type using the member id.
            if not tinfo.get_type_by_tid(mid):
                raise E.MemberNotFoundError(u"{:s} : Unable to find the member with the specified identifier ({:#x}).".format(caller_format, mid))
            elif not tinfo.is_udt():
                raise E.InvalidTypeOrValueError(u"{:s} : The specified type ({:#x}) is not a structure, union, or a frame.".format(caller_format, interface.tinfo.identifier(tinfo)))
            elif not tinfo.get_udt_details(utd):
                raise E.DisassemblerError(u"{:s} : Unable to get the details for the specified type ({:#x}).".format(caller_format, interface.tinfo.identifier(tinfo)))
            else:
                count = utd.size()

            # Use the member id to snag the correct member from the type.
            mindex = tinfo.get_udm_by_tid(udm, mid)
            if not (0 <= mindex < count):
                raise E.MemberNotFoundError(u"{:s} : Unable to find the member with the given identifier ({:#x}) in the specified type ({:#x}).".format(caller_format, mid, interface.tinfo.identifier(tinfo)))
            return tinfo, mindex, udm

        # Get the member information using a member identifier for a type.
        elif len(args) == 1 and isinstance(*itertools.chain(args, [types.integer])) and (interface.node.identifier(*args) or operator.eq(idaapi.BADADDR, *args)):
            [mid] = args
            formatted_args = "{:#x}".format(mid)
            caller_format = prefix_format.format(formatted_args, ", {:s}".format(extra_args) if extra_args else '')

            # If there's no member for the identifier, then there's no type
            # that we can get it from and so we need to raise an exception.
            if not member.has(mid):
                raise E.MemberNotFoundError(u"{:s} : Unable to find the member with the specified identifier ({:#x}).".format(caller_format, mid))

            # Get the type of the structure that owns the member, and its
            # details so that we can look for the member in it by its name.
            sptr, mindex, mptr = members.by_identifier(None, mid)
            tinfo = interface.tinfo.for_identifier(sptr.id)
            mname = member.get_name(mptr)

            # If we couldn't get the type's details, then we can't search
            # for the member that was requested, so we raise an exception.
            if not tinfo.get_udt_details(utd):
                raise E.DisassemblerError(u"{:s} : Unable to get the details for the specified type ({:#x}).".format(caller_format, interface.tinfo.identifier(tinfo)))

            # Use the name of the member to find its index within the type,
            # and then verify that the member index that we found is valid.
            udm.name = utils.string.to(mname)
            mindex = Ffind_udm(tinfo, udm, idaapi.STRMEM_NAME)
            if not (0 <= mindex < utd.size()):
                raise E.MemberNotFoundError(u"{:s} : Unable to find the member with the given identifier ({:#x}) in the specified type ({:#x}).".format(caller_format, mid, interface.tinfo.identifier(tinfo)))
            return tinfo, mindex, udm

        # Try using a type and a member identifier.
        elif len(args) == 2 and isinstance(args[-1], types.integer) and interface.node.identifier(args[-1]) and hasattr(tinfo, 'get_udm_by_tid'):
            [type, mid] = args
            tinfo = interface.tinfo.copy(type)
            formatted_args = ', '.join([interface.tinfo.quoted(tinfo), "{:#x}".format(mid)])
            caller_format = prefix_format.format(formatted_args, ", {:s}".format(extra_args) if extra_args else '')
            if not tinfo.is_udt():
                raise E.InvalidTypeOrValueError(u"{:s} : The specified type ({:#x}) is not a structure, union, or a frame.".format(caller_format, interface.tinfo.identifier(tinfo)))
            elif not tinfo.get_udt_details(utd):
                raise E.DisassemblerError(u"{:s} : Unable to get the details for the specified type ({:#x}).".format(caller_format, interface.tinfo.identifier(tinfo)))
            else:
                count = utd.size()

            # Grab the index from the member identifier to return the member.
            mindex = tinfo.get_udm_by_tid(udm, mid)
            if not (0 <= mindex < count):
                raise E.MemberNotFoundError(u"{:s} : Unable to find the member with the given identifier ({:#x}) in the specified type ({:#x}).".format(caller_format, mid, interface.tinfo.identifier(tinfo)))
            return tinfo, mindex, udm

        # Try using a type and a member identifier.
        elif len(args) == 2 and isinstance(args[-1], types.integer) and interface.node.identifier(args[-1]):
            [type, mid] = args
            tinfo = interface.tinfo.copy(type)
            formatted_args = ', '.join([interface.tinfo.quoted(tinfo), "{:#x}".format(mid)])
            caller_format = prefix_format.format(formatted_args, ", {:s}".format(extra_args) if extra_args else '')
            if not tinfo.is_udt():
                raise E.InvalidTypeOrValueError(u"{:s} : The specified type ({:#x}) is not a structure, union, or a frame.".format(caller_format, interface.tinfo.identifier(tinfo)))
            elif not tinfo.get_udt_details(utd):
                raise E.DisassemblerError(u"{:s} : Unable to get the details for the specified type ({:#x}).".format(caller_format, interface.tinfo.identifier(tinfo)))
            elif not cls.has_identifier(tinfo, mid):
                raise E.MemberNotFoundError(u"{:s} : Unable to find the member with the given identifier ({:#x}) in the specified type ({:#x}).".format(caller_format, mid, interface.tinfo.identifier(tinfo)))
            else:
                count, mname = utd.size(), member.get_name(mid)

            # Use the member name to try and find the index into the type.
            udm.name = utils.string.to(mname)
            mindex = Ffind_udm(tinfo, udm, idaapi.STRMEM_NAME)
            if not (0 <= mindex < count):
                raise E.MemberNotFoundError(u"{:s} : Unable to find the member with the given identifier ({:#x}) in the specified type ({:#x}).".format(caller_format, mid, interface.tinfo.identifier(tinfo)))
            return tinfo, mindex, udm

        # Try using a type and a member name.
        elif len(args) == 2 and isinstance(args[-1], types.string):
            [type, membername] = args
            tinfo = interface.tinfo.copy(type)
            formatted_args = ', '.join([interface.tinfo.quoted(tinfo), "{!r}".format(membername)])
            caller_format = prefix_format.format(formatted_args, ", {:s}".format(extra_args) if extra_args else '')
            if not tinfo.is_udt():
                raise E.InvalidTypeOrValueError(u"{:s} : The specified type ({:#x}) is not a structure, union, or a frame.".format(caller_format, interface.tinfo.identifier(tinfo)))
            elif not tinfo.get_udt_details(utd):
                raise E.DisassemblerError(u"{:s} : Unable to get the details for the specified type ({:#x}).".format(caller_format, interface.tinfo.identifier(tinfo)))
            else:
                count = utd.size()
            udm.name = utils.string.to(membername)
            mindex = Ffind_udm(tinfo, udm, idaapi.STRMEM_NAME)
            if not (0 <= mindex < count):
                raise E.MemberNotFoundError(u"{:s} : Unable to find the member with the given name ({!r}) in the specified type ({:#x}).".format(caller_format, membername, interface.tinfo.identifier(tinfo)))
            return tinfo, mindex, udm

        # Try using a type and its udm index.
        elif len(args) == 2 and isinstance(args[-1], types.integer):
            [type, mindex] = args
            tinfo = interface.tinfo.copy(type)
            formatted_args = ', '.join([interface.tinfo.quoted(tinfo), "{:d}".format(mindex)])
            caller_format = prefix_format.format(formatted_args, ", {:s}".format(extra_args) if extra_args else '')

            # Verify that the type is valid and get its details.
            if not tinfo.is_udt():
                raise E.InvalidTypeOrValueError(u"{:s} : The specified type ({:#x}) is not a structure, union, or a frame.".format(caller_format, interface.tinfo.identifier(tinfo)))
            elif not tinfo.get_udt_details(utd):
                raise E.DisassemblerError(u"{:s} : Unable to get the details for the specified type ({:#x}).".format(caller_format, interface.tinfo.identifier(tinfo)))
            else:
                count = utd.size()

            # If the index is out-of-bounds, then abort.
            if not (0 <= mindex < count):
                raise E.MemberNotFoundError(u"{:s} : Unable to find the member at the given index ({:d}) of the specified type ({:#x}).".format(caller_format, mindex, interface.tinfo.identifier(tinfo)))

            udm = udm_t()
            udm.offset = mindex
            if mindex != Ffind_udm(tinfo, udm, idaapi.STRMEM_INDEX):
                raise E.MemberNotFoundError(u"{:s} : Unable to find the member at the index {:d} of the specified type ({:#x}).".format(caller_format, mindex, interface.tinfo.identifier(tinfo)))
            return tinfo, mindex, udm

        # Try using a type and the offset for the member.
        elif len(args) == 2 and isinstance(args[-1], udm_t):
            [type, udm] = args
            tinfo = interface.tinfo.copy(type)
            formatted_args = ', '.join([interface.tinfo.quoted(tinfo), "{!r}".format(utils.string.of(udm.name)) if union(tinfo) else "{:#x}".format(udm.offset)])
            caller_format = prefix_format.format(formatted_args, ", {:s}".format(extra_args) if extra_args else '')
            tinfo = interface.tinfo.copy(tinfo)

            # Verify the type we were given and use it to get its details.
            if not tinfo.is_udt():
                raise E.InvalidTypeOrValueError(u"{:s} : The specified type ({:#x}) is not a structure, union, or a frame.".format(caller_format, interface.tinfo.identifier(tinfo)))
            elif not tinfo.get_udt_details(utd):
                raise E.DisassemblerError(u"{:s} : Unable to get the details for the specified type ({:#x}).".format(caller_format, interface.tinfo.identifier(tinfo)))
            else:
                count = utd.size()

            # Now we need to look up the index for what is in the udm_t`. If
            # it's a union, then use the name.. otherwise, use the bit offset.
            Ffind_member = utd.find_member if hasattr(utd, 'find_member') else tinfo.find_udt_member
            mindex = Ffind_member(udm, idaapi.STRMEM_NAME if union(tinfo) else idaapi.STRMEM_OFFSET)
            if not (0 <= mindex < count):
                description = "name ({!r})".format(utils.string.of(udm.name)) if union(tinfo) else "bit offset ({:#x})".format(udm.offset)
                raise E.MemberNotFoundError(u"{:s} : Unable to find the member at the given {:s} of the specified type ({:#x}).".format(caller_format, description, interface.tinfo.identifier(tinfo)))

            udm = udm_t()
            udm.offset = mindex
            if mindex != Ffind_udm(tinfo, udm, idaapi.STRMEM_INDEX):
                raise E.MemberNotFoundError(u"{:s} : Unable to find the member at index {:d} of the specified type ({:#x}).".format(caller_format, mindex, interface.tinfo.identifier(tinfo)))
            return tinfo, mindex, udm

        # A member_t from a type without identifiers can only be found using its
        # index, so we use the type that owns it with its own index instead.
        elif len(args) == 1 and isinstance(args[0], member_t) and isinstance(args[0].parent.ptr, idaapi.tinfo_t) and interface.tinfo.member_identifier(args[0].parent.ptr, args[0].index) == idaapi.BADADDR:
            [res] = args
            return cls.by(res.parent.ptr, res.index, **caller)

        # If we got a member_t of some sort, then use its id to get the member.
        elif hasattr(idaapi, 'member_t') and len(args) == 1 and isinstance(*itertools.chain(args, [membertypes])):
            [res] = args
            return cls.by(res.id, **caller)

        elif len(args) == 1 and isinstance(*itertools.chain(args, [member_t])):
            [res] = args
            return cls.by(res.id, **caller)

        # If we couldn't figure out what the arguments mean, then just give up.
        iterable = (("{!r}".format(arg) if isinstance(arg, types.string) else interface.tinfo.quoted(arg) if isinstance(arg, idaapi.tinfo_t) else "{!s}".format(arg)) for arg in args)
        formatted_args = ', '.join(iterable)
        caller_format = prefix_format.format(formatted_args, ", {:s}".format(extra_args) if extra_args else '')
        raise E.InvalidParameterError(u"{:s} : Unable to find the member using the specified parameters.".format(caller_format))

    @classmethod
    def gaps(cls, type):
        '''Return a dictionary and list of points for the boundaries of each gap in the specified `type`.'''
        rs = idaapi.areaset_t() if idaapi.__version__ < 7.0 else idaapi.rangeset_t()
        if not type.calc_gaps(rs):
            raise E.DisassemblerError(u"{:s}.gaps({!s}) : Unable to calculate the gaps for the specified type {!s}.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(type), interface.tinfo.quoted(type)))

        # Now we can collect the gaps for the specified type.
        gaps, iterable = [], range(rs.nranges())
        for gap in map(rs.getrange, iterable):
            leftbytes, rightbytes = interface.range.unpack(gap)
            [leftbits, rightbits] = (8 * bytes for bytes in [leftbytes, rightbytes])
            gaps.append((leftbits, rightbits))

        # Next we gather them into an interval tree to be used with bisect. The
        # gaps should already be sorted, so we can just add them in reverse,
        # giving priority to the inclusive point on the left.
        segments = {}
        for index, (left, right) in enumerate(gaps):
            segments.setdefault(right, index)
            segments[left] = index

        points = {point for point in itertools.chain(*gaps)}
        return {point: gaps[index] for point, index in segments.items()}, sorted(points)

    @classmethod
    def intervals(cls, type, critique=lambda mowner, mindex, udm: True):
        '''Return a dictionary and list of points for the boundaries of each element from the specified `type` selected by the callable `critique`.'''
        udm_t = idaapi.udt_member_t if idaapi.__version__ < 8.4 else idaapi.udm_t
        Ffind_udm = idaapi.tinfo_t.find_udm if hasattr(idaapi.tinfo_t, 'find_udm') else idaapi.tinfo_t.find_udt_member

        utd, tinfo = idaapi.udt_type_data_t(), interface.tinfo.copy(type)
        if not tinfo.is_udt():
            raise E.InvalidTypeOrValueError(u"{:s}.intervals({!s}, {!s}) : The specified type is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), utils.pycompat.fullname(critique)))
        elif not tinfo.get_udt_details(utd):
            raise E.DisassemblerError(u"{:s}.intervals({!s}, {!s}) : Unable to get the details for the specified type.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), utils.pycompat.fullname(critique)))
        else:
            sid = interface.tinfo.identifier(tinfo)

        # If the type is a union, then all the members overlap and thus
        # selecting the intervals to return doesn't make any sense.
        if union(tinfo):
            left, right = 0, interface.tinfo.size(tinfo)
            udms = [udm_t() for index in range(utd.size())]
            for index, udm in enumerate(udms):
                udm.offset = index
                if index != Ffind_udm(tinfo, udm, idaapi.STRMEM_INDEX):
                    raise E.MemberNotFoundError(u"{:s}.intervals({!s}, {!s}) : Unable to find the member at the index {:d} of the specified type ({:#x}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), utils.pycompat.fullname(critique), index, sid))
                continue

            iterable = ((tinfo, index, udm) for index, udm in enumerate(udms))
            result = next((packed for packed in iterable if critique(*packed)), ())
            if not result:
                raise E.MemberNotFoundError(u"{:s}.intervals({!s}, {!s}) : Unable to find a member with the provided callable ({!s}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), utils.pycompat.fullname(critique), utils.pycompat.fullname(critique)))

            tinfo, index, udm = result
            return {0: index, udm.size: index}, [0, udm.size]

        # Otherwise, we iterate through all of the critiqued members and gather
        # them into a list of points. The member positions are ordered, so we
        # don't need to do anything specific when populated them.
        segments, points = {}, []
        for index in range(utd.size()):
            udm = udm_t()
            udm.offset = index
            if index != Ffind_udm(tinfo, udm, idaapi.STRMEM_INDEX):
                raise E.MemberNotFoundError(u"{:s}.intervals({!s}, {!s}) : Unable to find the member at the index {:d} of the specified type ({:#x}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), utils.pycompat.fullname(critique), index, sid))

            # Now we critique the current member to see if we should add it.
            packed = tinfo, index, udm
            if not(critique(*packed)):
                continue

            # This was selected, so we can now add the member and its points.
            left, right = udm.offset, udm.offset + udm.size
            segments.setdefault(right, index)
            segments[left] = packed

            if not points: points.append(left)
            points.append(left) if points and points[-1] != left else points
            points.append(right) if points and points[-1] != right else points
        return segments, points

    @classmethod
    def iterate(cls, type, *slice):
        '''Yield each member specified by `slice` from the structure identified by `sptr`.'''
        udm_t = idaapi.udt_member_t if idaapi.__version__ < 8.4 else idaapi.udm_t
        Ffind_udm = idaapi.tinfo_t.find_udm if hasattr(idaapi.tinfo_t, 'find_udm') else idaapi.tinfo_t.find_udt_member

        # Use whatever it was we were given to get the type and its identifier.
        utd, tinfo = idaapi.udt_type_data_t(), idaapi.tinfo_t()
        if isinstance(type, idaapi.tinfo_t):
            tinfo, sid = interface.tinfo.copy(type), interface.tinfo.identifier(type)
        elif isinstance(type, types.integer) and interface.node.identifier(type) and not hasattr(tinfo, 'get_type_by_tid') and has(type):
            tinfo, sid = interface.tinfo.for_identifier(type), type
        elif isinstance(type, types.integer) and interface.node.identifier(type) and hasattr(tinfo, 'get_type_by_tid') and tinfo.get_type_by_tid(type):
            tinfo, sid = tinfo, type
        elif isinstance(type, structure_t):
            tinfo, sid = address.type(type.id), type.id
        elif hasattr(idaapi, 'struc_t') and isinstance(type, idaapi.struc_t):
            tinfo, sid = address.type(type.id), type.id
        else:
            raise E.InvalidParameterError(u"{:s}.iterate({!s}, {!r}) : Unable to locate the type using an unsupported parameter type ({!s}).".format('.'.join([__name__, cls.__name__]), "{!r}".format(type), slice, type.__class__))

        # Next we get the details for the type that we received or determined.
        if not tinfo.is_udt():
            raise E.InvalidTypeOrValueError(u"{:s}.iterate({!s}, {!r}) : The specified type ({:#x}) is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), slice, sid))
        elif not tinfo.get_udt_details(utd):
            raise E.DisassemblerError(u"{:s}.iterate({!s}, {!r}) : Unable to get the details for the specified type ({:#x}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), slice, sid))

        # Figure out what was selected from the slice and yield each member.
        [selection] = slice if slice else [builtins.slice(None)]
        count = utd.size()
        for index in range(*selection.indices(count)):
            udm = udm_t()
            udm.offset = index
            if index != Ffind_udm(tinfo, udm, idaapi.STRMEM_INDEX):
                raise E.MemberNotFoundError(u"{:s}.iterate({!s}, {!r}) : Unable to find the member at index {:d} of the specified type ({:#x}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), slice, index, interface.tinfo.identifier(tinfo)))
            yield tinfo, index, udm
        return

    @classmethod
    def index(cls, type, offset):
        '''Return the index of the member at the specified `offset` from the given structure or union `type`.'''
        udm_t = idaapi.udt_member_t if idaapi.__version__ < 8.4 else idaapi.udm_t
        key, utd, tinfo = udm_t(), idaapi.udt_type_data_t(), interface.tinfo.copy(type)
        if not tinfo.is_udt():
            raise E.InvalidTypeOrValueError(u"{:s}.index({!s}, {:#x}) : The specified type is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), int(offset)))
        elif not tinfo.get_udt_details(utd):
            raise E.DisassemblerError(u"{:s}.index({!s}, {:#x}) : Unable to get the details for the specified type.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), int(offset)))
        else:
            point, count, key.offset = int(offset), utd.size(), int(offset)

        # If this is a variable-length structure and not a union, then we can
        # return the last member for a bit offset that is past the end of it.
        if union(tinfo) or not count:
            pass
        elif point < utd[count - 1].offset + utd[count - 1].size:
            pass
        elif tinfo.is_varstruct():
            return count - 1

        # If it's a union, then the offset is the index. Otherwise, use the
        # member offset with the `udt_type_data_t` to get the correct index.
        if union(tinfo):
            mindex = int(offset)
        elif hasattr(utd, 'find_member'):
            mindex = utd.find_member(int(offset))
        else:
            mindex = tinfo.find_udt_member(key, idaapi.STRMEM_OFFSET)

        # If the member index isn't valid, then there isn't any member at the
        # bit offset that we were given and so we raise an exception for it.
        if 0 <= mindex < count:
            return mindex
        raise E.MemberNotFoundError(u"{:s}.index({!s}, {!s}) : Unable to find a member at the specified bit offset ({:#x}) of the given type ({:#x}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), offset if isinstance(offset, types.integer) else "{!r}".format(offset), point, interface.tinfo.identifier(tinfo)))

    @classmethod
    def index_after(cls, type, offset):
        '''Return the index of a member at the given `offset` or after from the specified structure or union `type`.'''
        udm_t = idaapi.udt_member_t if idaapi.__version__ < 8.4 else idaapi.udm_t
        Ffind_udm = idaapi.tinfo_t.find_udm if hasattr(idaapi.tinfo_t, 'find_udm') else idaapi.tinfo_t.find_udt_member

        utd, tinfo = idaapi.udt_type_data_t(), interface.tinfo.copy(type)
        if not tinfo.is_udt():
            raise E.InvalidTypeOrValueError(u"{:s}.index_after({!s}, {:#x}) : The specified type is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), offset))
        elif not tinfo.get_udt_details(utd):
            raise E.DisassemblerError(u"{:s}.index_after({!s}, {:#x}) : Unable to get the details for the specified type.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), offset))
        else:
            offset = int(offset)

        # First figure out the boundaries of the entire structure type. If the
        # offset is before or after the structure, then clamp the index.
        count = utd.size()
        bits = utd[count - 1].offset if count and tinfo.is_varstruct() else 8 * utd.unpadded_size
        if (offset >= bits) or (offset < 0) or not(count):
            return 0 if offset < 0 else count

        # Next thing is to try and find the gaps in the structure so that we can
        # determine when `utd.find_member` will return -1 for a missing member.
        segments, points = cls.gaps(tinfo)
        if points:
            index = bisect.bisect_right(points, offset) - 1
            left, right = segments[points[max(0, index)]]

            # If the gap ends at the variable-length member, then the member
            # that follows has no size and can't be found, so we return it.
            if left <= offset < right and right >= bits:
                return count - 1

            # If the offset actually was pointing into one of the gaps, then set
            # the new offset to the member immediately following the gap. If it
            # wasn't pointing to a gap, then trust the offset to get the index.
            key = udm_t()
            key.offset = 1 + right if (left <= offset < right) else offset

        # Hopefully we can trust the `utd.find_member` api and use it in order
        # to get the index of the member at the specified offset.
        else:
            key = udm_t()
            key.offset = offset

        # Then we can go ahead and use the offset to grab the member index.
        Ffind_member = utd.find_member if hasattr(utd, 'find_member') else tinfo.find_udt_member
        mindex = Ffind_member(key, idaapi.STRMEM_OFFSET)

        # If the member index isn't valid, then there isn't a member at the
        # offset and so we raise an exception for the offset that we used.
        if not (0 <= mindex < count):
            raise E.MemberNotFoundError(u"{:s}.index_after({!s}, {:#x}) : Unable to find a member at the specified bit offset ({:#x}) of the given type ({:#x}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), offset, key.offset, interface.tinfo.identifier(tinfo)))

        # Now we need to figure out if the specified offset is actually
        # contained by the member. If it is within bounds, then we got it.
        udm = udm_t()
        udm.offset = mindex
        if mindex != Ffind_udm(tinfo, udm, idaapi.STRMEM_INDEX):
            raise E.MemberNotFoundError(u"{:s}.index_after({!s}, {:#x}) : Unable to find the member at index {:d} of the specified type ({:#x}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), offset, mindex, interface.tinfo.identifier(tinfo)))

        moffset, msize = udm.offset, udm.size
        if moffset <= offset < moffset + msize:
            return mindex + 1

        # Otherwise, we're pointing after the structure and can use the number
        # of members as the count to return.
        return mindex if offset <= moffset else min(count, mindex + 1)

    @classmethod
    def index_before(cls, type, offset):
        '''Return the index of a member at the given `offset` or before from the specified structure or union `type`.'''
        udm_t = idaapi.udt_member_t if idaapi.__version__ < 8.4 else idaapi.udm_t
        Ffind_udm = idaapi.tinfo_t.find_udm if hasattr(idaapi.tinfo_t, 'find_udm') else idaapi.tinfo_t.find_udt_member

        utd, tinfo = idaapi.udt_type_data_t(), interface.tinfo.copy(type)
        if not tinfo.is_udt():
            raise E.InvalidTypeOrValueError(u"{:s}.index_before({!s}, {:#x}) : The specified type is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), offset))
        elif not tinfo.get_udt_details(utd):
            raise E.DisassemblerError(u"{:s}.index_before({!s}, {:#x}) : Unable to get the details for the specified type.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), offset))
        else:
            offset = int(offset)

        # First we need to figure out the structure dimensions. This way we can
        # clamp the index when the offset points before the structure's start.
        count, is_variable = utd.size(), tinfo.is_varstruct()
        bits = utd[count - 1].offset if count and is_variable else 8 * utd.unpadded_size
        if (offset < 0) or not(count):
            return 0 if offset < 0 else count

        # If the offset points at or past the end, then clamp the index. For a
        # variable-length structure, it's the index of the last member.
        elif offset >= bits:
            return count - 1 if is_variable else count

        # Now we'll try to find the gaps in the structure so that we can prevent
        # utd.find_member from returning a -1.
        segments, points = cls.gaps(tinfo)
        if points:
            index = bisect.bisect_right(points, offset) - 1
            left, right = segments[points[max(0, index)]]

            # If the offset is within one of our gaps, then figure out the gap's
            # bounds so we can correct the offset to point at the following
            # member. Otherwise, the offset can be used to get the member index.
            key = udm_t()
            key.offset = left - 1 if (left <= offset < right) else offset

        # Otherwise, we should be able to use the offset we were given with the
        # `utd.find_member` api in order to find the index of the correct member.
        else:
            key = udm_t()
            key.offset = offset

        # Now we can use the offset in the key to figure out the member index.
        Ffind_member = utd.find_member if hasattr(utd, 'find_member') else tinfo.find_udt_member
        mindex = Ffind_member(key, idaapi.STRMEM_OFFSET)

        # If the member index isn't valid, then there isn't a member at the
        # offset and so we raise an exception for the offset that we used.
        if not (0 <= mindex < count):
            raise E.MemberNotFoundError(u"{:s}.index_before({!s}, {:#x}) : Unable to find a member at the specified bit offset ({:#x}) of given type ({:#x}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), offset, key.offset, interface.tinfo.identifier(tinfo)))

        # Next we figure out if the member actually contains the specified
        # offset. If it is, then we already got the correct index.
        udm = udm_t()
        udm.offset = mindex
        if mindex != Ffind_udm(tinfo, udm, idaapi.STRMEM_INDEX):
            raise E.MemberNotFoundError(u"{:s}.index_before({!s}, {:#x}) : Unable to find the member at index {:d} of the specified type ({:#x}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), offset, mindex, interface.tinfo.identifier(tinfo)))

        # If the member doesn't contain the offset, then the offset is in the
        # gap that follows it. So we return the index of the member after it.
        moffset, msize = udm.offset, udm.size
        return mindex if offset < moffset + msize else min(count, mindex + 1)

    @classmethod
    def add(cls, type, name, typeinfo, location, *offset):
        '''Add a member to the structure or union identified by `type` with the given `name`, `typeinfo`, and `location` (in bits).'''
        udm_t = idaapi.udt_member_t if idaapi.__version__ < 8.4 else idaapi.udm_t

        # figure out the type we were given and get its identifier.
        ti, til = idaapi.tinfo_t(), interface.tinfo.library(typeinfo)
        if isinstance(type, idaapi.tinfo_t):
            ti, sid = interface.tinfo.copy(type), interface.tinfo.identifier(type)
        elif isinstance(type, types.integer) and interface.node.identifier(type) and ti.get_type_by_tid(type):
            ti, sid = ti, type
        elif isinstance(type, structuretypes):
            ti, sid = address.type(type.id), type.id
        else:
            raise E.InvalidParameterError(u"{:s}.add({!s}, {!s}, {!r}, {!s}{!s}) : Unable to locate the type using an unsupported parameter type ({!s}).".format('.'.join([__name__, cls.__name__]), type, "{!r}".format(name) if isinstance(name, types.string) else name, "{!s}".format(typeinfo), location, "{:d}".format(*offset) if offset else '', type.__class__))

        # before doing anything, we need to know the base offset to make sense
        # of the location. so, we grab the function and unpack its base. we also
        # assign some of the other properties so that we can check the type.
        is_variable, is_frame, is_union = ti.is_varstruct(), ti.is_frame() if hasattr(ti, 'is_frame') else False, union(ti)

        fn = interface.function.by_frame(sid)
        [base] = map(int, offset) if offset else [interface.function.frame_disassembler_offset(fn) if fn and is_frame else 0]

        # next we'll need to translate the location in order to make sense of
        # the type of location we were given. this is because our type can be a
        # structure, a frame, or a union.
        count = cls.count(type)
        index_or_offset = useroffset = int(location)
        userindex = realoffset = index_or_offset if is_union else index_or_offset // 8
        realindex = userindex if userindex <= count else count

        # start by figuring out whether we're adding a pythonic type or we were
        # given an `idaapi.tinfo_t`. Then we can store it in a type to use.
        if isinstance(typeinfo, idaapi.tinfo_t):
            mtype = interface.tinfo.copy(typeinfo)
            typeinfo_description = "{!r}".format("{!s}".format(typeinfo))
        elif isinstance(typeinfo, types.string):
            mtype = interface.tinfo.parse(til, typeinfo, idaapi.PT_SIL)
            typeinfo_description = "{!r}".format(typeinfo)
        else:
            mtype = interface.typemap.resolvetype(typeinfo)
            typeinfo_description = "{!s}".format(typeinfo)

        # a type can't describe a string, so the representation of the member
        # has the string type, which `typemap.resolve` gives us for a string.
        Fstring = lambda item: Fstring(item[0]) if isinstance(item, types.list) and item else item is not None and getattr(item, '__hash__', None) and item in interface.typemap.stringmap
        representation = idaapi.value_repr_t()

        # if we were given a pythonic string, then use its string type for the
        # representation. otherwise, the representation that we use is empty.
        if not isinstance(typeinfo, (idaapi.tinfo_t, types.string)) and Fstring(typeinfo):
            _, strtype, _ = interface.typemap.resolve(typeinfo)
            representation.set_vtype(idaapi.FRB_STRLIT)
            representation.strtype = strtype

        # now we're ready to normalize the name since we support packed names
        # with a numeric suffix.
        packedname = interface.tuplename(*name) if isinstance(name, types.ordered) else name or ''
        defaultname = v9member.default_name(ti, None, realindex if is_union else realoffset)
        suffix = realindex if is_union else interface.function.frame_member_offset(fn, realoffset) if is_frame else realoffset

        # then we need to verify that the name is valid in order to determine if
        # we need to add a suffix or use a default name we weren't given one.
        oldname = candidatename = packedname or defaultname
        while cls.has_name(ti, candidatename):
            candidatename = "{:s}_{:X}".format(candidatename, abs(suffix))
        newname = candidatename

        # assign some descriptions for when we need to raise an exception.
        offset_description = ", bits({:+#x})".format(base) if offset else ''
        location_description = "index {:d}".format(userindex) if is_union else "offset {:+#x}".format(useroffset)
        type_description = 'frame' if is_frame else 'union' if union(ti) else 'structure'
        name_description = "{!s}".format(tuple(name)) if isinstance(name, types.ordered) else "{!r}".format(name)

        # if we're using a later disassembler version with the `tinfo_t.add_udm`
        # method, then we can use it to add the member. we start out by setting
        # each of the properties specified by the caller on the member type.
        if hasattr(ti, 'add_udm'):
            udm = udm_t()
            udm.offset = 0 if is_union else useroffset
            udm.size = 8 * interface.tinfo.size(mtype)
            udm.name = utils.string.to(newname)
            if not udm.type.deserialize(til, *mtype.serialize()):
                raise E.DisassemblerError(u"{:s}.add({:#x}, {!s}, {!s}, {!s}{!s}) : Unable to copy the specified type ({!r}) into the member being added.".format('.'.join([__name__, cls.__name__]), sid, name_description, typeinfo_description, location, offset_description, "{!s}".format(mtype)))
            udm.cmt, udm.repr = utils.string.to(''), representation
            udm.effalign, udm.tafld_bits, udm.fda = 0, 0, 0

            # assign the correct parameters depending on whether the type is a
            # union or not, and then use the disassembler to add the member.
            parameters = [0, 1, location] if is_union else [0]
            ok = ti.add_udm(udm, *parameters)
            if ok != idaapi.TERR_OK:
                errname, errdesc = interface.tinfo.format_type_error(ok)
                description = "{:s} ({:s})".format(errname, errdesc) if errname and errdesc else errname if errname else "({:d})".format(ok)
                raise E.DisassemblerError(u"{:s}.add({:#x}, {!s}, {!s}, {!s}{!s}) : Unable to add member \"{:s}\" at {:s} of the {:s} due to error {!s}.".format('.'.join([__name__, cls.__name__]), sid, name_description, typeinfo_description, location, offset_description, utils.string.escape(newname, '"'), location_description, type_description, description))

            # in order to search for the added member, we need to get the type
            # details. we will use these to find the member by name and index.
            utd = idaapi.udt_type_data_t()
            if not ti.get_udt_details(utd):
                raise E.DisassemblerError(u"{:s}.add({:#x}, {!s}, {!s}, {!s}{!s}) : Unable to get the details for the specified type ({:#x})".format('.'.join([__name__, cls.__name__]), sid, name_description, typeinfo_description, location, offset_description, sid))

            # in order to return the member location, we use the name that was
            # used in order to find the index for the member.
            key = udm_t()
            key.name = utils.string.to(newname)
            mindex = utd.find_member(key, idaapi.STRMEM_NAME)
            if not(0 <= mindex < utd.size()):
                raise E.MemberNotFoundError(u"{:s}.add({:#x}, {!s}, {!s}, {!s}{!s}) : Unable to locate a member with the specified name \"{:s}\" for the given {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, name_description, typeinfo_description, location, offset_description, utils.string.escape(newname, '"'), type_description, sid))

            # next we use the index to get a populated instance of the udm
            # member type. once we got everything, we can return it.
            udm = udm_t()
            udm.offset = mindex
            if mindex != ti.find_udm(udm, idaapi.STRMEM_INDEX):
                raise E.MemberNotFoundError(u"{:s}.add({:#x}, {!s}, {!s}, {!s}{!s}) : Unable to find the member at index {:d} of the specified {!s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, name_description, typeinfo_description, location, offset_description, mindex, type_description, sid))
            return ti, mindex, udm

        # if there isn't a `tinfo_t.add_udm` method, then we need to add the
        # member manually. before doing anything, we need the type details.
        utd = idaapi.udt_type_data_t()
        if not ti.is_udt():
            raise E.InvalidTypeOrValueError(u"{:s}.add({:#x}, {!s}, {!s}, {!s}{!s}) : The specified type ({:#x}) is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), sid, name_description, typeinfo_description, location, offset_description, sid))
        elif not ti.get_udt_details(utd):
            raise E.DisassemblerError(u"{:s}.add({:#x}, {!s}, {!s}, {!s}{!s}) : Unable to get the details for the specified type ({:#x})".format('.'.join([__name__, cls.__name__]), sid, name_description, typeinfo_description, location, offset_description, sid))

        # if we are adding a member to a union, then we only need to make a copy
        # of the types, shift them at the given location, and then return.
        # FIXME: is there a way to use the `idaapi.udt_type_data_t.insert`
        #        method to insert a member without having to copy all of them?
        if is_union:
            newutd = idaapi.udt_type_data_t()
            newutd.resize(1 + utd.size())
            for mindex in builtins.range(location):
                newutd[mindex].offset = utd[mindex].offset
                newutd[mindex].size = utd[mindex].size
                newutd[mindex].name = utd[mindex].name
                if not newutd[mindex].type.deserialize(til, *utd[mindex].type.serialize()):
                    raise E.DisassemblerError(u"{:s}.add({:#x}, {!s}, {!s}, {!s}{!s}) : Unable to copy the specified type ({!r}) at index {:d} for a member being preserved.".format('.'.join([__name__, cls.__name__]), sid, name_description, typeinfo_description, location, offset_description, "{!s}".format(mtype), mindex))
                newutd[mindex].cmt = utd[mindex].cmt
                newutd[mindex].effalign = utd[mindex].effalign
                newutd[mindex].tafld_bits = utd[mindex].tafld_bits
                newutd[mindex].fda = utd[mindex].effalign

            # now we can assign the properties for our added member.
            newutd[location].size = 8 * interface.typeinfo.size(mtype)
            newutd[location].name = utils.string.to(newname)
            if not newutd[location].type.deserialize(til, *utd[location].type.serialize()):
                raise E.DisassemblerError(u"{:s}.add({:#x}, {!s}, {!s}, {!s}{!s}) : Unable to copy the specified type ({!r}) at index {:d} for a member being preserved.".format('.'.join([__name__, cls.__name__]), sid, name_description, typeinfo_description, location, offset_description, "{!s}".format(mtype), mindex))
            newutd[location].effalign = newutd[location].tafld_bits = newutd[location].fda = 0

            # then we can add the remaining members for the union.
            for mindex in builtins.range(location, utd.size()):
                newutd[1 + mindex].offset = utd[mindex].offset
                newutd[1 + mindex].size = utd[mindex].size
                newutd[1 + mindex].name = utd[mindex].name
                if not newutd[1 + mindex].type.deserialize(til, *utd[mindex].type.serialize()):
                    raise E.DisassemblerError(u"{:s}.add({:#x}, {!s}, {!s}, {!s}{!s}) : Unable to copy the specified type ({!r}) at index {:d} for a member being preserved.".format('.'.join([__name__, cls.__name__]), sid, name_description, typeinfo_description, location, offset_description, "{!s}".format(mtype), mindex))
                newutd[1 + mindex].cmt = utd[mindex].cmt
                newutd[1 + mindex].effalign = utd[mindex].effalign
                newutd[1 + mindex].tafld_bits = utd[mindex].tafld_bits
                newutd[1 + mindex].fda = utd[mindex].effalign

            # now we just need to use the index to get the udm of the added
            # member so that we can return it to the caller.
            udm = udm_t()
            udm.offset = location
            if mindex != ti.find_udm(udm, idaapi.STRMEM_INDEX):
                raise E.MemberNotFoundError(u"{:s}.add({:#x}, {!s}, {!s}, {!s}{!s}) : Unable to find the member at index {:d} of the specified {!s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, name_description, typeinfo_description, location, offset_description, mindex, type_description, sid))
            return ti, mindex, udm

        # now we need to build a segment tree so that we can find out what slots
        # are available to determine the index for inserting the new member.
        # FIXME: if the specified location is not contiguous to the structure or
        #        its members, then we'll need to manually add a gap for it.
        members, points = cls.intervals(ti, critique=lambda mowner, mindex, udm: not(udm.is_gap()))

        # now we can search the intervals to figure out where we need to insert
        # the member in order to get it at the desired offset.
        left, right = location, location + 8 * interface.tinfo.size(mtype)
        raise E.NotImplementedError(u"{:s}.add({:#x}, {!s}, {!s}, {!s}{!s}) : Adding a member to a type in earlier versions of the disassembler is currently unsupported.".format('.'.join([__name__, cls.__name__]), sid, name_description, typeinfo_description, location, offset_description))

    @classmethod
    def contains(cls, type, offset):
        '''Return whether the given `offset` is within the boundaries of the specified structure or union `type`.'''
        utd, tinfo = idaapi.udt_type_data_t(), interface.tinfo.copy(type)
        if not tinfo.is_udt():
            raise E.InvalidTypeOrValueError(u"{:s}.contains({!s}, {:#x}) : The specified type is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), offset))
        elif not tinfo.get_udt_details(utd):
            raise E.DisassemblerError(u"{:s}.contains({!s}, {:#x}) : Unable to get the details for the specified type.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), offset))
        else:
            offset = int(offset)

        # First we check if the structure type is variable-sized. If it is, then
        # we only need to ensure that the offset is larger or equal to zero.
        if tinfo.is_varstruct():
            return 0 <= offset
        return 0 <= offset < 8 * utd.total_size

    @classmethod
    def has_identifier(cls, type, identifier):
        '''Return whether the member with the specified `identifier` belongs to the given structure or union `type`.'''
        utd, tinfo = idaapi.udt_type_data_t(), interface.tinfo.copy(type)
        if not tinfo.is_udt():
            raise E.InvalidTypeOrValueError(u"{:s}.has_identifier({!s}, {:#x}) : The specified type is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), identifier))
        elif not tinfo.get_udt_details(utd):
            raise E.DisassemblerError(u"{:s}.has_identifier({!s}, {:#x}) : Unable to get the details for the specified type.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), identifier))
        else:
            sid = interface.tinfo.identifier(tinfo)

        # Now we'll check if the identifier we were given points to a member,
        # and that its identifier matches the identifier of the given type.
        ti = idaapi.tinfo_t()
        if hasattr(ti, 'get_type_by_tid') and ti.get_type_by_tid(identifier):
            return sid == interface.tinfo.identifier(ti)

        # If we didn't get the type, then that's cause it doesn't exist.
        elif hasattr(ti, 'get_type_by_tid'):
            return False

        # Otherwise we need to get the member using the old structure api.
        else:
            packed = idaapi.get_member_by_id(identifier)

        # If we got something, then check it against the owning structure.
        if packed:
            mptr, fullname, sptr = idaapi.get_member_by_id(identifier)
            return sid == sptr.id
        return False

    @classmethod
    def has_name(cls, type, name):
        '''Return whether a member with the given `name` exists within the specified structure or union `type`.'''
        udm_t = idaapi.udt_member_t if idaapi.__version__ < 8.4 else idaapi.udm_t
        utd, tinfo = idaapi.udt_type_data_t(), interface.tinfo.copy(type)
        if not tinfo.is_udt():
            raise E.InvalidTypeOrValueError(u"{:s}.has_name({!s}, {!r}) : The specified type is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), name))
        elif not tinfo.get_udt_details(utd):
            raise E.DisassemblerError(u"{:s}.has_name({!s}, {!r}) : Unable to get the details for the specified type.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), name))

        # Now we can take our name, pack it to a string, and then use it as a
        # key with the udt_type_data_t instance for the structure type.
        key, string = udm_t(), name if isinstance(name, types.ordered) else [name]
        packed = interface.tuplename(*string)
        key.name = utils.string.to(packed)
        Ffind_member = utd.find_member if hasattr(utd, 'find_member') else tinfo.find_udt_member
        mindex = Ffind_member(key, idaapi.STRMEM_NAME)
        return 0 <= mindex < utd.size()

    @classmethod
    def has_index(cls, type, index):
        '''Return whether a member exists at the specified `index` of the given structure or union `type`.'''
        udm_t = idaapi.udt_member_t if idaapi.__version__ < 8.4 else idaapi.udm_t
        utd, tinfo = idaapi.udt_type_data_t(), interface.tinfo.copy(type)
        if not tinfo.is_udt():
            raise E.InvalidTypeOrValueError(u"{:s}.has_index({!s}, {:d}) : The specified type is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), int(index)))
        elif not tinfo.get_udt_details(utd):
            raise E.DisassemblerError(u"{:s}.has_index({!s}, {:d}) : Unable to get the details for the specified type.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), int(index)))
        else:
            index = int(index)
        return 0 <= index < utd.size()

    @classmethod
    def has_offset(cls, type, offset, withgaps=False):
        '''Return whether a member exists at the `offset` of the specified structure or union `type`.'''
        udm_t = idaapi.udt_member_t if idaapi.__version__ < 8.4 else idaapi.udm_t
        Fis_gap = operator.methodcaller('is_gap') if hasattr(udm_t, 'is_gap') else utils.fconstant(False)

        utd, tinfo = idaapi.udt_type_data_t(), interface.tinfo.copy(type)
        if not tinfo.is_udt():
            raise E.InvalidTypeOrValueError(u"{:s}.has_offset({!s}, {:#x}) : The specified type is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), offset))
        elif not tinfo.get_udt_details(utd):
            raise E.DisassemblerError(u"{:s}.has_offset({!s}, {:#x}) : Unable to get the details for the specified type.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), offset))
        else:
            offset = int(offset)

        # First we check that the offset is within the structure boundaries. If
        # it's a variable-length structure and the offset comes after, then
        # we've successfully found a member at the given offset.
        if not cls.contains(tinfo, offset):
            return False

        count = utd.size()
        bits = utd[count - 1].offset if count and tinfo.is_varstruct() else 8 * utd.unpadded_size
        if offset >= bits:
            return True if tinfo.is_varstruct() else False
        elif union(tinfo):
            iterable = [utd[mindex].size for mindex in builtins.range(count)]
            if iterable:
                return offset < max(iterable)
            return False

        # Now we'll grab the gaps from the structure type so that we can
        # distinguish whether the specified offset points at a member or not.
        segments, points = cls.gaps(tinfo)
        if points:
            index = bisect.bisect_right(points, offset) - 1
            left, right = segments[points[max(0, index)]]

            # Check if the offset was actually pointing inside a gap. If it was,
            # then we can go ahead and return false here.
            if left <= offset < right:
                return False

        # We should now be able to use the offset to try and find the index.
        key = udm_t()
        key.offset = offset
        Ffind_member = utd.find_member if hasattr(utd, 'find_member') else tinfo.find_udt_member

        # If the index is valid, then we can assume that a member exists.
        mindex = Ffind_member(key, idaapi.STRMEM_OFFSET)
        if 0 <= mindex < count:
            return True if withgaps else not Fis_gap(utd[mindex])
        return False

    @classmethod
    def has_bounds(cls, type, start, stop, withgaps=False):
        '''Return whether any members exist in the specified structure or union `type` from the offset `start` to `stop`.'''
        udm_t = idaapi.udt_member_t if idaapi.__version__ < 8.4 else idaapi.udm_t
        Fis_gap = operator.methodcaller('is_gap') if hasattr(udm_t, 'is_gap') else utils.fconstant(False)

        utd, tinfo = idaapi.udt_type_data_t(), interface.tinfo.copy(type)
        if not tinfo.is_udt():
            raise E.InvalidTypeOrValueError(u"{:s}.has_bounds({!s}, {:#x}, {:#x}) : The specified type is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), start, stop))
        elif not tinfo.get_udt_details(utd):
            raise E.DisassemblerError(u"{:s}.has_bounds({!s}, {:#x}, {:#x}) : Unable to get the details for the specified type.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), start, stop))
        else:
            [left, right] = sorted(map(int, [start, stop]))

        # Grab the structure dimensions so that we can check a few things.
        key, is_union, is_variable = udm_t(), union(tinfo), tinfo.is_varstruct()
        bits, count = 8 * utd.unpadded_size, utd.size()

        # If both points come before the structure, then we can abort here.
        if left < 0 and right <= 0:
            return False

        # If both boundaries come after the structure or are the same, then they
        # can't contain a member unless it's a variable-length structure.
        elif left >= bits and right > bits and not(tinfo.is_varstruct()):
            return False

        # If there aren't any members in the structure, or there isn't even
        # space for a single bit within the range, then we can return false.
        elif not(count) or left == right:
            return False

        # If the type is a union, then every member begins at the same offset.
        # So, we only need to check whether any of them fits within the bounds.
        elif is_union:
            iterable = [utd[mindex].size for mindex in builtins.range(count)]
            if iterable:
                return left <= 0 and min(iterable) <= right
            return False

        # Now we'll figure out the gaps for the structure so that we can adjust
        # the start and stop positions to an offset pointing into a member.
        segments, points = cls.gaps(tinfo)
        startoffset, stopoffset = left, right

        if points:
            gapindex = bisect.bisect_right(points, left) - 1
            gapleft, gapright = segments[points[max(0, gapindex)]]

            # If our starting position (left) points inside the discovered gap,
            # then update it to point at the first member following the gap.
            startoffset = 1 + gapright if gapleft <= left < gapright else left

        # Do the same thing, but for the end position (right side).
        if points:
            gapindex = bisect.bisect_right(points, right) - 1
            gapleft, gapright = segments[points[max(0, gapindex)]]

            # If the right side is inside the gap, then we just need to update
            # the position to point at the member right in front of the gap.
            stopoffset = gapleft - 1 if gapleft <= right < gapright else right

        # Now we'll need to grab the start and stop indices so that we can
        # iterate through the correct range of members. None of these should
        # fail since we just corrected the positions using the gaps. If either
        # does fail, though, then throw up an exception with our complaints.
        key = udm_t()
        key.offset = max(0, startoffset)

        if startoffset >= bits:
            leftindex = count
        elif hasattr(utd, 'find_member'):
            leftindex = utd.find_member(key, idaapi.STRMEM_OFFSET)
        else:
            leftindex = tinfo.find_udt_member(key, idaapi.STRMEM_OFFSET)

        key = udm_t()
        key.offset = max(0, stopoffset)

        if stopoffset >= bits:
            rightindex = count
        elif hasattr(utd, 'find_member'):
            rightindex = utd.find_member(key, idaapi.STRMEM_OFFSET)
        else:
            rightindex = tinfo.find_udt_member(key, idaapi.STRMEM_OFFSET)

        # If either index isn't valid, then we couldn't find a member at one of
        # the offsets and so we raise an exception for the one that failed.
        if not(0 <= leftindex <= count) or not(0 <= rightindex <= count):
            label, wrong = ('starting', startoffset) if (0 <= rightindex < count) else ('ending', stopoffset)
            raise E.MemberNotFoundError(u"{:s}.has_bounds({!s}, {:#x}, {:#x}) : Unable to find a member at the {:s} offset ({:+#x}) in the specified structure ({:#x}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), start, stop, label, wrong, interface.tinfo.identifier(tinfo)))

        # If we're pointing at a single member, then we just need to check if
        # our start and stop offset contains the single member.
        elif leftindex == rightindex and leftindex < count:
            udm = utd[leftindex]
            mleft, mright = (0, udm.size) if is_union else (udm.offset, udm.offset + max(1, udm.size))
            if withgaps:
                return left <= mleft and mright <= right
            return not Fis_gap(udm) and left <= mleft and mright <= right

        # If the single member is the variable-length array, then we do the same
        # thing but using a non-zero size.
        elif leftindex == rightindex and tinfo.is_varstruct():
            udm = utd[count - 1]
            mtype, _ = (udm.type, 0) if udm.size else interface.tinfo.array(udm.type)
            moffset, msize = udm.offset, 8 * interface.tinfo.size(mtype)
            mleft, mright = moffset, moffset + msize
            return left <= mleft and mright <= right

        # Adjust both the indices so that we can iterate through the available
        # members and check whether any of them contain our offset.
        startindex, stopindex = max(0, leftindex), count if rightindex < 0 else min(count, 1 + rightindex)
        for mindex in range(startindex, stopindex):
            udm = utd[mindex]
            mleft, mright = (0, udm.size) if is_union else (udm.offset, udm.offset + udm.size)

            # If we're supposed to skip gaps, then we skip gaps as we were told.
            if not withgaps and Fis_gap(udm):
                continue

            # Now we'll need to extract the member and determine its actual size
            # in case we're using a variable-length structure type.
            msize, mtype = udm.size, udm.type
            if mtype.is_array():
                ti, length = interface.tinfo.array(mtype)
                melement = 8 * ti.get_size()

            # Otherwise we can trust the number of bits specified by the udm_t.
            else:
                melement = msize

            # If it's a union, then the bounds are checked against the size.
            if is_union and left <= mleft and msize <= right:
                return True

            # Otherwise, check if the given bounds actually contains the member.
            elif mleft < mright and left <= mleft and mright <= right:
                return True

            # If we have a variable-length structure and the member has no size,
            # then the bounds cover it if there is at least one member covered.
            elif is_variable and mleft == mright and left <= mleft and mright + melement <= right:
                return True
            continue
        return False

    @classmethod
    def by_identifier(cls, type, identifier):
        '''Return the member with the given `identifier` belonging to the specified structure or union `type`.'''
        udm_t = idaapi.udt_member_t if idaapi.__version__ < 8.4 else idaapi.udm_t
        Ffind_udm = idaapi.tinfo_t.find_udm if hasattr(idaapi.tinfo_t, 'find_udm') else idaapi.tinfo_t.find_udt_member

        # If we were given a `udm_t`, then we try and use it to figure out the
        # member. Otherwise if it was an integer, then it was an identifier.
        tinfo = interface.tinfo.copy(type)
        if isinstance(identifier, udm_t) and cls.has_name(tinfo, utils.string.of(identifier.name)):
            mowner, mindex, udm = cls.by_name(tinfo, utils.string.of(identifier.name))
        elif isinstance(identifier, udm_t) and union(tinfo):
            mindex = -1
        elif isinstance(identifier, udm_t):
            mindex = Ffind_udm(tinfo, identifier, idaapi.STRMEM_OFFSET)
        else:
            mindex = int(identifier)

        # Next we try to get the details of the type so that we can
        utd = idaapi.udt_type_data_t()
        if not tinfo.is_udt():
            raise E.InvalidTypeOrValueError(u"{:s}.by_identifier({!s}, {!s}) : The specified type is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), "{:#x}".format(identifier) if isinstance(identifier, types.integer) else "{!r}".format(identifier)))
        elif not tinfo.get_udt_details(utd):
            raise E.DisassemblerError(u"{:s}.by_identifier({!s}, {!s}) : Unable to get the details for the specified type.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), "{:#x}".format(identifier) if isinstance(identifier, types.integer) else "{!r}".format(identifier)))
        elif isinstance(identifier, types.integer):
            mid = mindex
        elif mindex < 0:
            raise E.MemberNotFoundError(u"{:s}.by_identifier({!s}, {!s}) : Unable to determine the member index for the given identifier.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), "{:#x}".format(identifier) if isinstance(identifier, types.integer) else "{!r}".format(identifier)))
        else:
            mid = interface.tinfo.member_identifier(tinfo, mindex)

        # This should be easy, since we should be able to ask the v9 api to get
        # the udm by its id. However, it's worth noting that the v9 api can
        # delete the entire type on failure, so we make a copy just in case.
        udm, count, ti = udm_t(), utd.size(), interface.tinfo.copy(tinfo)
        if hasattr(ti, 'get_udm_by_tid') and mid != idaapi.BADADDR:
            mindex = ti.get_udm_by_tid(udm, mid)
        elif cls.has_identifier(tinfo, mid):
            udm.name = idaapi.get_member_name(mid)
            mindex = Ffind_udm(ti, udm, idaapi.STRMEM_NAME)
        elif mid != idaapi.BADADDR:
            mindex = -1
        elif isinstance(identifier, types.integer):
            mindex = -1

        # If the member index isn't valid, then we couldn't find the member
        # with the identifier and so we need to raise an exception for it.
        if not(0 <= mindex < count) or not(count):
            raise E.MemberNotFoundError(u"{:s}.by_identifier({!s}, {!s}) : Unable to locate the member using the specified identifier ({:#x}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), "{:#x}".format(identifier) if isinstance(identifier, types.integer) else "{!r}".format(identifier), mid))

        udm = udm_t()
        udm.offset = mindex
        if mindex != Ffind_udm(tinfo, udm, idaapi.STRMEM_INDEX):
            raise E.MemberNotFoundError(u"{:s}.by_identifier({!s}, {!s}) : Unable to find the member at index {:d} of the specified type ({:#x}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), "{:#x}".format(identifier) if isinstance(identifier, types.integer) else "{!r}".format(identifier), mindex, mid))
        return tinfo, mindex, udm

    @classmethod
    def by_index(cls, type, index):
        '''Return the member at the given `index` of the specified structure or union `type`.'''
        udm_t = idaapi.udt_member_t if idaapi.__version__ < 8.4 else idaapi.udm_t
        Ffind_udm = idaapi.tinfo_t.find_udm if hasattr(idaapi.tinfo_t, 'find_udm') else idaapi.tinfo_t.find_udt_member

        utd, tinfo = idaapi.udt_type_data_t(), interface.tinfo.copy(type)
        if not tinfo.is_udt():
            raise E.InvalidTypeOrValueError(u"{:s}.by_index({!s}, {:d}) : The specified type is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), index))
        elif not tinfo.get_udt_details(utd):
            raise E.DisassemblerError(u"{:s}.by_index({!s}, {:d}) : Unable to get the details for the specified type.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), index))

        if not(0 <= index < utd.size()):
            is_union = union(tinfo)
            raise E.MemberNotFoundError(u"{:s}.by_index({!s}, {:d}) : Unable to find a member at the specified index ({:d}) of the given {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), index, index, 'union' if is_union else 'frame' if frame(tinfo) else 'structure', interface.tinfo.identifier(tinfo)))

        udm = udm_t()
        udm.offset = index
        if index != Ffind_udm(tinfo, udm, idaapi.STRMEM_INDEX):
            raise E.MemberNotFoundError(u"{:s}.by_index({!s}, {:d}) : Unable to find the member at index {:d} of the specified type ({:#x}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), index, index, interface.tinfo.identifier(tinfo)))
        return tinfo, index, udm

    @classmethod
    def by_name(cls, type, name):
        '''Return the member with the given `name` belonging to the structure identified by `sptr`.'''
        udm_t = idaapi.udt_member_t if idaapi.__version__ < 8.4 else idaapi.udm_t
        Ffind_udm = idaapi.tinfo_t.find_udm if hasattr(idaapi.tinfo_t, 'find_udm') else idaapi.tinfo_t.find_udt_member

        utd, tinfo = idaapi.udt_type_data_t(), interface.tinfo.copy(type)
        if not tinfo.is_udt():
            raise E.InvalidTypeOrValueError(u"{:s}.by_name({!s}, {!r}) : The specified type is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), name))
        elif not tinfo.get_udt_details(utd):
            raise E.DisassemblerError(u"{:s}.by_name({!s}, {!r}) : Unable to get the details for the specified type.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), name))

        # Now we can take our name, pack it to a string, and then use it as a
        # key with the udt_type_data_t instance for the structure type.
        key, string = udm_t(), name if isinstance(name, types.ordered) else [name]
        packed = interface.tuplename(*string)
        key.name = utils.string.to(packed)
        Ffind_member = utd.find_member if hasattr(utd, 'find_member') else tinfo.find_udt_member
        mindex = Ffind_member(key, idaapi.STRMEM_NAME)
        if not(0 <= mindex < utd.size()):
            raise E.MemberNotFoundError(u"{:s}.by_name({!s}, {!r}) : Unable to locate a member with the specified name \"{:s}\" for the given {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), name, utils.string.escape(packed, '"'), 'union' if union(tinfo) else 'frame' if frame(tinfo) else 'structure', interface.tinfo.identifier(tinfo)))

        udm = udm_t()
        udm.offset = mindex
        if mindex != Ffind_udm(tinfo, udm, idaapi.STRMEM_INDEX):
            raise E.MemberNotFoundError(u"{:s}.by_name({!s}, {!r}) : Unable to find the member at index {:d} of the specified type ({:#x}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), name, mindex, interface.tinfo.identifier(tinfo)))
        return tinfo, mindex, udm

    @classmethod
    def by_fullname(cls, name, delimiter='.'):
        '''Return the member with the given full `name` which is composed of both the type and member names.'''
        Fis_typedef = operator.methodcaller('is_typedef') if hasattr(idaapi.tinfo_t, 'is_typedef') else operator.methodcaller('get_next_type_name')

        # Grab the name and render it to a full one.
        string = name if isinstance(name, types.ordered) else [name]
        fullname = interface.tuplename(*string)
        components = fullname.split(delimiter) if delimiter in fullname else [fullname]

        # this function doesn't really make sense for type information, since
        # the disassembler doesn't really let you use "." for types or field
        # names... however, the way it is implemented actually does. so, we
        # start by slicing up the name into its components and index through
        # each while trying to see if the name matches a type name.
        for index in range(1, len(components)):
            typename = delimiter.join(components[:index])
            mname = delimiter.join(components[index:]) if index < len(components) else ''

            # if the type name isn't in the database, then we check each of the
            # base libraries for it before we go on to the next candidate.
            if not interface.tinfo.has_name(typename):
                til = interface.tinfo.library()
                bases = ((til.base(index), idaapi.tinfo_t()) for index in builtins.range(til.nbases))
                structures = (ti for base, ti in bases if ti.get_named_type(base, utils.string.to(typename)) and ti.is_udt() and not Fis_typedef(ti))
                tinfo = next(structures, None)

                # if a base library has the type, then we check its members for
                # the rest of the name, and return the member that matches.
                if tinfo and cls.has_name(tinfo, mname):
                    return cls.by_name(tinfo, mname)
                continue

            # if it does exist, then we need to grab the type and then check its
            # members for whatever is left from the name components.
            tinfo = interface.tinfo.at_name(typename)
            if not tinfo:
                logging.error(u"{:s}.by_fullname({!r}) : Skipping the current type name \"{:s}\" due to the disassembler not returning a type for it.".format('.'.join([__name__, cls.__name__]), fullname, typename))
                continue

            # now we can check the type's members for the remaining name
            # components. if the name was found, then we can just use the
            # `v9members.by_name` function with our type and matching name.
            elif cls.has_name(tinfo, mname):
                return cls.by_name(tinfo, mname)
            continue
        raise E.MemberNotFoundError(u"{:s}.by_fullname({!r}) : Unable to locate a candidate member matching the specified full name \"{:s}\".".format('.'.join([__name__, cls.__name__]), fullname, utils.string.escape(fullname, '"')))

    @classmethod
    def nearest(cls, type, offset, withgaps=False):
        '''Return the member from the specified structure or union `type` that is at or before the given `offset`.'''
        udm_t = idaapi.udt_member_t if idaapi.__version__ < 8.4 else idaapi.udm_t
        Fis_gap = operator.methodcaller('is_gap') if hasattr(udm_t, 'is_gap') else utils.fconstant(False)

        tinfo, offset = interface.tinfo.copy(type), int(offset)
        if withgaps:
            available = [packed for packed in cls.iterate(tinfo)]
        else:
            available = [(ti, mindex, udm) for ti, mindex, udm in cls.iterate(tinfo) if not Fis_gap(udm)]
        while len(available) > 1:
            index = len(available) // 2
            ti, mindex, udm = available[index]
            pivot = 0 if union(ti) else udm.offset
            available = available[:index] if offset < pivot else available[index:]
        return available[0] if available else None

    @classmethod
    def at_offset(cls, type, offset, withgaps=False):
        '''Yield the members at the given `offset` of the specified structure or union `type`.'''
        udm_t = idaapi.udt_member_t if idaapi.__version__ < 8.4 else idaapi.udm_t
        Ffind_udm = idaapi.tinfo_t.find_udm if hasattr(idaapi.tinfo_t, 'find_udm') else idaapi.tinfo_t.find_udt_member
        Fis_gap = operator.methodcaller('is_gap') if hasattr(udm_t, 'is_gap') else utils.fconstant(False)

        utd, tinfo = idaapi.udt_type_data_t(), interface.tinfo.copy(type)
        if not tinfo.is_udt():
            raise E.InvalidTypeOrValueError(u"{:s}.at_offset({!s}, {:+#x}) : The specified type is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), offset))
        elif not tinfo.get_udt_details(utd):
            raise E.DisassemblerError(u"{:s}.at_offset({!s}, {:+#x}) : Unable to get the details for the specified type.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), offset))
        else:
            realoffset = int(offset)

        # Start out by verifying that our structure can contain the offset.
        bits, count = 8 * utd.total_size, utd.size()
        is_union, is_variable = union(tinfo), tinfo.is_varstruct()

        if not cls.contains(tinfo, realoffset):
            return

        # First we do a smoke test to make sure that the type is not both a
        # union and a variable-length structure.
        elif is_union and is_variable:
            logging.warning(u"{:s}.at_offset({!s}, {:+#x}) : Disassembler returned a union ({:#x}) of size (+{:#x}) that is also a variable-length structure.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), realoffset, interface.tinfo.identifier(tinfo), bits))
            return

        # Check if our current type is a union or not. If it's a union, then we
        # need to yield multiple members that overlap with the specified offset.
        elif is_union:

            # Iterate through each member in the union and check their sizes.
            for index in range(utd.size()):
                udm = udm_t()
                udm.offset = index
                if index != Ffind_udm(tinfo, udm, idaapi.STRMEM_INDEX):
                    raise E.MemberNotFoundError(u"{:s}.at_offset({!s}, {:+#x}) : Unable to find the member at index {:d} of the specified type ({:#x}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), realoffset, index, interface.tinfo.identifier(tinfo)))
                mbits = udm.size

                # If the requested offset is within the boundaries of our union
                # member, then we found a match and can yield it.
                if 0 <= realoffset < mbits:
                    yield tinfo, index, udm

                # This next condition shouldn't happen...but if it does, we
                # check the offset against the member size and then yield it.
                elif is_variable and udm.size <= min(mbits, realoffset):
                    yield tinfo, index, udm
                continue
            return

        # Any other type means that we can use the regular api to determine the
        # member to yield. Before that, though, we need to know the gaps of the
        # type so that we can ensure that we're pointing directly at a member.
        key = udm_t()

        # The gaps of a variable-length structure can include the tail padding
        # at its last member, so we check for that member before the gaps.
        index = count - 1
        if is_variable and count and not utd[index].size and utd[index].offset <= realoffset:
            udm = udm_t()
            udm.offset = index
            if Ffind_udm(tinfo, udm, idaapi.STRMEM_INDEX) == index:
                yield tinfo, index, udm
            else:
                raise E.MemberNotFoundError(u"{:s}.at_offset({!s}, {:+#x}) : Unable to find the member at index {:d} of the specified type ({:#x}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), realoffset, count - 1, interface.tinfo.identifier(tinfo)))
            return

        # So, we need to enumerate all of the gaps in the structure type so
        # that we can predict when utd.find_member will return -1.
        segments, points = cls.gaps(tinfo)
        if points:
            index = bisect.bisect_right(points, realoffset) - 1
            left, right = segments[points[max(0, index)]]

            # If our realoffset points inside a gap, then we can just return to
            # avoid yielding any members.
            if left <= realoffset < right:
                return
            pass

        # So, If it's a variable length structure, then we can still use the API,
        # but we'll need to clamp its size to the total size of the structure.
        key.offset = min(bits, realoffset) if is_variable else realoffset

        # Now we use the API to get the member index for the given offset, and
        # then we can go ahead and check its bounds against the offset.
        Ffind_member = utd.find_member if hasattr(utd, 'find_member') else tinfo.find_udt_member
        mindex = Ffind_member(key, idaapi.STRMEM_OFFSET)

        # If the index we got is not valid, then there isn't a member at the
        # given offset of the type, and so we raise an exception for it.
        if mindex < 0:
            raise E.MemberNotFoundError(u"{:s}.at_offset({!s}, {:+#x}) : Unable to find a member at the given offset ({:+#x}) of the specified type ({:#x}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), realoffset, key.offset, interface.tinfo.identifier(tinfo)))

        udm = udm_t()
        udm.offset = mindex
        if mindex != Ffind_udm(tinfo, udm, idaapi.STRMEM_INDEX):
            raise E.MemberNotFoundError(u"{:s}.at_offset({!s}, {:+#x}) : Unable to find a member at index {:d} of the specified type ({:#x}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), realoffset, mindex, interface.tinfo.identifier(tinfo)))

        # A gap is only one of the members if we were asked for the gaps.
        elif Fis_gap(udm) and not withgaps:
            return

        # If it's using a variable-length structure, then we do some explicit
        # checks to see if it points past the end of the variable-length member.
        elif is_variable and not(udm.size):
            if udm.offset <= realoffset:
                yield tinfo, mindex, udm
            pass

        # If it's just a regular structure with the member being sized, then we
        # just check if the given offset is within the member's boundaries.
        elif udm.offset <= realoffset < udm.offset + udm.size:
            yield tinfo, mindex, udm
        return

    @classmethod
    def in_offset(cls, type, offset, withgaps=False):
        '''Yield the members at the given `offset` of the specified union `type`.'''
        udm_t = idaapi.udt_member_t if idaapi.__version__ < 8.4 else idaapi.udm_t
        Ffind_udm = idaapi.tinfo_t.find_udm if hasattr(idaapi.tinfo_t, 'find_udm') else idaapi.tinfo_t.find_udt_member

        tinfo, utd = idaapi.tinfo_t(), idaapi.udt_type_data_t()
        Fhas_type_identifier = tinfo.get_type_by_tid if hasattr(tinfo, 'get_type_by_tid') else has
        if isinstance(type, idaapi.tinfo_t):
            tinfo, sid = interface.tinfo.copy(type), interface.tinfo.identifier(type)
        elif isinstance(type, internal.types.integer) and interface.node.identifier(type) and Fhas_type_identifier(type):
            tinfo, sid = tinfo if hasattr(tinfo, 'get_type_by_tid') else interface.tinfo.for_identifier(type), type
        elif isinstance(type, structuretypes) and Fhas_type_identifier(type.id):
            tinfo, sid = tinfo if hasattr(tinfo, 'get_type_by_tid') else interface.tinfo.for_identifier(type.id), type.id
        elif isinstance(type, internal.types.integer):
            raise E.InvalidParameterError(u"{:s}.in_offset({:#x}, {:+#x}) : Unable to determine the type from the specified identifier ({:#x}).".format('.'.join([__name__, cls.__name__]), type, offset, type))
        else:
            raise E.InvalidParameterError(u"{:s}.in_offset({!r}, {:+#x}) : Unable to locate the type using an unsupported parameter type ({!s}).".format('.'.join([__name__, cls.__name__]), type, offset, type.__class__))

        # Try and get the structure/union details if it actually is one.
        if not tinfo.is_udt():
            raise E.InvalidTypeOrValueError(u"{:s}.in_offset({:#x}, {:+#x}) : The specified type is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), sid, offset))
        elif not tinfo.get_udt_details(utd):
            raise E.DisassemblerError(u"{:s}.in_offset({:#x}, {:+#x}) : Unable to get the details for the specified type.".format('.'.join([__name__, cls.__name__]), sid, offset))
        else:
            realoffset = int(offset)

        # Start out by grabbing the structure dimensions, type, and other stuff.
        bits, key, count = 8 * utd.total_size, udm_t(), utd.size()
        key.offset, is_union, is_variable, is_frame = realoffset, union(tinfo), tinfo.is_varstruct(), tinfo.is_frame() if hasattr(tinfo, 'is_frame') else False

        type_description = 'frame' if is_frame else 'union' if is_union else 'structure'
        candidates = [(ti, mindex, udm) for ti, mindex, udm in cls.at_offset(tinfo, offset, withgaps=withgaps)]
        if len(candidates) > 1:
            iterable = (v9member.fullname(ti, mindex) for ti, mindex, _ in candidates)
            logging.warning(u"{:s}.in_offset({:#x}, {:+#x}) : The specified offset ({:#x}) is currently occupied by more than one member ({:s}).".format('.'.join([__name__, cls.__name__]), sid, offset, offset, ', '.join(iterable)))

        # Iterate through the candidates and select the best order.
        selected = []
        for ti, mindex, udm in cls.at_offset(tinfo, offset, withgaps=withgaps):
            candidate = ti, mindex, udm
            realoffset = offset - (0 if union(ti) else udm.offset)
            mtype, msize = interface.tinfo.copy(udm.type), udm.size

            # If our member is an array, then we need to check if our offset
            # points to the beginning of one of its members.
            if mtype.is_array():
                melement, mcount = interface.tinfo.array(mtype)
            else:
                melement, mcount = mtype, 1

            # Take the realoffset and use it to figure out where in the element
            # the realoffset is actually pointing at.
            index, inexactness = divmod(realoffset, 8 * interface.tinfo.size(melement))

            # Now we check if it's a basic type to prioritize it high.
            if interface.tinfo.basic(melement):
                priority = -2 if msize == 8 * interface.tinfo.size(melement) and not inexactness else -1 if not inexactness else 0

            # If it's a structure, then set a value that can be scaled.
            elif melement.is_udt():
                priority = -3 if msize == 8 * interface.tinfo.size(melement) and not inexactness else -2 if not inexactness else -1

            # Otherwise, this is unknown which we give the very last priority.
            else:
                priority = 3 if msize == melement and not inexactness else 4 if not inexactness else 5

            # If we found a structure, then bump its priority if the realoffset
            # points directly to one of its members.
            udm = udm_t()
            udm.offset = realoffset
            mchild = Ffind_udm(mtype, udm, idaapi.STRMEM_OFFSET) if mtype.is_udt() else -1

            if mtype.is_udt():
                moffset = realoffset - (0 if union(mtype) else udm.offset)
                index, inexactness = v9member.at(mtype, mchild, moffset)
                priority *= 3 if 0 <= mchild and not moffset and not inexactness else 2 if 0 <= mchild and not inexactness else 1

            # Now we add the member to the heap and continue onto the next one.
            heapq.heappush(selected, (priority, candidate))

        # Log the order of the members that were prioritized to allow for
        # debugging in case the logic for this is all wrong.
        ordered = [candidate for priority, candidate in heapq.nsmallest(len(selected), selected)]
        iterable = ((ti, mindex, v9member.fullname(ti, mindex)) for ti, mindex, udm in ordered)
        messages = (u"[{:d}] {:s} {:#x}{:+#x}".format(1 + index, fullname, 0 if union(ti) else udm.offset, udm.offset + udm.size) for index, (ti, mindex, fullname) in enumerate(iterable))
        [ logging.info(msg) for msg in messages ]

        # That's it, so we can just yield our candidates and hope for the best.
        for ti, mindex, udm in ordered:
            yield ti, mindex, udm
        return

    @classmethod
    def at_bounds(cls, type, start, stop, withgaps=False):
        '''Yield the members from the offset `start` to `stop` within the specified structure or union `type`.'''
        udm_t = idaapi.udt_member_t if idaapi.__version__ < 8.4 else idaapi.udm_t
        Ffind_udm = idaapi.tinfo_t.find_udm if hasattr(idaapi.tinfo_t, 'find_udm') else idaapi.tinfo_t.find_udt_member
        Fis_gap = operator.methodcaller('is_gap') if hasattr(udm_t, 'is_gap') else utils.fconstant(False)

        utd, tinfo = idaapi.udt_type_data_t(), interface.tinfo.copy(type)
        if not tinfo.is_udt():
            raise E.InvalidTypeOrValueError(u"{:s}.at_bounds({!s}, {:+#x}, {:+#x}) : The specified type is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), start, stop))
        elif not tinfo.get_udt_details(utd):
            raise E.DisassemblerError(u"{:s}.at_bounds({!s}, {:+#x}, {:+#x}) : Unable to get the details for the specified type.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), start, stop))
        else:
            left, right = sorted(map(int, [start, stop]))

        # Start out by grabbing the structure dimensions and type.
        bits, key, count = 8 * utd.total_size, udm_t(), utd.size()
        is_union, is_variable = union(tinfo), tinfo.is_varstruct()

        # If the boundaries are the same, then there's nothing to yield since
        # nothing can exist within a zero-length'd segment.
        if left == right:
            return

        # If it's a union, then we capture all the members and sort them by
        # their size. This is so can filter them and support returning them in
        # reverse order if we were asked to.
        elif is_union:
            members, direction = {}, +1 if start <= stop else -1
            for index in range(count):
                udm = utd[index]
                mbits = udm.size
                members.setdefault(mbits, []).append(index)

            # Now that we've collected all the members keyed by size, we can
            # traverse them in order and exclude the ones outside our bounds.
            for mbits in sorted(members)[::direction]:
                ordered = members[mbits][::direction]

                # If it's not a variable-length structure, then we just need to
                # check the size to determine if the size should be skipped.
                if not(is_variable) and not(left <= 0 and mbits <= right):
                    continue

                # If the structure is variable-length and the bounds do not
                # include the entire size, then we can totally skip that too.
                elif is_variable and not(left <= 0 and mbits <= min(mbits, right)):
                    continue

                # Now we just have to yield each member in order. This is a
                # union anyways, so all members should really be the same.
                for mindex in ordered:
                    udm = udm_t()
                    udm.offset = mindex
                    if mindex != Ffind_udm(tinfo, udm, idaapi.STRMEM_INDEX):
                        raise E.MemberNotFoundError(u"{:s}.at_bounds({!s}, {:+#x}, {:+#x}) : Unable to find the member at index {:d} of the specified type ({:#x}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), start, stop, mindex, interface.tinfo.identifier(tinfo)))
                    yield tinfo, mindex, udm
                continue
            return

        # We were given a regular structure, so to start out we need to figure
        # out the indices of the members within our range. This way we can just
        # create a slice for yielding all of the valid elements.
        lindex = cls.index_before(tinfo, left) if left >= 0 else None
        rindex = cls.index_after(tinfo, right) if start <= stop else cls.index_before(tinfo, right)
        ordering = slice(lindex, rindex, +1) if start <= stop else slice(rindex, lindex - 1 if lindex else None, -1)

        # Now we can iterate through our slice and check if each member's
        # boundaries are within the bounds that we were given.
        for index in range(*ordering.indices(count)):
            udm = udm_t()
            udm.offset = index
            if index != Ffind_udm(tinfo, udm, idaapi.STRMEM_INDEX):
                raise E.MemberNotFoundError(u"{:s}.at_bounds({!s}, {:+#x}, {:+#x}) : Unable to find the member at index {:d} of the specified type ({:#x}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), start, stop, index, interface.tinfo.identifier(tinfo)))
            mleft, mbits = udm.offset, udm.size

            # A gap is only one of the members if we were asked for the gaps.
            if Fis_gap(udm) and not withgaps:
                continue

            # Here we adjust the element size so that at least one element will
            # need to be encompassed for the last element in a variable-length
            # structure.
            if is_variable and not(mbits):
                ti, length = interface.tinfo.array(udm.type)
                melement = 8 * ti.get_size()

            else:
                melement = mbits

            # Finally we can test if the member is within the chosen boundaries.
            mright = mleft + melement
            if mbits and mright > mleft and left <= mleft and right >= mright:
                yield tinfo, index, udm

            elif is_variable and not(mbits) and left <= mleft and right >= mright:
                yield tinfo, index, udm
            continue
        return

    @classmethod
    def overlaps(cls, type, start, stop, withgaps=False):
        '''Yield the members belong to the specified structure or union `type` that overlap the given offset from `start` to `stop`.'''
        udm_t = idaapi.udt_member_t if idaapi.__version__ < 8.4 else idaapi.udm_t
        Ffind_udm = idaapi.tinfo_t.find_udm if hasattr(idaapi.tinfo_t, 'find_udm') else idaapi.tinfo_t.find_udt_member
        Fis_gap = operator.methodcaller('is_gap') if hasattr(udm_t, 'is_gap') else utils.fconstant(False)

        utd, tinfo = idaapi.udt_type_data_t(), interface.tinfo.copy(type)
        if not tinfo.is_udt():
            raise E.InvalidTypeOrValueError(u"{:s}.overlaps({!s}, {:+#x}, {:+#x}) : The specified type is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), start, stop))
        elif not tinfo.get_udt_details(utd):
            raise E.DisassemblerError(u"{:s}.overlaps({!s}, {:+#x}, {:+#x}) : Unable to get the details for the specified type.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), start, stop))
        else:
            left, right = sorted(map(int, [start, stop]))

        # Start out by grabbing the structure dimensions and type.
        bits, key, count = 8 * utd.total_size, udm_t(), utd.size()
        is_union, is_variable = union(tinfo), tinfo.is_varstruct()

        # If the boundaries are the same, then there's nothing to yield since
        # nothing can exist within a zero-length'd segment.
        if left == right:
            return

        # If it's a union, then we capture all the members and sort them by
        # their size. This is so can filter them and support returning them in
        # reverse order if we were asked to.
        elif is_union:
            members, direction = {}, +1 if start <= stop else -1
            for index in range(count):
                udm = utd[index]
                mbits = udm.size
                members.setdefault(mbits, []).append(index)

            # Now that we've collected all the members keyed by size, we can
            # traverse them in order and exclude any that don't overlap.
            for mbits in sorted(members)[::direction]:
                ordered = members[mbits][::direction]

                # If it's not a variable-length structure, then we just verify
                # that the bounds touch any part of the member (0..mbits).
                if not(is_variable) and not(left <= mbits and right > 0):
                    continue

                # If the structure is variable-length and the bounds do not
                # overlap any part of the member, then we can skip that too.
                elif is_variable and not(left < mbits and right > 0):
                    continue

                # Finally we can yield our results in the order that we stored
                # them as. This is a union, so all members should generally be
                # the same.
                for mindex in ordered:
                    udm = udm_t()
                    udm.offset = mindex
                    if mindex != Ffind_udm(tinfo, udm, idaapi.STRMEM_INDEX):
                        raise E.MemberNotFoundError(u"{:s}.overlaps({!s}, {:+#x}, {:+#x}) : Unable to find the member at index {:d} of the specified type ({:#x}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), start, stop, mindex, interface.tinfo.identifier(tinfo)))
                    yield tinfo, mindex, udm
                continue
            return

        # We have a regular structure, so we start by figuring out the indices
        # of the members within the bounds. This way we can slice all the
        # elements that are touching and figuring out which ones overlap.
        lindex = cls.index_before(tinfo, left) if left >= 0 else None
        rindex = cls.index_after(tinfo, right) if start <= stop else cls.index_before(tinfo, right)
        ordering = slice(lindex, rindex, +1) if start <= stop else slice(rindex, lindex - 1 if lindex else None, -1)

        # Now we can iterate through our slice and check each members bounds.
        for index in range(*ordering.indices(count)):
            udm = udm_t()
            udm.offset = index
            if index != Ffind_udm(tinfo, udm, idaapi.STRMEM_INDEX):
                raise E.MemberNotFoundError(u"{:s}.overlaps({!s}, {:+#x}, {:+#x}) : Unable to find the member at index {:d} of the specified type ({:#x}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(tinfo), start, stop, index, interface.tinfo.identifier(tinfo)))
            mleft, mbits = udm.offset, udm.size
            mright = mleft + mbits

            # A gap is only one of the members if we were asked for the gaps.
            if Fis_gap(udm) and not withgaps:
                continue

            # Use the element size to calculate the right side of the member,
            # and then check that our bounds overlap with any part of it.
            if mbits and mright > mleft and left < mright and right > mleft:
                yield tinfo, index, udm

            # A variable-length member has no end, so it overlaps any bounds
            # that end after it starts, no matter where those bounds start.
            elif is_variable and not(mbits) and right > mleft:
                yield tinfo, index, udm
            continue
        return

    @classmethod
    def references(cls, type):
        '''Return the type members and operand references that reference the specified structure `type`.'''
        ti = idaapi.tinfo_t()
        Fhas_type_identifier = ti.get_type_by_tid if hasattr(ti, 'get_type_by_tid') else has
        if isinstance(type, idaapi.tinfo_t):
            ti, sid = interface.tinfo.copy(type), interface.tinfo.identifier(type)
        elif isinstance(type, types.integer) and interface.node.identifier(type) and Fhas_type_identifier(type):
            ti, sid = ti if hasattr(ti, 'get_type_by_tid') else interface.tinfo.for_identifier(type), type
        else:
            raise E.InvalidParameterError(u"{:s}.references({!s}) : Unable to locate the type using an unsupported parameter type ({!s}).".format('.'.join([__name__, cls.__name__]), type, type.__class__))

        # If there is a `tinfo_t.get_type_by_tid`, then we fall through while
        # checking to see if the type belong to a function frame.
        if hasattr(ti, 'get_type_by_tid') or sid == idaapi.BADADDR:
            fn = interface.function.by_frame(ti)

        # Otherwise, the type's members belong to the structure api.
        else:
            return members.references(sid)

        # Collect each identifier referenced by this structure.
        iterable = itertools.chain([sid], [interface.tinfo.member_identifier(tinfo, mindex) for tinfo, mindex, udm in cls.iterate(ti)])
        identifiers = {identifier for identifier in iterable}

        # Iterate through them and gather each of their references.
        ichainable = (interface.xref.to(identifier, idaapi.XREF_ALL) for identifier in identifiers)
        refs = [packed_frm_iscode_type for packed_frm_iscode_type in itertools.chain(*ichainable)]

        # We now need to filter each of the items in our list of references for
        # only the ones that point to a database address.
        results, matches = {}, {identifier for identifier in identifiers}
        for xrfrom, xriscode, xrtype in refs:
            flags = address.flags(xrfrom)

            # Identifiers are not addresses, so we can skip them.
            if interface.node.identifier(xrfrom):
                continue

            # If the target address is not pointing at code, then we skip this
            # too since there's no way for us to figure out the operand number.
            elif not address.code(xrfrom):
                logging.debug(u"{:s}.references({:#x})) : Skipping {:s} reference at {:#x} with the type ({:d}) due to its address not being marked as code.".format('.'.join([__name__, cls.__name__]), sid, 'code' if xriscode else 'data', xrfrom, xrtype))
                continue

            # Now we go through all the operands and filter them for only the
            # ones which have operand information for it.
            access = [ref.access for ref in interface.instruction.access(xrfrom)]
            for opnum, operand in enumerate(address.operands(xrfrom)):
                value = idaapi.as_signed(operand.value if operand.type in {idaapi.o_imm} else operand.addr)

                # Collect the operand information into a proper path. This delta
                # will need to be converted from bytes to bits in order to use
                # it with the interface.strpath namespace for local types.
                delta, tids = interface.node.get_stroff_path(xrfrom, opnum)
                bytes = delta + value
                bits = 8 * bytes

                # If a path was actually grabbed, then we can use the structure
                # to get the identifiers for each of its members.
                ti = idaapi.tinfo_t()
                if tids and ti.get_type_by_tid(tids[0]):
                    v9tids = [item for item in itertools.chain([ti], tids[1:])]
                    path = interface.strpath.of_tids(bits, v9tids)
                    candidates, not_a_member = {mid for _, mid, _ in path if mid not in {None, idaapi.BADADDR}}, any(mid in {None, idaapi.BADADDR} for _, mid, _ in path)

                    # Verify that one of our ids is contained by the operand. If
                    # none of the members in the path are related, then skip it.
                    if not any([candidates & matches, not_a_member]):
                        continue

                    # Unify the operand reference we found with the current
                    # access for the operand.
                    #results.setdefault(xrfrom, []).append(interface.opref_t(xrfrom, opnum, interface.access_t(xrtype, xriscode) | access[opnum]))
                    results.setdefault(xrfrom, []).append(interface.opref_t(xrfrom, opnum, interface.access_t(xrtype, xriscode)))

                # Otherwise, this is probably a refinfo or a stack variable of
                # some kind. We only need to follow the reference to grab it.
                elif idaapi.is_stkvar(flags, opnum) or idaapi.is_stroff(flags, opnum) or idaapi.is_off(flags, opnum):
                    results.setdefault(xrfrom, []).append(interface.opref_t(xrfrom, opnum, interface.access_t(xrtype, xriscode)))
                continue
            continue

        # If the type does not belong to a function frame, then we can just go
        # ahead and merge all of our references for each collected address.
        if not fn:
            merged = {ea : functools.reduce(operator.or_, items) for ea, items in results.items()}
            return [merged[ea] for ea in sorted(results)]

        # Otherwise, we collect the operand for each of its stack variables
        # referencing a member so that we can merge them int our results.
        iterable = itertools.chain(*(interface.xref.frame(fn, mindex) for _, mindex, _ in cls.iterate(ti)))
        for ea, opnum, xtype in iterable:
            results.setdefault(ea, []).append(interface.opref_t(ea, opnum, interface.access_t(xtype, True)))

        merged = {ea : functools.reduce(operator.or_, items) for ea, items in results.items()}
        return [merged[ea] for ea in sorted(results)]

    @classmethod
    def at(cls, type, offset, *filter, **withgaps):
        """Traverse into the specified `type` yielding the identifier of each member located at the specified `offset`.

        If a closure is passed as the `filter` parameter, then use the function to filter the chosen candidates during descent.
        """
        base, sptr, selected = 0, type, [packed for packed in cls.at_offset(type, int(offset), **withgaps)]

        # Each candidate is the identifier of its member. If the member doesn't
        # have one, then the candidate is the member packed with its index.
        iterable = ((interface.tinfo.member_identifier(ti, mindex), (ti, mindex, udm)) for ti, mindex, udm in selected)
        candidates = [packed if mid == idaapi.BADADDR else mid for mid, packed in iterable]

        # Filter our candidates and begin traversing through them.
        count, [F] = 0, filter if filter else [lambda stype, items: items]
        result, filtered = [], F(type, candidates) if len(candidates) > 1 else candidates

        while filtered:
            if len(filtered) == 1:
                [mid] = filtered
                margs = [mid] if isinstance(mid, types.integer) else mid[:2]

                # If this member doesn't contain the offset for some reason, then bail.
                if not v9member.contains(*itertools.chain(margs, [offset])):
                    break

                # Figure out the location of the member for the offset.
                index, remainder = v9member.at(*itertools.chain(margs, [offset]))
                melement = v9member.element(*margs)
                res = index * melement

                mowner, mindex, udm = cls.by(*margs)
                mtype, chosen = interface.tinfo.copy(udm.type), selected[candidates.index(mid)]

            # If we're in a union and we have more than one member, then stop
            # traversing here.
            elif filtered and union(sptr):
                break

            # If it's not a union, then assume the neareset member in front.
            elif filtered:
                choice = cls.nearest(sptr, offset, **withgaps)
                if not choice:
                    break
                mowner, mindex, udm = choice

                # Grab the location of the offset into the member.
                index, remainder = v9member.at(mowner, mindex, offset)
                melement = v9member.element(mowner, mindex)
                res = index * melement

                mtype, chosen = interface.tinfo.copy(udm.type), choice

            # Now we have a member to yield and can adjust our offset.
            base, offset, moffset, count = base, remainder, 0 if union(mowner) else udm.offset, count + 1
            yield base, chosen

            # If we can't descend any farther, then we can leave.
            if not mtype.is_sue():
                break

            # Adjust for the next iteration, and descend into the structure for the selected member.
            sptr, base = mtype, base + res + moffset
            selected = [packed for packed in cls.at_offset(mtype, offset, **withgaps)]
            iterable = ((interface.tinfo.member_identifier(ti, mindex), (ti, mindex, udm)) for ti, mindex, udm in selected)
            candidates = [packed if mid == idaapi.BADADDR else mid for mid, packed in iterable]
            filtered = F(sptr, candidates) if len(candidates) > 1 else candidates

        # If we didn't return anything at all, then use the nearest member.
        if not count:
            choice = cls.nearest(type, offset, **withgaps)
            mowner, mindex, mptr = choice
            index, remainder = v9member.at(mowner, mindex, offset)
            melement = v9member.element(mowner, mindex)
            yield base + index * melement, choice
        return

    @classmethod
    def slice(cls, type, slice, withgaps=False):
        '''Return a `slice` of the contiguous list of members belonging to the specified structure `type`.'''
        slice = slice if isinstance(slice, builtins.slice) else builtins.slice(slice, 1 + slice or None)
        start, stop, selected = interface.strpath.v9members(type, slice, withgaps)

        # Now we just need to transform the selected elements back into the
        # member ids or a size representing the empty space.
        # member that was included or a size representing the empty space.
        iterable = (mid_or_size for offset, mid_or_size in selected)
        results = ((cls.by(mid_or_size) if interface.node.identifier(mid_or_size) else mid_or_size) for mid_or_size in iterable)
        return [packed_or_size for packed_or_size in results]

    @classmethod
    def remove_slice(cls, type, slice, *offset, **withgaps):
        '''Remove a `slice` of the members belonging to the specified structure or union `type`.'''
        ti, withgaps = idaapi.tinfo_t(), withgaps.pop('withgaps', False)
        if isinstance(type, idaapi.tinfo_t):
            ti, sid = interface.tinfo.copy(type), interface.tinfo.identifier(type)
        elif isinstance(type, types.integer) and interface.node.identifier(type) and ti.get_type_by_tid(type):
            ti, sid = ti, type
        else:
            raise E.InvalidParameterError(u"{:s}.remove_slice({!s}, {!s}{:s}) : Unable to locate the type using an unsupported parameter type ({!s}).".format('.'.join([__name__, cls.__name__]), "{!r}".format(type), slice, ", {:+#x}".format(*offset) if offset else '', type.__class__))
        is_variable, is_frame = ti.is_varstruct(), ti.is_frame() if hasattr(ti, 'is_frame') else False

        # Assign some descriptions that we can use for exceptions and logging.
        type_description = 'frame' if is_frame else 'union' if union(ti) else 'structure'
        offset_description = ", {:+#x}".format(*offset) if offset else ''

        # If we don't have an easy way of deleting a member, then abort here.
        if not hasattr(ti, 'del_udm'):
            raise E.UnsupportedVersion(u"{:s}.remove_slice({!s}, {!s}{:s}) : Removing the members of a local type is not supported by your version of the disassembler ({!s}).".format('.'.join([__name__, cls.__name__]), "{!r}".format(type), slice, ", {:+#x}".format(*offset) if offset else '', idaapi.__version__))

        # Bail if the type is not a structure, union, or a frame.
        elif not ti.is_udt():
            raise E.InvalidTypeOrValueError(u"{:s}.remove_slice({!s}, {!s}{:s}) : The specified type is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(ti), slice, offset_description))

        # Get the details for the structure type we were given. Once we got
        # that, we can gather its attributes and turn our `slice` into a slice.
        utd = idaapi.udt_type_data_t()
        if not ti.get_udt_details(utd):
            raise E.DisassemblerError(u"{:s}.remove_slice({:#x}, {!s}{:s}) : Unable to get the details for the specified {:s} type.".format('.'.join([__name__, cls.__name__]), sid, slice, offset_description, type_description))
        size, is_union = interface.tinfo.size(ti), union(ti)
        slice = slice if isinstance(slice, builtins.slice) else builtins.slice(slice, 1 + slice or None)

        # First check if our type belongs to a frame so that we avoid removing
        # members that are treated specially by the disassembler. We also
        # calculate the base offset for the type if we were not given an offset.
        fn = interface.function.by_frame(sid)
        [base] = map(int, offset) if offset else [interface.function.frame_disassembler_offset(fn) if fn else 0]

        iterable = itertools.chain([idaapi.frame_off_savregs(fn)] if fn.frregs else [], [idaapi.frame_off_retaddr(fn)] if idaapi.get_frame_retsize(fn) else []) if fn else []
        iterable = (next(v9members.at_offset(ti, 8 * moffset)) for moffset in iterable if v9members.has_offset(ti, 8 * moffset))
        specials = {interface.tinfo.member_identifier(mowner, mindex) for mowner, mindex, _ in iterable}

        # Collect the members that the slice is able to select. A gap is only
        # one of them if we were asked to include the gaps in our selection.
        indexable = [mindex for mindex in builtins.range(utd.size()) if withgaps or not utd[mindex].is_gap()]

        # We now need to collect the members matching the specified slice so
        # that we can stash them for returning later.
        selected, lindex, rindex, members, member_references = [], utd.size(), 0, {}, {}
        for mowner, mindex, udm in ((ti, mindex, utd[mindex]) for mindex in indexable[slice]):
            lindex, rindex = min(mindex, lindex), max(mindex, rindex)
            mid = interface.tinfo.member_identifier(mowner, mindex)

            # Gather the references for the member so we know the addresses that
            # need to be updated after the removal.
            member_references.setdefault(mid, []).extend(ea for ea, _, _ in interface.xref.to(mid, idaapi.XREF_ALL))

            # If the member is not a special member, then add it.
            if mid not in specials:
                members[mindex if is_union else udm.offset] = v9member.packed(base + udm.offset, *[mowner, mindex] if mid == idaapi.BADADDR else [mid])
                selected.append((mindex, udm.offset, mid))
            continue

        # Due to the members being shifted after a removed member, we need to
        # gather all the references other than the ones we already got.
        for mowner, mindex, udm in cls.iterate(ti, builtins.slice(lindex, None)):
            mid = interface.tinfo.member_identifier(mowner, mindex)
            if mid in member_references:
                continue

            for ea, _, _ in interface.xref.to(mid, idaapi.XREF_ALL):
                member_references.setdefault(mid, []).append(ea)
            continue

        # Clear out all the references to any special members, and then invert
        # our references dictionary so that they are keyed by their address.
        [member_references.pop(mid, ()) for mid in specials]

        references = {}
        for mid, addresses in member_references.items():
            [references.setdefault(ea, []).append(mid) for ea in addresses]
        member_references.clear()

        # Last thing to do before we delete the members, is to use the slice to
        # get the indices to remove and reverse them so that we delete the
        # elements in reverse without the index changing.
        indices = sorted(indexable[slice])
        iterable = utils.itermap(functools.partial(cls.by, ti), indices[::-1])
        iterable = ((mindex, v9member.packed(base + udm.offset, mowner, mindex)) for mowner, mindex, udm in iterable)
        iterable = (tuple(itertools.chain([mindex], packed)) for mindex, packed in iterable)
        listable = [(mid, mname, mindex, mbitoffset, mbits) for mindex, mid, mname, mtype, (mbitoffset, mbits), mtypeinfo, mcomment in iterable if mid not in specials]

        # Finally we can start asking the disassembler to delete each member
        # specified by our list of indices.
        count, failed = 0, {mkey for mkey in []}
        for mid, mname, mindex, mbitoffset, mbits in listable:
            mkey = mindex if is_union else mbitoffset - base
            if mkey not in members:
                continue

            # If the trailing member was a gap, then skip because the
            # disassembler has already removed the gap from the type.
            if not is_union and not cls.has_index(ti, mindex):
                count += 1
                continue

            # Get the index for the member, and then we can just delete it.
            location_description = "index {:d}".format(mindex) if is_union else "offset {:+#x}".format(mbitoffset)
            ok = ti.del_udm(mindex)

            # If we couldn't delete it, then we log a warning and track it.
            if ok != idaapi.TERR_OK:
                errname, errdesc = interface.tinfo.format_type_error(ok)
                description = "{:s} ({:s})".format(errname, errdesc) if errname and errdesc else errname if errname else "({:d})".format(ok)
                logging.warning(u"{:s}.remove_slice({:#x}, {!s}{:s}) : Unable to remove member \"{:s}\" ({:#x}) at {:s} of the {:s} due to error {!s}.".format('.'.join([__name__, cls.__name__]), sid, slice, offset_description, utils.string.escape(mname, '"'), mid, location_description, type_description, description))
                ok, _ = idaapi.TERR_OK, failed.add(mkey)

            # If we succeeded, but there's still a member at that offset.. then
            # something unexpected happened since it should've been removed.
            elif not is_union and v9members.has_offset(ti, mbitoffset - base) and not(next(cls.at_offset(ti, mbitoffset - base))[-1].is_gap()):
                logging.warning(u"{:s}.remove_slice({:#x}, {!s}{:s}) : Member \"{:s}\" ({:#x}) at {:s} of {:s} was not removed.".format('.'.join([__name__, cls.__name__]), sid, slice, offset_description, utils.string.escape(mname, '"'), mid, location_description, type_description))
                ok, _ = idaapi.TERR_OK, failed.add(mkey)

            # If we succeeded and the type is a union, then update the count.
            elif is_union:
                ok, count = idaapi.TERR_OK, count + 1

            # Otherwise, we're going to be scanning for how to shrink the type.
            # So, we need to grab the most recent copy of the udt details.
            elif not ti.get_udt_details(utd):
                raise E.DisassemblerError(u"{:s}.remove_slice({:#x}, {!s}{:s}) : Unable to get the details for the specified {:s} type.".format('.'.join([__name__, cls.__name__]), sid, slice, offset_description, type_description))

            # If successful, then we can try to shrink the structure type. The
            # newer API, however, doesn't let you shrink the size of a gap
            # directly. So, we scan forward until we get to a real member.
            else:
                index = mindex
                while index < utd.size() and utd[index].is_gap():
                    index += 1
                logging.debug(u"{:s}.remove_slice({:#x}, {!s}{:s}) : Adjusted index ({:d}) for reducing {:s} from member \"{:s}\" ({:#x}) at {:s} to index {:d}.".format('.'.join([__name__, cls.__name__]), sid, slice, offset_description, mindex, type_description, utils.string.escape(mname, '"'), mid, location_description, index))

                # If a real member follows and it didn't move into the removed
                # space, then shrink the type. Otherwise, it was already shrunk.
                shrink = index < utd.size() and mbitoffset - base + mbits <= utd[index].offset
                ok = ti.expand_udt(index, -mbits // 8) if shrink else idaapi.TERR_OK
                count = count + 1 if ok == idaapi.TERR_OK else count

            # If we couldn't shrink the structure, then log a warning.
            if ok != idaapi.TERR_OK:
                errname, errdesc = interface.tinfo.format_type_error(ok)
                description = "{:s} ({:s})".format(errname, errdesc) if errname and errdesc else errname if errname else "({:d})".format(ok)
                logging.warning(u"{:s}.remove_slice({:#x}, {!s}{:s}) : Unable to remove space ({:d}) from {:s} after removing member \"{:s}\" ({:#x}) at {:s} due to error {!s}.".format('.'.join([__name__, cls.__name__]), sid, slice, offset_description, mbits, type_description, utils.string.escape(mname, '"'), mid, location_description, description))
            continue

        # If we tried to remove the elements but could not, then complain about
        # it via a fatal log and then return the elements we removed (none).
        if selected and not count:
            logging.fatal(u"{:s}.remove_slice({:#x}, {!s}{:s}) : Unable to remove {:d} member{:s} from the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, slice, offset_description, len(selected), '' if len(selected) == 1 else 's', type_description, sid))
            return []

        # After the members have been removed, the disassembler will not update
        # the changed references immediately. This was why we collected them
        # earlier so that we can ensure that the references are updated.
        if hasattr(idaapi, 'auto_make_step'):
            [idaapi.auto_make_step(ea, idaapi.next_not_tail(ea)) for ea in references]

        elif hasattr(idaapi, 'auto_wait_range'):
            [idaapi.auto_wait_range(ea, idaapi.next_not_tail(ea)) for ea in references]

        # If the number of items removed matches what we expect, then we're
        # pretty much done here and can return what was removed.
        if is_union:
            iterable = (members[mindex] for mindex, mbitoffset, mid in selected if mindex in members)
        else:
            iterable = (members[mbitoffset] for mindex, mbitoffset, mid in selected if mbitoffset in members)

        if len(selected) == count:
            return [(mname, mtype, mlocation, mtypeinfo, mcomments) for mid, mname, mtype, mlocation, mtypeinfo, mcomments in iterable]

        # Otherwise, we need to gather all the members that we were supposed to
        # remove so that we can figure out which deletions were successsful.
        iterable = (mindex for mindex, _, _ in selected) if is_union else (mbitoffset for _, mbitoffset, _ in selected)
        expected = {mkey for mkey in iterable if mkey in members}

        # Now we go through each selected member and complain about the ones
        # that we failed to remove, which our loop tracked by offset or index.
        removed = {mkey for mkey in []}
        for mindex, mbitoffset, mid in selected:
            mkey = mindex if is_union else mbitoffset
            if mkey not in members:
                continue

            _, mname, _, _, _, _ = members[mkey]

            # Check if we failed to remove the member at its offset or index.
            if mkey in failed:
                location_description = "index {:d}".format(mindex) if is_union else "offset {:+#x}".format(base + mbitoffset)
                logging.debug(u"{:s}.remove_slice({:#x}, {!s}{:s}) : Unable to remove member \"{:s}\" at {:s} with id ({:#x}) from the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, slice, offset_description, utils.string.escape(mname, '"'), location_description, mid, type_description, sid))

            # Otherwise, it isn't one of our failures and the removal worked.
            else:
                removed.add(mkey)
            continue

        # Finally we can complain about the members that we could not remove and
        # then return everything that we were successful at removing.
        logging.warning(u"{:s}.remove_slice({:#x}, {!s}{:s}) : Unable to remove {:d} of {:s} from the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, slice, offset_description, len(expected) - len(removed), "{:d} member".format(len(expected)) if len(expected) == 1 else "the expected {:d} members".format(len(expected)), type_description, sid))
        iterable = (mindex for mindex, _, _ in selected) if is_union else (mbitoffset for _, mbitoffset, _ in selected)
        iterable = (members[mkey] for mkey in iterable if mkey in removed)
        return [(mname, mtype, mlocation, mtypeinfo, mcomments) for mid, mname, mtype, mlocation, mtypeinfo, mcomments in iterable]

    @classmethod
    def remove_bounds(cls, type, start, stop, *offset):
        '''Remove the members at the offset `start` to `stop` from the specified structure or union `type`.'''
        ti = idaapi.tinfo_t()
        if isinstance(type, idaapi.tinfo_t):
            ti, sid = interface.tinfo.copy(type), interface.tinfo.identifier(type)
        elif isinstance(type, types.integer) and interface.node.identifier(type) and ti.get_type_by_tid(type):
            ti, sid = ti, type
        else:
            raise E.InvalidParameterError(u"{:s}.remove_bounds({!s}, {:#x}, {:#x}{:s}) : Unable to locate the type using an unsupported parameter type ({!s}).".format('.'.join([__name__, cls.__name__]), "{!r}".format(type), start, stop, ", {:+#x}".format(*offset) if offset else '', type.__class__))
        is_variable, is_frame = ti.is_varstruct(), ti.is_frame() if hasattr(ti, 'is_frame') else False

        # Assign some descriptions that we can use for exceptions and logging.
        type_description = 'frame' if is_frame else 'union' if union(ti) else 'structure'
        offset_description = ", {:+#x}".format(*offset) if offset else ''

        # If we don't have an easy way of deleting a member, then abort here.
        if not hasattr(ti, 'del_udm'):
            raise E.UnsupportedVersion(u"{:s}.remove_bounds({!s}, {:#x}, {:#x}{:s}) : Removing the members of a local type is not supported by your version of the disassembler ({!s}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(ti), start, stop, offset_description, idaapi.__version__))

        # Bail if the type is not a structure, union, or a frame.
        elif not ti.is_udt():
            raise E.InvalidTypeOrValueError(u"{:s}.remove_bounds({!s}, {:#x}, {:#x}{:s}) : The specified type is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(ti), start, stop, offset_description))

        # Get the details for the type, and gather any attributes we might need.
        utd = idaapi.udt_type_data_t()
        if not ti.get_udt_details(utd):
            raise E.DisassemblerError(u"{:s}.remove_bounds({:#x}, {:#x}, {:#x}{:s}) : Unable to get the details for the specified {:s} type.".format('.'.join([__name__, cls.__name__]), sid, start, stop, offset_description, type_description))
        size, is_union = interface.tinfo.size(ti), union(ti)

        # First check if our type belongs to a frame so that we avoid removing
        # members that are treated specially by the disassembler. We also
        # calculate the base offset for the type if we were not given an offset.
        fn = interface.function.by_frame(sid)
        [base] = map(int, offset) if offset else [interface.function.frame_disassembler_offset(fn) if fn else 0]

        iterable = itertools.chain([idaapi.frame_off_savregs(fn)] if fn.frregs else [], [idaapi.frame_off_retaddr(fn)] if idaapi.get_frame_retsize(fn) else []) if fn else []
        iterable = (next(v9members.at_offset(ti, 8 * moffset)) for moffset in iterable if v9members.has_offset(ti, 8 * moffset))
        specials = {interface.tinfo.member_identifier(mowner, mindex) for mowner, mindex, _ in iterable}

        # We now need to collect the members matching the specified slice so
        # that we can stash them for returning later.
        selected, lindex, rindex, members, member_references = [], utd.size(), 0, {}, {}
        for mowner, mindex, udm in cls.at_bounds(ti, start - base, stop - base):
            lindex, rindex = min(mindex, lindex), max(mindex, rindex)
            mid = interface.tinfo.member_identifier(mowner, mindex)

            # Gather the references for the member so we know the addresses that
            # need to be updated after the removal.
            member_references.setdefault(mid, []).extend(ea for ea, _, _ in interface.xref.to(mid, idaapi.XREF_ALL))

            # If the member is not a special member, then add it.
            if mid not in specials:
                members[mindex if is_union else udm.offset] = v9member.packed(base + udm.offset, *[mowner, mindex] if mid == idaapi.BADADDR else [mid])
                selected.append((mindex, udm.offset, mid))
            continue

        # If our type is not a union, then deleting elements will shift over all
        # the members that follow our given boundaries. So we need to collect
        # references to those members too since they will also be affected.
        if not union(ti):
            for mowner, mindex, udm in cls.iterate(ti, slice(rindex, None)):
                mid = interface.tinfo.member_identifier(mowner, mindex)
                refs = [] if mid in member_references else interface.xref.to(mid, idaapi.XREF_ALL)
                for ea, _, _ in refs:
                    member_references.setdefault(mid, []).append(ea)
                continue

            # Now we have the indices that we can use to figure out the exact
            # boundaries to delete. After deleting this range, we preserve the
            # number of elements so that we can complain in case we failed.
            mleft = cls.by(ti, lindex) if lindex < utd.size() else ()
            if is_union and mleft:
                soff = 0
            elif mleft:
                _, _, udm = mleft
                soff = udm.offset
            else:
                soff = 8 * size

            mright = cls.by(ti, rindex) if rindex < utd.size() else ()
            if mright:
                _, _, udm = mright
                eoff = udm.offset + udm.size
            else:
                eoff = 8 * size

            # We now need the indices to remove in reverse so that we can avoid
            # having to do any calculations for members that will be shifted.
            indices = builtins.range(*slice(lindex, rindex + 1).indices(utd.size()))
            iterable = utils.itermap(functools.partial(cls.by, ti), indices[::-1])
            iterable = ((mindex, v9member.packed(base + udm.offset, mowner, mindex)) for mowner, mindex, udm in iterable)
            iterable = (tuple(itertools.chain([mindex], packed)) for mindex, packed in iterable)
            listable = [(mid, mname, mindex, mbitoffset, mbits) for mindex, mid, mname, mtype, (mbitoffset, mbits), mtypeinfo, mcomment in iterable if mid not in specials]

        # If our type is a union, then we only need the indices in reverse. This
        # is because all deletions or modifications to a union are destructive.
        else:
            indices = sorted(selected, key=operator.itemgetter(0))
            iterable = ((mindex, v9member.packed(base + mbitoffset, ti, mindex)) for mindex, mbitoffset, mid in indices[::-1])
            iterable = (tuple(itertools.chain([mindex], packed)) for mindex, packed in iterable)
            listable = [(mid, mname, mindex, mbitoffset, mbits) for mindex, mid, mname, mtype, (mbitoffset, mbits), mtypeinfo, mcomment in iterable if mid not in specials]

            soff, eoff = 0, max(mbits for _, _, _, _, mbits in listable) if listable else 0

        # Now we update our references with the member references.
        references = {}
        for mid, addresses in member_references.items():
            [references.setdefault(ea, []).append(mid) for ea in addresses]
        member_references.clear()

        # Finally we are ready to iterate through the members from the type,
        # remove each member, and add some space if it all necessary.
        failed, count = {mkey for mkey in []}, 0
        for mid, mname, mindex, mbitoffset, mbits in listable:
            mkey = mindex if is_union else mbitoffset - base
            if mkey not in members:
                continue

            # If the member was a gap that was dropped along with the following
            # members, then the disassembler already removed it.
            if not is_union and not cls.has_index(ti, mindex):
                count += 1
                continue

            # Get the index of the member, a description, and then delete it.
            location_description = "index {:d}".format(mindex) if is_union else "offset {:+#x}".format(mbitoffset)
            ok = ti.del_udm(mindex)

            # If we couldn't delete it, then log a warning and track it.
            if ok != idaapi.TERR_OK:
                errname, errdesc = interface.tinfo.format_type_error(ok)
                description = "{:s} ({:s})".format(errname, errdesc) if errname and errdesc else errname if errname else "({:d})".format(ok)
                logging.warning(u"{:s}.remove_bounds({:#x}, {:#x}, {:#x}{:s}) : Unable to remove member \"{:s}\" ({:#x}) at {:s} of the {:s} due to error {!s}.".format('.'.join([__name__, cls.__name__]), sid, start, stop, offset_description, utils.string.escape(mname, '"'), mid, location_description, type_description, description))
                ok, _ = idaapi.TERR_OK, failed.add(mkey)

            # If we didn't error, but there is still a member at the given
            # offset. Then something unexpected happened and we need to fail.
            elif not is_union and v9members.has_offset(ti, mbitoffset - base) and not(next(cls.at_offset(ti, mbitoffset - base))[-1].is_gap()):
                logging.warning(u"{:s}.remove_bounds({:#x}, {:#x}, {:#x}{:s}) : Member \"{:s}\" ({:#x}) at {:s} of {:s} was not removed.".format('.'.join([__name__, cls.__name__]), sid, start, stop, offset_description, utils.string.escape(mname, '"'), mid, location_description, type_description))
                ok, _ = idaapi.TERR_OK, failed.add(mkey)

            # If we succeeded and the type is a union, then update the count.
            elif is_union:
                ok, count = idaapi.TERR_OK, count + 1

            # Otherwise, we'll need to scan for gaps to figure out how to shrink
            # the type. So, we'll grab the udt details ahead of time here.
            elif not ti.get_udt_details(utd):
                raise E.DisassemblerError(u"{:s}.remove_bounds({:#x}, {:#x}, {:#x}{:s}) : Unable to get the details for the specified {:s} type.".format('.'.join([__name__, cls.__name__]), sid, start, stop, offset_description, type_description))

            # If successful, then we can try to shrink the structure type. The
            # newer API, however, doesn't let you shrink the size of a gap
            # directly. So, we scan forward until we get to a real member.
            else:
                index = mindex
                while index < utd.size() and utd[index].is_gap():
                    index += 1
                logging.debug(u"{:s}.remove_bounds({:#x}, {:#x}, {:#x}{:s}) : Adjusted index ({:d}) for reducing {:s} from member \"{:s}\" ({:#x}) at {:s} to index {:d}.".format('.'.join([__name__, cls.__name__]), sid, start, stop, offset_description, mindex, type_description, utils.string.escape(mname, '"'), mid, location_description, index))

                # If a real member follows and it didn't move into the removed
                # space, then shrink the type. Otherwise, it was already shrunk.
                shrink = index < utd.size() and mbitoffset - base + mbits <= utd[index].offset
                ok = ti.expand_udt(index, -mbits // 8) if shrink else idaapi.TERR_OK
                count = count + 1 if ok == idaapi.TERR_OK else count

            # If we couldn't shrink the structure, then log a warning.
            if ok != idaapi.TERR_OK:
                errname, errdesc = interface.tinfo.format_type_error(ok)
                description = "{:s} ({:s})".format(errname, errdesc) if errname and errdesc else errname if errname else "({:d})".format(ok)
                logging.warning(u"{:s}.remove_bounds({:#x}, {:#x}, {:#x}{:s}) : Unable to remove space ({:d}) from {:s} after removing member \"{:s}\" ({:#x}) at {:s} due to error {!s}.".format('.'.join([__name__, cls.__name__]), sid, start, stop, offset_description, mbits, type_description, utils.string.escape(mname, '"'), mid, location_description, description))
            continue

        # If we didn't remove shit, but were supposed to then cry about it here.
        if selected and not count:
            bounds = interface.bounds_t(soff, eoff)
            logging.fatal(u"{:s}.remove_bounds({:#x}, {:#x}, {:#x}{:s}) : Unable to remove {:d} member{:s} within the determined boundaries ({:s}) from the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, start, stop, offset_description, len(selected), '' if len(selected) == 1 else 's', base + bounds, type_description, sid))
            return []

        # Despite removing some members, the disassembler has not yet updated
        # their references since autoanalysis could be paused. So, we step the
        # autoqueue for each captured reference.
        if hasattr(idaapi, 'auto_make_step'):
            [idaapi.auto_make_step(ea, idaapi.next_not_tail(ea)) for ea in references]

        elif hasattr(idaapi, 'auto_wait_range'):
            [idaapi.auto_wait_range(ea, idaapi.next_not_tail(ea)) for ea in references]

        # If the number of selected elements matches our count of removed items,
        # then we're good to go and can return the results to the caller.
        if is_union:
            iterable = (members[mindex] for mindex, _, _ in selected if mindex in members)
        else:
            iterable = (members[mbitoffset] for _, mbitoffset, _ in selected if mbitoffset in members)

        if len(selected) == count:
            return [(mname, mtype, mlocation, mtypeinfo, mcomments) for mid, mname, mtype, mlocation, mtypeinfo, mcomments in iterable]

        # Gather all the members we removed so that we can figure out which
        # removals were actually successful.
        else:
            iterable = (mindex for mindex, _, _ in selected) if is_union else (mbitoffset for _, mbitoffset, _ in selected)
            expected = {mkey for mkey in iterable if mkey in members}

        # Now we go through each selected member and complain about the ones
        # that we failed to remove, which our loop tracked by offset or index.
        removed = {mkey for mkey in []}
        for mindex, mbitoffset, mid in selected:
            mkey = mindex if is_union else mbitoffset
            if mkey not in members:
                continue

            _, mname, _, _, _, _ = members[mkey]

            # Check if we failed to remove the member at its offset or index.
            if mkey in failed:
                location_description = "index {:d}".format(mindex) if is_union else "offset {:+#x}".format(base + mbitoffset)
                logging.debug(u"{:s}.remove_bounds({:#x}, {:#x}, {:#x}{:s}) : Unable to remove member \"{:s}\" at {:s} with id ({:#x}) from the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, start, stop, offset_description, utils.string.escape(mname, '"'), location_description, mid, type_description, sid))

            # Otherwise, it isn't one of our failures and the removal worked.
            else:
                removed.add(mkey)
            continue

        # Now we're ready to return everything that we successfully removed. To
        # be friendly, we also complain about the elements we could not remove.
        logging.warning(u"{:s}.remove_bounds({:#x}, {:#x}, {:#x}{:s}) : Unable to remove {:d} of {:s} from the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, start, stop, offset_description, len(expected) - len(removed), "{:d} member".format(len(expected)) if len(expected) == 1 else "the expected {:d} members".format(len(expected)), type_description, sid))
        iterable = (mindex for mindex, _, _ in selected) if is_union else (mbitoffset for _, mbitoffset, _ in selected)
        iterable = (members[mkey] for mkey in iterable if mkey in removed)
        return [(mname, mtype, mlocation, mtypeinfo, mcomments) for mid, mname, mtype, mlocation, mtypeinfo, mcomments in iterable]

    @classmethod
    def clear_slice(cls, type, slice, *offset, **withgaps):
        '''Clear a `slice` of the members belonging to the specified structure or union `type`.'''
        ti, withgaps = idaapi.tinfo_t(), withgaps.pop('withgaps', False)
        if isinstance(type, idaapi.tinfo_t):
            ti, sid = interface.tinfo.copy(type), interface.tinfo.identifier(type)
        elif isinstance(type, types.integer) and interface.node.identifier(type) and ti.get_type_by_tid(type):
            ti, sid = ti, type
        else:
            raise E.InvalidParameterError(u"{:s}.clear_slice({!s}, {!s}{:s}) : Unable to locate the type using an unsupported parameter type ({!s}).".format('.'.join([__name__, cls.__name__]), "{!r}".format(type), slice, ", {:+#x}".format(*offset) if offset else '', type.__class__))
        is_variable, is_frame = ti.is_varstruct(), ti.is_frame() if hasattr(ti, 'is_frame') else False

        # Some descriptions that we will use for logging and exceptions.
        type_description = 'frame' if is_frame else 'union' if union(ti) else 'structure'
        offset_description = ", {:+#x}".format(*offset) if offset else ''

        # If we don't have an easy way of deleting a member, then abort here.
        if not hasattr(ti, 'del_udm'):
            raise E.UnsupportedVersion(u"{:s}.clear_slice({!s}, {!s}{:s}) : Clearing the members of a local type is not supported by your version of the disassembler ({!s}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(ti), slice, offset_description, idaapi.__version__))

        # Bail if the type is not a structure, union, or a frame.
        elif not ti.is_udt():
            raise E.InvalidTypeOrValueError(u"{:s}.clear_slice({!s}, {!s}{:s}) : The specified type is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(ti), slice, offset_description))

        # Get the details for the structure type we were given and turn our
        # slice if it was an integer to an actual slice.
        utd = idaapi.udt_type_data_t()
        if not ti.get_udt_details(utd):
            raise E.DisassemblerError(u"{:s}.clear_slice({:#x}, {!s}{:s}) : Unable to get the details for the specified {:s} type.".format('.'.join([__name__, cls.__name__]), sid, slice, offset_description, type_description))
        size, is_union = interface.tinfo.size(ti), union(ti)
        slice = slice if isinstance(slice, builtins.slice) else builtins.slice(slice, 1 + slice or None)

        # Next we need to avoid members that are specially treated by the
        # disassembler. This only happens when our type is a frame. So, we first
        # check to see if the type is associated with a function.
        fn = interface.function.by_frame(sid)
        [base] = map(int, offset) if offset else [interface.function.frame_disassembler_offset(fn) if fn else 0]

        # Now we can go through and gather the identifiers for each member.
        iterable = itertools.chain([idaapi.frame_off_savregs(fn)] if fn.frregs else [], [idaapi.frame_off_retaddr(fn)] if idaapi.get_frame_retsize(fn) else []) if fn else []
        iterable = (next(v9members.at_offset(ti, 8 * moffset)) for moffset in iterable if v9members.has_offset(ti, 8 * moffset))
        specials = {interface.tinfo.member_identifier(mowner, mindex) for mowner, mindex, _ in iterable}

        # Collect the members that the slice is able to select. A gap is only
        # one of them if we were asked to include the gaps in our selection.
        indexable = [mindex for mindex in builtins.range(utd.size()) if withgaps or not utd[mindex].is_gap()]

        # Before clearing things, we stash them and gather the references for
        # each member so that we can update things and return the result later.
        selected, lindex, rindex, members, member_references = [], utd.size(), 0, {}, {}
        for mowner, mindex, udm in ((ti, mindex, utd[mindex]) for mindex in indexable[slice]):
            lindex, rindex = min(mindex, lindex), max(mindex, rindex)
            mid = interface.tinfo.member_identifier(mowner, mindex)

            # Gather the references for the member so we know the addresses that
            # need to be updated after clearing it.
            member_references.setdefault(mid, []).extend(ea for ea, _, _ in interface.xref.to(mid, idaapi.XREF_ALL))

            # If the member is not a special member, then add it.
            if mid not in specials:
                members[mindex if is_union else udm.offset] = v9member.packed(base + udm.offset, *[mowner, mindex] if mid == idaapi.BADADDR else [mid])
                selected.append((mindex, udm.offset, mid))
            continue

        # Clear out any references to special members that were identified.
        [member_references.pop(mid, ()) for mid in specials]

        # Now we need to invert our dictionary of references so that
        # they are keyed by address instead of by the member id.
        references = {}
        for mid, addresses in member_references.items():
            [references.setdefault(ea, []).append(mid) for ea in addresses]
        member_references.clear()

        # Before deleting the members, use the slice to gather the indices that
        # will be cleared, and reverse them so that the indices won't change.
        indices = sorted(indexable[slice])
        iterable = utils.itermap(functools.partial(cls.by, ti), indices[::-1])
        iterable = ((mindex, v9member.packed(base + udm.offset, mowner, mindex)) for mowner, mindex, udm in iterable)
        iterable = (tuple(itertools.chain([mindex], packed)) for mindex, packed in iterable)
        listable = [(mid, mname, mindex, mbitoffset, mbits) for mindex, mid, mname, mtype, (mbitoffset, mbits), mtypeinfo, mcomment in iterable if mid not in specials]

        # We got everything, so we can start lasking the disassembler to delete
        # each member from our list of indices. This list has been sorted and
        # reversed so that clearing an index won't change any of the other ones.
        count, failed = 0, {mkey for mkey in []}
        for mid, mname, mindex, mbitoffset, mbits in listable:
            mkey = mindex if is_union else mbitoffset - base
            if mkey not in members:
                continue

            # If the member was a gap dropped with all the members following it,
            # then the disassembler has already removed it and we can skip it.
            if not is_union and not cls.has_index(ti, mindex):
                count += 1
                continue

            # Refresh the details to find the first real member after this one,
            # so that we can check whether deleting this member will move it.
            if not is_union and not ti.get_udt_details(utd):
                raise E.DisassemblerError(u"{:s}.clear_slice({:#x}, {!s}{:s}) : Unable to get the details for the specified {:s} type.".format('.'.join([__name__, cls.__name__]), sid, slice, offset_description, type_description))

            # Keep the offsets of the real members after it, since a structure
            # without fixed offsets is laid out again when a member is deleted.
            iterable = (index for index in builtins.range(1 + mindex, utd.size()) if not utd[index].is_gap())
            following = [] if is_union else [utd[index].offset for index in iterable]

            # Fetch the member index, and then we can go ahead and delete it.
            location_description = "index {:d}".format(mindex) if is_union else "offset {:+#x}".format(mbitoffset)
            ok = ti.del_udm(mindex)

            # Refresh the details again so that we can see where the following
            # member is now, since clearing a member should never move another.
            if ok == idaapi.TERR_OK and following and not ti.get_udt_details(utd):
                raise E.DisassemblerError(u"{:s}.clear_slice({:#x}, {!s}{:s}) : Unable to get the details for the specified {:s} type.".format('.'.join([__name__, cls.__name__]), sid, slice, offset_description, type_description))

            # If the following member moved into the space that we cleared,
            # then restore its offset by adding the space back in front of it.
            elif ok == idaapi.TERR_OK and following:
                iterable = (index for index in builtins.range(mindex, utd.size()) if not utd[index].is_gap())
                indices, bitoffset = [index for index in iterable], following[0]
                index = indices[-len(following)] if len(following) <= len(indices) else utd.size()
                delta = (bitoffset - utd[index].offset) // 8 if index < utd.size() else 0
                ok = ti.expand_udt(index, delta) if delta > 0 else idaapi.TERR_OK

            # If we couldn't delete it, then log a warning and track it.
            if ok != idaapi.TERR_OK:
                errname, errdesc = interface.tinfo.format_type_error(ok)
                description = "{:s} ({:s})".format(errname, errdesc) if errname and errdesc else errname if errname else "({:d})".format(ok)
                logging.warning(u"{:s}.clear_slice({:#x}, {!s}{:s}) : Unable to clear member \"{:s}\" ({:#x}) at {:s} of the {:s} due to error {!s}.".format('.'.join([__name__, cls.__name__]), sid, slice, offset_description, utils.string.escape(mname, '"'), mid, location_description, type_description, description))
                ok, _ = idaapi.TERR_OK, failed.add(mkey)

            # If we succeeded, then we check to see if there's still a member
            # there. If there is, then we were lied to since it wasn't deleted.
            elif not is_union and v9members.has_offset(ti, mbitoffset - base) and not(next(cls.at_offset(ti, mbitoffset - base))[-1].is_gap()):
                logging.warning(u"{:s}.clear_slice({:#x}, {!s}{:s}) : Member \"{:s}\" ({:#x}) at {:s} of {:s} was not cleared.".format('.'.join([__name__, cls.__name__]), sid, slice, offset_description, utils.string.escape(mname, '"'), mid, location_description, type_description))
                ok, _ = idaapi.TERR_OK, failed.add(mkey)

            # If we were successful, then it worked and we cleared the member.
            else:
                ok, count = idaapi.TERR_OK, count + 1
            continue

        # If there were no elements cleared, but some were selected then we log
        # the failure and return the elements that were cleared.. which is none.
        if selected and not count:
            logging.fatal(u"{:s}.clear_slice({:#x}, {!s}{:s}) : Unable to clear {:d} member{:s} in the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, slice, offset_description, len(selected), '' if len(selected) == 1 else 's', type_description, sid))
            return []

        # The disassembler hasn't yet updated the changed references, so we use
        # the references we collected earlier to ensure they are updated.
        if hasattr(idaapi, 'auto_make_step'):
            [idaapi.auto_make_step(ea, idaapi.next_not_tail(ea)) for ea in references]

        elif hasattr(idaapi, 'auto_wait_range'):
            [idaapi.auto_wait_range(ea, idaapi.next_not_tail(ea)) for ea in references]

        # If the number of elements cleared match what was selected, then we can
        # return everything that was cleared since we were successful.
        if is_union:
            iterable = (members[mindex] for mindex, _, _ in selected if mindex in members)
        else:
            iterable = (members[mbitoffset] for _, mbitoffset, _ in selected if mbitoffset in members)

        if len(selected) == count:
            return [(mname, mtype, mlocation, mtypeinfo, mcomments) for mid, mname, mtype, mlocation, mtypeinfo, mcomments in iterable]

        # Figure out what we were supposed to clear so that we can identify
        # which members were actually successfully cleared.
        else:
            iterable = (mindex for mindex, _, _ in selected) if is_union else (mbitoffset for _, mbitoffset, _ in selected)
            expected = {mkey for mkey in iterable if mkey in members}

        # Go through each selected member so that we can complain about those
        # that we failed to clear, which our loop tracked by offset or index.
        cleared = {mkey for mkey in []}
        for mindex, mbitoffset, mid in selected:
            mkey = mindex if is_union else mbitoffset
            if mkey not in members:
                continue

            mid, mname, _, _, _, _ = members[mkey]

            # Check if we failed to clear the membmer at its offset or index.
            if mkey in failed:
                location_description = "index {:d}".format(mindex) if is_union else "offset {:+#x}".format(base + mbitoffset)
                logging.debug(u"{:s}.clear_slice({:#x}, {!s}{:s}) : Unable to clear member \"{:s}\" at {:s} with id ({:#x}) in the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, slice, offset_description, utils.string.escape(mname, '"'), location_description, mid, type_description, sid))

            # Otherwise, it isn't one of our failures and it was cleared.
            else:
                cleared.add(mkey)
            continue

        # Now we can complain about the non-cleared members so that we can
        # complain about it, and then return the ones we did actaully clear.
        logging.warning(u"{:s}.clear_slice({:#x}, {!s}{:s}) : Unable to clear {:d} of {:s} in the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, slice, offset_description, len(expected) - len(cleared), "{:d} member".format(len(expected)) if len(expected) == 1 else "the expected {:d} members".format(len(expected)), type_description, sid))
        iterable = (mindex for mindex, _, _ in selected) if is_union else (mbitoffset for _, mbitoffset, _ in selected)
        iterable = (members[mkey] for mkey in iterable if mkey in cleared)
        return [(mname, mtype, mlocation, mtypeinfo, mcomments) for mid, mname, mtype, mlocation, mtypeinfo, mcomments in iterable]

    @classmethod
    def clear_bounds(cls, type, start, stop, *offset):
        '''Undefine the members at the offset `start` to `stop` of the specified structure or union `type`.'''
        ti = idaapi.tinfo_t()
        if isinstance(type, idaapi.tinfo_t):
            ti, sid = interface.tinfo.copy(type), interface.tinfo.identifier(type)
        elif isinstance(type, types.integer) and interface.node.identifier(type) and ti.get_type_by_tid(type):
            ti, sid = ti, type
        else:
            raise E.InvalidParameterError(u"{:s}.clear_bounds({!s}, {:#x}, {:#x}{:s}) : Unable to locate the type using an unsupported parameter type ({!s}).".format('.'.join([__name__, cls.__name__]), "{!r}".format(type), start, stop, ", {:+#x}".format(*offset) if offset else '', type.__class__))
        is_variable, is_frame = ti.is_varstruct(), ti.is_frame() if hasattr(ti, 'is_frame') else False

        # Get some descriptions that we will use for exceptions and logging.
        type_description = 'frame' if is_frame else 'union' if union(ti) else 'structure'
        offset_description = ", {:+#x}".format(*offset) if offset else ''

        # If we don't have an easy way of deleting a member, then abort here.
        if not hasattr(ti, 'del_udm'):
            raise E.UnsupportedVersion(u"{:s}.clear_bounds({!s}, {:#x}, {:#x}{:s}) : Clearing the members of a local type is not supported by your version of the disassembler ({!s}).".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(ti), start, stop, offset_description, idaapi.__version__))

        # Bail if the type is not a structure, union, or a frame.
        elif not ti.is_udt():
            raise E.InvalidTypeOrValueError(u"{:s}.clear_bounds({!s}, {:#x}, {:#x}{:s}) : The specified type is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(ti), start, stop, offset_description))

        # Fetch the details for the type and its size.
        utd = idaapi.udt_type_data_t()
        if not ti.get_udt_details(utd):
            raise E.DisassemblerError(u"{:s}.clear_bounds({:#x}, {:#x}, {:#x}{:s}) : Unable to get the details for the specified {:s} type.".format('.'.join([__name__, cls.__name__]), sid, start, stop, offset_description, type_description))
        size, is_union = interface.tinfo.size(ti), union(ti)

        # We need to know if our type belongs to a function (frame) so that we
        # don't mistakenly clear members specially treated by the disassembler.
        fn = interface.function.by_frame(sid)
        [base] = map(int, offset) if offset else [interface.function.frame_disassembler_offset(fn) if fn else 0]

        iterable = itertools.chain([idaapi.frame_off_savregs(fn)] if fn.frregs else [], [idaapi.frame_off_retaddr(fn)] if idaapi.get_frame_retsize(fn) else []) if fn else []
        iterable = (next(v9members.at_offset(ti, 8 * moffset)) for moffset in iterable if v9members.has_offset(ti, 8 * moffset))
        specials = {interface.tinfo.member_identifier(mowner, mindex) for mowner, mindex, _ in iterable}

        # Select the members from the type that are within the specified
        # boundaries and gather their references.
        selected, lindex, rindex, members, member_references = [], utd.size(), 0, {}, {}
        for mowner, mindex, udm in cls.at_bounds(ti, start - base, stop - base):
            lindex, rindex = min(mindex, lindex), max(mindex, rindex)
            mid = interface.tinfo.member_identifier(mowner, mindex)

            # Grab the member references so that we know the addresses to update
            # later after we clear the members.
            member_references.setdefault(mid, []).extend(ea for ea, _, _ in interface.xref.to(mid, idaapi.XREF_ALL))

            # If the member is not a special member, then add it.
            if mid not in specials:
                members[mindex if is_union else udm.offset] = v9member.packed(base + udm.offset, *[mowner, mindex] if mid == idaapi.BADADDR else [mid])
                selected.append((mindex, udm.offset, mid))
            continue

        # Clear out any references to special members that were identified.
        [member_references.pop(mid, ()) for mid in itertools.chain(specials, [idaapi.BADADDR])]

        # Now we need to invert our dictionary of references so that they're
        # keyed by the member's index or offset instead of its identifier.
        references = {}
        for mid, addresses in member_references.items():
            _, mindex, udm = cls.by(mid)
            references[mindex if is_union else udm.offset] = [item for item in interface.xref.to(mid)]
        member_references.clear()

        # If we have a union type, then we need to get the indices in reverse
        # since all deletions and modifications to a union are destructive.
        if union(ti):
            indices = sorted(selected, key=operator.itemgetter(0))
            iterable = ((mindex, v9member.packed(base + mbitoffset, ti, mindex)) for mindex, mbitoffset, mid in indices[::-1])
            listable = [(mid, mname, mindex, mbitoffset, mbits) for mindex, (mid, mname, mtype, (mbitoffset, mbits), mtypeinfo, mcomment) in iterable if mid not in specials]
            soff, eoff = 0, max(mbits for _, _, _, _, mbits in listable) if listable else 0

        # Otherwise, we need to figure out the indices since we aren't changing
        # any sizes or anything. Grab the interval, and then gather the indices.
        else:
            mleft = cls.by(ti, lindex) if lindex < utd.size() else ()
            if is_union and mleft:
                soff = 0
            elif mleft:
                _, _, udm = mleft
                soff = udm.offset
            else:
                soff = 8 * size

            mright = cls.by(ti, rindex) if rindex < utd.size() else ()
            if mright:
                _, _, udm = mright
                eoff = udm.offset + udm.size
            else:
                eoff = 8 * size

            indices = builtins.range(*slice(lindex, rindex + 1).indices(utd.size()))
            iterable = utils.itermap(functools.partial(cls.by, ti), indices[::-1])
            iterable = ((mindex, v9member.packed(base + udm.offset, ti, mindex)) for mowner, mindex, udm in iterable)
            iterable = (tuple(itertools.chain([mindex], packed)) for mindex, packed in iterable)
            listable = [(mid, mname, mindex, mbitoffset, mbits) for mindex, mid, mname, mtype, (mbitoffset, mbits), mtypeinfo, mcomment in iterable if mid not in specials]

        # Finally we can iterate using the indices and then we can clear each
        # individual member from the type.
        failed, count = {mkey for mkey in []}, 0
        for mid, mname, mindex, mbitoffset, mbits in listable:
            mkey = mindex if is_union else mbitoffset - base
            if mkey not in members:
                continue

            # If the member was a gap that was dropped along with the members
            # that come after, then the disassembler has probably removed it.
            elif not is_union and not cls.has_index(ti, mindex):
                count += 1
                continue

            # Refresh the details to find the first real member after this one,
            # so that we can check whether deleting this member will move it.
            elif not is_union and not ti.get_udt_details(utd):
                raise E.DisassemblerError(u"{:s}.clear_bounds({:#x}, {:#x}, {:#x}{:s}) : Unable to get the details for the specified {:s} type.".format('.'.join([__name__, cls.__name__]), sid, start, stop, offset_description, type_description))

            # Keep the offsets of the real members after it, since a structure
            # without fixed offsets is laid out again when a member is deleted.
            iterable = (index for index in builtins.range(1 + mindex, utd.size()) if not utd[index].is_gap())
            following = [] if is_union else [utd[index].offset for index in iterable]

            # Get the member index, describe the member, and then delete it.
            location_description = "index {:d}".format(mindex) if is_union else "offset {:+#x}".format(mbitoffset)
            ok = ti.del_udm(mindex)

            # Refresh the details again so that we can see where the following
            # member is now, since clearing a member should never move another.
            if ok == idaapi.TERR_OK and following and not ti.get_udt_details(utd):
                raise E.DisassemblerError(u"{:s}.clear_bounds({:#x}, {:#x}, {:#x}{:s}) : Unable to get the details for the specified {:s} type.".format('.'.join([__name__, cls.__name__]), sid, start, stop, offset_description, type_description))

            # If the following member moved into the space that we cleared,
            # then restore its offset by adding the space back in front of it.
            elif ok == idaapi.TERR_OK and following:
                iterable = (index for index in builtins.range(mindex, utd.size()) if not utd[index].is_gap())
                indices, bitoffset = [index for index in iterable], following[0]
                index = indices[-len(following)] if len(following) <= len(indices) else utd.size()
                delta = (bitoffset - utd[index].offset) // 8 if index < utd.size() else 0
                ok = ti.expand_udt(index, delta) if delta > 0 else idaapi.TERR_OK

            # If deleting or restoring failed, then log a warning and track it.
            if ok != idaapi.TERR_OK:
                errname, errdesc = interface.tinfo.format_type_error(ok)
                description = "{:s} ({:s})".format(errname, errdesc) if errname and errdesc else errname if errname else "({:d})".format(ok)
                logging.warning(u"{:s}.clear_bounds({:#x}, {:#x}, {:#x}{:s}) : Unable to clear member \"{:s}\" ({:#x}) at {:s} of the {:s} due to error {!s}.".format('.'.join([__name__, cls.__name__]), sid, start, stop, offset_description, utils.string.escape(mname, '"'), mid, location_description, type_description, description))
                ok, _ = idaapi.TERR_OK, failed.add(mkey)

            # If we were successful, but there's still a member residing at that
            # offset, then it wasn't actually successful and we need to log it.
            elif not is_union and v9members.has_offset(ti, mbitoffset - base) and not(next(cls.at_offset(ti, mbitoffset - base))[-1].is_gap()):
                logging.warning(u"{:s}.clear_bounds({:#x}, {:#x}, {:#x}{:s}) : Member \"{:s}\" ({:#x}) at {:s} of {:s} was not cleared.".format('.'.join([__name__, cls.__name__]), sid, start, stop, offset_description, utils.string.escape(mname, '"'), mid, location_description, type_description))
                ok, _ = idaapi.TERR_OK, failed.add(mkey)

            # Anything else means that we successfully cleared the member.
            else:
                ok, count = idaapi.TERR_OK, count + 1
            continue

        # If we were supposed to clear something, but failed at everything then
        # we complain about it and return our result here.
        if selected and not count:
            bounds = interface.bounds_t(soff, eoff)
            logging.fatal(u"{:s}.clear_bounds({:#x}, {:#x}, {:#x}{:s}) : Unable to remove {:d} member{:s} within the determined boundaries ({:s}) from the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, start, stop, offset_description, len(selected), '' if len(selected) == 1 else 's', base + bounds, type_description, sid))
            return []

        # Gather the addresses that reference each member that we cleared,
        # since the disassembler hasn't updated any of their references.
        iterable = (packed_frm_iscode_type for mkey, packed_frm_iscode_type in references.items() if mkey not in failed)
        processed = {xfrm for xfrm, _, _ in itertools.chain(*iterable)}

        # Step the auto-queue for each of them with the best available api in
        # case autoanalysis is turned off, so that their references update.
        if hasattr(idaapi, 'auto_make_step'):
            [idaapi.auto_make_step(ea, idaapi.next_not_tail(ea)) for ea in processed]

        elif hasattr(idaapi, 'auto_wait_range'):
            [idaapi.auto_wait_range(ea, idaapi.next_not_tail(ea)) for ea in processed]

        # Collect all the references to the type owning the members so that we
        # can warn only about the references that have been lost.
        promoted = {xfrm for xfrm, xiscode, xtype in interface.xref.to(sid, idaapi.XREF_ALL)}

        # Go through our list of selected members and grab their references.
        cleared = {mkey for mkey in []}
        for mindex, mbitoffset, mid in selected:
            mkey = mindex if is_union else mbitoffset
            if mkey not in members:
                continue

            # Unpack the attributes for our current member.
            mid, mname, _, _, _, _ = members[mkey]
            location_description = "index {:d}".format(mindex) if is_union else "offset {:+#x}".format(mbitoffset + base)

            # If unable to clear the current member, then log it so that the
            # user knows that some kind of failure has happened.
            if mkey in failed:
                logging.warning(u"{:s}.clear_bounds({:#x}, {:#x}, {:#x}{:s}) : Unable to remove member \"{:s}\" ({:#x}) that was at {:s} of {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, start, stop, offset_description, utils.string.escape(mname, '"'), mid, location_description, type_description, sid))
                mreferences = []

            # Otherwise, the member was removed and we need to check if any
            # references were completely lost.
            else:
                mreferences = references.get(mkey, [])
                cleared.add(mkey)

            # Next we collect the references into a list of descriptions.
            cdrefs = [((None, xfrm) if interface.node.identifier(xfrm) else (xfrm, None)) for xfrm, xiscode, xtype in mreferences if xfrm not in promoted]
            crefs, drefs = ([ea for ea in xrefs if ea is not None] for xrefs in zip(*cdrefs)) if cdrefs else [(), ()]

            # First we log all of the code references.
            if crefs:
                logging.warning(u"{:s}.clear_bounds({:#x}, {:#x}, {:#x}{:s}) : Removal of member \"{:s}\" ({:#x}) at {:s} has resulted in the removal of {:d} reference{:s} ({:s}).".format('.'.join([__name__, cls.__name__]), sid, start, stop, offset_description, utils.string.escape(mname, '"'), mid, location_description, len(crefs), '' if len(crefs) == 1 else 's', ', '.join(map("{:#x}".format, crefs))))

            # Then we can do the data references that point to other members.
            if drefs:
                logging.warning(u"{:s}.clear_bounds({:#x}, {:#x}, {:#x}{:s}) : Removal of member \"{:s}\" ({:#x}) at {:s} has resulted in the removal of {:d} referenced identifier{:s} ({:s}).".format('.'.join([__name__, cls.__name__]), sid, start, stop, offset_description, utils.string.escape(mname, '"'), mid, location_description, len(drefs), '' if len(drefs) == 1 else 's', ', '.join(map("{:#x}".format, drefs))))
                [logging.info(u"{:s}.clear_bounds({:#x}, {:#x}, {:#x}{:s}) : Removed member \"{:s}\" ({:#x}) at {:s} used to reference \"{:s}\" ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, start, stop, ", {:#x}".format(base) if offset else '', utils.string.escape(mname, '"'), mid, location_description, internal.netnode.name.get(idaapi.ea2node(id)), id)) for id in drefs]
            continue

        # Finally we are done and just need to return the packed information
        # that we deleted from the structure/union type.
        iterable = (mindex for mindex, _, _ in selected) if is_union else (mbitoffset for _, mbitoffset, _ in selected)
        iterable = (members[mkey] for mkey in iterable if mkey in cleared)
        return [(mname, mtype, mlocation, mtypeinfo, mcomments) for mid, mname, mtype, mlocation, mtypeinfo, mcomments in iterable]

    @classmethod
    def layout_getslice(cls, type, slice, withgaps=False):
        '''Return a contiguous `slice` of the layout belonging to the specified structure or union `type`.'''
        udm_t = idaapi.udt_member_t if idaapi.__version__ < 8.4 else idaapi.udm_t
        Fis_gap = operator.methodcaller('is_gap') if hasattr(udm_t, 'is_gap') else utils.fconstant(False)

        ti, utd = idaapi.tinfo_t(), idaapi.udt_type_data_t()
        Fhas_type_identifier = ti.get_type_by_tid if hasattr(ti, 'get_type_by_tid') else has
        if isinstance(type, idaapi.tinfo_t):
            ti, sid = interface.tinfo.copy(type), interface.tinfo.identifier(type)
        elif isinstance(type, types.integer) and interface.node.identifier(type) and Fhas_type_identifier(type):
            ti, sid = ti if hasattr(ti, 'get_type_by_tid') else interface.tinfo.for_identifier(type), type
        else:
            raise E.InvalidParameterError(u"{:s}.layout_getslice({!s}, {!s}, withgaps={!s}) : Unable to locate the type using an unsupported parameter type ({!s}).".format('.'.join([__name__, cls.__name__]), "{!r}".format(type), slice, True if withgaps else False, type.__class__))

        # Bail if the type is not a structure, union, or a frame.
        if not ti.is_udt():
            raise E.InvalidTypeOrValueError(u"{:s}.layout_getslice({!s}, {!s}, withgaps={!s}) : The specified type is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(ti), slice, True if withgaps else False))

        # Get the members and the number of members for the specified type.
        utd = idaapi.udt_type_data_t()
        if not ti.get_udt_details(utd):
            raise E.DisassemblerError(u"{:s}.layout_getslice({!s}, {!s}, withgaps={!s}) : Unable to get the details for the specified type.".format('.'.join([__name__, cls.__name__]), "{!r}".format(type), slice, True if withgaps else False))
        count, is_variable = utd.size(), ti.is_varstruct()

        # Collect the members that the slice is able to select. A gap is only
        # one of them if we were asked to include the gaps in our selection.
        indexable = [mindex for mindex in builtins.range(count) if withgaps or not Fis_gap(utd[mindex])]

        # Figure out the indices for the slice being selected. We'll be grabbing
        # the boundaries of the member past these indices so that we can include
        # any empty space within the selection.
        slice, size = slice if isinstance(slice, builtins.slice) else builtins.slice(slice, 1 + slice or None), 8 * interface.tinfo.size(ti)
        _, _, istep = slice.indices(len(indexable))

        # A reversed slice has the same boundaries as the forward slice, so we
        # swap them and select its members starting from the last one in them.
        sleft, sright = (slice.start, slice.stop) if istep > 0 else (slice.stop, slice.start)
        pstart, pstop, _ = builtins.slice(sleft, sright).indices(len(indexable))
        istart, istop = ((indexable + [count])[position] for position in [pstart, pstop])
        iterable = builtins.range(pstart, pstop, istep) if istep > 0 else builtins.range(pstop - 1, pstart - 1, istep)
        listable = [(ti, indexable[position], utd[indexable[position]]) for position in iterable]
        indices = [mindex for _, mindex, _ in listable]
        selected = [(mindex, udm) for mowner, mindex, udm in listable]

        # Each member is returned by its identifier. If the type doesn't have
        # one for a member, then we return the member packed with its index.
        iterable = ((mindex, interface.tinfo.member_identifier(ti, mindex)) for mindex, udm in selected if withgaps or not Fis_gap(udm))
        identified = {mindex : mid if interface.node.identifier(mid) else cls.by_index(ti, mindex) for mindex, mid in iterable}

        # If the structure is a union, then our slice doesn't need to be
        # contiguous. So we can simply include the index and return it.
        if union(ti):
            sizes = [udm.size for _, udm in selected]
            iterable = [(mindex, identified[mindex]) for mindex, udm in selected]
            if sizes:
                return min(sizes), max(sizes), [(mindex, mid) for mindex, mid in iterable]
            return 0, 0, []

        # Otherwise, we need to figure out the start and end offsets.
        if istart < istop:
            ileft, iright = istart, istop
            if ileft < 0 or sleft is None:
                left = 0
            elif ileft < count:
                left = utd[ileft].offset
            else:
                left = 8 * interface.tinfo.size(ti)

            if count <= iright or sright is None:
                right = 8 * interface.tinfo.size(ti)
            elif iright < 0:
                right = 0
            else:
                right = utd[iright].offset

            soff, eoff = left, right

        elif istart > istop:
            ileft, iright = istop, istart
            if ileft < 0 or sright is None:
                left = 0
            elif ileft < count:
                left = utd[ileft].offset + utd[ileft].size
            else:
                left = 8 * interface.tinfo.size(ti)

            if count <= iright or sleft is None:
                right = 8 * interface.tinfo.size(ti)
            elif iright < 0:
                right = 0
            else:
                right = utd[iright].offset + utd[iright].size

            soff, eoff = left, right

        # If the start and end indices are the same, and something was
        # selected, then use the boundaries for the selected member.
        elif indices:
            soff, eoff = utd[istart].offset, utd[istop].offset + utd[istop].size

        # Otherwise nothing was selected, which makes this sort of
        # like selecting a single point within the list of members.
        else:
            index = min(istart, istop)
            if index < 0:
                point = 0
            elif index < count:
                point = utd[index].offset
            else:
                point = 8 * interface.tinfo.size(ti)
            soff = 0 if sleft is None else point
            eoff = 8 * interface.tinfo.size(ti) if sright is None else point

        # Store the unique points (sorted) with the segments from the selection.
        used = ((mindex, udm) for mindex, udm in selected) if withgaps else ((mindex, udm) for mindex, udm in selected if not Fis_gap(udm))
        iterable = itertools.chain(*([udm.offset, udm.offset + udm.size] for mindex, udm in used))
        points = [point for point, duplicates in itertools.groupby(sorted(iterable))]

        # Add the boundary points to our list that we figured out from the selection.
        points.insert(0, soff) if any([not points, points and operator.lt(soff, *points[:+1])]) else points
        points.append(eoff) if any([not points, points and operator.gt(eoff, *points[-1:])]) else points

        # Iterate through the members and add each one to its corresponding segment.
        segments, iterable = {}, ((mindex, udm.offset, udm.offset + udm.size) for mindex, udm in selected)
        for mindex, mstart, mstop in sorted(iterable, key=operator.itemgetter(1)):
            start = mstart
            if mstart < mstop:
                stop = mstop
            elif is_variable and mstart == mstop:
                stop = mstop + v9member.element(ti, mindex)
            else:
                stop = mstop
            segments[mstart] = segments[mstop] = mindex

        # Our boundaries are ordered in either direction, so we treat it as
        # normal and include the empty space in front of the last member.
        if selected and istart <= istop:
            imaximum = 1 + max(indices) if indices else 0
            while not withgaps and imaximum < count and Fis_gap(utd[imaximum]):
                imaximum += 1
            maximum = utd[imaximum].offset if imaximum < count else points[-1]
            minimum = points[0] if sleft is None and min(indices) == istart else utd[min(indices)].offset
            start = bisect.bisect_left(points, minimum)
            stop = bisect.bisect_left(points, points[-1] if sright is None else maximum) + 1

        # If we couldn't select anything, then use the boundaries of the
        # members that were within the requested slice to identify the points.
        elif count:
            sleft, sright = (sleft, sright) if istart <= istop else (sright, sleft)
            iterable = ((utd[index].offset if index < count else eoff) for index in [istart, istop])
            minimum = min(points) if sleft is None else min(*iterable)
            iterable = ((utd[index].offset + utd[index].size if index < count else eoff) for index in [istart, istop])
            maximum = max(points) if sright is None else max(*iterable)
            start = bisect.bisect_left(points, minimum)
            stop = bisect.bisect_left(points, maximum) + 1 if istart <= istop else bisect.bisect_left(points, maximum)

        # Otherwise since there's no selection or even members, we have nothing to return.
        else:
            return soff, eoff, []

        # Now we need to figure out which direction to slice the elements in.
        step, point = -1 if istep < 0 else +1, 0 if start < 0 else points[start] if start < len(points) else eoff

        # Last thing to do is to iterate through each point to yield each member and
        # any holes. Each member should only be yielded once, so we track that too.
        offset, result, iterable = point, [], ((mindex, udm) for mindex, udm in selected) if withgaps else ((mindex, udm) for mindex, udm in selected if not Fis_gap(udm))
        available = {mindex : identified[mindex] for mindex, _ in iterable}
        for point in points[start : stop]:
            if offset < point:
                result.append((offset, point - offset))

            mindex = segments.get(point, -1)
            if mindex in available:
                result.append((point, available.pop(mindex)))
                offset = utd[mindex].offset + utd[mindex].size

            elif withgaps and 0 <= mindex < count:
                offset = utd[mindex].offset + utd[mindex].size

            else:
                offset = point
            continue

        # Verify that the slice we were given is able to select something.
        if istart > istop and not available:
            return points[start], point, []
        return points[start], point, result[::-1 if istep < 0 else +1]

    @classmethod
    def layout_setslice(cls, type, slice, layout, *offset, **withgaps):
        '''Update the contigious `slice` belonging to the specified structure or union `type` with the specified `layout`.'''
        udm_t = idaapi.udt_member_t if idaapi.__version__ < 8.4 else idaapi.udm_t
        ti, withgaps = idaapi.tinfo_t(), withgaps.pop('withgaps', False)
        multiple = isinstance(layout, types.ordered) and not isinstance(layout, interface.namedtypedtuple)
        if isinstance(type, idaapi.tinfo_t):
            ti, sid = interface.tinfo.copy(type), interface.tinfo.identifier(type)
        elif isinstance(type, types.integer) and interface.node.identifier(type) and ti.get_type_by_tid(type):
            ti, sid = ti, type
        else:
            iterable = interface.contiguous.describe(layout if multiple else [layout])
            raise E.InvalidParameterError(u"{:s}.layout_setslice({!s}, {!s}, {:s}{:s}{:s}) : Unable to locate the type using an unsupported parameter type ({!s}).".format('.'.join([__name__, cls.__name__]), "{!r}".format(type), "{!s}".format(slice), "[{:s}]".format(', '.join(iterable)), ", {:+#x}".format(*offset) if offset else '', ", withgaps={!s}".format(True if withgaps else False), type.__class__))

        # If we don't have an easy way of adding a member, then we abort here.
        if not hasattr(ti, 'add_udm'):
            iterable = interface.contiguous.describe(layout if multiple else [layout])
            raise E.UnsupportedVersion(u"{:s}.layout_setslice({!s}, {!s}, {:s}{:s}{:s}) : Changing the members for a local type is not supported by your version of the disassembler ({!s}).".format('.'.join([__name__, cls.__name__]), "{!r}".format(type), "{!s}".format(slice), "[{:s}]".format(', '.join(iterable)), ", {:+#x}".format(*offset) if offset else '', ", withgaps={!s}".format(True if withgaps else False), idaapi.__version__))

        # Bail if the type is not a structure, union, or a frame.
        elif not ti.is_udt():
            iterable = interface.contiguous.describe(layout if multiple else [layout])
            raise E.InvalidTypeOrValueError(u"{:s}.layout_setslice({!s}, {!s}, {:s}{:s}{:s}) : The specified type is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), interface.tinfo.quoted(ti), "{!s}".format(slice), "[{:s}]".format(', '.join(iterable)), ", {:+#x}".format(*offset) if offset else '', ", withgaps={!s}".format(True if withgaps else False)))

        # Get an array containing all the members for the type. We will use this
        # anytime we need to reference a specific member by the index.
        utd = idaapi.udt_type_data_t()
        if not ti.get_udt_details(utd):
            iterable = interface.contiguous.describe(layout if multiple else [layout])
            raise E.DisassemblerError(u"{:s}.layout_setslice({!s}, {!s}, {:s}{:s}{:s}) : Unable to get the details for the specified type.".format('.'.join([__name__, cls.__name__]), "{!r}".format(type), "{!s}".format(slice), "[{:s}]".format(', '.join(iterable)), ", {:+#x}".format(*offset) if offset else '', ", withgaps={!s}".format(True if withgaps else False)))
        count, is_variable, is_frame = utd.size(), ti.is_varstruct(), ti.is_frame() if hasattr(ti, 'is_frame') else False

        # Collect the members that the slice is able to select. A gap is only
        # one of them if we were asked to include the gaps in our selection.
        indexable = [mindex for mindex in builtins.range(count) if withgaps or not utd[mindex].is_gap()]

        # If we are acting on a function frame, then get the function that it's
        # for. We use this to calculate the base offset if we weren't given one.
        fn = interface.function.by_frame(sid)
        [base] = map(int, offset) if offset else [interface.function.frame_disassembler_offset(fn) if fn and is_frame else 0]

        # Assign some descriptions for the parameters we were given that we will
        # use to display any exceptions or warnings to the user. Then we are
        # ready to validate our parameters to ensure we were given a slice if
        # we're being asked to assign with some kind of iterable.
        slice_description = "{!s}".format(slice)
        offset_description = ", {:#x}".format(base) if offset else ''
        offset_description+= ", withgaps={!s}".format(True if withgaps else False)
        type_description = 'frame' if is_frame else 'union' if union(ti) else 'structure'

        # Check whether we were given a list of items or just a single item.
        multiple = isinstance(layout, types.ordered) and not isinstance(layout, interface.namedtypedtuple)

        # An index can only be assigned a single item, so if we were given a
        # list with an index, then the list needs to contain exactly one item.
        if multiple and not isinstance(slice, builtins.slice) and len(layout) != 1:
            iterable = interface.contiguous.describe(layout if multiple else [layout])
            raise E.InvalidParameterError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to assign {:d} items to an index ({!s}) of the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, slice_description, "[{:s}]".format(', '.join(iterable)), offset_description, len(layout), slice_description, type_description, sid))

        # Order our layout or selection as a list so that we can check it
        # against the members that the slice that we were given is selecting.
        iterable = layout if multiple else [layout]
        newlayout = [item for item in iterable]
        layout_description = "[{:s}]".format(', '.join(interface.contiguous.describe(newlayout)))

        # If we were given an extended slice, then each item replaces only the
        # member at its index. So the item count has to match the selection.
        extended = isinstance(slice, builtins.slice) and slice.step not in {None, 1, -1}
        indices = [index for index in range(*slice.indices(len(indexable)))] if extended else []

        # A reversed extended slice selects every step from the member before
        # its start, down to the member at its stop (the forward boundaries).
        if extended and slice.step < 0:
            lower, upper, _ = builtins.slice(slice.stop, slice.start).indices(len(indexable))
            indices = [index for index in range(upper - 1, lower - 1, slice.step)]

        # Collect the items that remain without the integers.
        items = [item for item in newlayout if not isinstance(item, types.integer)]

        # The getter gives skipped members and padding as integers. If dropping
        # them leaves an item for each index, then we use those items instead.
        if extended and len(indices) != len(newlayout) and len(indices) == len(items):
            newlayout = items

        # If the number of items still doesn't match the selection, then bail.
        if extended and len(indices) != len(newlayout):
            raise E.InvalidParameterError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to assign {:d} item{:s} to the extended slice ({!s}) selecting {:d} member{:s} of the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, len(newlayout), '' if len(newlayout) == 1 else 's', slice_description, len(indices), '' if len(indices) == 1 else 's', type_description, sid))

        # Otherwise, each item replaces the member at its index on its own.
        elif extended:
            replaced, ordered = {}, sorted(zip(indices, newlayout), key=operator.itemgetter(0))

            # Go from the highest index down so the lower indices stay valid.
            for index, item in ordered[::-1]:
                replaced[index] = cls.layout_setslice(ti, index, [item], *offset, withgaps=withgaps)

            # Return the removed members in the order they were selected.
            return [packed for index in indices for packed in replaced[index]]

        # A reversed slice has the same boundaries as the forward slice, so we
        # swap them and then lay out its items from the last one in them.
        boundaries = builtins.slice(slice.stop, slice.start) if isinstance(slice, builtins.slice) and slice.step == -1 else slice
        newlayout = newlayout[::-1] if isinstance(slice, builtins.slice) and slice.step == -1 else newlayout

        # Translate a negative index so that it counts from the first member.
        index = slice + len(indexable) if isinstance(slice, types.integer) and slice < 0 else slice

        # If we were given an index for a structure, then we only select the
        # bits of its member without including the empty space that follows.
        if isinstance(index, types.integer) and 0 <= index < len(indexable) and not union(ti):
            udm, mid = utd[indexable[index]], interface.tinfo.member_identifier(ti, indexable[index])
            left, right = udm.offset, udm.offset + udm.size
            selected = [(left, udm.size)] if udm.is_gap() and not withgaps else [(left, mid if interface.node.identifier(mid) else cls.by_index(ti, indexable[index]))]

        # Otherwise, we use the slice to select all the contiguous members that
        # we need to assign to, along with any empty space that follows them.
        else:
            left, right, selected = cls.layout_getslice(ti, slice, withgaps=True if withgaps else False)

        # Figure out the index where the slice begins. A union appends its new
        # members after the ones that remain, so their indices start there.
        pstart, _, _ = boundaries.indices(len(indexable)) if isinstance(boundaries, builtins.slice) else (min(max(0, index), len(indexable)), None, None)
        istart = (indexable + [count])[pstart]
        insertion = count - len(selected) if union(ti) else istart

        # Now that we were given a slice and we've fetched the relevant members,
        # check each to see if it's special and raise an error if so.
        Fis_special_member = (lambda mid, udm: udm.is_special_member()) if hasattr(udm_t, 'is_special_member') else (lambda mid, udm: idaapi.is_special_member(mid))
        iterable = ((mindex, interface.tinfo.member_identifier(ti, mindex)) for mindex in range(count))
        specials = {mid for mindex, mid in iterable if Fis_special_member(mid, utd[mindex])}
        if specials and any(mid in specials for _, mid in selected if interface.node.identifier(mid)):
            midx = next(mindex for mindex in range(count) if interface.tinfo.member_identifier(ti, mindex) in specials)
            mname = v9member.get_name(ti, midx)
            raise E.InvalidParameterError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to replace the special member \"{:s}\" at index {:d} of the {:s} belonging to function {:#x}.".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, mname, midx, type_description, interface.range.start(fn)))

        # A member's type has to be whole characters, so we size a string with
        # a length prefix by the type that it resolves to instead of its bytes.
        Fprefixed = lambda item: Fprefixed(item[0]) if isinstance(item, types.list) and item else isinstance(item, types.tuple) and len(item) == 3 and item in interface.typemap.stringmap
        sized = [interface.tinfo.size(interface.typemap.resolvetype(item)) if Fprefixed(item) else item for item in newlayout]

        # This slice assignment will be destructive, so we need to calculate the
        # original and new size (bytes) before figuring how to assign things.
        iterable = (((mbitoffset, cls.by(mid) if interface.node.identifier(mid) else mid)) for mbitoffset, mid in selected)
        iterable = ((packed if isinstance(packed, types.integer) else packed[-1].size) for mbitoffset, packed in iterable)
        iterable = utils.itermap(operator.itemgetter(0), (divmod(integer, 8) for integer in iterable))
        oldsize, newsize = (interface.contiguous.size(members) for members in [iterable, sized])

        # Now we lay out each member that's going to be contiguously assigned,
        # and connect the offset (bytes) with their attributes into a list.
        iterable = ((offset, item if Fprefixed(item) else newitem) for (offset, newitem), item in zip(interface.contiguous.layout(left // 8, sized, +1), newlayout))
        if union(ti):
            layout = ((insertion + idx, item) for idx, (_, item) in enumerate(iterable))
        else:
            layout = iterable

        # We will to track all of the references that will be destroyed. So, we
        # collect all references to any of the members being selected.
        iterable = ((offset, mid, interface.xref.to(mid, idaapi.XREF_ALL)) for offset, mid in selected if isinstance(mid, types.integer) and interface.node.identifier(mid))
        references = {offset : (mid, [packed_frm_iscode_type for packed_frm_iscode_type in refs]) for offset, mid, refs in iterable}
        references[sid] = sid, [packed_frm_iscode_type for packed_frm_iscode_type in interface.xref.to(sid, idaapi.XREF_ALL)]

        # Before doing anything serious to our type, save the selected member
        # data that we will be overwriting with our new layout. If the member is
        # a gap of empty space, then use it to simulate a packed member tuple.
        olditems = {}
        for mbitoffset, mid in selected:
            if union(ti) and interface.node.identifier(mid):
                _, mindex, _ = cls.by(mid)
                olditems[mindex] = v9member.packed(base, mid)
            elif interface.node.identifier(mid):
                olditems[mbitoffset] = v9member.packed(base + mbitoffset, mid)
            elif isinstance(mid, types.tuple):
                _, mindex, _ = mid
                olditems[mbitoffset] = v9member.packed(base if union(ti) else base + mbitoffset, ti, mindex)
            else:
                olditems[mbitoffset] = idaapi.BADADDR, '', (), interface.location_t(base + mbitoffset, mid), None, (True, '')
            continue

        # Gather the identifier of each index, and the selected identifiers. An
        # empty variable-length member is only included by its identifier.
        identifiers = {mid for _, mid in selected if interface.node.identifier(mid)}
        unidentified = {mid[1] for _, mid in selected if isinstance(mid, types.tuple)}
        iterable = [(index, interface.tinfo.member_identifier(ti, index)) for index in range(count)]

        # If it's a union, then deleting the selection removes the members with
        # a selected identifier or index, as all of its members are at offset 0.
        if union(ti):
            removed = [index for index, mid in iterable if mid in identifiers or index in unidentified]

        # If it's a structure, then remove every member within the selected
        # boundaries, which includes any gaps that were selected as a hole.
        else:
            removed = [index for index, mid in iterable if left <= utd[index].offset < right or mid in identifiers or index in unidentified]

        # Now we can count the members that we expect to remove, and collect
        # their names so that the new members are able to reuse any of them.
        lindex, rindex = (min(removed), 1 + max(removed)) if removed else (0, 0)
        expected = len(olditems) if union(ti) else len(removed)
        freed = {utils.string.of(utd[index].name) for index in removed}

        # A type can't describe a string, so the representation of a member has
        # the string type, which `typemap.resolve` gives us for a string type.
        Fstring = lambda item: Fstring(item[0]) if isinstance(item, types.list) and item else item is not None and getattr(item, '__hash__', None) and item in interface.typemap.stringmap

        # Now we lay out each specific member that will be contiguously assigned
        # and collect each offset (bytes) along with its attributes into a list.
        newitems, area_t = [], idaapi.area_t if idaapi.__version__ < 7.0 else idaapi.range_t
        for offset, item in layout:
            mtype, mrepr = None, idaapi.value_repr_t() if hasattr(idaapi, 'value_repr_t') else None

            # First, we need to convert the item to an `idaapi.tinfo_t` or an
            # integer size so that we can process it.
            if isinstance(item, (types.integer, interface.bounds_t, area_t, interface.namedtypedtuple, interface.symbol_t)):
                msize = interface.range.size(item) if isinstance(item, area_t) else item.size if hasattr(item, 'size') else item
                assert(isinstance(msize, types.integer)), u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to determine {:s} member size ({!r}) for an unsupported type {!s} ({!r}).".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, type_description, msize, item.__class__, item)
                mtype, mcomments, mrepr = msize, (True, ''), None

            # If it's a type of some sort, then we need to see if we can actually parse it.
            elif isinstance(item, (idaapi.tinfo_t, types.string)):
                parsed = item if isinstance(item, idaapi.tinfo_t) else interface.tinfo.parse(None, item, idaapi.PT_SIL|idaapi.PT_VAR) or interface.tinfo.parse(None, item, idaapi.PT_SIL)
                if not parsed:
                    raise E.InvalidTypeOrValueError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to parse the given string (\"{:s}\") into a valid type.".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, utils.string.escape("{!s}".format(item), '"')))
                elif isinstance(parsed, idaapi.tinfo_t):
                    tinfo = parsed
                else:
                    _, tinfo = parsed
                mtype, rptcmt, mrepr = item, tinfo.get_type_rptcmt(), None
                mcomments = (False, tinfo.get_type_cmt()) if rptcmt is None else (True, rptcmt)

            # If it's one of the member or structure types, then we can extract.
            elif hasattr(idaapi, 'member_t') and isinstance(item, membertypes):
                mid = item.id
                owner = item.parent if isinstance(item, member_t) else item
                if isinstance(getattr(owner, 'ptr', owner), idaapi.tinfo_t):
                    namespace, mptr = v9member, [mid] if interface.node.identifier(mid) else [owner.ptr, item.index]
                else:
                    namespace, mptr = member, [getattr(item, 'ptr', item)]
                mtype = namespace.get_typeinfo(*mptr)
                regcmt, rptcmt = namespace.get_comment(*itertools.chain(mptr, [False])), namespace.get_comment(*itertools.chain(mptr, [True]))
                mcomments = (True, rptcmt) if rptcmt else (False, regcmt)
                _, _, udm = cls.by(*mptr) if namespace is v9member else (owner, -1, None)
                mtype, _ = divmod(udm.size, 8) if udm and udm.is_gap() else (mtype, 0)

                # Check out what we support. If there is an `idaapi.udm_t` and
                # its not a gap and its not empty, then copy it from the member.
                has_repr = udm and not udm.is_gap() and not udm.repr.empty()
                mrepr, _ = (mrepr, mrepr.swap(udm.repr)) if mrepr and has_repr else (None, None)

            elif hasattr(idaapi, 'struc_t') and isinstance(item, (structuretypes, members_t)):
                owner = item.owner if isinstance(item, members_t) else item
                sptr = owner if isinstance(owner, idaapi.struc_t) else owner.ptr
                oid = interface.tinfo.identifier(sptr) if isinstance(sptr, idaapi.tinfo_t) else sptr.id
                typename, ordinal = naming.get(sptr), interface.tinfo.ordinal(sptr) if isinstance(sptr, idaapi.tinfo_t) else sptr.ordinal
                if oid == idaapi.BADADDR:
                    mtype = interface.tinfo.copy(sptr)
                elif not has(oid):
                    mtype = None
                elif interface.tinfo.has_name(typename):
                    mtype = interface.tinfo.for_name(typename)
                elif ordinal > 0 and interface.tinfo.has_ordinal(ordinal):
                    mtype = interface.tinfo.for_ordinal(ordinal)
                else:
                    mtype = address.type(oid)
                regcmt, rptcmt = comment.get(sptr, repeatable=False), comment.get(sptr, repeatable=True)
                mcomments, mrepr = (True, rptcmt) if rptcmt else (False, regcmt), None

            # If it's one of our custom classes, then extract the type from it.
            elif isinstance(item, member_t):
                mtype, mid = item.typeinfo, item.id
                margs = [mid] if interface.node.identifier(mid) else [item.parent.ptr, item.index]
                _, _, udm = cls.by(*margs)
                regcmt = udm.is_regcmt()
                mcomments = not(regcmt), v9member.get_comment(*margs)
                mtype, _ = divmod(udm.size, 8) if udm.is_gap() else (mtype, 0)

                # If the member is a gap or has no representation, then skip its
                # representation. Otherwise we move it out of the member so that
                # we can assign the representation later.
                has_repr = udm and not udm.is_gap() and not udm.repr.empty()
                mrepr, _ = (mrepr, mrepr.swap(udm.repr)) if mrepr and has_repr else (None, None)

            elif isinstance(item, (structure_t, members_t)):
                mtype = item.owner.typeinfo if isinstance(item, members_t) else item.typeinfo
                regcmt, rptcmt = comment.get(mtype, repeatable=False), comment.get(mtype, repeatable=True)
                mcomments = (True, rptcmt) if rptcmt else (False, regcmt)
                mrepr = None

            # If the pythonic item is a string, then the representation of the
            # new member is the string type that `typemap.resolve` gives us.
            elif interface.typemap.size(item) and Fstring(item) and mrepr:
                mtype = interface.typemap.resolvetype(item)
                mcomments = False, None
                _, strtype, _ = interface.typemap.resolve(item)
                mrepr.set_vtype(idaapi.FRB_STRLIT)
                mrepr.strtype = strtype

            # If it's pythonic and we can get a non-zero size, then convert into
            # a type that we can use.
            elif interface.typemap.size(item):
                mtype, mrepr = interface.typemap.resolvetype(item), None
                mcomments = False, None

            # Anything else, we have no idea how to handle and so we can just bail here.
            else:
                raise E.InvalidTypeOrValueError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to determine {:s} member attributes for an unsupported type {!s} ({!r}).".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, type_description, item.__class__, item))

            # The previous conditional should have converted the current item to
            # a type that we can process. If the item is a type, then everything
            # is pretty straightforward.
            if isinstance(mtype, idaapi.tinfo_t):
                tinfo, msize, tid = mtype, interface.tinfo.size(mtype), interface.tinfo.identifier(mtype)

            # If it's an integer, then it's just a size (bytes) and that's all.
            elif isinstance(mtype, types.integer):
                tinfo, msize, tid = None, mtype, idaapi.BADADDR

            # If this is a string, then its a type that has a name which we will
            # need to extract later when we are calculating the field names.
            elif isinstance(mtype, types.string):
                parsed = interface.tinfo.parse(None, mtype, idaapi.PT_SIL|idaapi.PT_VAR|idaapi.PT_NDC) or interface.tinfo.parse(None, item, idaapi.PT_SIL)
                if parsed is None:
                    location_description = "index {:d}".format(offset) if union(ti) else "offset {:+#x}".format(base // 8 + offset)
                    raise E.InvalidTypeOrValueError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to parse the specified string \"{:s}\" for {:s} member at {!s} into a valid type.".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, utils.string.escape(mtype, '"'), type_description, location_description))
                mname, tinfo = ('', parsed) if isinstance(parsed, idaapi.tinfo_t) else parsed
                tinfo, msize, tid = mtype, interface.tinfo.size(tinfo), interface.tinfo.identifier(tinfo)

            # Anything else is an unsupported type resulting in an error.
            else:
                raise E.InvalidTypeOrValueError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to determine {:s} member attributes for an unsupported type {!s} ({!r}).".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, type_description, mtype.__class__, mtype))

            # Now we can pack all the member information so that we can add it
            # all later. We verify the size to ensure we aren't trying to add a
            # variable-sized member here.
            packed = tinfo, msize, tid, mcomments, mrepr
            if tinfo:
                newitems.append((offset, item, packed))
            else:
                logging.info(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Adding a gap for the member at {:s} of {:s} with size ({:d}) due to not having an explicit type.".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, "index {:d}".format(offset) if union(ti) else "offset {:#x}".format(base // 8 + offset), type_description, msize))
            continue

        # If it's a union, then renumber the new members without the holes so
        # that each one gets inserted at the index following the previous one.
        if union(ti):
            iterable = enumerate(newitems)
            newitems = [(insertion + index, item, packed) for index, (_, item, packed) in iterable]

        # A variable-length member has to stay at the end of the structure. So
        # we can't add anything after it, unless it's being replaced too.
        if is_variable and not union(ti) and newlayout and count <= istart and not removed:
            raise E.InvalidParameterError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to add {:d} item{:s} after the variable-length member at index {:d} of the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, len(newlayout), '' if len(newlayout) == 1 else 's', count - 1, type_description, sid))

        # Find the new items with no size, and count the members that follow.
        iterable = (msize for _, _, (_, msize, _, _, _) in newitems)
        empty = [index for index, msize in enumerate(iterable) if not msize]
        first, following = min(empty) if empty else -1, count - rindex if removed else count - istart

        # A new variable-length member has to be the last member too. So it can
        # only be the last new item, and no other members can be following it.
        if not union(ti) and empty and empty != [len(newitems) - 1]:
            raise E.InvalidParameterError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to add the variable-length item at index {:d} of the layout as it is not the last item being added to the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, first, type_description, sid))

        # If there are members following the new variable-length member, then
        # we can't add it because it would not be at the end of the structure.
        elif not union(ti) and empty and following:
            raise E.InvalidParameterError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to add the variable-length item at index {:d} of the layout as {:d} member{:s} of the specified {:s} ({:#x}) would follow it.".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, first, following, '' if following == 1 else 's', type_description, sid))

        # We need to ensure that there won't be any errors when we try to assign
        # members. We do this by confirming that any new members will not have a
        # duplicate name. This situation can occur when expanding or shrinking a
        # structure without adjusting the names, or if the user explicitly
        # specified a name already being used. So we go through all of the
        # newitems and figure out if any will be duplicates. We do this in
        # multiple passes, where the first one gathers the default names.
        newnames = {}
        for offset, item, _ in newitems:
            if hasattr(idaapi, 'struc_t') and isinstance(item, (idaapi.struc_t, idaapi.member_t)):
                mname = member.get_name(item) if isinstance(item, idaapi.member_t) else v9member.default_name(ti, None, offset)
            elif isinstance(item, (structure_t, members_t)):
                mname = v9member.default_name(ti, None, offset)
            elif isinstance(item, member_t):
                mname = v9member.get_name(item.id) if interface.node.identifier(item.id) else v9member.get_name(item.parent.ptr, item.index)
            elif isinstance(item, types.string) and interface.tinfo.parse(None, item, idaapi.PT_SIL|idaapi.PT_VAR|idaapi.PT_NDC):
                mname, _ = interface.tinfo.parse(None, item, idaapi.PT_SIL|idaapi.PT_VAR|idaapi.PT_NDC)
            elif isinstance(item, types.integer):
                mname = ''
            else:
                mname = v9member.default_name(ti, None, offset)
            newnames[offset] = utils.string.of(mname)

        # Now we do the second pass, going through the items to extract each
        # name into a dictionary of candidates. These will be given priority to
        # any of the default names discovered during the first pass.
        original, candidates = {}, {}
        for offset, item, _ in newitems:
            if isinstance(item, (idaapi.tinfo_t, types.string)):
                parsed = item if isinstance(item, idaapi.tinfo_t) else interface.tinfo.parse(None, item, idaapi.PT_SIL|idaapi.PT_VAR|idaapi.PT_NDC) or interface.tinfo.parse(None, item, idaapi.PT_SIL)
                mname, tinfo = (newnames[offset], parsed) if isinstance(parsed, idaapi.tinfo_t) else parsed
                originalname = utils.string.of(mname) or v9member.default_name(ti if sid == idaapi.BADADDR else sid, None, offset)
                original[offset] = newnames[offset] = originalname
                candidates.setdefault(originalname, []).append(offset)

            # If we were given a member, then we copy its name if it exists.
            elif hasattr(idaapi, 'member_t') and isinstance(item, idaapi.member_t):
                mname = '' if idaapi.is_special_member(item.id) else newnames[offset]
                originalname = mname or v9member.default_name(ti if sid == idaapi.BADADDR else sid, None, offset)
                original[offset] = newnames[offset] = originalname
                candidates.setdefault(mname, []).append(offset)

            elif isinstance(item, member_t):
                mowner, mindex, udm = cls.by(item.id) if interface.node.identifier(item.id) else cls.by_index(item.parent.ptr, item.index)
                mname = '' if hasattr(udm, 'is_special_member') and udm.is_special_member() else newnames[offset]
                originalname = mname or v9member.default_name(ti if sid == idaapi.BADADDR else sid, None, offset)
                original[offset] = newnames[offset] = originalname
                candidates.setdefault(mname, []).append(offset)

            # Check if the item is non-anonymous type by checking against an
            # integer. If it's not an integer, then we ensure it gets a name.
            elif not isinstance(item, types.integer):
                mname = v9member.default_name(ti, None, offset)
                original[offset] = newnames[offset] = mname
                candidates.setdefault(mname, []).append(offset)
            continue

        # Now we need to check if any of our candidate names are already being
        # used by something within the database. We also need to figure out a
        # way to calculate the real offset for each discovered member.
        sname = internal.netnode.name.get(idaapi.ea2node(sid))
        iterable = ((mname, offsets, v9members.has_name(ti, utils.string.to(mname)) and mname not in freed) for mname, offsets in candidates.items())
        duplicates = {mname : offsets for mname, offsets, used in iterable if len(offsets) > 1 or used}

        frargs = idaapi.frame_off_args(fn) if fn else 0
        calculate_offset = lambda moff: offset - frargs if frargs <= offset else offset - fn.frsize
        delta = newsize - oldsize

        # We can now go through the list of duplicates, and calculate a unique
        # name for each member, and add it to the newnames dictionary.
        for mname, offsets in duplicates.items():
            for offset in offsets:
                oldname = newnames[offset]
                assert(oldname == mname)

                # Find the member that has the name and where it is located.
                mowner, mindex, udm = v9members.by_name(ti, utils.string.to(oldname)) if v9members.has_name(ti, utils.string.to(oldname)) else (ti, -1, None)
                moffset, _ = (-1, 0) if mindex < 0 else divmod(udm.offset, 8)
                location = mindex if union(ti) else moffset

                # If the name belongs to a member being deleted and only one of
                # the new members is using it, then that name is free to reuse.
                if udm and oldname in freed and len(offsets) == 1:
                    continue

                # If several new members are using the name of a deleted
                # member, then only the one at its location gets to keep it.
                elif udm and oldname in freed and offset == location:
                    continue

                # Then we attempt to calculate the new name if it was a
                # duplicate by continuing to suffix the member offset.
                name, adjusted = mname, calculate_offset(offset) if fn else offset
                while name in candidates or v9members.has_name(ti, utils.string.to(name)) and name not in freed:
                    name = '_'.join([name, "{:X}".format(abs(adjusted))])
                newname = name

                # Update our dictionary with the new name that we determined.
                newnames[offset] = newname

        # Now we need to do the final pass through the members so that we can
        # log what we were able to use and what ones were duplicates.
        for offset, item, packed in newitems:
            if isinstance(item, types.integer) or original[offset] == newnames[offset]:
                continue
            tinfo, msize, tid, _, _ = packed

            # Only members that are non-anonymous get their name change logged.
            oldname, newname, exists = original[offset], newnames[offset], v9members.has_name(ti, utils.string.to(original[offset]))
            if isinstance(item, membertypes):
                mowner, mindex, udm = v9members.by_identifier(mowner, item.id) if interface.node.identifier(item.id) else cls.by_index(item.parent.ptr, item.index)
                new_descr = "index {:d}".format(offset) if union(ti) else "offset {:+#x}".format(base // 8 + offset)
                old_descr = "index {:d}".format(mindex) if union(ti) else "offset {:+#x}".format((base + udm.offset) // 8)
                logging.warning(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Using alternative name \"{:s}\" for new member ({!s}) at {:s} of {:s} ({:#x}) as the member ({:#x}) at {:s} is currently using the requested name \"{:s}\".".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, utils.string.escape(newname, '"'), utils.pycompat.fullname(member_t), new_descr, type_description, interface.tinfo.identifier(mowner), interface.tinfo.member_identifier(mowner, mindex), old_descr, utils.string.escape(oldname, '"')))

            elif isinstance(item, (idaapi.tinfo_t, types.string)):
                mowner, mindex, conflict = v9members.by_name(ti, utils.string.to(oldname)) if exists else (ti, -1, None)
                new_descr = "index {:d}".format(offset) if union(ti) else "offset {:+#x}".format(base // 8 + offset)
                old_descr = "member ({:#x}) at {:s} is currently using the requested name \"{:s}\"".format(interface.tinfo.member_identifier(mowner, mindex), "index {:d}".format(mindex) if union(ti) else "offset {:+#x}".format((base + conflict.offset) // 8), utils.string.escape(oldname, '"')) if conflict else "original name \"{:s}\" is currenty being used".format(utils.string.escape(oldname, '"'))
                logging.warning(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Using alternative name \"{:s}\" for new member ({!s}) at {:s} of {:s} ({:#x}) as the {:s}.".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, utils.string.escape(newname, '"'), utils.pycompat.fullname(idaapi.tinfo_t), new_descr, type_description, sid, old_descr))

            elif not isinstance(item, types.integer):
                mowner, mindex, conflict = v9members.by_name(ti, utils.string.to(oldname)) if exists else (ti, -1, None)
                new_descr = "index {:d}".format(offset) if union(ti) else "offset {:+#x}".format(base // 8 + offset)
                old_descr = "member ({:#x}) at {:s} is currently using the requested name \"{:s}\"".format(interface.tinfo.member_identifier(mowner, mindex), "index {:d}".format(mindex) if union(ti) else "offset {:+#x}".format((base + conflict.offset) // 8), utils.string.escape(oldname, '"')) if conflict else "original name \"{:s}\" is currenty being used".format(utils.string.escape(oldname, '"'))
                logging.warning(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Using alternative name \"{:s}\" for new member ({:s}) at {:s} of {:s} ({:#x}) as the {:s}.".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, utils.string.escape(newname, '"'), 'integer', new_descr, type_description, sid, old_descr))
            continue

        # If our type is a union, then we need some way to identify each member
        # since removing a member changes the index and reorders everything. So,
        # we use the member identifier as a unique key.
        if union(ti):
            res, identifiers = 0, {mid for mindex, mid in selected if mindex in olditems and interface.node.identifier(mid)}

            # Any member without an identifier is deleted by its index, going
            # from the highest index down so that the lower indices stay valid.
            for mindex in sorted(unidentified)[::-1]:
                ok = ti.del_udm(mindex)

                # If the member wasn't removed, then warn the user about it.
                if ok != idaapi.TERR_OK:
                    errname, errdesc = interface.tinfo.format_type_error(ok)
                    description = "{:s} ({:s})".format(errname, errdesc) if errname and errdesc else errname if errname else "({:d})".format(ok)
                    logging.warning(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to remove the {:s} member at index {:d} due to error {!s}.".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, type_description, mindex, description))

                # Now we can tally that we've removed the member.
                res += 1 if ok == idaapi.TERR_OK else 0

            # Then delete each selected member that has an identifier.
            for mid in filter(v9member.has, identifiers):
                mowner, mindex, udm = cls.by(mid)

                # Unpack the member using the identifier, and smoke-check it.
                ok = ti.del_udm(mindex) if interface.tinfo.identifier(mowner) == sid else idaapi.TERR_BAD_ARG

                # If the identifer didn't match then we got the wrong type
                # somehow. We log a warning to avoid interrupting the removal of
                # members from the current structure.
                if ok != idaapi.TERR_OK and interface.tinfo.identifier(mowner) != sid:
                    errname, errdesc = interface.tinfo.format_type_error(ok)
                    description = "{:s} ({:s})".format(errname, errdesc) if errname and errdesc else errname if errname else "({:d})".format(ok)
                    logging.warning(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : The {:s} owning the member ({:#x}) at {:s} that is attempting to be removed does not actually belong to us and may result in a fatal error.".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, type_description, mid, "index {:d}".format(mindex) if union(ti) else "offset {:+#x}".format(base + udm.offset)))

                elif ok != idaapi.TERR_OK:
                    errname, errdesc = interface.tinfo.format_type_error(ok)
                    description = "{:s} ({:s})".format(errname, errdesc) if errname and errdesc else errname if errname else "({:d})".format(ok)
                    logging.warning(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to remove the {:s} member ({:#x}) at {:s} due to error {!s}.".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, type_description, mid, "index {:d}".format(mindex) if union(ti) else "offset {:+#x}".format(base + udm.offset), description))

                # Now we can tally that we've removed the member.
                res += 1 if ok == idaapi.TERR_OK else 0

            deleted = res

        # Otherwise, since we extracted all of the member information and the
        # references for the old items, we can delete the entire range.
        elif removed:
            ok = ti.del_udms(lindex, rindex)
            if ok != idaapi.TERR_OK:
                errname, errdesc = interface.tinfo.format_type_error(ok)
                description = "{:s} ({:s})".format(errname, errdesc) if errname and errdesc else errname if errname else "({:d})".format(ok)
                raise E.DisassemblerError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to remove the elements from offset {:+#x} (index {:d}) to offset {:+#x} (index {:d}) due to error {!s}.".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, (base + left) // 8, lindex, (base + right) // 8, rindex, description))

            deleted = len(range(lindex, rindex))

        # If there were no items being removed, then set `deleted` to be 0.
        else:
            deleted = 0

        # Then we will need to re-fetch the `udt_type_data_t` due to the element
        # removal, and then figure out what errors we encountered so that we can
        # log our failures to the user.
        if not ti.get_udt_details(utd):
            raise E.DisassemblerError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to get the details for the specified {:s} after removing its members.".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, type_description))
        count = utd.size()

        # Check if we're a union and the elements we deleted is not the same as
        # what we expected. The `olditems` dict uses the bitoffset as its key.
        if union(ti) and deleted != expected:
            iterable = (cls.by(mid) for mindex, mid in selected if mindex in olditems if interface.node.identifier(mid) and v9member.has(mid))
            errors = {mindex : (mowner, mindex, udm) for mowner, mindex, udm in iterable}
            for index in sorted(errors):
                packed = errors[index]
                logging.critical(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to remove the selected {:s} from {:s} of {:s} for replacement.".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, "member ({:#x})".format(mid) if interface.node.identifier(mid) else "gap of size {:#x}".format(mid), "index {:d}".format(index), type_description))
            pass

        # Check if we're a regular structure and that what we deleted is not
        # what we expected. The `olditems` dict uses the bitoffset as its key.
        elif deleted != expected:
            errors = {mbitoffset : (next(v9members.at_offset(ti, mbitoffset, withgaps=True)) if v9members.has_offset(ti, mbitoffset, withgaps=True) else None) for mbitoffset in olditems}
            for mbitoffset, mid in selected:
                if errors.get(mbitoffset):
                    logging.critical(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to remove the selected {:s} from {:s} of {:s} for replacement.".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, "member ({:#x})".format(mid) if interface.node.identifier(mid) else "member at index {:d}".format(mid[1]) if isinstance(mid, types.tuple) else "gap of size {:#x}".format(mid), "offset {:+#x}".format((base + mbitoffset) // 8), type_description))
                continue
            pass

        # If we didn't remove the items that we expected, then we should bail.
        # FIXME: We should probably revert and restore the "olditems" that we've
        #        already partially removed.
        if deleted != expected:
            raise E.DisassemblerError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Expected to remove {:d} {:s} member{:s}, but {:d} were removed.".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, expected, type_description, '' if expected == 1 else 's', deleted))

        # Now we figure whether we're growing it, or shrinking it (bytes).
        delta = 0 if union(ti) else newsize - oldsize
        iterable = (index for index in range(count) if left <= utd[index].offset)
        mindex = next(iterable, -1)

        # If we're shrinking it, then we need an index to a real member
        # in order to reduce the size of its gap.
        if delta < 0 and 0 <= mindex:
            index = mindex
            while index < count and utd[index].is_gap():
                index += 1
            mindex = index

        # Now we can go and do our resize of the structure type (in bytes).
        ok = ti.expand_udt(mindex, delta) if 0 <= mindex < count and delta else idaapi.TERR_OK
        if ok != idaapi.TERR_OK:
            errname, errdesc = interface.tinfo.format_type_error(ok)
            description = "{:s} ({:s})".format(errname, errdesc) if errname and errdesc else errname if errname else "({:d})".format(ok)
            raise E.DisassemblerError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to {:s} the size of the {:s} by {:d} byte{:s} at offset {:+#x} (index {:d}) due to error {!s}.".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, 'decrease' if delta < 0 else 'increase', type_description, abs(delta), '' if abs(delta) == 1 else 's', (base + left) // 8, mindex, description))

        # If any members were shifted, then we need to add them to our olditems
        # so that we can track their references, unless it's a union.
        mindex = v9members.index_after(ti, left) if delta > 0 else -1
        if delta > 0 and 0 <= mindex:
            iterable = (cls.by(ti, index) for index in range(mindex, count))
            olditems.update({udm.offset : v9member.packed(base + udm.offset, mowner, index) for mowner, index, udm in iterable})

        # Hopefully that is everything and we should only need to add the new
        # members to the structure from "newitems"
        results, oldsize, ETF_AUTONAME = [], interface.tinfo.size(ti), getattr(idaapi, 'ETF_AUTONAME', 0x40)
        for offset, item, packed in newitems:
            tinfo, msize, _, _, _ = packed

            # If the member type is None, then this is a size for empty space.
            if tinfo is None:
                logging.debug(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Skipping {:d} byte{:s} of space at {:s} of {:s}.".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, msize, '' if msize == 1 else 's', "index {:d}".format(offset) if union(ti) else "offset {:+#x}".format(base // 8 + offset), type_description))
                err, udm = idaapi.TERR_OK, None

            # If the member type is a string, then we need to parse the type and
            # extract the name.
            elif isinstance(tinfo, types.string):
                logging.debug(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Adding {:s} member at {:s} as {:d} byte{:s} of space.".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, type_description, "index {:d}".format(offset) if union(ti) else "offset {:+#x}".format(base // 8 + offset), msize, '' if msize == 1 else 's'))
                parsed = interface.tinfo.parse(None, tinfo, idaapi.PT_SIL|idaapi.PT_VAR|idaapi.PT_NDC) or interface.tinfo.parse(None, tinfo, idaapi.PT_SIL)

                udm = udm_t()
                udm.offset = 0 if union(ti) else 8 * offset
                udm.size = 8 * msize
                udm.name = utils.string.to(newnames[offset])
                _, udm.type = ('', parsed) if isinstance(parsed, idaapi.tinfo_t) else parsed
                err = ti.add_udm(udm, ETF_AUTONAME, 1, offset) if union(ti) else ti.add_udm(udm, ETF_AUTONAME)

            # Otherwise, go ahead and add the element using its attributes.
            else:
                logging.debug(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Adding {:s} member at {:s} as {:d} byte{:s} of space.".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, type_description, "index {:d}".format(offset) if union(ti) else "offset {:+#x}".format(base // 8 + offset), msize, '' if msize == 1 else 's'))

                udm = udm_t()
                udm.offset = 0 if union(ti) else 8 * offset
                udm.size = 8 * msize
                udm.name = utils.string.to(newnames[offset])
                udm.type = interface.tinfo.copy(tinfo)
                err = ti.add_udm(udm, ETF_AUTONAME, 1, offset) if union(ti) else ti.add_udm(udm, ETF_AUTONAME)

            # If we got an error of some kind then log the error we received.
            if err != idaapi.TERR_OK:
                error_description = {}
                error_description[idaapi.TERR_BAD_NAME] = 'a duplicate field name', "\"{:s}\"".format(utils.string.escape(newnames[offset], '"'))
                error_description[idaapi.TERR_BAD_OFFSET] = 'an invalid offset', "{:+#x}".format(offset)
                error_description[idaapi.TERR_BAD_SIZE] = 'an invalid field size', "{:d}".format(msize)
                error_description[idaapi.TERR_BAD_TYPE] = 'an invalid type', "{!r}".format(mtype)

                if err in error_description:
                    reason, culprit = error_description[err]
                    logging.warning(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Error ({:d}) adding member at {:s} of {:s} ({:#x}) due to {:s} ({:s}).".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, err, "index {:d}".format(offset) if union(ti) else "offset {:+#x}".format(base // 8 + offset), type_description, sid, reason, culprit))
                else:
                    logging.warning(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Error ({:d}) while adding member at {:s} of {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, err, "index {:d}".format(offset) if union(ti) else "offset {:+#x}".format(base // 8 + offset),type_description, sid))
                continue

            # Otherwise, we need the identifier or index of the new member. A
            # union might not honor the index, so we use the unique name.
            if union(ti) and v9members.has_name(ti, utils.string.to(newnames[offset])):
                _, index, _ = v9members.by_name(ti, utils.string.to(newnames[offset]))
                mid = interface.tinfo.member_identifier(ti, index)
                results.append((offset, item, packed, mid if interface.node.identifier(mid) else cls.by_index(ti, index)))

            elif v9members.has_offset(ti, 8 * offset, withgaps=True):
                _, index, _ = next(v9members.at_offset(ti, 8 * offset, withgaps=True))
                mid = interface.tinfo.member_identifier(ti, index)
                results.append((8 * offset, item, packed, mid if interface.node.identifier(mid) else cls.by_index(ti, index)))

            else:
                logging.error(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Error ({:d}) adding member at {:s} of {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, err, "index {:d}".format(offset) if union(ti) else "offset {:+#x}".format(base // 8 + offset), type_description, sid))
            continue

        # The very last thing we need to do is to update the type member with
        # its metadata such as comments, type information, name, etc.
        for mkey, item, packed, mid in results:
            tinfo, msize, tid, mcomments, mrepr = packed
            mowner, mindex, udm = cls.by(mid) if interface.node.identifier(mid) else mid
            mid = mid if isinstance(mid, types.integer) else interface.tinfo.member_identifier(mowner, mindex)
            mcommenttype, mcomment = mcomments

            mbitoffset = mkey
            quotient, remainder = divmod(mbitoffset, 8)
            moffset = 1 + quotient if remainder else quotient

            # First we'll verify that the owner of the member matches the type
            # that is being updated. Skip it if it's not.
            if sid != interface.tinfo.identifier(mowner):
                logging.warning(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : The {:s} ({:#x}) owning the member ({:#x}) at {:s} that is attempting to be removed does not actually belong to us ({:#x}) and will not have its type information copied.".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, type_description, interface.tinfo.identifier(mowner), mid, "index {:d}".format(mkey) if union(ti) else "offset {:+#x}".format(base // 8 + moffset), sid))
                continue

            # If our type is a string, then we convert it to a `idaapi.tinfo_t`.
            elif isinstance(tinfo, types.string):
                parsed = interface.tinfo.parse(None, tinfo, idaapi.PT_SIL|idaapi.PT_VAR|idaapi.PT_NDC) or interface.tinfo.parse(None, tinfo, idaapi.PT_SIL)
                _, tinfo = ('', parsed) if isinstance(parsed, idaapi.tinfo_t) else parsed

            # Now we can go and update each of the available member fields.
            # FIXME: This only works in 8.4, and we should really be using
            #        `v9member.set_typeinfo` so that we can add compatibility.
            ok = ti.set_udm_type(mindex, tinfo, 0) if tinfo else idaapi.TERR_OK
            if ok != idaapi.TERR_OK:
                errname, errdesc = interface.tinfo.format_type_error(ok)
                description = "{:s} ({:s})".format(errname, errdesc) if errname and errdesc else errname if errname else "({:d})".format(ok)
                logging.debug(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to update member ({:#x}) at {:s} of {:s} ({:#x}) with {:s} type {!s} due to error {!s}.".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, mid, "index {:d}".format(mkey) if union(ti) else "offset {:+#x}".format(base // 8 + moffset), type_description, sid, 'repeatable' if mcommenttype else 'non-repeatable', interface.tinfo.quoted(tinfo), description))

            ok = ti.set_udm_cmt(mindex, mcomment, not mcommenttype) if mcomment else idaapi.TERR_OK
            if ok != idaapi.TERR_OK:
                errname, errdesc = interface.tinfo.format_type_error(ok)
                description = "{:s} ({:s})".format(errname, errdesc) if errname and errdesc else errname if errname else "({:d})".format(ok)
                logging.debug(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to update member ({:#x}) at {:s} of {:s} ({:#x}) with {:s} comment \"{:s}\" due to error {!s}.".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, mid, "index {:d}".format(mkey) if union(ti) else "offset {:+#x}".format(base // 8 + moffset), type_description, sid, 'repeatable' if mcommenttype else 'non-repeatable', utils.string.escape(mcomment, '"'), description))

            ok = ti.set_udm_repr(mindex, mrepr) if mrepr else idaapi.TERR_OK
            if ok != idaapi.TERR_OK:
                errname, errdesc = interface.tinfo.format_type_error(ok)
                description = "{:s} ({:s})".format(errname, errdesc) if errname and errdesc else errname if errname else "({:d})".format(ok)
                raise E.NotImplementedError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to update member ({:#x}) at {:s} of {:s} ({:#x}) with {:s} representation {!r} due to error {!s}.".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, mid, "index {:d}".format(mkey) if union(ti) else "offset {:+#x}".format(base // 8 + moffset), type_description, sid, 'repeatable' if mcommenttype else 'non-repeatable', mrepr, description))
            continue

        # Finally, the very last thing we need to do is to update any references
        # that were changed by our assignment. This is done by stepping the
        # auto-queue near the addresses that are being referenced, and then
        # checking which members gained or lost a reference.
        iterable = (([id] * len(refs), refs) for offset, (id, refs) in references.items())
        old = {xfrm : id for id, (xfrm, xiscode, xtype) in itertools.chain.from_iterable(itertools.starmap(zip, iterable))}

        # Step the auto-queue for each of the addresses with the best available
        # api in case autoanalysis is turned off, so their references update.
        if hasattr(idaapi, 'auto_make_step'):
            [idaapi.auto_make_step(xfrm, idaapi.next_not_tail(xfrm)) for xfrm in old]

        elif hasattr(idaapi, 'auto_wait_range'):
            [idaapi.auto_wait_range(xfrm, idaapi.next_not_tail(xfrm)) for xfrm in old]

        # Next we'll grab all the identifiers for the members that we just
        # added so that we can filter them and figure out where they moved to.
        name = naming.get(ti)
        oldmembers = {id : (name, mbitoffset) for mbitoffset, (id, name, _, mbitlocation, _, _) in olditems.items()}
        newmembers = {id : (v9member.get_name(id), mbitoffset) for mbitoffset, _, packed, id in results if interface.node.identifier(id)}
        oldmembers[sid] = name, oldsize
        newmembers[sid] = name, interface.tinfo.size(ti)

        # If we shifted any of the old members, then add their references too.
        if delta > 0:
            newmembers.update({id : (name, delta + mbitoffset // 8) for id, (name, mbitoffset) in oldmembers.items()})

        # Grab the references that we used to step the autoqueue so that we can
        # compare both the new and old references to see how they were applied.
        iterable = ((xfrm, interface.xref.of(xfrm, idaapi.XREF_ALL)) for xfrm in old)
        filtered = ((xfrm, {xto for xto, xiscode, xtype in refs if xto in newmembers}) for xfrm, refs in iterable)
        new = {xfrm : xtos for xfrm, xtos in filtered if xtos}

        # Now we can just take a union of the references to figure out what
        # member references were changed and how.
        oldrefs, newrefs = ({ea for ea in refs} for refs in [old, new])
        for ea in oldrefs & newrefs:
            assert(new[ea])
            old_ea = old[ea]
            for new_ea in new[ea]:
                olditem, newitem = oldmembers[old[ea]], newmembers[new_ea]
                newname, newoffset = newitem
                oldname, oldoffset = olditem
                old_descr, new_descr = ("structure \"{:s}\"".format(utils.string.escape(name, '"')) if id == sid else "field \"{:s}\" ({:+#x})".format(utils.string.escape(name, '"'), offset) for id, offset, name in zip([old_ea, new_ea], [oldoffset, newoffset], [oldname, newname]))
                logging.info(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Reference at address {:#x} has moved from {:s} to new {:s}.".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, ea, old_descr, new_descr))
            continue

        # Any older references that don't exist in the set of new references
        # were lost during our assignment.
        for ea in oldrefs - newrefs:
            old_ea = old[ea]
            oldname, oldbitoffset = oldmembers[old[ea]]
            logging.warning(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Reference at address {:#x} that was referencing {:s} \"{:s}\" ({:+#x}) was lost during assignment.".format('.'.join([__name__, cls.__name__]), sid, slice_description, layout_description, offset_description, ea, 'structure' if old_ea == sid else 'field', utils.string.escape(oldname, '"'), oldbitoffset // 8))

        # We are finally fucking done and just need to return everything that we
        # had removed from the structure type.
        iterable = (olditems[mbitoffset] for mbitoffset, _ in selected if mbitoffset in olditems)
        return [(mname, mtype, mlocation, mtypeinfo, mcomments) for mid, mname, mtype, mlocation, mtypeinfo, mcomments in iterable]

class members(object):
    """
    This namespace is _not_ the `members_t` class. Its purpose is to
    expose any disassembler-specific logic related to the members
    associated with a structure. The offsets within the functions
    belonging to this namespace are not translated and are instead
    always guaranteed to be relative to the top of the structure.

    This namespace is similar to the `member` namespace and is
    intended to be used for searching through members in a given
    structure, or recursively through its members. It explicitly
    avoids handling the holes that can be found within a structure.

    When returning an individual member, the functions within this
    namespace will always return it as a 3-element tuple composed
    of the ``idaapi.struc_t``, an integer for its index, and the
    ``idaapi.member_t`` which contains its database identifier.
    """

    @classmethod
    def count(cls, sptr):
        '''Return the number of members belonging to the structure specified by `sptr`.'''
        sid = sptr.id if isinstance(sptr, structuretypes) else sptr
        res = idaapi.get_struc(sid)
        if not res:
            raise E.StructureNotFoundError(u"{:s}.count({!s}) : Unable to find a structure for the specified identifier ({:#x}).".format('.'.join([__name__, cls.__name__]), "{:#x}".format(sid), sid))
        return res.memqty

    @classmethod
    def iterate(cls, sptr, *slice):
        '''Yield each member specified by `slice` from the structure identified by `sptr`.'''
        sptr = idaapi.get_struc(sptr.id if isinstance(sptr, structuretypes) else sptr)
        [selection] = slice if slice else [builtins.slice(None)]
        for index in range(*selection.indices(sptr.memqty)):
            mptr = sptr.get_member(index)
            yield sptr, index, mptr
        return

    @classmethod
    def index(cls, sptr, offset):
        '''Return the index of the member at the specified `offset` from the structure identified by `sptr`.'''
        sptr = idaapi.get_struc(sptr.id if isinstance(sptr, structuretypes) else sptr)
        mptr = idaapi.get_member(sptr, offset) if isinstance(offset, types.integer) else offset
        if not mptr:
            raise E.MemberNotFoundError(u"{:s}.index({:#x}, {:#x}) : Unable to find a member at the specified byte offset ({:#x}) of the given structure ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, offset, offset, sptr.id))

        # We assume that the member actually belongs to the specified structure to
        # avoid having to do a get_member_by_id every time this gets called. If the
        # member and structure are from a union, we can just return member_t.soff.
        if union(sptr) and mptr.props & idaapi.MF_UNIMEM:
            return mptr.soff

        # Now we can use the member offset to ask the disassembler about the
        # index. However, we will need to adjust the result by a base index
        # due to newer versions not returning an index of 0 for the first member.
        base = idaapi.get_prev_member_idx(sptr, sptr.members[0].eoff)

        # If our structure has more than two members, we ask the disassembler. Due to
        # checking the end of the member, the result should always be the previous
        # index unless it failed. If it fails, then it definitely should be the next.
        if base and sptr.memqty > 2:
            prev, next = idaapi.get_prev_member_idx(sptr, mptr.eoff), idaapi.get_next_member_idx(sptr, mptr.soff)
            mindex = next if prev < 0 else prev
            return mindex - base

        # Otherwise, we need to deal with previous versions which requires us to
        # always take the previous of the next index in order to figure it out.
        elif sptr.memqty > 2:
            next = idaapi.get_next_member_idx(sptr, mptr.soff)
            mindex = sptr.memqty if next < 0 else next
            return mindex - 1

        # Otherwise, there's only one or two members and we can simply check the member
        # against the first from the structure since it can only be one or the other.
        return 0 if mptr.id == sptr.get_member(0).id else 1

    @classmethod
    def index_after(cls, sptr, offset):
        '''Return the index of a member at the given `offset` or after from the structure identified by `sptr`.'''
        sptr = idaapi.get_struc(sptr.id if isinstance(sptr, structuretypes) else sptr)
        is_variable, size = sptr.props & idaapi.SF_VAR, idaapi.get_struc_size(sptr)

        # Grab the last member of the structure so that we can distinguish whether
        # the offset is pointing to it, or goes past the length of the structure.
        last = sptr.get_member(sptr.memqty - 1) if sptr.memqty else None
        right = last.eoff + 1 if is_variable and last.soff == last.eoff else last.eoff if last else size

        # If the offset comes after the last member, then we can use the number of
        # members to determine the index. We only need to adjust for variable-length.
        if right <= offset:
            return sptr.memqty

        # If the offset comes before the entire structure, then we return 0 as
        # this function should always select the first element if available.
        elif offset < 0:
            return 0

        # Now we can use the get_next_member_idx function, which isn't busted.
        index = idaapi.get_next_member_idx(sptr, offset)
        return sptr.memqty if index < 0 else index

    @classmethod
    def index_before(cls, sptr, offset):
        '''Return the index of a member at the given `offset` or before from the structure identified by `sptr`.'''
        sptr = idaapi.get_struc(sptr.id if isinstance(sptr, structuretypes) else sptr)
        is_variable, size = sptr.props & idaapi.SF_VAR, idaapi.get_struc_size(sptr)

        # First grab the ends of the structure. This is because newer versions of the
        # disassembler seem to have borked up the get_prev_member_idx function.
        first, last = (sptr.get_member(0), sptr.get_member(sptr.memqty - 1)) if sptr.memqty else (None, None)
        left, right = first.eoff if first else 0, last.eoff if last else size

        # Now we'll check the get_prev_member_idx function, by asking it to return
        # the index of the member that comes before the end of the first member.
        broken = idaapi.get_prev_member_idx(sptr, first.eoff if first else size) > 0

        # If the offset comes before the end of the first member, then return index 0.
        if offset < left:
            return 0

        # If the offset goes past the end of the last member, then we return the
        # number of members unless the last member has a variable-length size.
        elif right <= offset:
            return sptr.memqty - 1 if last and is_variable and last.soff == last.eoff else sptr.memqty

        # Now we'll check to see if there's a member at the specified offset. If
        # there is, then we can use the broken function. If there wasn't a member
        # at the requested offset, then get_prev_member_idx should work correctly.
        mptr = idaapi.get_member(sptr, offset)
        if broken:
            return max(0, idaapi.get_prev_member_idx(sptr, mptr.soff if mptr else offset))
        return max(0, idaapi.get_prev_member_idx(sptr, mptr.eoff) if mptr else idaapi.get_next_member_idx(sptr, offset))

    @classmethod
    def contains(cls, sptr, offset):
        '''Return whether the given `offset` is within the boundaries of the structure identified by `sptr`.'''
        sptr = idaapi.get_struc(sptr.id if isinstance(sptr, structuretypes) else sptr)
        size, realoffset = idaapi.get_struc_size(sptr), int(offset)

        # If it's a variable-length structure, then we only need to check the
        # lower bounds. Otherwise, we check the offset against the size.
        if sptr.props & idaapi.SF_VAR:
            return 0 <= realoffset
        return 0 <= realoffset < size

    @classmethod
    def has_identifier(cls, sptr, identifier):
        '''Return whether the member with the specified `identifier` belongs to the structure identified `sptr`.'''
        sptr = idaapi.get_struc(sptr.id if isinstance(sptr, structuretypes) else sptr)
        result = idaapi.get_member_by_id(identifier)

        # If we couldn't find the structure, then there is no way for the
        # structure to contain the specified member identifier.
        if not sptr:
            return False

        elif not result:
            return False

        # Unpack the result and check the identifier of the owning structure.
        mptr, fullname, sptr_ = result
        return sptr_.id == sptr.id

    @classmethod
    def has_name(cls, sptr, name):
        '''Return whether a member with the specified `name` exists within the structure identified by `sptr`.'''
        sptr = idaapi.get_struc(sptr.id if isinstance(sptr, structuretypes) else sptr)
        string = name if isinstance(name, types.ordered) else [name]
        return idaapi.get_member_by_name(sptr, utils.string.to(interface.tuplename(*string))) is not None

    @classmethod
    def has_offset(cls, sptr, offset):
        '''Return whether a member exists at the `offset` of the structure identified by `sptr`.'''
        realoffset, sptr = int(offset), idaapi.get_struc(sptr.id if isinstance(sptr, structuretypes) else sptr)
        is_union, is_variable = union(sptr), True if sptr.props & idaapi.SF_VAR else False

        # First verify that the offset is within the bounds of the structure.
        if not cls.contains(sptr, realoffset):
            return False

        # Iterate through all of our members and figure out which one contains us.
        for index in range(sptr.memqty):
            mptr = sptr.get_member(index)

            # Unpack the boundaries from the member at the current index.
            # If it's a union, then the lower bounds should always be 0.
            mleft, mright, msize = 0 if is_union else mptr.soff, mptr.eoff, idaapi.get_member_size(mptr)

            # If it's a union, then it just needs to overlap with the size.
            if is_union and 0 <= realoffset < msize:
                return True

            # If it exists within the boundaries of the member, then we're done.
            elif mleft <= realoffset < mright:
                return True

            # Otherwise, if our member has no size and we're using a variable-length structure,
            # then the offset is always "within" the member as long as it comes afterwards.
            elif is_variable and mleft == mright and mright == min(mright, realoffset):
                return True
            continue
        return False

    @classmethod
    def has_bounds(cls, sptr, start, stop):
        '''Return whether any members exist in the structure identified by `sptr` from the offset `start` to `stop`.'''
        get_data_elsize = idaapi.get_full_data_elsize if hasattr(idaapi, 'get_full_data_elsize') else idaapi.get_data_elsize
        sptr = idaapi.get_struc(sptr.id if isinstance(sptr, structuretypes) else sptr)
        size, is_union, is_variable = idaapi.get_struc_size(sptr), union(sptr), True if sptr.props & idaapi.SF_VAR else False
        left, right = sorted(map(int, [start, stop]))

        # Check for early termination by confirming if both boundaries come before or after the
        # structure. If the boundaries are the same, then they also can't contain anything.
        if all(point < 0 for point in [left, right]) or left == right:
            return False

        # If both boundaries come after the structure, then the structure isn't containing
        # them. If it's a variable-length structure, though, then as long the length of
        # the boundaries are larger than 0, then they overlaps with the last member.
        elif all(point >= size for point in [left, right]):
            return True if is_variable and left != right else False

        # Iterate through all of our members and figure out which one contains us.
        for index in range(sptr.memqty):
            mptr, opinfo = sptr.get_member(index), idaapi.opinfo_t()
            retrieved = idaapi.retrieve_member_info(mptr, opinfo) if idaapi.__version__ < 7.0 else idaapi.retrieve_member_info(opinfo, mptr)

            # Snag the current member's boundaries. If the structure is
            # a union, then the left boundary should always start at 0.
            mleft, mright = 0 if is_union else mptr.soff, mptr.eoff
            msize, melement = idaapi.get_member_size(mptr), get_data_elsize(mptr.id, mptr.flag, opinfo if retrieved else None)

            # If it's a union, then we check the boundaries against the size.
            if is_union and left <= mleft and msize <= right:
                return True

            # Otherwise, check if the given bounds contains the member's boundaries.
            elif mleft < mright and left <= mleft and mright <= right:
                return True

            # If our member has no size and we're using a variable-length structure, then
            # the bounds cover it as long as it covers at least one member afterwards.
            elif is_variable and mleft == mright and left <= mleft and mright + melement <= right:
                return True
            continue
        return False

    @classmethod
    def by_identifier(cls, sptr, identifier):
        '''Return the member with the given `identifier` belonging to the structure identified by `sptr`.'''
        sptr = sptr and idaapi.get_struc(sptr.id if isinstance(sptr, structuretypes) else sptr)
        identifier = identifier if isinstance(identifier, types.integer) else identifier.id

        # We can just ask the API to give us the member for the given identifier.
        result = idaapi.get_member_by_id(identifier)
        if not result:
            raise E.MemberNotFoundError(u"{:s}.by_identifier({!s}, {:#x}) : Unable to locate the member using the specified identifier ({:#x}).".format('.'.join([__name__, cls.__name__]), "{:#x}".format(sptr.id) if sptr else None, identifier, identifier))

        # Now we unpack the information that we retrieved. We also sanity check the
        # sptr to ensure that it is not different from the parameter we were given.
        mptr, fullname, sptr_ = result
        if sptr and sptr.id != sptr_.id:
            this = 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure'
            that = 'union' if union(sptr_) else 'frame' if frame(sptr_) else 'structure'
            raise E.MemberNotFoundError(u"{:s}.by_identifier({!s}, {:#x}) : The member for the specified identifier ({:#x}) is owned by a {:s} ({:#x}) that is different from the requested {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), "{:#x}".format(sptr.id) if sptr else None, identifier, identifier, that, sptr_.id, this, sptr.id))

        # The `idaapi.struc_t` can be racy in some conditions, so we validate the
        # identifier for the sptr and fetch it again using the full name if it is
        # necessary. We also check which get_prev_member_idx/get_next_member_idx
        # we've got since newer versions will actually return 1 for the first member.
        sptr = sptr_ if not sptr or interface.node.identifier(sptr.id) else idaapi.get_member_struc(utils.string.to(fullname))
        base = idaapi.get_prev_member_idx(sptr, sptr.members[0].eoff)

        # Now we need to figure out the index for the member. If our structure
        # is a union, the index is found in the member_t.soff and we can use it.
        if union(sptr):
            mindex = mptr.soff

        # Otherwise, we will need to use the member offset to determine the index. For performance
        # reasons, we ask the disassembler. However, we need to adjust the result by the base index
        # due to newer versions of the disassembler not returning an index of 0 for the first member.
        elif sptr.memqty > 2:
            prev, next = idaapi.get_prev_member_idx(sptr, mptr.eoff), idaapi.get_next_member_idx(sptr, mptr.soff)
            res = prev if next < 0 else next
            mindex = res - base

        # Otherwise, there's only one or two members and we can simply check it since
        # get_member_by_id shouldn't have returned anything if there weren't any members.
        else:
            mindex = 0 if mptr.id == sptr.get_member(0).id else 1

        # Before returning our result, we do one final sanity check just in case.
        if not(0 <= mindex < sptr.memqty) or mptr.id != sptr.get_member(mindex).id:
            raise E.MemberNotFoundError(u"{:s}.by_identifier({:#x}, {:#x}) : Unable to determine the index ({:d} of {:d}) for the member using the specified identifier ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, identifier, mindex, sptr.memqty, identifier))
        return sptr, mindex, mptr

    @classmethod
    def by_index(cls, sptr, index):
        '''Return the member at the specified `index` of the structure identified by `sptr`.'''
        sptr = idaapi.get_struc(sptr.id if isinstance(sptr, structuretypes) else sptr)
        if not(0 <= index < sptr.memqty):
            is_union, sid = union(sptr), sptr.id if isinstance(sptr, idaapi.struc_t) else sptr
            raise E.MemberNotFoundError(u"{:s}.by_index({:#x}, {:d}) : Unable to find a member at the specified index ({:d}) of the given {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, index, index, 'union' if is_union else 'frame' if frame(sptr) else 'structure', sid))

        mptr = sptr.get_member(index)
        return sptr, index, mptr

    @classmethod
    def by_name(cls, sptr, name):
        '''Return the member with the given `name` belonging to the structure identified by `sptr`.'''
        sptr = idaapi.get_struc(sptr.id if isinstance(sptr, structuretypes) else sptr)
        string = name if isinstance(name, types.ordered) else [name]
        packed_string = interface.tuplename(*string)
        mptr = idaapi.get_member_by_name(sptr, utils.string.to(packed_string))
        if not mptr:
            raise E.MemberNotFoundError(u"{:s}.by_name({:#x}, {!r}) : Unable to locate a member with the specified name \"{:s}\" for the given {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, name, utils.string.escape(packed_string, '"'), 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id))
        return cls.by_identifier(sptr, mptr.id)

    @classmethod
    def by_fullname(cls, name):
        '''Return the member with the given full `name` which is composed of both the structure and member names.'''
        string = name if isinstance(name, types.ordered) else [name]
        packed_string = interface.tuplename(*string)
        packed = idaapi.get_member_by_fullname(utils.string.to(packed_string))
        if not packed:
            raise E.MemberNotFoundError(u"{:s}.by_fullname({!r}) : Unable to locate a member with the specified name \"{:s}\".".format('.'.join([__name__, cls.__name__]), name, utils.string.escape(packed_string, '"')))
        mptr, sptr = packed
        return cls.by_identifier(sptr, mptr.id)

    @classmethod
    def by(cls, *args, **caller):
        '''Internal function that gets information about a member given an id or a type and an index.'''
        if len(args) == 1 and isinstance(args[0], membertypes):
            return cls.by_identifier(None, args[0].id)
        elif len(args) == 1 and isinstance(args[0], types.integer) and has_member(args[0]):
            return cls.by_identifier(None, args[0])
        elif len(args) == 2 and isinstance(args[0], (structuretypes, types.integer)) and isinstance(args[1], membertypes):
            return cls.by_identifier(args[0], args[1].id)
        elif len(args) == 2 and isinstance(args[0], (structuretypes, types.integer)) and isinstance(args[1], types.string):
            return cls.by_name(args[0], args[1])
        elif len(args) == 2 and isinstance(args[0], (structuretypes, types.integer)) and isinstance(args[1], types.integer):
            return cls.by_identifier(args[0], args[1]) if has_member(args[1]) else cls.by_index(args[0], args[1])
        raise E.MemberNotFoundError(u"{:s}.by({:s}{:s}) : Unable to locate the specified member using an unsupported combination of parameters ({:s}).".format('.'.join([__name__, cls.__name__]), ', '.join(map("{!r}".format, args)), ''.join(", {!s}={!r}".format(key, value) for key, value in caller.items()), ', '.join(utils.pycompat.fullname(item.__class__) for item in args)))

    @classmethod
    def nearest(cls, sptr, offset):
        '''Return the member from the structure identified by `sptr` that is at or before the given `offset`.'''
        available = [packed for packed in cls.iterate(sptr)]
        while len(available) > 1:
            index = len(available) // 2
            sptr, mindex, mptr = available[index]
            pivot = 0 if mptr.flag & idaapi.MF_UNIMEM else mptr.soff
            available = available[:index] if offset < pivot else available[index:]
        return available[0] if available else None

    @classmethod
    def at_offset(cls, sptr, offset):
        '''Yield the members at the specified `offset` of the structure or union identified by `sptr`.'''
        realoffset, sptr = int(offset), idaapi.get_struc(sptr.id if isinstance(sptr, structuretypes) else sptr)
        size, is_union, is_variable = idaapi.get_struc_size(sptr), union(sptr), True if sptr.props & idaapi.SF_VAR else False

        # First verify that our structure can actually contain the offset and bail if it can't.
        if not cls.contains(sptr, realoffset):
            return

        # If it's not a variable-length structure or union, then we can simply
        # trust the API since there'll only be one member at any given offset.
        elif not any([is_union, is_variable]):
            mptr = idaapi.get_member(sptr, realoffset)
            if mptr:
                yield cls.by_identifier(sptr, mptr)
            return

        # If it's a variable-length structure, then we should be able to just clamp
        # the offset by the size and trust the API. To be sure, we sanity-check the
        # member boundaries if the offset is larger or equal to the structure size.
        elif is_variable and not is_union:
            mptr = idaapi.get_member(sptr, min(size, realoffset))

            # This is just a passthrough that checks the offset is within the member's bounds.
            if any([realoffset < size, size <= realoffset and mptr and mptr.soff == mptr.eoff]):
                pass

            # If the offset is larger than the structure and there wasn't a member
            # or it has a size, then we log a warning about it as a sanity-check.
            elif size <= realoffset:
                description = "instead of member ({:#x}) of size {:+#x}".format(mptr.id, mptr.eoff - mptr.soff) if mptr else ''
                logging.warning(u"{:s}.at_offset({:+#x}, {:s}) : Expected a non-sized member{:s} at the requested offset ({:+#x}) for the variable-length structure ({:#x}) with size {:+#x}.".format('.'.join([__name__, cls.__name__]), sptr.id, "{:#x}".format(offset) if isinstance(offset, types.integer) else "{!s}".format(offset), " {:s}".format(description) if description else '', realoffset, sptr.id, size))

            # At this point, we trust the API and return the member if one was found.
            if mptr:
                yield cls.by_identifier(sptr, mptr)
            return

        # If both flags are set, then technically we should raise an error as they're supposed to be
        # mutally-exclusive. Despite this, this should actually be possible and just wasn't implemented.
        elif all([is_union, is_variable]):
            logging.warning(u"{:s}.at_offset({:+#x}, {:s}) : Disassembler returned a union ({:#x}) with properties ({:#x}) and size (+{:#x}) that is also a variable-length structure.".format('.'.join([__name__, cls.__name__]), sptr.id, "{:#x}".format(offset) if isinstance(offset, types.integer) else "{!s}".format(offset), sptr.id, sptr.props, size))

        # Now we can iterate through the union from the very first index. We filter
        # each member by its bounds and then we discard anything that doesn't match.
        for packed in cls.iterate(sptr):
            sptr, index, mptr = packed
            msize = idaapi.get_member_size(mptr)

            # If the requested offset is within the boundaries of our union member,
            # then we're good and this matches what we were looking for.
            if 0 <= realoffset < msize:
                yield packed

            # This should never happen.. but in case it does, we check the offset
            # against the end of the variable-length member and then yield it.
            elif is_variable and mptr.eoff <= min(mptr.eoff, realoffset):
                yield packed
            continue
        return

    @classmethod
    def in_offset(cls, sptr, offset):
        '''Yield the members from the union identified by `sptr` at the given `offset`.'''
        get_data_elsize = idaapi.get_full_data_elsize if hasattr(idaapi, 'get_full_data_elsize') else idaapi.get_data_elsize
        FF_STRUCT = idaapi.FF_STRUCT if hasattr(idaapi, 'FF_STRUCT') else idaapi.FF_STRU
        FF_STRLIT = idaapi.FF_STRLIT if hasattr(idaapi, 'FF_STRLIT') else idaapi.FF_ASCI
        FF_MASKSIZE = idaapi.as_uint32(idaapi.DT_TYPE)
        sptr = idaapi.get_struc(sptr.id if isinstance(sptr, structuretypes) else sptr)
        candidates = [(sptr, mindex, mptr) for sptr, mindex, mptr in cls.at_offset(sptr, offset)]

        # XXX: We do special handling for unions so that we prioritize members that start
        #      at the _exact_ offset and members are more recent. This way if the caller
        #      just asks for the member for an offset, we can hopefully guess the exact
        #      member that they were referring to. This requires us to handle arrays, and
        #      dig into any members that are structures to see if the offset is accurate.

        # XXX: The intention of this complicated logic is so that when we try to resolve
        #      the union path for an operand, we choose the most accurate members for it.

        # First we give out the mandatory warning that we're making a decision for them.
        iterable = (idaapi.get_member_fullname(mptr.id) for _, _, mptr in candidates)
        if len(candidates) > 1:
            logging.warning(u"{:s}.in_offset({:#x}, {:+#x}) : The specified offset ({:#x}) is currently occupied by more than one member ({:s}).".format('.'.join([__name__, cls.__name__]), sptr.id, offset, offset, ', '.join(map(utils.string.to, iterable))))

        # Then we grab the operand information for each member so that we can check them.
        typeinfo = []
        for _, _, mptr in candidates:
            opinfo = idaapi.opinfo_t()
            ok = idaapi.retrieve_member_info(mptr, opinfo) if idaapi.__version__ < 7.0 else idaapi.retrieve_member_info(opinfo, mptr)
            typeinfo.append((mptr.flag, opinfo.tid if ok else None, idaapi.get_member_size(mptr)))

        # Now we iterate through our candidates so that we can select the best order.
        selected = []
        for candidate, packed_type in zip(candidates, typeinfo):
            sptr, mindex, mptr = candidate
            opinfo, realoffset = idaapi.opinfo_t(), offset - (0 if union(sptr) else mptr.soff)

            # First thing is that we need to grab the member's type information. We'll
            # be using this to determine what score this candidate will get in our heap.
            FF, retrieved = mptr.flag & FF_MASKSIZE, idaapi.retrieve_member_info(mptr, opinfo) if idaapi.__version__ < 7.0 else idaapi.retrieve_member_info(opinfo, mptr)
            melement, msize = get_data_elsize(mptr.id, mptr.flag, opinfo if retrieved else None), idaapi.get_member_size(mptr)

            # Now we'll check to see if it's an array, because this might actually be
            # an array of structures that if so then we can fall through to handle it.
            # First check if it's a structure because we need to dig into it to
            # see if the offset references the beginning of one of its members.
            index, inexactness = divmod(realoffset, melement)

            # This is a base type, so we simply prioritize it high.
            if not retrieved:
                priority = -2 if msize == melement and not inexactness else -1 if not inexactness else 0

            # If this is a structure, then set it to a value that we can scale based on accuracy.
            elif retrieved and FF in {FF_STRUCT, FF_STRLIT}:
                priority = -3 if msize == melement and not inexactness else -2 if not inexactness else -1

            # This is an unknown, so it's probably a custom type. We choose these as the very last.
            else:
                priority = 3 if msize == melement and not inexactness else 4 if not inexactness else 5

            # Now if we found a structure, we increase the priority if the offset references
            # one of its members. It would be better if we traversed the structure in case
            # it's a union, but our goal is to just be better than the disassembler.
            mstruc = idaapi.get_sptr(mptr)
            if mstruc:
                mchild = idaapi.get_member(mstruc, realoffset)
                moffset = realoffset - (0 if union(mstruc) else mchild.soff)
                index, inexactness = member.at(mchild, moffset) if mchild else (0, 0)
                priority *= 3 if mchild and not moffset and not inexactness else 2 if mchild and not inexactness else 1

            # Then we can add it to the heap and continue onto the next member.
            heapq.heappush(selected, (priority, candidate))

        # Now we log the order of the members that we prioritized, just in case this
        # "algorithm" is totally busted when used, and so that we can figure out where
        # it's busted. It probably is, because I'm not 100% what it's actually doing.
        ordered = [candidate for priority, candidate in heapq.nsmallest(len(selected), selected)]
        iterable = ((sptr, mptr, idaapi.get_member_fullname(mptr.id)) for sptr, mindex, mptr in ordered)
        messages = (u"[{:d}] {:s} {:#x}{:+#x}".format(1 + index, fullname, 0 if union(sptr) else mptr.soff, mptr.eoff) for index, (sptr, mptr, fullname) in enumerate(iterable))
        [ logging.info(msg) for msg in messages ]

        # Finally we can yield our candidates with the hope that if a
        # structure path is built from them, it "might" appear intuitive.
        for sptr, mindex, mptr in ordered:
            yield sptr, mindex, mptr
        return

    @classmethod
    def at_bounds(cls, sptr, start, stop):
        '''Yield the members from the offset `start` to `stop` within the structure or union identified by `sptr`.'''
        sptr = idaapi.get_struc(sptr.id if isinstance(sptr, structuretypes) else sptr)
        size, is_union, is_variable = idaapi.get_struc_size(sptr), union(sptr), True if sptr.props & idaapi.SF_VAR else False
        left, right = sorted(map(int, [start, stop]))

        # If the boundaries are the same, then we can immediately bail because of it
        # being impossible for anything to exist within a 0-length segment.
        if left == right:
            return

        # If it's a union, then we capture the members and sort them by size. This way we
        # can filter them and support returning them in reverse order if we were asked to.
        elif is_union:
            members, direction = {}, +1 if start <= stop else -1
            for packed in cls.iterate(sptr):
                _, _, mptr = packed
                msize = idaapi.get_member_size(mptr)
                members.setdefault(msize, []).append(packed)

            # Now that we've collected them with their sizes, we can traverse them in
            # order and exclude the members that are not within the requested boundaries.
            for msize in sorted(members)[::direction]:
                ordered = members[msize][::direction]

                # If it's not a variable-length member, then we only need to
                # check its boundaries to determine if it should be skipped.
                if not is_variable and not(left <= 0 and msize <= right):
                    continue

                # If the member is variable length, and the boundaries do not
                # encompass the entire member, then we can go ahead and skip it.
                elif is_variable and not(left <= 0 and mptr.eoff <= min(mptr.eoff, right)):
                    continue

                # Now we just have to yield each member (in the correct order).
                for packed in ordered:
                    yield packed
                continue
            return

        # First we need to know what indices are used to represent each member
        # within the given boundaries. This way we can create a slice for iteration.
        lindex = cls.index_before(sptr, left) if left >= 0 else None
        rindex = cls.index_after(sptr, right) if start <= stop else cls.index_before(sptr, right)
        ordering = slice(lindex, rindex, +1) if start <= stop else slice(rindex, lindex - 1 if lindex else None, -1)

        # Iterate through all of the members and check their boundaries one-by-one.
        # We also need to calculate the member size differently if the member is
        # variable-length'd in order to determine whether it should be included.
        for packed in cls.iterate(sptr, ordering):
            sptr, index, mptr = packed
            mleft, mright, msize = mptr.soff, mptr.eoff, idaapi.get_data_elsize(mptr.id, mptr.flag) if is_variable and mptr.soff == mptr.eoff else idaapi.get_member_size(mptr)

            # A variable-length member is only selected when it starts inside
            # the boundaries and they also include its first array element.
            if is_variable and mleft == mright and left <= mleft and right >= mright + msize:
                yield packed

            elif mright > mleft and left <= mleft and right >= mright:
                yield packed
            continue
        return

    @classmethod
    def overlaps(cls, sptr, start, stop):
        '''Yield the members belong to the structure or union identified by `sptr` that overlap the given offset from `start` to `stop`.'''
        sptr = idaapi.get_struc(sptr.id if isinstance(sptr, structuretypes) else sptr)
        size, is_union, is_variable = idaapi.get_struc_size(sptr), union(sptr), True if sptr.props & idaapi.SF_VAR else False
        left, right = sorted(map(int, [start, stop]))

        # If the boundares are not different from one another, then technically
        # they're a zero-sized segment and are unable to overlap with anything.
        if left == right:
            return

        # If it's a union, then we need to order the members so that we can determine
        # which direction to process them in and yield them in reverse if desired.
        elif is_union:
            members, direction = {}, +1 if start <= stop else -1
            for packed in cls.iterate(sptr):
                _, _, mptr = packed
                msize = idaapi.get_member_size(mptr)
                members.setdefault(msize, []).append(packed)

            # Now we can sort the members by their size, traverse them and
            # exclude any of the members that aren't overlapping our segment.
            for msize in sorted(members)[::direction]:
                ordered = members[msize][::direction]

                # Although this condition should be impossible, if nothing
                # exists past the union member then this doesn't overlap.
                if is_variable and not(msize <= left):
                    continue

                # If nothing overlaps the boundaries of the member, skip it.
                elif not(left < msize and right > 0):
                    continue

                # Traverse the members we collected in the correct order.
                for packed in members[msize][::direction]:
                    yield packed
                continue
            return

        # We can reduce the number of members that we'll need to iterate through
        # if we know which indices to use so that we can build a slice. This has
        # the added benefit of yielding elements in the same order as was requested.
        lindex = cls.index_before(sptr, left) if left >= 0 else None
        rindex = cls.index_after(sptr, right) if start <= stop else cls.index_before(sptr, right)
        ordering = slice(lindex, rindex, +1) if start <= stop else slice(rindex, lindex - 1 if lindex else None, -1)

        # This is a little different than at_bounds in that we don't really need to calculate the
        # member size correctly since we're only trying to find an intersection with the member.
        for packed in cls.iterate(sptr, ordering):
            _, _, mptr = packed
            mleft, mright = mptr.soff, mptr.eoff

            if is_variable and mptr.soff == mptr.eoff and min(left, mright) <= mright and min(right, mright + 1) > mleft:
                yield packed

            elif left < mright and right > mleft:
                yield packed
            continue
        return

    @classmethod
    def references(cls, sptr):
        '''Return the structure members and operand references that reference the structure identified by `sptr`.'''
        Fnetnode = getattr(idaapi, 'ea2node', utils.fidentity)
        fn = interface.function.by_frame(sptr)
        sid = sptr.id if isinstance(sptr, structuretypes) else sptr

        # First collect all of our identifiers referenced by this structure,
        # whilst making sure to include all the members too.
        iterable = itertools.chain([sid], (mptr.id for sptr, mindex, mptr in cls.iterate(sid)))
        identifiers = {identifier for identifier in iterable}

        # Now we need to iterate through all of our members and grab all references to
        # absolutely everything. This is pretty much bypassing the "cross-reference depth"
        # option since if the user is using the api, they probably want everything anywayz.
        ichainable = (interface.xref.to(identifier, idaapi.XREF_ALL) for identifier in identifiers)
        refs = [packed_frm_iscode_type for packed_frm_iscode_type in itertools.chain(*ichainable)]

        # That should've given us absolutely every reference related to this
        # structure, so the last thing to do is to filter each of the items
        # in our list for references pointing to addresses within the database.
        results, matches = {}, {identifier for identifier in identifiers}
        for xrfrom, xriscode, xrtype in refs:
            flags = address.flags(xrfrom)

            # If the reference is an identifier, then it's not what we're looking
            # for as this method only cares about database addresses.
            if interface.node.identifier(xrfrom):
                continue

            # If the reference is not pointing to code, then we skip this because
            # there's no way it can actually be pointing to an operand.
            if not address.code(xrfrom):
                logging.debug(u"{:s}.references({:#x})) : Skipping {:s} reference at {:#x} with the type ({:d}) due to its address not being marked as code.".format('.'.join([__name__, cls.__name__]), sid, 'code' if xriscode else 'data', xrfrom, xrtype))
                continue

            # Iterate through all of its operands and only care about
            # the ones that have operand information for it.
            access = [ref.access for ref in interface.instruction.access(xrfrom)]
            for opnum, operand in enumerate(address.operands(xrfrom)):
                value = idaapi.as_signed(operand.value if operand.type in {idaapi.o_imm} else operand.addr)

                # Collect the operand information into a proper path in case
                # the opinfo_t is damaged...which happens sometimes.
                delta, tids = interface.node.get_stroff_path(xrfrom, opnum)

                # If we grabbed a path, then we can use it to grab the
                # structure and all of its member identifiers.
                if tids:
                    path = interface.strpath.of_tids(delta + value, tids)
                    candidates, not_a_member = {mptr.id for _, mptr, _ in path if mptr}, any(mptr is None for _, mptr, _ in path)

                    # Verify that one of our ids is contained within it unless the path is
                    # referencing the structure directly. If none of the members in the path
                    # are related to our structure, then we can just ignore this reference.
                    if not any([candidates & matches, not_a_member]):
                        continue

                    # Unify the reference we found with the access from the operand.
                    #results.setdefault(xrfrom, []).append(interface.opref_t(xrfrom, opnum, interface.access_t(xrtype, xriscode) | access[opnum]))
                    results.setdefault(xrfrom, []).append(interface.opref_t(xrfrom, opnum, interface.access_t(xrtype, xriscode)))

                # Otherwise this is likely a refinfo or stack variable, and we only need
                # to follow the reference in order to grab it.
                elif idaapi.is_stkvar(flags, opnum) or idaapi.is_stroff(flags, opnum) or idaapi.is_off(flags, opnum):
                    results.setdefault(xrfrom, []).append(interface.opref_t(xrfrom, opnum, interface.access_t(xrtype, xriscode)))
                continue
            continue

        # If we couldn't find a function for the structure (not a frame), then
        # merge our collection of references for each address and return them.
        if not fn:
            merged = {ea : functools.reduce(operator.or_, items) for ea, items in results.items()}
            return [merged[ea] for ea in sorted(results)]

        # Otherwise the structure is a frame whose members are referenced by
        # its stack variables, so we collect their operands to merge them too.
        iterable = itertools.chain(*(interface.xref.frame(fn, mptr) for _, _, mptr in cls.iterate(sptr)))
        for ea, opnum, xtype in iterable:
            results.setdefault(ea, []).append(interface.opref_t(ea, opnum, interface.access_t(xtype, True)))

        merged = {ea : functools.reduce(operator.or_, items) for ea, items in results.items()}
        return [merged[ea] for ea in sorted(results)]

    @classmethod
    def at(cls, sptr, offset, *filter):
        """Traverse into the structure identified by `sptr` yielding each member located at the specified `offset`.

        If a closure is passed as the `filter` parameter, then use the function to filter the chosen candidates during descent.
        """
        base, selected = 0, [packed for packed in cls.at_offset(sptr, int(offset))]
        candidates = [mptr for mowner, mindex, mptr in selected]
        table = {mptr.id : index for index, (_, _, mptr) in enumerate(selected)}

        # Filter all of our candidates and begin our traversal through them.
        count, [F] = 0, filter if filter else [lambda sptr, items: items]
        result, filtered = [], F(sptr, candidates) if len(candidates) > 1 else candidates
        while filtered:
            if len(filtered) == 1:
                [mptr] = filtered

                # If this member doesn't contain the offset for some reason, then bail.
                if not member.contains(mptr, offset):
                    break

                # Figure out the actual location into the member pointed to by the offset.
                index, remainder = member.at(mptr, offset)
                melement = member.element(mptr)
                res, mtype = index * melement, idaapi.get_sptr(mptr)

            # If we have more than one member to choose from and we're
            # in a union, then we immediately stop our traversal here.
            elif filtered and union(sptr):
                break

            # If it's not a union, then we assume the neareset member in
            # front of the offset. This way the full path is relative to it.
            elif filtered:
                choice = cls.nearest(sptr, offset)
                if not choice:
                    break
                mowner, mindex, mptr = choice

                # Grab the location of the offset into the member.
                index, remainder = member.at(mptr, offset)
                melement = member.element(mptr)
                res, mtype = index * melement, idaapi.get_sptr(mptr)

            # Now we have a member to yield and can adjust our offset.
            base, offset, moffset, count = base, remainder, 0 if mptr.flag & idaapi.MF_UNIMEM else mptr.soff, count + 1
            yield base, selected[table[mptr.id]]

            # If we can't descend any farther, then we can leave.
            if not mtype:
                break

            # Adjust for the next iteration, and descend into the structure for the selected member.
            sptr, base = mtype, base + res + moffset
            selected = [packed for packed in cls.at_offset(mtype, offset)]
            candidates = [mptr for mowner, mindex, mptr in selected]
            table = {mptr.id : index for index, (_, _, mptr) in enumerate(selected)}
            filtered = F(sptr, candidates) if len(candidates) > 1 else candidates

        # If we didn't return anything yet, then use the nearest member.
        if not count:
            choice = cls.nearest(sptr, offset)
            mowner, mindex, mptr = choice
            index, remainder = member.at(mptr, offset)
            melement = member.element(mptr)
            yield base + index * melement, choice
        return

    @classmethod
    def slice(cls, sptr, slice):
        '''Return a `slice` of the contiguous list of members belonging to the structure identified by `sptr`.'''
        slice = slice if isinstance(slice, builtins.slice) else builtins.slice(slice, 1 + slice or None)
        start, stop, selected = interface.strpath.members(sptr, slice)

        # Now we just need to transform the elements we selected into the
        # member that was included or a size representing the empty space.
        iterable = (member_or_size for offset, member_or_size in selected)
        results = ((cls.by_identifier(sptr, member_or_size) if isinstance(member_or_size, idaapi.member_t) else member_or_size) for member_or_size in iterable)
        return [packed_or_size for packed_or_size in results]

    @classmethod
    def remove_slice(cls, sptr, slice, *offset):
        '''Remove a `slice` of the members belonging to the structure or union identified by `sptr`.'''
        sptr = idaapi.get_struc(sptr.id if isinstance(sptr, structuretypes) else sptr)
        slice, size = slice if isinstance(slice, builtins.slice) else builtins.slice(slice, 1 + slice or None), idaapi.get_struc_size(sptr)

        # Determine if the structure is a frame so that we can avoid removing
        # members that might interfere with how the disassembler uses it.
        fn = interface.function.by_frame(sptr)
        iterable = itertools.chain([idaapi.frame_off_savregs(fn)] if fn.frregs else [], [idaapi.frame_off_retaddr(fn)] if idaapi.get_frame_retsize(fn) else []) if fn else []
        specials = {idaapi.get_member(sptr, moffset).id for moffset in filter(functools.partial(idaapi.get_member, sptr), iterable)}

        # If we weren't given a base offset, then use what the disassembler would.
        if offset:
            [base] = map(int, offset)
        elif fn and sptr.props & idaapi.SF_FRAME:
            base = interface.function.frame_disassembler_offset(fn)
        else:
            base = 0

        # This should be pretty easy, we just need to collect the members matching the
        # slice that we were given. We also stash them so we can return them later.
        selected, lindex, rindex, members, member_references = [], sptr.memqty, 0, {}, {}
        for mowner, mindex, mptr in cls.iterate(sptr, slice):
            lindex, rindex = min(mindex, lindex), max(mindex, rindex)
            moffset = 0 if union(mowner) else mptr.soff

            # Capture the references for the member so that we can poke
            # the disassembler to update them after we remove the member.
            member_references.setdefault(mptr.id, []).extend(ea for ea, _, _ in interface.xref.to(mptr.id, idaapi.XREF_ALL))

            # If the field is not an important frame member, then add it.
            if mptr.id not in specials:
                members[mptr.soff] = member.packed(base + moffset, mptr)
                selected.append((mptr.soff, mptr))
            continue

        # Similar to `remove_bounds`, the members will be shifted which results in the references changing
        # for members following a selected member. Since this is a slice, the results aren't guaranteed to
        # be contiguous. So we recollect everything, but skip over the references that we already got.
        for mowner, mindex, mptr in cls.iterate(sptr, builtins.slice(lindex, None)):
            if mptr.id in member_references:
                continue

            for ea, _, _ in interface.xref.to(mptr.id, idaapi.XREF_ALL):
                member_references.setdefault(mptr.id, []).append(ea)
            continue

        # Clear out any references to special members that were identified.
        [member_references.pop(mid, ()) for mid in specials]

        # Now we need to invert our dictionary of references so that
        # they are keyed by address instead of by the member id.
        references = {}
        for mid, addresses in member_references.items():
            [references.setdefault(ea, []).append(mid) for ea in addresses]
        member_references.clear()

        # Last thing to do is to use the slice to get the indices of the
        # member to remove and reverse them so the numbers don't change.
        indices = sorted(builtins.range(*slice.indices(sptr.memqty)))[::-1]
        iterable = (sptr.members[index] for index in indices)
        listable = [(mptr.id, utils.string.of(idaapi.get_member_fullname(mptr.id)), mptr.soff, idaapi.get_member_size(mptr)) for mptr in iterable if mptr.id not in specials]

        # Now we can ask the disassembler to delete the member at each
        # index specified as a slice. We don't track the delta since
        # the members selected by a slice may not always be contiguous.
        count, failed, is_union = 0, {moffset for moffset in []}, union(sptr)
        for mid, mname, moffset_or_mindex, msize in listable:
            moffset = mindex = moffset_or_mindex
            if moffset_or_mindex not in members:
                continue

            # Go ahead, calculate the description, and then delete the member.
            location_description = "index {:d}".format(mindex) if is_union else "offset {:+#x}".format(moffset + base)
            ok = idaapi.del_struc_member(sptr, mindex if is_union else moffset)

            # Check to see if there's still a member at the offset we deleted. If we couldn't
            # delete it or the member still exists, then we go ahead and complain about it.
            mptr = None if is_union else idaapi.get_member(sptr, moffset)
            if not ok:
                logging.warning(u"{:s}.remove_slice({:#x}, {!s}{:s}) : Unable to remove member \"{:s}\" ({:#x}) at {:s} of the {:s}.".format('.'.join([__name__, cls.__name__]), sptr.id, slice, ", {:+#x}".format(base) if offset else '', utils.string.escape(mname, '"'), mid, location_description, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure'))
                failed.add((mid, moffset))

            elif mptr:
                logging.warning(u"{:s}.remove_slice({:#x}, {!s}{:s}) : Member \"{:s}\" ({:#x}) at {:s} of {:s} was not removed ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, slice, ", {:+#x}".format(base) if offset else '', utils.string.escape(mname, '"'), mid, location_description, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', mptr.id))
                failed.add((mid, moffset))

            # If there is no member following the ones we removed, then there is
            # noting to shift, since the disassembler had gotten to it first.
            elif not is_union and cls.index_after(sptr, moffset) == sptr.memqty:
                ok, count = idaapi.TERR_OK, count + 1

            # if we succeeded then we can go ahead and attempt to shrink the
            # structure. if it's a union, then we don't need to do anything.
            elif is_union or idaapi.expand_struc(sptr, moffset, -msize):
                ok, count = idaapi.TERR_OK, count + 1

            # if we couldn't shrink it, then we avoid updating the size and log a warning.
            else:
                logging.warning(u"{:s}.remove_slice({:#x}, {!s}{:s}) : Unable to remove space ({:d}) from {:s} after removing member \"{:s}\" ({:#x}) at {:s}.".format('.'.join([__name__, cls.__name__]), sptr.id, slice, ", {:+#x}".format(base) if offset else '', msize, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', utils.string.escape(mname, '"'), mid, location_description))
                failed.add((mid, moffset))
            continue

        # If we couldn't remove anything and our results show that
        # we should have, then complain about it and then return.
        if selected and not count:
            logging.fatal(u"{:s}.remove_slice({:#x}, {!s}{:s}) : Unable to remove {:d} member{:s} from the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, slice, ", {:+#x}".format(base) if offset else '', len(selected), '' if len(selected) == 1 else 's', 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id))
            return []

        # After removing the members, the disassembler doesn't immediately update the
        # cross-references that were changed. Since we collected them earlier, we use
        # them with the best available api to ensure the cross-references get updated.
        if hasattr(idaapi, 'auto_make_step'):
            [idaapi.auto_make_step(ea, idaapi.next_not_tail(ea)) for ea in references]

        elif hasattr(idaapi, 'auto_wait_range'):
            [idaapi.auto_wait_range(ea, idaapi.next_not_tail(ea)) for ea in references]

        # If the number of results matches the number of elements that were deleted,
        # then we're done here and only need to return the members that were removed.
        if len(selected) == count:
            iterable = (members[moffset_or_mindex] for moffset_or_mindex, mptr_deleted in selected if moffset_or_mindex in members)
            iterable = ((mname, mtype, mlocation, mtypeinfo, mcomments) for mid, mname, mtype, mlocation, mtypeinfo, mcomments in iterable)
            return [packed for packed in iterable]

        # Gather all the members that we expected to be able to remove.
        iterable = (moffset_or_mindex for moffset_or_mindex, mptr_deleted in selected)
        iterable = (members[moffset_or_mindex] for moffset_or_mindex in iterable if moffset_or_mindex in members)
        expected = {mid : (mname, mtype, mlocation, mtypeinfo, mcomments) for mid, mname, mtype, mlocation, mtypeinfo, mcomments in iterable}

        # If they didn't, then only some of the members were removed. This makes things
        # a little more complicated and we need to distinguish which members still remain.
        removed, is_union = {mid for mid in []}, union(sptr)
        for moffset_or_mindex, mptr_deleted in selected:
            if moffset_or_mindex not in members:
                continue

            # Grab any information that we need to verify the member doesn't exist.
            mid, mname, _, _, _, _ = members[moffset_or_mindex]
            moffset = mindex = moffset_or_mindex

            # If it still exists (verified by id), then complain about it.
            if cls.has_identifier(sptr, mid):
                location_description = "index {:d}".format(mindex) if is_union else "offset {:+#x}".format(moffset + base)
                logging.debug(u"{:s}.remove_slice({:#x}, {!s}{:s}) : Unable to remove member {:s} at {:s} with id ({:#x}) from the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, slice, ", {:+#x}".format(base) if offset else '', mname, location_description, mid, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id))
                continue
            removed.add(mid)

        # Finally we can complain about the identifers that were not removed,
        # and then proceed to return whatever we were actually able to do.
        logging.warning(u"{:s}.remove_slice({:#x}, {!s}{:s}) : Unable to remove {:d} of {:s} from the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, slice, ", {:+#x}".format(base) if offset else '', len(expected) - len(removed), "{:d} member".format(len(expected)) if len(expected) == 1 else "the expected {:d} members".format(len(expected)), 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id))

        iterable = (members[moffset] for moffset, mptr_deleted in selected)
        iterable = ((mname, mtype, mlocation, mtypeinfo, mcomments) for mid, mname, mtype, mlocation, mtypeinfo, mcomments in iterable if mid in removed)
        return [packed for packed in iterable]

    @classmethod
    def remove_bounds(cls, sptr, start, stop, *offset):
        '''Remove the members from the offset `start` to `stop` from the structure or union identified by `sptr`.'''
        sptr = idaapi.get_struc(sptr.id if isinstance(sptr, structuretypes) else sptr)
        start, stop, size = map(int, [start, stop, idaapi.get_struc_size(sptr)])

        # If the structure is a frame, then there's certain members
        # that we shouldn't delete because it will break the frame.
        fn = interface.function.by_frame(sptr)
        iterable = itertools.chain([idaapi.frame_off_savregs(fn)] if fn.frregs else [], [idaapi.frame_off_retaddr(fn)] if idaapi.get_frame_retsize(fn) else []) if fn else []
        specials = {idaapi.get_member(sptr, moffset).id for moffset in filter(functools.partial(idaapi.get_member, sptr), iterable)}

        # Use the same base the disassembler would use if we weren't given one.
        if offset:
            [base] = map(int, offset)
        elif fn and sptr.props & idaapi.SF_FRAME:
            base = interface.function.frame_disassembler_offset(fn)
        else:
            base = 0

        # Start out by collecting the members that reside within the segment we were
        # given. This is so we can return the removed members when we leave. We also
        # keep track of the indices so that we can figure out later what was removed.
        selected, lindex, rindex, members, member_references = [], sptr.memqty, 0, {}, {}
        for mowner, mindex, mptr in cls.at_bounds(sptr, start - base, stop - base):
            lindex, rindex = min(mindex, lindex), max(mindex, rindex)
            moffset = 0 if union(mowner) else mptr.soff

            # Now we can gather the references for the members keyed by their
            # address so that we know which addresses will need to be updated.
            if mptr.id not in specials:
                member_references.setdefault(mptr.id, []).extend(ea for ea, _, _ in interface.xref.to(mptr.id, idaapi.XREF_ALL))

            # Afterwards, as long as it's not a special member, we can add it.
            if mptr.id not in specials:
                members[mptr.soff] = member.packed(base + moffset, mptr)
                selected.append((mptr.soff, mptr))
            continue

        # If the structure is not a union, the deletion of elements will shift
        # over every member after the boundaries we were given. So we need to
        # collect references for those members too since they will be affected.
        if not union(sptr):
            for mowner, mindex, mptr in cls.iterate(sptr, slice(rindex, None)):
                if mptr.id in member_references:
                    continue

                for ea, _, _ in interface.xref.to(mptr.id, idaapi.XREF_ALL):
                    member_references.setdefault(mptr.id, []).append(ea)
                continue

            # Now we can use the indices to figure out the exact boundaries to
            # delete with the disassembler. This also avoids invalid values being
            # passed to the disassembler api. After deleting this range, we preserve
            # the count so that we can complain about it later in case if we failed.
            mleft = sptr.members[lindex] if lindex < sptr.memqty else None
            soff = 0 if mleft and mleft.flag & idaapi.MF_UNIMEM else mleft.soff if mleft else size
            eoff = sptr.members[rindex].eoff if rindex < sptr.memqty else size

            # We now need the indices to remove, but in reverse. This way we can
            # avoid having to do any calcuations for the members that have shifted.
            indices = [mindex for mindex in builtins.range(*slice(lindex, rindex + 1).indices(sptr.memqty))][::-1]
            iterable = (sptr.members[mindex] for mindex in indices)
            listable = [(mptr.id, utils.string.of(idaapi.get_member_fullname(mptr.id)), mptr.soff, idaapi.get_member_size(mptr)) for mptr in iterable if mptr.id not in specials]

        # If we're removing elements from a union, then the work we have to
        # do is simplified since we only need the indices (in reverse) and
        # all deletions or modifications to a union are already destructive.
        else:
            indices = sorted(selected, key=operator.itemgetter(0))
            listable = [(mptr.id, utils.string.of(idaapi.get_member_fullname(mptr.id)), mindex, idaapi.get_member_size(mptr)) for mindex, mptr in indices[::-1] if mptr.id not in specials]

        # Next we need to invert our reference dictionary so that they are all
        # keyed by address instead of by the member identifier.
        references = {}
        for mid, addresses in member_references.items():
            [references.setdefault(ea, []).append(mid) for ea in addresses]
        member_references.clear()

        # Finally we can iterate through everything from the structure, remove
        # an individual member, add some space if necessary, rinse, repeat.
        failed, count, is_union = {moffset for moffset in []}, 0, union(sptr)
        for mid, mname, moffset_or_mindex, msize in listable:
            moffset = mindex = moffset_or_mindex
            if moffset_or_mindex not in members:
                continue

            # Calculate the description of the location and delete the member.
            location_description = "index {:d}".format(mindex) if is_union else "offset {:+#x}".format(moffset + base)
            ok = idaapi.del_struc_member(sptr, mindex if is_union else moffset)

            # If we couldn't delete the member or there's still a member at
            # the offset, then we failed somehow and need to accommodate it.
            mptr = None if is_union else idaapi.get_member(sptr, moffset)
            if not ok:
                logging.warning(u"{:s}.remove_bounds({:#x}, {:#x}, {:#x}{:s}) : Unable to remove member \"{:s}\" ({:#x}) at {:s} of the {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, start, stop, ", {:+#x}".format(base) if offset else '', utils.string.escape(mname, '"'), mid, location_description, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id))
                failed.add((mid, moffset))

            # If we succeeded, but there is still a member at that offset then
            # something unexpected happened since we just removed the member.
            elif mptr:
                logging.warning(u"{:s}.remove_bounds({:#x}, {:#x}, {:#x}{:s}) : Member \"{:s}\" ({:#x}) at {:s} of {:s} ({:#x}) was not removed ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, start, stop, ", {:+#x}".format(base) if offset else '', utils.string.escape(mname, '"'), mid, location_description, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id, mptr.id))
                failed.add((mid, moffset))

            # If there are no members after the offset of the removed member,
            # then we don't need to do anything because the disassembler did it.
            elif not is_union and cls.index_after(sptr, moffset) == sptr.memqty:
                ok, count = idaapi.TERR_OK, count + 1

            # If we succeeded, then we can go ahead and shrink the structure. If
            # it's a union, then we don't need to resize and can just pass it.
            elif is_union or idaapi.expand_struc(sptr, moffset, -msize):
                ok, count = idaapi.TERR_OK, count + 1

            # If we couldn't shrink it, then we avoid updating the size and log a warning.
            else:
                logging.warning(u"{:s}.remove_bounds({:#x}, {:#x}, {:#x}{:s}) : Unable to remove space ({:d}) at {:s} of {:s} ({:#x}) after removing member \"{:s}\" ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, start, stop, ", {:+#x}".format(base) if offset else '', msize, location_description, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id, utils.string.escape(mname, '"'), mid))
                failed.add((mid, moffset))
            continue

        # If we removed absolutely nothing (but we were supposed to),
        # then bail here and let the user know that it didn't happen.
        if selected and not count:
            bounds = interface.bounds_t(soff, eoff)
            logging.fatal(u"{:s}.remove_bounds({:#x}, {:#x}, {:#x}{:s}) : Unable to remove {:d} member{:s} within the determined boundaries ({:s}) from the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, start, stop, ", {:+#x}".format(base) if offset else '', len(selected), '' if len(selected) == 1 else 's', bounds + base, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id))
            return []

        # We deleted some members, but we might not have deleted all of them. The disassembler
        # hasn't yet updated their references as autoanalysis could be paused. So, we step the
        # autoqueue for every reference we captured with the best api that is available.
        if hasattr(idaapi, 'auto_make_step'):
            [idaapi.auto_make_step(ea, idaapi.next_not_tail(ea)) for ea in references]

        elif hasattr(idaapi, 'auto_wait_range'):
            [idaapi.auto_wait_range(ea, idaapi.next_not_tail(ea)) for ea in references]

        # If our selected count matches, then we're now good and can return our
        # results to the caller. The location for each result is also translated.
        if len(selected) == count:
            iterable = (members[moffset_or_mindex] for moffset_or_mindex, mptr_deleted in selected if moffset_or_mindex in members)
            iterable = ((mname, mtype, mlocation, mtypeinfo, mcomments) for mid, mname, mtype, mlocation, mtypeinfo, mcomments in iterable)
            return [packed for packed in iterable]

        # Collect the members that we had actually expected to have removed.
        iterable = (moffset_or_mindex for moffset_or_mindex, mptr_deleted in selected)
        iterable = (members[moffset_or_mindex] for moffset_or_mindex in iterable if moffset_or_mindex in members)
        expected = {mid : (mname, mtype, mlocation, mtypeinfo, mcomments) for mid, mname, mtype, mlocation, mtypeinfo, mcomments in iterable}

        # Otherwise we only removed some of the members. So, we need
        # to figure out exactly what happened and let the user know.
        removed, is_union = {mid for mid in []}, union(sptr)
        for moffset_or_mindex, mptr_deleted in selected:
            if moffset_or_mindex not in members:
                continue

            # Grab everything we need to check the deleted member and its location.
            mid, mname, _, _, _, _ = members[moffset_or_mindex]
            moffset = mindex = moffset_or_mindex

            # If the identifier still belongs to a member, then we complain.
            if cls.has_identifier(sptr, mid):
                location_description = "index {:d}".format(mindex) if is_union else "offset {:+#x}".format(moffset + base)
                logging.debug(u"{:s}.remove_bounds({:#x}, {:#x}, {:#x}{:s}) : Unable to remove member \"{:s}\" at {:s} with id ({:#x}) from the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, start, stop, ", {:+#x}".format(base) if offset else '', utils.string.escape(mname, '"'), location_description, mid, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id))
                continue
            removed.add(mid)

        # We should now have a list of identifiers that were removed. So we only need
        # to proceed with our complaints and return whatever we successfuly deleted.
        bounds = interface.bounds_t(*sorted([start, stop]))
        logging.warning(u"{:s}.remove_bounds({:#x}, {:#x}, {:#x}{:s}) : Unable to remove {:d} of {:s} within the determined boundaries ({:s}) of the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, start, stop, ", {:+#x}".format(base) if offset else '', len(expected) - len(removed), "{:d} member".format(len(expected)) if len(expected) == 1 else "the expected {:d} members".format(len(expected)), bounds, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id))

        # Unpack and repack as punishment for such a fucking huge tuple...
        iterable = (members[moffset_or_mindex] for moffset_or_mindex, mptr_deleted in selected if moffset_or_mindex in members)
        iterable = ((mname, mtype, mlocation, mtypeinfo, mcomments) for mid, mname, mtype, mlocation, mtypeinfo, mcomments in iterable if mid in removed)
        return [packed for packed in iterable]

    @classmethod
    def clear_slice(cls, sptr, slice, *offset):
        '''Clear a `slice` of the members belonging to the structure or union identified by `sptr`.'''
        sptr = idaapi.get_struc(sptr.id if isinstance(sptr, structuretypes) else sptr)
        slice, size = slice if isinstance(slice, builtins.slice) else builtins.slice(slice, 1 + slice or None), idaapi.get_struc_size(sptr)

        # If our structure is a function frame, then we can't actually touch some of
        # the members. So, we check the frame ahead of time and skip over them later.
        fn = interface.function.by_frame(sptr)
        iterable = itertools.chain([idaapi.frame_off_savregs(fn)] if fn.frregs else [], [idaapi.frame_off_retaddr(fn)] if idaapi.get_frame_retsize(fn) else []) if fn else []
        specials = {idaapi.get_member(sptr, moffset).id for moffset in filter(functools.partial(idaapi.get_member, sptr), iterable)}

        # Figure out which offset the disassembler would use if we weren't given one.
        if offset:
            [base] = map(int, offset)
        elif fn and sptr.props & idaapi.SF_FRAME:
            base = interface.function.frame_disassembler_offset(fn)
        else:
            base = 0

        # Just like `remove_slice`, we need to collect the members matching the slice
        # from the parameter. We also stash their references so we can track them.
        selected, lindex, rindex, members, member_references = [], sptr.memqty, 0, {}, {}
        for mowner, mindex, mptr in cls.iterate(sptr, slice):
            lindex, rindex = min(mindex, lindex), max(mindex, rindex)
            moffset = 0 if union(mowner) else mptr.soff

            # Capture the references for the member so that we can poke the
            # disassembler to update its references after it gets deleted.
            if mptr.id not in specials:
                member_references.setdefault(mptr.id, []).extend(ea for ea, _, _ in interface.xref.to(mptr.id, idaapi.XREF_ALL))

            # If the field is not a special field, then it's okay to add.
            if mptr.id not in specials:
                members[mptr.soff] = member.packed(base + moffset, mptr)
                selected.append((mptr.soff, mptr))
            continue

        # Now we need to invert our dictionary of references so that
        # they are keyed by address instead of by the member id.
        references = {}
        for mid, addresses in member_references.items():
            [references.setdefault(ea, []).append(mid) for ea in addresses]
        member_references.clear()

        # Use our slice parameter to figure out the indices we're being asked
        # to clear. We'll actually be processing these in reverse so that when
        # we remove each member element it won't change the list indexing.
        indices = sorted(builtins.range(*slice.indices(sptr.memqty)))[::-1]
        iterable = (sptr.members[index] for index in indices)
        listable = [(mptr.id, utils.string.of(idaapi.get_member_fullname(mptr.id)), mptr.soff, idaapi.get_member_size(mptr)) for mptr in iterable if mptr.id not in specials]

        # Finally we can just iterate through our list and delete each
        # member that was picked out for us via the slice. We don't need
        # to do anything too special since none of the offsets will change.
        count, failed, is_union = 0, {moffset for moffset in []}, union(sptr)
        for mid, mname, moffset_or_mindex, msize in listable:
            mindex = moffset = moffset_or_mindex
            if moffset_or_mindex not in members:
                continue

            # Now we can build the description and then delete the member that was chosen.
            location_description = "index {:d}".format(mindex) if is_union else "offset {:+#x}".format(moffset + base)
            ok = idaapi.del_struc_member(sptr, mindex if is_union else moffset)

            # Verify that there isn't a member at the offset we just
            # deleted. This way we have a better idea why we failed.
            mptr = None if is_union else idaapi.get_member(sptr, moffset)
            if not ok:
                logging.warning(u"{:s}.clear_slice({:#x}, {!s}{:s}) : Unable to erase member \"{:s}\" ({:#x}) at {:s} of the {:s}.".format('.'.join([__name__, cls.__name__]), sptr.id, slice, ", {:+#x}".format(base) if offset else '', utils.string.escape(mname, '"'), mid, location_description, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure'))
                failed.add((mid, moffset))

            elif mptr:
                logging.warning(u"{:s}.clear_slice({:#x}, {!s}{:s}) : Member \"{:s}\" ({:#x}) at {:s} of {:s} was not erased ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, slice, ", {:+#x}".format(base) if offset else '', utils.string.escape(mname, '"'), mid, location_description, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', mptr.id))
                failed.add((mid, moffset))

            # Otherwise it worked, we're good, it's done.
            else:
                count += 1
            continue

        # If our counter is 0, then we didn't delete anything. If our results
        # tell us that we should've, then log a fatal error and return.
        # we should have, then complain about it and then return.
        if selected and not count:
            logging.fatal(u"{:s}.clear_slice({:#x}, {!s}{:s}) : Unable to erase {:d} member{:s} from the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, slice, ", {:+#x}".format(base) if offset else '', len(selected), '' if len(selected) == 1 else 's', 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id))
            return []

        # We deleted the members, but if auto-analysis is turned off, then the
        # disassembler hasn't updated the references. If that's the case, we
        # go back and poke the disassembler for each address that had a reference.
        if hasattr(idaapi, 'auto_make_step'):
            [idaapi.auto_make_step(ea, idaapi.next_not_tail(ea)) for ea in references]

        elif hasattr(idaapi, 'auto_wait_range'):
            [idaapi.auto_wait_range(ea, idaapi.next_not_tail(ea)) for ea in references]

        # If our number of results match what we were able to clear,
        # then we only have to return everything that we cleared.
        if len(selected) == count:
            iterable = (members[moffset_or_mindex] for moffset_or_mindex, mptr_deleted in selected if moffset_or_mindex in members)
            iterable = ((mname, mtype, mlocation, mtypeinfo, mcomments) for mid, mname, mtype, mlocation, mtypeinfo, mcomments in iterable)
            return [packed for packed in iterable]

        # Gather everything that we should've been able to remove without issue.
        iterable = (moffset_or_mindex for moffset_or_mindex, mptr_deleted in selected)
        iterable = (members[moffset_or_mindex] for moffset_or_mindex in iterable)
        expected = {mid : (mname, mtype, mlocation, mtypeinfo, mcomments) for mid, mname, mtype, mlocation, mtypeinfo, mcomments in iterable}

        # If we got here, then we weren't able to clear out some of the members. We
        # can't do much other than complain about it, so we drop some logging events.
        deleted, is_union = {mid for mid in []}, union(sptr)
        for moffset_or_mindex, mptr_deleted in selected:
            mid, mname, _, _, _, _ = members[moffset_or_mindex]
            moffset = mindex = moffset_or_mindex

            # If the given identifier still belongs to a member, then complain.
            if idaapi.get_member_by_id(mid):
                location_description = "index {:d}".format(mindex) if is_union else "offset {:+#x}".format(moffset + base)
                logging.debug(u"{:s}.clear_slice({:#x}, {!s}{:s}) : Unable to erase member {:s} ({:#x}) at {:s} from the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, slice, ", {:+#x}".format(base) if offset else '', mname, mid, location_description, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id))
                continue
            deleted.add(mid)

        # Finally we can complain about the identifiers that still exist
        # and then proceed to return whatever we were actually able to do.
        logging.warning(u"{:s}.clear_slice({:#x}, {!s}{:s}) : Unable to erase {:d} of {:s} from the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, slice, ", {:+#x}".format(base) if offset else '', len(expected) - len(deleted), "{:d} member".format(len(expected)) if len(expected) == 1 else "the expected {:d} members".format(len(expected)), 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id))

        iterable = (members[moffset_or_mindex] for moffset_or_mindex, mptr_deleted in selected)
        iterable = ((mname, mtype, mlocation, mtypeinfo, mcomments) for mid, mname, mtype, mlocation, mtypeinfo, mcomments in iterable if mid in deleted)
        return [packed for packed in iterable]

    @classmethod
    def clear_bounds(cls, sptr, start, stop, *offset):
        '''Undefine the members from the offset `start` to `stop` in the structure or union identified by `sptr`.'''
        sptr = idaapi.get_struc(sptr.id if isinstance(sptr, structuretypes) else sptr)
        start, stop = map(int, [start, stop])

        # If our structure is a function frame, then we can't actually touch some of
        # the members. So, we check the frame ahead of time and skip over them later.
        fn = interface.function.by_frame(sptr)
        iterable = itertools.chain([idaapi.frame_off_savregs(fn)] if fn.frregs else [], [idaapi.frame_off_retaddr(fn)] if idaapi.get_frame_retsize(fn) else []) if fn else []
        specials = {idaapi.get_member(sptr, moffset).id for moffset in filter(functools.partial(idaapi.get_member, sptr), iterable)}

        # If the structure is a frame, then figure out the default base offset.
        if offset:
            [base] = map(int, offset)
        elif fn and sptr.props & idaapi.SF_FRAME:
            base = interface.function.frame_disassembler_offset(fn)
        else:
            base = 0

        # Now, just like remove_bounds, we collect all the members that overlap with the
        # segment we were given. This way we can return the cleared members when we leave.
        selected, lindex, rindex, members, references = [], sptr.memqty, 0, {}, {}
        for mowner, mindex, mptr in cls.at_bounds(sptr, start - base, stop - base):
            lindex, rindex = min(mindex, lindex), max(mindex, rindex)
            moffset = 0 if union(mowner) else mptr.soff

            # Only collect its references if it's not a special frame member.
            if mptr.id not in specials:
                references[mptr.soff] = [packed_frm_iscode_type for packed_frm_iscode_type in interface.xref.to(mptr.id, idaapi.XREF_ALL)]

            # If it's not a special field (from a frame), add it to our selection.
            if mptr.id not in specials:
                members[mptr.soff] = member.packed(base + moffset, mptr)
                selected.append((mptr.soff, mptr))
            continue

        # If the structure is a union then we can simply remove the member at each
        # index, because there's no way to remove a union member non-descrutively.
        if union(sptr):
            order = sorted(index for index, mptr in selected)

            # Now we need to delete each union member. We do this in reverse order
            # so that when the indices get reordered, our copy will still reference
            # the correct index for the ones that we haven't processed yet.
            results = [(index, idaapi.del_struc_member(sptr, index)) for index in order[::-1]]
            failures = {index for index, success in results if not success}

        # Otherwise we need to cleanly remove each member that was selected. We just iterate
        # through everything, remove a member, add some space if necessary, rinse, repeat.
        else:
            size, failures = idaapi.get_struc_size(sptr), {moffset for moffset in []}
            for moffset, mptr in selected:
                identifier, msize = mptr.id, idaapi.get_member_size(mptr)

                # If we're a special member, then we can just skip processing it.
                if identifier in specials:
                    continue

                # Delete the member. If we did but a member still exists..then the deletion
                # actually failed. This only happens on older versions of the disassembler.
                ok = idaapi.del_struc_member(sptr, moffset)
                if ok and not idaapi.get_member(sptr, moffset):
                    pass

                # A trailing gap that IDA trimmed after the members before it
                # were deleted is already gone too, so it counts as cleared.
                elif not ok and not idaapi.get_member_by_id(identifier):
                    pass

                # We couldn't remove the member at all, which means that we
                # couldn't honor the request the user has made of us.
                else:
                    failures.add(moffset)
                continue

            # We need both the order and failures initialized to proceed.
            order = sorted(moffset for moffset, mptr_deleted in selected)

        # Gather the addresses that reference each member that we cleared,
        # since the disassembler hasn't updated any of their references.
        iterable = (packed_frm_iscode_type for moffset, packed_frm_iscode_type in references.items() if moffset not in failures)
        processed = {xfrm for xfrm, _, _ in itertools.chain(*iterable)}

        # Step the auto-queue for each of them with the best available api in
        # case autoanalysis is turned off. This way the references are correct.
        if hasattr(idaapi, 'auto_make_step'):
            [idaapi.auto_make_step(ea, idaapi.next_not_tail(ea)) for ea in processed]

        elif hasattr(idaapi, 'auto_wait_range'):
            [idaapi.auto_wait_range(ea, idaapi.next_not_tail(ea)) for ea in processed]

        # Before we emit any error messages, we need to collect any references to the
        # union/structure that owns the member. This is so we can exclude any xrefs that
        # have been promoted, and only warn about the xrefs that have been truly lost.
        promoted = {xfrm for xfrm, xiscode, xtype in interface.xref.to(sptr.id, idaapi.XREF_ALL)}

        # Now we should have a list of member indices/offsets that were processed, a set of
        # indices/offsets that failed, references, and packed information for the members.
        is_union = union(sptr)
        for moffset_or_mindex, mptr in selected:
            moffset = mindex = moffset_or_mindex
            if moffset_or_mindex not in members:
                continue

            # Unpack some member attributes so that we can reference them in any logs.
            identifier, mname, _, _, _, _ = members[mindex if is_union else moffset]
            location_description = "index {:d}".format(mindex) if is_union else "offset {:+#x}".format(moffset + base)

            # If we were unable to remove a specific member, then log information about
            # the member so that the user knows that something unexpected happened.
            if moffset in failures:
                logging.warning(u"{:s}.clear_bounds({:#x}, {:#x}, {:#x}{:s}) : Unable to remove member \"{:s}\" ({:#x}) that was at {:s} of {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, start, stop, ", {:#x}".format(base) if offset else '', utils.string.escape(mname, '"'), identifier, location_description, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id))
                mreferences = []

            # Otherwise, we removed the member and we need to check if any references
            # were lost. We preloaded these, so we just need to format them properly.
            else:
                mreferences = references[moffset]

            # Now we collect our member references into a list of descriptions so that
            # we can let the user know which refs have been lost in the member removal.
            cdrefs = [((None, xfrm) if interface.node.identifier(xfrm) else (xfrm, None)) for xfrm, xiscode, xtype in mreferences if xfrm not in promoted]
            crefs, drefs = ([ea for ea in xrefs if ea is not None] for xrefs in zip(*cdrefs)) if cdrefs else [(), ()]

            # First we do the list of addresses...
            if crefs:
                logging.warning(u"{:s}.clear_bounds({:#x}, {:#x}, {:#x}{:s}) : Removal of member \"{:s}\" ({:#x}) at {:s} has resulted in the removal of {:d} reference{:s} ({:s}).".format('.'.join([__name__, cls.__name__]), sptr.id, start, stop, ", {:#x}".format(base) if offset else '', utils.string.escape(mname, '"'), identifier, location_description, len(crefs), '' if len(crefs) == 1 else 's', ', '.join(map("{:#x}".format, crefs))))

            # ...then we can do the identifiers which includes structures/unions, members, or whatever.
            if drefs:
                logging.warning(u"{:s}.clear_bounds({:#x}, {:#x}, {:#x}{:s}) : Removal of member \"{:s}\" ({:#x}) at {:s} has resulted in the removal of {:d} referenced identifier{:s} ({:s}).".format('.'.join([__name__, cls.__name__]), sptr.id, start, stop, ", {:#x}".format(base) if offset else '', utils.string.escape(mname, '"'), identifier, location_description, len(drefs), '' if len(drefs) == 1 else 's', ', '.join(map("{:#x}".format, drefs))))
                [logging.info(u"{:s}.clear_bounds({:#x}, {:#x}, {:#x}{:s}) : Removed member \"{:s}\" ({:#x}) at {:s} used to reference \"{:s}\" ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, start, stop, ", {:#x}".format(base) if offset else '', utils.string.escape(mname, '"'), identifier, location_description, internal.netnode.name.get(idaapi.ea2node(id)), id)) for id in drefs]
            continue

        # Finally we can just return the packed information that we deleted from the structure.
        iterable = ((moffset, members[moffset]) for moffset, _ in selected if moffset in members and moffset not in failures)
        iterable = ((mname, mtype, mlocation, mtypeinfo, mcomments) for moffset, (mid, mname, mtype, mlocation, mtypeinfo, mcomments) in iterable)
        return [(mname, mtype, mlocation, mtypeinfo, mcomments) for mname, mtype, mlocation, mtypeinfo, mcomments in iterable]

    @classmethod
    def layout_getslice(cls, sptr, slice):
        '''Return a contiguous `slice` of the layout belonging to the structure identified by `sptr`.'''
        sptr = idaapi.get_struc(sptr.id if isinstance(sptr, structuretypes) else sptr)
        is_variable, is_frame = (sptr.props & prop for prop in [idaapi.SF_VAR, idaapi.SF_FRAME])

        # Figure out the indices for the slice being selected. We will
        # be grabbing the boundaries of the member past these indices
        # so that we can include any empty space within the selection.
        slice = slice if isinstance(slice, builtins.slice) else builtins.slice(slice, 1 + slice or None)
        _, _, istep = slice.indices(sptr.memqty)

        # A reversed slice has the same boundaries as the forward slice, so we
        # swap them and select its members starting from the last one in them.
        sleft, sright = (slice.start, slice.stop) if istep > 0 else (slice.stop, slice.start)
        istart, istop, _ = builtins.slice(sleft, sright).indices(sptr.memqty)
        iterable = range(istart, istop, istep) if istep > 0 else range(istop - 1, istart - 1, istep)
        listable = [cls.by_index(sptr, mindex) for mindex in iterable]
        indices, selected = zip(*((mindex, mptr) for mowner, mindex, mptr in listable)) if listable else ([], [])

        # If the structure is a union, then our slice doesn't need to be
        # contiguous. So we can simply include the index and return it.
        if union(sptr):
            sizes = [idaapi.get_member_size(mptr) for mptr in selected]
            if sizes:
                return min(sizes), max(sizes), [(mptr.soff, mptr) for mptr in selected]
            return 0, 0, []

        # Otherwise, we need to figure out the start and end offsets.
        if istart < istop:
            ileft, iright = istart, istop
            soff = 0 if ileft < 0 or sleft is None else sptr.members[ileft].soff if ileft < sptr.memqty else idaapi.get_struc_size(sptr)
            eoff = idaapi.get_struc_size(sptr) if sptr.memqty <= iright or sright is None else 0 if iright < 0 else sptr.members[iright].soff

        elif istart > istop:
            ileft, iright = istop, istart
            soff = 0 if ileft < 0 or sright is None else sptr.members[ileft].eoff if ileft < sptr.memqty else idaapi.get_struc_size(sptr)
            eoff = idaapi.get_struc_size(sptr) if sptr.memqty <= iright or sleft is None else 0 if iright < 0 else sptr.members[iright].soff

        # If the start and end indices are the same, and something was
        # selected, then use the boundaries for the selected member.
        elif indices:
            soff, eoff = sptr.members[istart].soff, sptr.members[istop].eoff

        # Otherwise nothing was selected, which makes this sort of
        # like selecting a single point within the list of members.
        else:
            index = min(istart, istop)
            point = 0 if index < 0 else sptr.members[index].soff if index < sptr.memqty else idaapi.get_struc_size(sptr)
            soff = 0 if sleft is None else point
            eoff = idaapi.get_struc_size(sptr) if sright is None else point

        # Store the unique points (sorted) with the segments from the selection.
        iterable = itertools.chain(*([mptr.soff, mptr.eoff] for mptr in selected))
        points = [point for point, duplicates in itertools.groupby(sorted(iterable))]

        # Add the boundary points to our list that we figured out from the selection.
        points.insert(0, soff) if any([not points, points and operator.lt(soff, *points[:+1])]) else points
        points.append(eoff) if any([not points, points and operator.gt(eoff, *points[-1:])]) else points

        # Iterate through the members and add each one to its corresponding segment.
        segments, iterable = {}, ((mptr, mptr.soff, mptr.eoff) for mptr in selected)
        for mptr, mstart, mstop in sorted(iterable, key=operator.itemgetter(1)):
            start, stop = mstart, mstop if mstart < mstop else mstop + member.element(mptr) if is_variable and mstart == mstop else mstop
            segments[mstart] = segments[mstop] = mptr

        # Our boundaries are ordered in either direction, so we treat it as
        # normal and include the empty space in front of the last member.
        if selected and istart <= istop:
            imaximum = 1 + max(indices) if indices else 0
            maximum = sptr.members[imaximum].soff if imaximum < sptr.memqty else points[-1]
            minimum = points[0] if sleft is None and min(indices) == istart else sptr.members[min(indices)].soff
            start = bisect.bisect_left(points, minimum)
            stop = bisect.bisect_left(points, points[-1] if sright is None else maximum) + 1

        # If we couldn't select anything, then use the boundaries of the
        # members that were within the requested slice to identify the points.
        elif sptr.memqty:
            sleft, sright = (sleft, sright) if istart <= istop else (sright, sleft)
            iterable = ((sptr.members[index].soff if index < sptr.memqty else eoff) for index in [istart, istop])
            minimum = min(points) if sleft is None else min(*iterable)
            iterable = ((sptr.members[index].eoff if index < sptr.memqty else eoff) for index in [istart, istop])
            maximum = max(points) if sright is None else max(*iterable)
            start = bisect.bisect_left(points, minimum)
            stop = bisect.bisect_left(points, maximum) + 1 if istart <= istop else bisect.bisect_left(points, maximum)

        # Otherwise since there's no selection or even members, we have nothing to return.
        else:
            return soff, eoff, []

        # Now we need to figure out which direction to slice the elements in.
        step, point = -1 if istep < 0 else +1, 0 if start < 0 else points[start] if start < len(points) else eoff

        # Last thing to do is to iterate through each point to yield each member and
        # any holes. Each member should only be yielded once, so we track that too.
        offset, result, available = point, [], {mptr.id : mptr for mptr in selected}
        for point in points[start : stop]:
            if offset < point:
                result.append((offset, point - offset))
            mptr = segments.get(point, None)
            if mptr and mptr.id in available:
                result.append((point, available.pop(mptr.id)))
            offset = mptr.eoff if mptr else point

        # Verify that the slice we were given is able to select something.
        if istart > istop and not available:
            return points[start], point, []
        return points[start], point, result[::-1 if istep < 0 else +1]

    @classmethod
    def layout_setslice(cls, sptr, slice, layout, *offset):
        '''Update the contiguous `slice` belonging to the structure identified by `sptr` with the specified `layout`.'''
        sptr = idaapi.get_struc(sptr.id if isinstance(sptr, structuretypes) else sptr)
        is_variable, is_frame = (sptr.props & prop for prop in [idaapi.SF_VAR, idaapi.SF_FRAME])

        # Check if we're acting on a function frame and gets the function
        # if so. We also calculate the base offset if we weren't given one.
        fn = interface.function.by_frame(sptr)
        [base] = map(int, offset) if offset else [interface.function.frame_disassembler_offset(fn) if fn and is_frame else 0]

        # Assign some constants and build some descriptions to help with logging.
        FF_STRUCT = idaapi.FF_STRUCT if hasattr(idaapi, 'FF_STRUCT') else idaapi.FF_STRU
        slice_description = "{!s}".format(slice)
        offset_description = ", {:#x}".format(base) if offset else ''

        # Check whether we were given a list of items or just a single item.
        multiple = isinstance(layout, types.ordered) and not isinstance(layout, interface.namedtypedtuple)

        # Validate our parameters to ensure we were given a slice if we are
        # being asked to assign more than one item, as an index takes one.
        if multiple and not isinstance(slice, builtins.slice) and len(layout) != 1:
            iterable = interface.contiguous.describe(layout if multiple else [layout])
            raise E.InvalidParameterError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to assign {:d} items to a single index ({!s}) of the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, "[{:s}]".format(', '.join(iterable)), offset_description, len(layout), slice_description, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id))

        # Order our layout as a list so that we can use it to replace the
        # members selected by the slice, or the one member at the index.
        iterable = layout if multiple else [layout]
        newlayout = [item for item in iterable]
        layout_description = "[{:s}]".format(', '.join(interface.contiguous.describe(newlayout)))

        # An extended slice selects members that are not contiguous. So, each
        # item has to match a selected member and is assigned like an index.
        if isinstance(slice, builtins.slice) and slice.step not in {None, 1, -1}:
            indices = [index for index in range(*slice.indices(sptr.memqty))]

            # A reversed slice selects every step from the member before its
            # start, down to the member at its stop (the forward boundaries).
            if slice.step < 0:
                lower, upper, _ = builtins.slice(slice.stop, slice.start).indices(sptr.memqty)
                indices = [index for index in range(upper - 1, lower - 1, slice.step)]

            # Collect the items that remain without the integers.
            items = [item for item in newlayout if not isinstance(item, types.integer)]

            # The getter gives skipped members and padding as integers, so we
            # drop them if that leaves exactly one item for every index.
            if len(indices) != len(newlayout) and len(indices) == len(items):
                newlayout = items

            # Each item replaces one member, so the counts have to be the same.
            if len(indices) != len(newlayout):
                raise E.InvalidParameterError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to assign {:d} item{:s} to the extended slice ({!s}) which selects {:d} member{:s} of the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, len(newlayout), '' if len(newlayout) == 1 else 's', slice_description, len(indices), '' if len(indices) == 1 else 's', 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id))

            # Each replacement can relocate the members of this structure, so
            # we keep the identifier of every item that is one of our members.
            owned = {mptr.id : mindex for _, mindex, mptr in cls.iterate(sptr)}
            iterable = (item.ptr if isinstance(item, member_t) else item for item in newlayout)
            copied = [mptr.id if isinstance(mptr, idaapi.member_t) and mptr.id in owned else None for mptr in iterable]

            # A member replaced before we copy it would be gone by then, so we
            # check for that before we make any changes to the structure.
            for index, mid in zip(indices, copied):
                if mid is None:
                    pass

                # Bail if the member to copy is selected at a higher index.
                elif owned[mid] > index and owned[mid] in indices:
                    raise E.InvalidParameterError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to copy the member ({:#x}) at index {:d} to index {:d} of the specified {:s} ({:#x}) as it will have been replaced.".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, mid, owned[mid], index, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id))
                continue

            # Keep the members that each replacement removes by their index.
            removed = {}

            # Replace each member starting at the highest index so that the
            # indices of the members that we have not replaced yet stay valid.
            for index, item, mid in sorted(zip(indices, newlayout, copied), key=operator.itemgetter(0), reverse=True):
                if mid is None:
                    assigned = cls.layout_setslice(sptr, index, [item], *offset)

                # Our own members are fetched again by their identifier.
                else:
                    item, _, _ = idaapi.get_member_by_id(mid)
                    assigned = cls.layout_setslice(sptr, index, [item], *offset)

                # Then the item replaces only the member at that index.
                removed[index] = assigned

            # Return the removed members in the order they were selected.
            return [packed for index in indices for packed in removed[index]]

        # A reversed slice has the same boundaries as the forward slice, so we
        # swap them and then lay out its items from the last one in them.
        newslice = builtins.slice(slice.stop, slice.start) if isinstance(slice, builtins.slice) and slice.step == -1 else slice
        newlayout = newlayout[::-1] if isinstance(slice, builtins.slice) and slice.step == -1 else newlayout

        # A slice selects its members along with the empty space that follows
        # them, so we use the layout to get the boundaries of the selection.
        if isinstance(slice, builtins.slice):
            left, right, selected = cls.layout_getslice(sptr, slice)

        # If we were given an index, then it has to be within the members.
        elif not (-sptr.memqty <= slice < sptr.memqty):
            raise E.IndexOutOfBoundsError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : The specified index ({:d}) is out of range ({:d}) for the given {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, slice, sptr.memqty, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id))

        # An index only selects the bytes of its member. A union member is
        # selected by its size, which is how the layout describes a union.
        else:
            mptr = sptr.get_member(sptr.memqty + slice if slice < 0 else slice)
            msize = idaapi.get_member_size(mptr)
            left, right = (msize, msize) if union(sptr) else (mptr.soff, mptr.eoff)
            selected = [(mptr.soff, mptr)]

        # Collect the identifiers of the selected members, since every one of
        # them is removed and will no longer be using the space or its name.
        identifiers = {mptr.id for _, mptr in selected if isinstance(mptr, idaapi.member_t)}

        # If our structure is a function frame, then certain members cannot be replaced.
        special = idaapi.get_member(sptr, idaapi.frame_off_retaddr(fn)) if fn and idaapi.get_frame_retsize(fn) and selected else None
        if special and any(special.id == mptr.id for _, mptr in selected if isinstance(mptr, idaapi.member_t)):
            midx, mname = next(idx for idx in range(sptr.memqty) if sptr.members[idx].id == special.id), member.get_name(special)
            raise E.InvalidParameterError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to replace the special member \"{:s}\" at index {:d} of the frame belonging to function {:#x}.".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, mname, midx, interface.range.start(fn)))

        # Since our assignment will be destructive, we need to calculate the
        # original size and the new size before figuring out how to assign things.
        iterable = (mptr for offset, mptr in selected)
        oldsize, newsize = (interface.contiguous.size(members) for members in [iterable, newlayout])

        # Next since we want to confirm any references that get destroyed, we
        # collect all references to any of the members that were selected.
        iterable = ((offset, mptr, interface.xref.to(mptr.id, idaapi.XREF_ALL)) for offset, mptr in selected if isinstance(mptr, idaapi.member_t))
        references = {offset : (mptr.id, [packed_frm_iscode_type for packed_frm_iscode_type in refs]) for offset, mptr, refs in iterable}
        references[idaapi.get_struc_size(sptr)] = sptr.id, [packed_frm_iscode_type for packed_frm_iscode_type in interface.xref.to(sptr.id, idaapi.XREF_ALL)]

        # Before we do any serious damage to the union/structure, save the
        # selected member data that we plan on overwriting with our new layout.
        iterable = ((offset, mptr) for offset, mptr in selected if isinstance(mptr, idaapi.member_t))
        olditems = {offset : member.packed(base + (0 if mptr.props & idaapi.MF_UNIMEM else mptr.soff), mptr) for offset, mptr in iterable}

        # Figure out the indices of the members being removed and where the new
        # items start, since a variable-length member has to stay at the end.
        removed = [mindex for _, mindex, mptr in cls.iterate(sptr) if mptr.id in identifiers]
        istart, _, _ = newslice.indices(sptr.memqty) if isinstance(newslice, builtins.slice) else (sptr.memqty + slice if slice < 0 else slice, None, None)
        rindex = 1 + max(removed) if removed else 0

        # Now we can lay out each member that we're going to assign contiguously
        # and collect each offset along with their minimum attributes into a list.
        newitems, area_t = [], idaapi.area_t if idaapi.__version__ < 7.0 else idaapi.range_t
        iterable = interface.contiguous.layout(left, newlayout, +1)
        layout = ((sptr.memqty - len(selected) + idx, item) for idx, (_, item) in enumerate(iterable)) if union(sptr) else iterable
        for offset, item in layout:
            if isinstance(item, (types.integer, interface.bounds_t, area_t, interface.namedtypedtuple, interface.symbol_t)):
                msize = interface.range.size(item) if isinstance(item, area_t) else item.size if hasattr(item, 'size') else item
                assert(isinstance(msize, types.integer)), u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to determine member size ({!r}) for an unsupported type {!s} ({!r}).".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, msize, item.__class__, item)
                mptr = msize

            # If it's one of the known member types, then we can extract the mptr.
            elif isinstance(item, membertypes):
                mptr = item if isinstance(item, idaapi.member_t) else item.ptr

            # If it's structure-like, then we need to convert it into its sptr.
            elif isinstance(item, (structuretypes, members_t)):
                owner = item.owner if isinstance(item, members_t) else item
                mptr = owner if isinstance(owner, idaapi.struc_t) else owner.ptr

            # If it's a type of some sort, then we need to see if we can actually parse it.
            elif isinstance(item, (idaapi.tinfo_t, types.string)):
                ti = item if isinstance(item, idaapi.tinfo_t) else interface.tinfo.parse(None, item, idaapi.PT_SIL|idaapi.PT_VAR) or interface.tinfo.parse(None, item, idaapi.PT_SIL)
                if not ti:
                    raise E.InvalidTypeOrValueError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to parse the given string (\"{:s}\") into a valid type.".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, utils.string.escape("{!s}".format(item), '"')))
                mptr = item

            # If it's pythonic and we can get a non-zero size, then preserve it for later.
            elif interface.typemap.size(item):
                mptr = item

            # Anything else, we have no idea how to handle and so we can just bail here.
            else:
                raise E.InvalidTypeOrValueError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to determine member attributes for an unsupported type {!s} ({!r}).".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, item.__class__, item))

            # Now we can add the member and offset, but we first need to validate it
            # in that we can't add the same structure to itself. We need to capture
            # its flag, opinfo, bytes, and other stuff so that we can add it as a member.
            if isinstance(mptr, idaapi.struc_t):
                opinfo, nbytes = idaapi.opinfo_t(), idaapi.get_struc_size(mptr)
                if mptr.id == sptr.id:
                    logging.warning(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Trying to assign a {:s} ({:#x}) to itself at {:s} will result in an empty member of {:d} byte{:s}.".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', mptr.id, "index {:d}".format(offset) if union(sptr) else "offset {:#x}".format(base + offset), nbytes, '' if nbytes == 1 else 's'))
                opinfo.tid = mptr.id

                # We were given a structure, so we just need to get the type and the correct flags.
                flag = idaapi.struflag() if idaapi.__version__ < 7.0 else idaapi.stru_flag()
                typename, ordinal = naming.get(mptr), mptr.ordinal
                if mptr.id == sptr.id:
                    tinfo = None
                elif not has(mptr.id):
                    tinfo = None
                elif interface.tinfo.has_name(typename):
                    tinfo = interface.tinfo.for_name(typename)
                elif ordinal > 0 and interface.tinfo.has_ordinal(ordinal):
                    tinfo = interface.tinfo.for_ordinal(ordinal)
                else:
                    tinfo = address.type(mptr.id)

                # Copy any repeatable comment from the structure as a non-repeatable comment.
                cmt = comment.get(mptr.id, True)
                comments = [utils.string.of(cmt)]   # index 0 (false) is non-repeatable.

            # Make an exact copy of the member information, comments, type information, and all.
            elif isinstance(mptr, idaapi.member_t):
                nbytes, tinfo, opinfo = idaapi.get_member_size(mptr), member.get_typeinfo(mptr), idaapi.opinfo_t()
                flag, res = mptr.flag, idaapi.retrieve_member_info(mptr, opinfo) if idaapi.__version__ < 7.0 else idaapi.retrieve_member_info(opinfo, mptr)
                opinfo = opinfo if res else None

                # Extract the comments in order...index 0 (false) is non-repeatable, index 1 (true) is repeatable.
                comments = [utils.string.of(idaapi.get_member_cmt(mptr.id, repeatable)) for repeatable in [False, True]]

            # If we received a type or a string, then we'll need to determine
            # the flags so that we can properly assign it into the structure.
            elif isinstance(mptr, (idaapi.tinfo_t, types.string)):
                has_name = interface.tinfo.parse(None, "{!s}".format(mptr), idaapi.PT_SIL|idaapi.PT_VAR)
                tinfo = mptr if isinstance(mptr, idaapi.tinfo_t) else interface.tinfo.parse(None, mptr, idaapi.PT_SIL|idaapi.PT_VAR)[-1] if has_name else interface.tinfo.parse(None, mptr, idaapi.PT_SIL)

                # Figure out the operand info and flags using the type we received.
                opinfo, comments, nbytes = idaapi.opinfo_t(), [], tinfo.get_size()
                sid = opinfo.tid = idaapi.get_struc_id(tinfo.get_type_name() or '')
                flag = idaapi.get_flags_by_size(tinfo.get_size()) if sid == idaapi.BADADDR else FF_STRUCT

            # If our mptr is an `idaapi.udm_t`, then the user is mixing up the
            # member types. So we extract the type information and use that.
            elif hasattr(idaapi, 'udm_t') and isinstance(mptr, idaapi.udm_t):
                mowner, mindex = item.parent.ptr, item.index
                tinfo = v9member.get_typeinfo(mowner, mindex)

                # Figure out the operand info and flags using the type we received.
                opinfo, nbytes = idaapi.opinfo_t(), tinfo.get_size()
                sid = opinfo.tid = idaapi.get_struc_id(tinfo.get_type_name() or '')
                flag = idaapi.get_flags_by_size(tinfo.get_size()) if sid == idaapi.BADADDR else FF_STRUCT
                comments = [v9member.get_comment(mowner, mindex, repeatable) for repeatable in [False, True]]

            # If our mptr is not a size, then this is a pythonic type that we need to resolve.
            elif not isinstance(mptr, types.integer):
                flag, typeid, nbytes = interface.typemap.resolve(mptr)
                opinfo, tinfo, comments = idaapi.opinfo_t(), None, []
                opinfo.tid = typeid

                # If it's a signed integer, then use the signed type for each
                # of its elements so the type information agrees with its flag.
                t, width = interface.typemap.inverted.get(flag & interface.typemap.FF_MASK, (None, 0))
                count, extra = divmod(nbytes, width) if width else (width, 0)
                signed = (t, -width)
                if flag & idaapi.FF_SIGN and signed in interface.typemap.typeinfo_inverted:
                    resolved = [signed, count] if nbytes > width else signed
                else:
                    resolved = tinfo
                tinfo = None if resolved is None else interface.typemap.resolvetype(resolved)

            # If it's an integer, then this is just a size and nothing else.
            else:
                opinfo, flag, nbytes, tinfo, comments = None, 0, mptr, None, []

            # Pack the member information so that we can add it later. Only
            # holes and union members need a size, the rest is checked next.
            packed = opinfo, flag, nbytes, tinfo, comments
            if nbytes or not(union(sptr) or isinstance(mptr, types.integer)):
                newitems.append((offset, mptr, packed))
            else:
                logging.warning(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Skipping the addition of member at {:s} of {:s} due to not having a valid size ({:d}).".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, "index {:d}".format(offset) if union(sptr) else "offset {:#x}".format(base + offset), 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', nbytes))
            continue

        # A variable-length member has to stay at the end of the structure. So
        # we can't add anything after it, unless it's being replaced too.
        if is_variable and not union(sptr) and newlayout and sptr.memqty <= istart and not removed:
            raise E.InvalidParameterError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to add {:d} item{:s} after the variable-length member at index {:d} of the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, len(newlayout), '' if len(newlayout) == 1 else 's', sptr.memqty - 1, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id))

        # Find the new items with no size, and count the members that follow.
        sizes = [nbytes for _, mptr, (_, _, nbytes, _, _) in newitems if not isinstance(mptr, types.integer)]
        empty = [index for index, msize in enumerate(sizes) if not msize]
        first, following = min(empty) if empty else -1, sptr.memqty - rindex if removed else sptr.memqty - istart

        # A new variable-length member has to be the last member too. So it can
        # only be the last new item, and no other members can be following it.
        if not union(sptr) and empty and empty != [len(sizes) - 1]:
            raise E.InvalidParameterError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to add the variable-length item at index {:d} of the layout as it is not the last item being added to the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, first, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id))

        # If there are members following the new variable-length member, then
        # we can't add it because it would not be at the end of the structure.
        elif not union(sptr) and empty and following:
            raise E.InvalidParameterError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to add the variable-length item at index {:d} of the layout as {:d} member{:s} of the specified {:s} ({:#x}) would follow it.".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, first, following, '' if following == 1 else 's', 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id))

        # In order to ensure that there aren't any errors when assigning members, we need to
        # confirm that any new members will not have a duplicate name. This can happen when
        # expanding or shrinking a structure without adjusting the names or if the user
        # explicitly specified a name already being used. So, we need to go through all of the
        # newitems and figure out if any will end up being duplicated. We accomplish this in
        # multiple passes. We start with the first pass to gather the potential default names.
        newnames = {}
        for offset, mptr, _ in newitems:
            if isinstance(mptr, idaapi.member_t):
                mname = member.get_name(mptr)
            elif isinstance(mptr, idaapi.struc_t):
                mname = member.default_name(sptr, None, offset)
            elif isinstance(mptr, types.string) and interface.tinfo.parse(None, mptr, idaapi.PT_SIL|idaapi.PT_VAR|idaapi.PT_NDC):
                mname, _ = interface.tinfo.parse(None, mptr, idaapi.PT_SIL|idaapi.PT_VAR|idaapi.PT_NDC)
            elif hasattr(idaapi, 'udm_t') and isinstance(mptr, idaapi.udm_t):
                mname = utils.string.of(mptr.name)
            elif not isinstance(mptr, types.integer):
                mname = member.default_name(sptr, None, offset)
            else:
                mname = ''
            newnames[offset] = mname

        # The second pass requires us to go through each of the new items and
        # extract each name into a dictionary of candidate names. These will
        # overwrite any of the default names that were determined in the first pass.
        original, candidates = {}, {}
        for offset, mptr, _ in newitems:
            if isinstance(mptr, (idaapi.tinfo_t, types.string)):
                has_name = interface.tinfo.parse(None, mptr, idaapi.PT_SIL|idaapi.PT_VAR) if isinstance(mptr, types.string) else False
                ti = mptr if isinstance(mptr, idaapi.tinfo_t) else interface.tinfo.parse(None, mptr, idaapi.PT_SIL|idaapi.PT_VAR)[-1] if has_name else interface.tinfo.parse(None, mptr, idaapi.PT_SIL)
                mname = interface.tinfo.parse(None, mptr, idaapi.PT_SIL|idaapi.PT_VAR|idaapi.PT_NDC)[0] if isinstance(mptr, types.string) and has_name else newnames[offset]
                originalname = mname or member.default_name(sptr, None, offset)
                original[offset] = newnames[offset] = originalname
                candidates.setdefault(originalname, []).append(offset)

            # We skip all anonymous members, so we only need to determine the default
            # name when there's a field with some type information to use.
            elif isinstance(mptr, idaapi.member_t):
                mname = '' if idaapi.is_special_member(mptr.id) else newnames[offset]
                originalname = mname or member.default_name(sptr, None, offset)
                original[offset] = newnames[offset] = originalname
                candidates.setdefault(mname, []).append(offset)

            # If we're mixing and matching types, then we only need to determine
            # the default name to assign.
            elif hasattr(idaapi, 'udm_t') and isinstance(mptr, idaapi.udm_t):
                mname = utils.string.of(mptr.name)
                originalname = mname or member.default_name(sptr, None, offset)
                original[offset] = newnames[offset] = originalname
                candidates.setdefault(mname, []).append(offset)

            # Check if the item is non-anonymous type by checking against an
            # integer. If it's not an integer, then we ensure it gets a name.
            elif not isinstance(mptr, types.integer):
                mname = member.default_name(sptr, None, offset)
                original[offset] = newnames[offset] = mname
                candidates.setdefault(mname, []).append(offset)
            continue

        # To avoid iterating through all the names within our structure (which
        # may be large), we now re-format all of our candidate names into "full"
        # structure member names. This way we can ask the disassembler if the
        # name is already being used and we only need to process as much data
        # as the number of members that we're being asked to assign to the slice.
        sname = internal.netnode.name.get(idaapi.ea2node(sptr.id))

        # A name is only in use if it belongs to a member that remains after
        # the selection is removed, so we ignore the selected ones' names.
        def Fconflict(sptr, name, selected=identifiers):
            '''Return the member with the specified `name` if it belongs to the structure `sptr` and is not `selected`.'''
            mptr = idaapi.get_member_by_name(sptr, utils.string.to(name))
            if mptr and mptr.id not in identifiers:
                return mptr
            return None

        # Now that we have all the candidate names, we start by figuring out which of our
        # names are duplicates that we can't use. Any candidate name that is associated
        # with more than one member offset is a duplicate name in the fields being added.
        iterable = ((mname, offsets, Fconflict(sptr, mname)) for mname, offsets in candidates.items())
        duplicates = {mname : offsets for mname, offsets, mptr in iterable if len(offsets) > 1 or mptr}

        # Last thing we need is a way to calculate the real offset for a member.
        frargs = idaapi.frame_off_args(fn) if fn else 0
        #calculate_offset = functools.partial(idaapi.soff_to_fpoff, fn)     # XXX: this can calculate fpoff incorrectly if the fpd is busted
        calculate_offset = lambda moff: offset - frargs if frargs <= offset else offset - fn.frsize

        # Now we can go through the list of duplicates, calculate a unique
        # name for the member, and then add it to the newnames dictionary.
        for mname, offsets in duplicates.items():
            for offset in offsets:
                oldname = newnames[offset]
                assert(oldname == mname)

                # Now we attempt to calculate the new name if a duplicate one was found. We
                # continue to suffix the member offset until the name is finally "unique".
                name, adjusted = mname, calculate_offset(offset) if fn else offset
                while name in candidates or Fconflict(sptr, name):
                    name = '_'.join([name, "{:X}".format(abs(adjusted))])
                newname = name

                # Update our newnames dictionar with the new name that we generated.
                newnames[offset] = newname
            continue

        # Now we'll do a final pass through all of the members so that we can
        # log what names we were able to use and what names were duplicates.
        for offset, mptr, _ in newitems:
            if isinstance(mptr, types.integer) or original[offset] == newnames[offset]:
                continue

            # We only need to log name changes for non-anonymous members.
            oldname, newname = original[offset], newnames[offset]
            if isinstance(mptr, idaapi.member_t):
                new_descr = "index {:d}".format(offset) if union(sptr) else "offset {:+#x}".format(base + offset)
                old_descr = "index {:d}".format(mptr.soff) if union(sptr) else "offset {:+#x}".format(base + mptr.soff)
                logging.warning(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Using alternative name \"{:s}\" for new member at {:s} of {:s} ({:#x}) as the member ({:#x}) at {:s} is currently using the requested name \"{:s}\".".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, utils.string.escape(newname, '"'), new_descr, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id, mptr.id, old_descr, utils.string.escape(oldname, '"')))

            elif isinstance(mptr, (idaapi.tinfo_t, types.string)):
                conflict = Fconflict(sptr, oldname)
                new_descr = "index {:d}".format(offset) if union(sptr) else "offset {:+#x}".format(base + offset)
                old_descr = "member ({:#x}) at {:s} is currently using the requested name \"{:s}\"".format(conflict.id, "index {:d}".format(conflict.soff) if union(sptr) else "offset {:+#x}".format(base + conflict.soff), utils.string.escape(oldname, '"')) if conflict else "original name \"{:s}\" is currenty being used".format(utils.string.escape(oldname, '"'))
                logging.warning(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Using alternative name \"{:s}\" for new member at {:s} of {:s} ({:#x}) as the {:s}.".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, utils.string.escape(newname, '"'), new_descr, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id, old_descr))

            elif hasattr(idaapi, 'udm_t') and isinstance(mptr, idaapi.udm_t):
                conflict = Fconflict(sptr, oldname)
                new_descr = "index {:d}".format(offset) if union(sptr) else "offset {:+#x}".format(base + offset)
                old_descr = "member ({:#x}) at {:s} is currently using the requested name \"{:s}\"".format(conflict.id, "index {:d}".format(conflict.soff) if union(sptr) else "offset {:+#x}".format(base + conflict.soff), utils.string.escape(oldname, '"')) if conflict else "original name \"{:s}\" is currenty being used".format(utils.string.escape(oldname, '"'))
                logging.warning(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Using alternative name \"{:s}\" for new member at {:s} of {:s} ({:#x}) as the {:s}.".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, utils.string.escape(newname, '"'), new_descr, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id, old_descr))

            elif not isinstance(mptr, types.integer):
                conflict = Fconflict(sptr, oldname)
                new_descr = "index {:d}".format(offset) if union(sptr) else "offset {:+#x}".format(base + offset)
                old_descr = "member ({:#x}) at {:s} is currently using the requested name \"{:s}\"".format(conflict.id, "index {:d}".format(conflict.soff) if union(sptr) else "offset {:+#x}".format(base + conflict.soff), utils.string.escape(oldname, '"')) if conflict else "original name \"{:s}\" is currenty being used".format(utils.string.escape(oldname, '"'))
                logging.warning(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Using alternative name \"{:s}\" for new member at {:s} of {:s} ({:#x}) as the {:s}.".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, utils.string.escape(newname, '"'), new_descr, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id, old_descr))
            continue

        # If we're using a union, we need some way to identify each member since removing a
        # member changes the index and reorders things. I tried snagging the member_t.soff,
        # but it didn't seem to work. So instead, we grab the id and look it up every time.
        if union(sptr):
            res = 0
            for packed in map(idaapi.get_member_by_id, identifiers):
                if not packed:
                    continue

                # Unpack the member using its identifier and smoke-check the structure that owns it.
                mptr, fullname, owner = packed
                ok = owner.id == sptr.id and idaapi.del_struc_member(sptr, mptr.soff)

                # If the identifier didn't match, then the identifer we used returned the
                # wrong structure somehow. This warrants an exception, but we're in the
                # process of modifying the structure and we need to finish our changes.
                if not ok and owner.id != sptr.id:
                    logging.warning(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : The {:s} owning the member ({:#x}) at {:s} that is attempting to be removed does not actually belong to us and may result in fatal error.".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', mptr.id, "index {:d}".format(mptr.soff) if union(sptr) else "offset {:+#x}".format(base + offset)))

                # Now we can attempt to remove the damned thing.
                res += 1 if ok else 0

            count = res

        # Now, since we've extracted all of the packed information and references for the old
        # items, we can delete the entire range in preparation to adjust the structure size.
        else:
            iterable = (mptr for _, mptr in selected if isinstance(mptr, idaapi.member_t))

            # A member without a size is only removed past its offset.
            stop = right + 1 if any(mptr.soff == mptr.eoff == right for mptr in iterable) else right
            count = idaapi.del_struc_members(sptr, left, stop) if olditems else 0
        errors = {} if count == len(olditems) else {offset : idaapi.get_member(sptr, offset) for offset in olditems}

        # If we collected any errors, then here's where we'll expose our failures to the user.
        if errors:
            for offset, mptr in selected:
                if errors.get(offset):
                    logging.critical(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to remove the selected member ({:#x}) from {:s} of {:s} for replacement.".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, mptr.id, "index {:d}".format(mptr.soff) if union(sptr) else "offset {:+#x}".format(base + offset), 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure'))
                continue

        # If we didn't remove all of the items that we expected, then we should prolly bail.
        # FIXME: We should probably revert and restore the olditems that we've already partially removed.
        if count != len(olditems):
            raise E.DisassemblerError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Expected to remove {:d} member{:s}, but {:d} were removed.".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, len(olditems), '' if len(olditems) == 1 else 's', count))

        # Now we need to figure out whether we're growing the structure, or shrinking it.
        size, delta = idaapi.get_struc_size(sptr), 0 if union(sptr) else newsize - oldsize

        # A member without a size at the end of the structure also gets moved.
        if delta and (left < size or idaapi.get_member(sptr, left)) and not idaapi.expand_struc(sptr, left, delta):
            raise E.DisassemblerError(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to {:s} the size of the structure by {:d} byte{:s} at offset {:+#x}.".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, 'decrease' if delta < 0 else 'increase', abs(delta), '' if abs(delta) == 1 else 's', left))

        # If we shifted any of the members, then we need to add them to our
        # olditems list if we still want to track their references.
        midx = idaapi.get_next_member_idx(sptr, left)
        if delta > 0 and 0 <= midx:
            iterable = (sptr.members[idx] for idx in range(midx, sptr.memqty))
            olditems.update({mptr.soff : member.packed(base + (0 if mptr.props & idaapi.MF_UNIMEM else mptr.soff), mptr) for mptr in iterable})

        # That should do it.. So, we should only need to add the newitems to the structure.
        results, oldsize = [], idaapi.get_struc_size(sptr)
        for offset, item, packed in newitems:
            opinfo, flag, nbytes, _, _ = packed

            # Skip the member if it's just empty space.
            if isinstance(item, types.integer):
                logging.debug(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Skipping {!r} byte{:s} of space at {:s} of {:s}.".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, nbytes, '' if nbytes == 1 else 's', "index {:d}".format(offset) if union(sptr) else "offset {:+#x}".format(base + offset), 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure'))
                err, position = idaapi.STRUC_ERROR_MEMBER_OK, offset

            # Otherwise add it using the attributes that were packed into newitems.
            else:
                position = sptr.memqty if union(sptr) else offset
                logging.debug(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Adding member at {:s} as {:d} byte{:s} of space with the specified flags ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, "index {:d}".format(offset) if union(sptr) else "offset {:+#x}".format(base + offset), nbytes, '' if nbytes == 1 else 's', flag))

                # A union member can only be appended, using an offset of 0.
                err = idaapi.add_struc_member(sptr, utils.string.to(newnames[offset]), 0 if union(sptr) else position, flag, opinfo, nbytes)

            # Immediately rip the identifier out of the member if we were able to add it to the
            # structure/union succesfully. Apparently, the mptr (member_t) can completely go out
            # of scope for no good reason (whatsoever) while we're processing the new items list.
            if err == idaapi.STRUC_ERROR_MEMBER_OK:
                mptr = idaapi.get_member(sptr, position)
                if err == idaapi.STRUC_ERROR_MEMBER_OK and mptr:
                    results.append((position, mptr.id, packed))
                continue

            # Check to see if we encountered an error of some sort while trying to add the member.
            error_description = {}
            error_description[idaapi.STRUC_ERROR_MEMBER_NAME] = 'a duplicate field name', "\"{:s}\"".format(utils.string.escape(newnames[offset], '"'))
            error_description[idaapi.STRUC_ERROR_MEMBER_OFFSET] = 'an invalid offset', "{:+#x}".format(offset)
            error_description[idaapi.STRUC_ERROR_MEMBER_SIZE] = 'an invalid field size', "{:d}".format(nbytes)
            error_description[idaapi.STRUC_ERROR_MEMBER_TINFO] = 'an invalid type id', "{:#x}".format(opinfo.tid if opinfo else idaapi.BADADDR)
            error_description[idaapi.STRUC_ERROR_MEMBER_STRUCT] = 'a bad structure identifier', "{:#x}".format(sptr.id)

            if err in error_description:
                reason, culprit = error_description[err]
                logging.warning(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Error ({:d}) adding member at {:s} of {:s} ({:#x}) due to {:s} ({:s}).".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, err, "index {:d}".format(offset) if union(sptr) else "offset {:+#x}".format(base + offset), 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id, reason, culprit))
            else:
                logging.warning(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Error ({:d}) while adding member at {:s} of {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, err, "index {:d}".format(offset) if union(sptr) else "offset {:+#x}".format(base + offset), 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id))
            continue

        # And now the very last thing we need to do is to update the member
        # with any metadata such as comments, type information, etc.
        for offset, id, packed in results:
            opinfo, flag, nbytes, tinfo, comments = packed

            # Grab the member using the identifer we saved when we first added each member.
            mptr_fullname_owner = idaapi.get_member_by_id(id)
            if mptr_fullname_owner:
                mptr, fullname, owner = idaapi.get_member_by_id(id)

            # If we couldn't find it via its identifier, then skip onto the next one.
            else:
                logging.warning(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Skipping the application of type information for the member ({:#x}) at {:s} due to its identifier being invalid.".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, id, "index {:d}".format(offset) if union(sptr) else "offset {:+#x}".format(base + offset)))
                continue

            # If the member doesn't belong to our structure/union at all, then ignore it and move on.
            if owner.id != sptr.id:
                logging.warning(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : The {:s} owning the member ({:#x}) at {:s} that is attempting to be removed does not actually belong to us ({:#x}) and will not have its type information copied.".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, 'union' if union(owner) else 'frame' if frame(owner) else 'structure', mptr.id, "index {:d}".format(mptr.soff) if union(sptr) else "offset {:+#x}".format(base + offset), sptr.id))
                continue

            # Apply any type information that we were able to snag to the newly
            # created member. We stray from the default `SET_MEMTI_COMPATIBLE`
            # to the `SET_MEMTI_USERTI` option to ensure it is user-specified.
            MS_xTYPE = idaapi.MS_0TYPE | idaapi.MS_1TYPE
            FF_xOFF = idaapi.FF_0OFF | idaapi.FF_1OFF

            # XXX: we should catch any exceptions raised here so that we don't
            #      interrupt the application of type information and other
            #      metadata to any missed members.
            if tinfo and tinfo.get_size() != idaapi.BADSIZE:
                setflags = getattr(idaapi, 'SET_MEMTI_USERTI', 0)
                res = member.set_typeinfo(mptr, tinfo, flags=setflags)

            # If we were given a reference, then removing its type normalizes
            # it to a pointer, so we also need to update its reference again.
            elif not tinfo and flag & MS_xTYPE == FF_xOFF:
                res = member.remove_typeinfo(mptr)
                interface.address.update_refinfo(mptr.id, flag)

            # If there wasn't any type information packed, then just remove it
            # so that the disassembler doesn't try to compiler-type it.
            elif not tinfo:
                res = member.remove_typeinfo(mptr)

            # If we hit this condition, then we were given a type but it has a
            # busted size and is completely invalid. So, let's complain bout it.
            else:
                logging.warning(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Refusing to update the type information for member ({:#x}) at {:s} of {:s} ({:#x}) with a type ({!s}) containing a bad size ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, mptr.id, "index {:d}".format(offset) if union(sptr) else "offset {:+#x}".format(base + offset), 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id, "{!s}".format(tinfo), tinfo.get_size()))

            # If the current one has a reference, then we need to reapply the
            # member opinfo since changing the type drops any reference info.
            if tinfo and flag & MS_xTYPE == FF_xOFF and not idaapi.set_member_type(sptr, mptr.soff, flag, opinfo, nbytes):
                logging.warning(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to reapply the reference information for the member ({:#x}) at {:s} of {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, mptr.id, "index {:d}".format(offset) if union(sptr) else "offset {:+#x}".format(base + offset), 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id))

            # Apply any comments that we might've needed to copy.
            for repeatable, string in enumerate(comments):
                if string and not idaapi.set_member_cmt(mptr, utils.string.to(string), repeatable):
                    logging.debug(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Unable to update member ({:#x}) at {:s} of {:s} ({:#x}) with {:s} comment \"{:s}\".".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, mptr.id, "index {:d}".format(offset) if union(sptr) else "offset {:+#x}".format(base + offset), 'union' if union(sptr) else 'frame' if frame(sptr) else 'structure', sptr.id, 'repeatable' if repeatable else 'non-repeatable', utils.string.escape(string, '"')))
                continue
            continue

        # XXX: The following logic updates any references that were made by the
        #      actions of this method. This is done by tracking the original
        #      references, stepping the auto-queue, and then distinguishing the
        #      members that gained or lost references. This allows us to whine
        #      to the user if a reference was lost, enabling us to output
        #      anything and everything that this action actually changed.

        # XXX: There's probably a huge performance cost to doing this, but I
        #      think  that it's important for us to output any references and
        #      such that were modified, so that way you can verify that an
        #      assignment did exactly what you intended it to do.

        # Flatten all of the references so that we can step the auto queue for them.
        iterable = (([id] * len(refs), refs) for offset, (id, refs) in references.items())
        old = {xfrm : id for id, (xfrm, xiscode, xtype) in itertools.chain.from_iterable(itertools.starmap(zip, iterable))}

        # Step the auto-queue for each of the addresses with the best available
        # api in case autoanalysis is turned off, so their references update.
        if hasattr(idaapi, 'auto_make_step'):
            [idaapi.auto_make_step(xfrm, idaapi.next_not_tail(xfrm)) for xfrm in old]

        elif hasattr(idaapi, 'auto_wait_range'):
            [idaapi.auto_wait_range(xfrm, idaapi.next_not_tail(xfrm)) for xfrm in old]

        # Next we'll grab all of the identifiers for the members we added, and use them
        # to filter the old references. This way we can filter those references and
        # identify which member the reference was moved to during our reassignment.
        name = naming.get(sptr)
        oldmembers = {id : (name, offset) for offset, (id, name, _, location, _, _) in olditems.items()}
        newmembers = {id : (member.get_name(id), offset) for offset, id, packed in results}
        oldmembers[sptr.id] = name, oldsize
        newmembers[sptr.id] = name, idaapi.get_struc_size(sptr)

        # If we shifted any of the old members, then include their references too.
        if delta > 0:
            newmembers.update({id : (name, offset + delta) for id, (name, offset) in oldmembers.items()})

        # Use the list of new members to grab the references that we stepped the auto-queue
        # for. This way we can compare both the new and old refs to verify they were applied.
        iterable = ((xfrm, interface.xref.of(xfrm, idaapi.XREF_ALL)) for xfrm in old)
        filtered = ((xfrm, {xto for xto, xiscode, xtype in refs if xto in newmembers}) for xfrm, refs in iterable)
        new = {xfrm : xtos for xfrm, xtos in filtered if xtos}

        # Now we can just take a union of the old and the new references
        # to figure out what has just transpired with regards to them.
        oldrefs, newrefs = ({ea for ea in refs} for refs in [old, new])
        for ea in oldrefs & newrefs:
            assert(new[ea])
            old_ea = old[ea]
            for new_ea in new[ea]:
                olditem, newitem = oldmembers[old[ea]], newmembers[new_ea]
                newname, newoffset = newitem
                oldname, oldoffset = olditem
                old_descr, new_descr = ("structure \"{:s}\"".format(utils.string.escape(name, '"')) if id == sptr.id else "field \"{:s}\" ({:+#x})".format(utils.string.escape(name, '"'), offset) for id, offset, name in zip([old_ea, new_ea], [oldoffset, newoffset], [oldname, newname]))
                logging.info(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Reference at address {:#x} has moved from {:s} to new {:s}.".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, ea, old_descr, new_descr))
            continue

        # Any old references that aren't in the new references have been lost. This
        # should actually never happen if the disassembler is working properly.
        for ea in oldrefs - newrefs:
            old_ea = old[ea]
            oldname, oldoffset = oldmembers[old[ea]]
            logging.warning(u"{:s}.layout_setslice({:#x}, {!s}, {:s}{:s}) : Reference at address {:#x} that was referencing {:s} \"{:s}\" ({:+#x}) was lost during assignment.".format('.'.join([__name__, cls.__name__]), sptr.id, slice_description, layout_description, offset_description, ea, 'structure' if old_ea == sptr.id else 'field', utils.string.escape(oldname, '"'), oldoffset))

        # Finally we can return everything that we've just removed back to the caller.
        iterable = (olditems[offset] for offset, _ in selected if offset in olditems)
        return [(mname, mtype, mlocation, mtypeinfo, mcomments) for mid, mname, mtype, mlocation, mtypeinfo, mcomments in iterable]

    @classmethod
    def format_error_add_member(cls, code):
        '''Return the specified error `code` as a tuple composed of the error name and its description.'''
        descriptions, names = {}, {getattr(idaapi, attribute) : attribute for attribute in dir(idaapi) if attribute.startswith('STRUC_ERROR_MEMBER_')}
        descriptions[idaapi.STRUC_ERROR_MEMBER_OK] = 'success'
        descriptions[idaapi.STRUC_ERROR_MEMBER_NAME] = 'duplicate field name'
        descriptions[idaapi.STRUC_ERROR_MEMBER_OFFSET] = 'specified offset already contains a member'
        descriptions[idaapi.STRUC_ERROR_MEMBER_SIZE] = 'invalid number of bytes'
        descriptions[idaapi.STRUC_ERROR_MEMBER_TINFO] = 'invalid type identifier'
        descriptions[idaapi.STRUC_ERROR_MEMBER_STRUCT] = 'invalid structure identifier'
        descriptions[idaapi.STRUC_ERROR_MEMBER_UNIVAR] = 'unions cannot contain a variable sized member'
        descriptions[idaapi.STRUC_ERROR_MEMBER_VARLAST] = 'unable to add a variable sized member at this offset'
        descriptions[idaapi.STRUC_ERROR_MEMBER_NESTED] = 'unable to recursively nest a structure'
        return names.get(code, ''), descriptions.get(code, '')

    @classmethod
    def add(cls, sptr, name, type, location, *offset):
        '''Add a member to the structure identified by `sptr` with the given `name`, `type`, and `location`.'''
        sptr = idaapi.get_struc(sptr.id if isinstance(sptr, structuretypes) else sptr)
        set_member_tinfo = idaapi.set_member_tinfo2 if idaapi.__version__ < 7.0 else idaapi.set_member_tinfo

        # First, we need to figure out the base offset in order to make sense of
        # the location. So, we grab the function and unpack the base if available.
        fn = interface.function.by_frame(sptr)
        [base] = map(int, offset) if offset else [interface.function.frame_disassembler_offset(fn) if fn and sptr.props & idaapi.SF_FRAME else 0]
        offset_description = ", {:#x}".format(base) if offset else ''

        # Now we need to make sense of the location we were given. This
        # is because the structure can also be a frame or a union, and
        # so we'll need to translate it to the real structure offset.
        is_union, is_frame, is_variable = union(sptr), sptr.props & idaapi.SF_FRAME, sptr.props & idaapi.SF_VAR

        index_or_offset = useroffset = int(location)
        userindex = realoffset = index_or_offset if is_union else index_or_offset - base
        realindex = userindex if userindex <= sptr.memqty else sptr.memqty
        location_description = "{:d}".format(userindex) if is_union else "{:#x}".format(useroffset)

        # Next we need to figure out the name. Similar to all names, the name is
        # "packed" so that adding a numeric suffix avoids a string concatenation.
        packedname = interface.tuplename(*name) if isinstance(name, types.ordered) else name or ''
        defaultname = member.default_name(sptr, None, realindex if is_union else realoffset)
        suffix = realindex if is_union else interface.function.frame_member_offset(fn, realoffset) if is_frame else useroffset
        name_description = "{!s}".format(tuple(name)) if isinstance(name, types.ordered) else "{!r}".format(name)

        # However, we need to check if the name is valid to determine if we need
        # to add a suffix, or use a default name for the field if we didn't get one.
        oldname = candidatename = packedname or defaultname
        while idaapi.get_member_by_name(sptr, utils.string.to(candidatename)):
            candidatename = "{:s}_{:X}".format(candidatename, abs(suffix))
        newname = candidatename

        # Figure out whether we're adding a pythonic type or we were given a tinfo_t. If
        # we were given a tinfo_t, then use its size to allocate a place in the structure.
        res = interface.tinfo.parse(None, type, idaapi.PT_SIL) if isinstance(type, types.string) else type
        type, tinfo, tdescr = ([None, res.get_size()], res, "{!s}".format(res)) if isinstance(res, idaapi.tinfo_t) else (res, None, "{!s}".format(res))
        flag, typeid, nbytes = interface.typemap.resolve(type if tinfo is None or 0 < tinfo.get_size() < idaapi.BADSIZE else None)
        opinfo = idaapi.opinfo_t()
        opinfo.tid = typeid
        type_description = "{!r}".format("{!s}".format(res)) if isinstance(res, idaapi.tinfo_t) else "{!s}".format(type)

        # Now we have all the things that can prevent us from adding a member. We have
        # a fix for the name, but we need to verify that there's enough space available.
        if is_union and 0 <= realindex < sptr.memqty:
            mptr = sptr.members[realindex]
            fullname = member.fullname(mptr)
            raise E.InvalidParameterError(u"{:s}.add({:#x}, {:s}, {!s}, {:s}{:s}) : Unable to add a member to the requested {:s} due to the index ({:d}) already being used by \"{:s}\" ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, name_description, type_description, location_description, offset_description, 'union' if is_union else 'frame' if is_frame else 'structure', realindex, fullname, mptr.id))

        # If it's not a union, then we need to check if it will overlap another. If the
        # member is zero-length'd, then check the whole structure size because it can
        # only be a variable-length member which fills up the entirety of the structure.
        elif not is_union and any(cls.overlaps(sptr, realoffset, realoffset + (nbytes if nbytes else idaapi.get_struc_size(sptr)))):
            left, right = realoffset, realoffset + (nbytes if nbytes else idaapi.get_struc_size(sptr))
            iterable = cls.overlaps(sptr, left, right)
            problems = [mptr.id for mowner, mindex, mptr in iterable]
            raise E.InvalidTypeOrValueError(u"{:s}.add({:#x}, {:s}, {!s}, {:s}{:s}) : Unable to add a member to the requested {:s} due to its boundaries ({:s}) overlapping with {:d} member{:s} ({:s}).".format('.'.join([__name__, cls.__name__]), sptr.id, name_description, type_description, location_description, offset_description, 'union' if is_union else 'frame' if is_frame else 'structure', interface.bounds_t(base + left, base + right), len(problems), '' if len(problems) == 1 else 's', ', '.join(map("{:#x}".format, problems))))

        # If we're adding a variable-length member to the end of a variable-length
        # structure, then we can't add anything past the last member without overlap.
        elif is_variable and not nbytes and realoffset >= idaapi.get_struc_size(sptr):
            left, right = realoffset, realoffset + idaapi.get_struc_size(sptr) + 1
            iterable = cls.overlaps(sptr, left, right)
            problems = [mptr.id for mowner, mindex, mptr in iterable]
            raise E.InvalidTypeOrValueError(u"{:s}.add({:#x}, {:s}, {!s}, {:s}{:s}) : Unable to add a member to the requested {:s} due to its boundaries ({:s}) overlapping with {:d} member{:s} ({:s}).".format('.'.join([__name__, cls.__name__]), sptr.id, name_description, type_description, location_description, offset_description, 'union' if is_union else 'frame' if is_frame else 'structure', interface.bounds_t(base + left, base + right), len(problems), '' if len(problems) == 1 else 's', ', '.join(map("{:#x}".format, problems))))

        # Our very last check ensures that we don't pass a negative value as a location
        # to the disassembler. Although the disassembler recognizes BADADDR, we don't
        # because we wouldn't be able to find the member after it's been added.
        elif (realindex < 0 if is_union else realoffset < 0):
            description = "the index ({:d}) being invalid".format(realindex) if is_union else "the offset ({:#x}) being outside the boundaries ({:s}) of the {:s}".format(useroffset, interface.bounds_t(base, base + idaapi.get_struc_size(sptr)), 'union' if is_union else 'frame' if is_frame else 'structure')
            raise E.InvalidParameterError(u"{:s}.add({:#x}, {:s}, {!s}, {:s}{:s}) : Unable to add the member to the requested {:s} ({:#x}) due to {:s}.".format('.'.join([__name__, cls.__name__]), sptr.id, name_description, type_description, location_description, offset_description, 'union' if is_union else 'frame' if is_frame else 'structure', sptr.id, description))

        # If we had to adjust the name of the new member, then we just need
        # to issue a warning so that the user knows the name was changed.
        elif oldname != newname:
            mptr = idaapi.get_member_by_name(sptr, utils.string.to(oldname))
            logging.warning(u"{:s}.add({:#x}, {:s}, {!s}, {:s}{:s}) : Using alternative name \"{:s}\" for new member at {!s} due to a member ({:#x}) at {!s} using the requested name \"{:s}\".".format('.'.join([__name__, cls.__name__]), sptr.id, name_description, type_description, location_description, offset_description, utils.string.escape(newname, '"'), "index {:d}".format(realindex) if is_union else "offset {:+#x}".format(base + realoffset), mptr.id, "index {:d}".format(mptr.soff) if is_union else "offset {:+#x}".format(mptr.soff + base), utils.string.escape(oldname, '"')))

        # Now that we've checked everything and complained about what we had to
        # fix, we can finally use the disassembler api to create the member.
        # The documentation says BADADDR should be used to add to the end of the
        # structure, but it seems that for unions only 0 works for it.
        res = idaapi.add_struc_member(sptr, utils.string.to(newname), 0 if is_union else realoffset, flag, opinfo, nbytes)
        if res != idaapi.STRUC_ERROR_MEMBER_OK:
            DisassemblerExceptionType = E.DuplicateItemError if res == idaapi.STRUC_ERROR_MEMBER_NAME else E.DisassemblerError
            error_name, error_description = cls.format_error_add_member(res)
            raise DisassemblerExceptionType(u"{:s}.add({:#x}, {:s}, {!s}, {:s}{:s}) : Unable to add a member to the requested {:s} due to error {:s}{:s}.".format('.'.join([__name__, cls.__name__]), sptr.id, name_description, type_description, location_description, offset_description, 'union' if is_union else 'frame' if is_frame else 'structure', error_name or "code {:d}".format(res), " ({:s})".format(error_description) if error_description else ''))

        # That should have done it, so we now need to return the newly created
        # member back to the caller. We accomplish this by trying to fetch the
        # member at the offset or index that it was supposed to be created at.
        mptr = idaapi.get_member(sptr, realindex if is_union else realoffset)
        if mptr is None:
            where = "index {:d}".format(realindex) if is_union else "offset {:#x}{:s}".format(realoffset, "{:+#x}".format(nbytes) if nbytes else '')
            raise E.MemberNotFoundError(u"{:s}.add({:#x}, {:s}, {!s}, {:s}{:s}) : Unable to find the recently created member \"{:s}\" at {!s} of the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, name_description, type_description, location_description, offset_description, utils.string.escape(newname, '"'), where, 'union' if is_union else 'frame' if is_frame else 'structure', sptr.id))

        # If we were given a signed integer, then use the signed type for each
        # of its elements so that the type information agrees with the flags.
        t, width = interface.typemap.inverted.get(flag & interface.typemap.FF_MASK, (None, 0))
        count, extra = divmod(nbytes, width) if width else (width, 0)
        signed = (t, -width) if tinfo is None else ()
        if signed and flag & idaapi.FF_SIGN and (t, -width) in interface.typemap.typeinfo_inverted:
            resolved = [signed, count] if nbytes > width else signed
            tinfo = interface.typemap.resolvetype(resolved)

        # If we were given a tinfo_t for the type, then we need to apply it to
        # the newly-created member. Our size should already be correct, so we
        # can just apply the typeinfo in a non-destructive (compatible) manner.
        res = idaapi.SMT_OK if tinfo is None else set_member_tinfo(sptr, mptr, mptr.soff, tinfo, idaapi.SET_MEMTI_COMPATIBLE)

        # If we couldn't apply the tinfo_t, then we need to complain. We can't
        # really remove the field we just created, because that would betray the
        # caller's request. So instead we log a critical error, since at least
        # the size of the member should be set to exactly what the user wanted.
        if res == idaapi.SMT_FAILED:
            where = "index {:d}".format(realindex) if is_union else "offset {:#x}{:s}".format(realoffset, "{:+#x}".format(nbytes) if nbytes else '')
            logging.fatal(u"{:s}.add({:#x}, {:s}, {!s}, {:s}{:s}) : Unable to apply the specified type to the new member \"{:s}\" at {:s} of the specified {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, name_description, type_description, location_description, offset_description, utils.string.escape(newname, '"'), where, 'union' if is_union else 'frame' if is_frame else 'structure', sptr.id))

        elif res not in {idaapi.SMT_OK, idaapi.SMT_KEEP}:
            error_name, error_description = member.format_error_typeinfo(res)
            logging.fatal(u"{:s}.add({:#x}, {:s}, {!s}, {:s}{:s}) : Unable to apply the specified type to the new member \"{:s}\" at {:s} of the specified {:s} ({:#x}) due to error {:s}{:s}.".format('.'.join([__name__, cls.__name__]), sptr.id, name_description, type_description, location_description, offset_description, utils.string.escape(newname, '"'), where, 'union' if is_union else 'frame' if is_frame else 'structure', sptr.id, error_name or "code {:d}".format(res), " ({:s})".format(error_description) if error_description else ''))

        # Our work is done, we can log our small success and update the
        # refinfo_t of the member in case it is actually necessary.
        refcount = interface.address.update_refinfo(mptr.id, flag)
        fullname, where = member.fullname(mptr), "index {:d}".format(realindex) if is_union else "offset {:#x}{:s}".format(base + realoffset, "{:+#x}".format(nbytes) if nbytes else '')
        logging.debug(u"{:s}.add({:#x}, {:s}, {!s}, {:s}{:s}) : Succesfully added member \"{:s}\" at {:s} of the specified {:s} ({:#x}){:s}.".format('.'.join([__name__, cls.__name__]), sptr.id, name_description, type_description, location_description, offset_description, utils.string.escape(fullname, '"'), where, 'union' if is_union else 'frame' if is_frame else 'structure', sptr.id, " ({:d} references)".format(refcount) if refcount > 0 else ''))

        # If we successfully grabbed the member, then we need to figure out its
        # actual index in the structure. Then we can return it all to the caller.
        mindex = cls.index(sptr, mptr)
        return sptr, mindex, mptr

####### The rest of this file contains only definitions of classes that may be instantiated.

class structure_t(object):
    """
    This object is an abstraction around an IDA structure type. This
    allows for one to treat an IDA structure as a regular python object.
    A number of methods and properties are provided in order to access
    certain attributes of the structure.

    To access the members belonging to the structure, one can use the
    ``.members`` property. This property is intended to be treated as an
    array in order to access the different elements available. This
    property also allows a user to create a new member or remove an
    already existing one.
    """
    __slots__ = ('__ptr__', '__name__', '__members__')

    def __init__(self, sptr, offset=0):
        Fis_typedef = operator.methodcaller('is_typedef') if hasattr(idaapi.tinfo_t, 'is_typedef') else operator.methodcaller('get_next_type_name')

        # If we weren't given the right type, then throw an exception to help.
        if not isinstance(sptr, (getattr(idaapi, 'struc_t', idaapi.tinfo_t), idaapi.tinfo_t, types.integer)):
            cls = self.__class__
            raise E.InvalidParameterError(u"{:s}({!s}, offset={:+#x}) : Unable to instantiate a structure using the provided type ({!s}).".format('.'.join([__name__, cls.__name__]), sptr, offset, sptr))

        # Use the type of our parameter in order to get a proper
        # struc_t. If we didn't get one, then we likely got an identifier
        # that we need to use with idaapi.get_struc to get our sptr.
        ti = idaapi.tinfo_t()
        if isinstance(sptr, idaapi.tinfo_t):
            ptr = interface.tinfo.copy(sptr)
        elif hasattr(idaapi, 'struc_t'):
            ptr = sptr if isinstance(sptr, idaapi.struc_t) else idaapi.get_struc(sptr)
        elif hasattr(ti, 'get_type_by_tid') and isinstance(sptr, types.integer) and ti.get_type_by_tid(sptr):
            ptr = ti
        else:
            ptr = None

        if ptr is None:
            cls = self.__class__
            raise E.StructureNotFoundError(u"{:s}({!s}, offset={:+#x}) : Unable to locate the structure with the specified parameter ({!s}).".format('.'.join([__name__, cls.__name__]), sptr, offset, sptr))

        # A typedef can't modify the members of the type that it refers to, so
        # we replace one with the type at the end of its chain before using it.
        if isinstance(ptr, idaapi.tinfo_t) and Fis_typedef(ptr):
            library, final = interface.tinfo.library(ptr), idaapi.tinfo_t()
            ordinal, name = ptr.get_final_ordinal(), ptr.get_final_type_name() or ''

            # The final type of a local typedef is found by its ordinal, and
            # the final type from a base library by its name in that library.
            if interface.tinfo.has_ordinal(ordinal, library):
                finalized = interface.tinfo.for_ordinal(ordinal, library)
            elif name and final.get_named_type(library, name):
                finalized = final
            else:
                finalized = ptr
            ptr = finalized

        # If it is a type but not a structure-like one, then we abort with an
        # exception due to this being the wrong API for that sorta stuff.
        if isinstance(ptr, idaapi.tinfo_t) and not ptr.is_udt():
            cls = self.__class__
            raise E.InvalidTypeOrValueError(u"{:s}({!s}, offset={:+#x}) : Unable to instantiate a structure using the provided type {!s} as it is not a structure, union, or a frame.".format('.'.join([__name__, cls.__name__]), sptr, offset, interface.tinfo.quoted(ptr)))

        # After we verified our parameter and got a proper type, then
        # grab the name using its id. We cache both the sptr and the
        # structure's name in case one of them changes. This way we
        # can figure out the other one in that situation.
        name = naming.get(ptr)
        self.__ptr__, self.__name__ = ptr, name

        # The final thing to do is instantiate the members property
        # so that users can interact with the structure members.
        self.__members__ = members_t(self, baseoffset=offset)

    @utils.multicase()
    def tag(self):
        '''Return a dictionary of the tags associated with the structure.'''
        owner = self.ptr
        if isinstance(owner, idaapi.tinfo_t):
            return internal.tags.typeinfo.get(owner)
        return internal.tags.structure.get(owner)
    @utils.multicase(key=types.string)
    @utils.string.decorate_arguments('key')
    def tag(self, key):
        '''Return the tag identified by `key` for the structure.'''
        cls, owner = self.__class__, self.ptr
        if isinstance(owner, idaapi.tinfo_t):
            res = internal.tags.typeinfo.get(owner)
            sid = interface.tinfo.identifier(owner)
        else:
            res = internal.tags.structure.get(owner)
            sid = owner.id

        if key in res:
            return res[key]
        elif key not in {'__name__'}:
            raise E.MissingTagError(u"{:s}({:#x}).tag({!r}) : Unable to read the non-existing tag named \"{:s}\" from the structure {:s}.".format('.'.join([__name__, cls.__name__]), sid, key, utils.string.escape(key, '"'), utils.string.repr(self.name)))
        return naming.get(owner) if naming.has(owner) else None
    @utils.multicase(key=types.string)
    @utils.string.decorate_arguments('key', 'value')
    def tag(self, key, value):
        '''Set the tag identified by `key` to `value` for the structure.'''
        owner = self.ptr
        if isinstance(owner, idaapi.tinfo_t):
            return internal.tags.typeinfo.set(owner, key, value)
        return internal.tags.structure.set(owner, key, value)
    @utils.multicase(key=types.string, none=types.none)
    @utils.string.decorate_arguments('key')
    def tag(self, key, none):
        '''Remove the tag identified by `key` from the structure.'''
        owner = self.ptr
        if isinstance(owner, idaapi.tinfo_t):
            return internal.tags.typeinfo.remove(owner, key, none)
        return internal.tags.structure.remove(owner, key, none)

    def destroy(self):
        '''Remove the structure from the database.'''
        owner, default = self.ptr, interface.tinfo.library()
        if isinstance(owner, idaapi.tinfo_t):
            cls, sid, til = self.__class__, interface.tinfo.identifier(owner), interface.tinfo.library(owner)
            ordinal, name = interface.tinfo.ordinal(owner), utils.string.of(owner.get_type_name() or '')
            if til.this != default.this:
                raise E.InvalidTypeOrValueError(u"{:s}({:#x}).destroy() : Refusing to delete the structure type {!s} as it belongs to the type library {!s} instead of the local types.".format('.'.join([__name__, cls.__name__]), sid, interface.tinfo.quoted(owner), interface.tinfo.format_library(til)))
            elif ordinal > 0:
                ok = idaapi.del_numbered_type(til, ordinal)
            elif name:
                ok = idaapi.del_named_type(til, name, idaapi.NTF_TYPE)
            else:
                raise E.InvalidTypeOrValueError(u"{:s}({:#x}).destroy() : Refusing to delete the structure type {!s} as it has no ordinal and no name in the type library {!s}.".format('.'.join([__name__, cls.__name__]), sid, interface.tinfo.quoted(owner), interface.tinfo.format_library(til)))
            if not ok:
                raise E.DisassemblerError(u"{:s}({:#x}).destroy() : Unable to delete the structure type{!s}{!s}{!s} from the type library {!s}.".format('.'.join([__name__, cls.__name__]), sid, " \"{:s}\"".format(utils.string.escape(name, '"')), " at the specified ordinal ({:d})".format(ordinal) if ordinal else '', '' if name or ordinal else " \"{:s}\"".format(interface.tinfo.quoted(owner)), interface.tinfo.format_library(til)))
            return True

        sid = owner.id
        name = utils.string.of(idaapi.get_struc_name(sid))
        if not idaapi.del_struc(owner):
            cls = self.__class__
            raise E.DisassemblerError(u"{:s}({:#x}).destroy() : Unable to delete the specified structure \"{!s}\" ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, utils.string.escape(name, '"'), sid))
        return True

    def field(self, offset):
        '''Return the member at the specified offset.'''
        return self.members.by_offset(offset + self.members.baseoffset)

    def contains(self, offset):
        '''Return whether the specified `offset` is contained by the structure.'''
        owner, res = self.ptr, self.members.baseoffset
        if isinstance(owner, idaapi.tinfo_t):
            return v9members.contains(owner, offset)
        return members.contains(owner, offset)

    def refs(self):
        '''Return the operand references from the database that reference this structure or its members.'''
        owner = self.ptr
        if isinstance(owner, idaapi.tinfo_t):
            return v9members.references(owner)
        return members.references(owner)

    def up(self):
        '''Return the structure members or references in the database that use this structure.'''
        result, owner = [], self.ptr
        result.extend(xref.structure(owner))
        return result

    ### Properties
    @property
    def ptr(self):
        '''Return the pointer of the ``idaapi.struc_t``.'''
        ptr, name = self.__ptr__, self.__name__

        # If the pointer has been deleted out from underneath us,
        # then we need to raise an exception to inform the user.
        if ptr is None:
            cls = self.__class__
            raise E.DisassemblerError(u"{:s}({!r}).ptr : The structure with the name (\"{:s}\") is currently unavailable and was likely removed from the database.".format('.'.join([__name__, cls.__name__]), name, utils.string.escape(name, '"')))

        else:
            owner = ptr

        # Grab the identifier from the ptr, which could be an `idaapi.tinfo_t`,
        # or an `idaapi.struc_t`. we check the type for `idaapi.tinfo_t` first,
        # otherwise we verify if our ptr is still within scope by verifying its
        # identifier. Otherwise, the `idaapi.struc_t` has been corrupted from
        # underneath us and we need to use the name we grabbed earlier to fetch.
        if isinstance(owner, idaapi.tinfo_t):
            identifier = interface.tinfo.identifier(owner)
        elif interface.node.identifier(owner.id):
            identifier = owner.id
        else:
            identifier = idaapi.get_struc_id(name)

        # Now we can check if we are okay with returning the owner. We also
        # update our cached name with whatever the current name is.
        if isinstance(owner, idaapi.tinfo_t):
            result, self.__name__ = owner, naming.get(owner)

        # This and the prior `interface.node.identifier` call is how we check
        # that the identifier from the `idaapi.struc_t` is not corrupted. This
        # can happen if there's an `idaapi.struc_t` that had its type deleted.
        elif identifier == owner.id:
            result, self.__name__ = owner, naming.get(identifier)

        # Otherwise, the `idaapi.struc_t` was corrupted and we need to use the
        # identifier we determined to attempt to grab a valid one. We don't need
        # to assign the name because we used it to get the structure identifier.
        else:
            result = self.__ptr__ = idaapi.get_struc(identifier)

        # Do one final check on our result to make sure that we actually
        # got something in case we're racing against SWIG's removal of it.
        if result:
            return result

        # This means that we lost the race against SWIG, and it scoped
        # out our result before we got a chance to actually use it...
        cls, sid = self.__class__, identifier
        raise E.DisassemblerError(u"{:s}({!r}).ptr : The structure with the name (\"{:s}\") is currently unavailable and was likely removed from the database.".format('.'.join([__name__, cls.__name__]), sid, utils.string.escape(name, '"')))

    @property
    def id(self):
        '''Return the identifier of the structure.'''
        owner = self.ptr
        if isinstance(owner, idaapi.tinfo_t):
            return interface.tinfo.identifier(owner)
        return owner.id
    @property
    def properties(self):
        '''Return the properties for the current structure.'''
        cls, owner = self.__class__, self.ptr
        if not isinstance(owner, idaapi.tinfo_t):
            return owner.props

        # Otherwise, try and get the details so we can get the alignment.
        udt, sid = idaapi.udt_type_data_t(), interface.tinfo.identifier(owner)
        if not owner.get_udt_details(udt):
            raise E.DisassemblerError(u"{:s}({:#x}).properties : Unable to get the details for the specified type {!s}.".format('.'.join([__name__, cls.__name__]), sid, interface.tinfo.quoted(owner)))
        sda = max(udt.sda, 1) - 1

        # Now we get the library information so we can check some of its flags.
        til, ordinal = interface.tinfo.library(owner), interface.tinfo.ordinal(owner)
        Fhas_union = operator.methodcaller('has_union') if hasattr(owner, 'has_union') else lambda ti: any(union(item.type) for item in udt)
        Fchoosable = idaapi.is_type_choosable if hasattr(idaapi, 'is_type_choosable') else utils.fconstant(True)

        # Then we try and simulate the structure properties with a type.
        SF_VAR = 1 if owner.is_varstruct() else 0                       # is variable size structure (varstruct)?
        SF_UNION = 2 if union(owner) else 0                             # is a union?  varunions are prohibited!
        SF_HASUNI = 4 if Fhas_union(owner) else 0                       # has members of type "union"?
        SF_NOLIST = 0 if Fchoosable(til, ordinal) else 8                # don't include in the chooser list
        SF_TYPLIB = 0x10 if owner.is_from_subtil() else 0               # the structure comes from type library
        SF_HIDDEN = 0                                                   # the structure is collapsed
        SF_FRAME = 0x40 if frame(owner) else 0                          # the structure is a function frame
        SF_ALIGN = (sda & 0x1F) * pow(2, 7)                             # alignment (shift amount: 0..31)
        SF_GHOST = 0                                                    # ghost copy of a local type
        SF_ASMTIL = 0                                                   # temporary: asmtil struct *-

        # Now we can gather than and union them together.
        flags = [
            SF_VAR, SF_UNION, SF_HASUNI, SF_NOLIST,
            SF_TYPLIB, SF_HIDDEN, SF_FRAME, SF_ALIGN,
            SF_GHOST, SF_ASMTIL
        ]
        return functools.reduce(operator.or_, flags, 0)

    @property
    def members(self):
        '''Return the members belonging to the structure.'''
        return self.__members__
    @members.setter
    def members(self, items):
        '''Assign the specified list of `items` as a slice to the structure.'''
        cls, owner, sid = self.__class__, self.ptr, self.id
        if not isinstance(items, (internal.types.list, members_t)):
            raise E.InvalidParameterError(u"{:s}({:#x}).members({!s}) : Unable to assign the specified parameter to the members due to being an unsupported type ({!s}).".format('.'.join([__name__, cls.__name__]), sid, "{:#x}".format(items.owner.id) if isinstance(items, members_t) else "{!r}".format(items), items.__class__))
        else:
            items = items[:]

        # Start out by figuring out how many elements we currently contain so
        # that we can make a slice object containing all of the members.
        count = v9members.count(owner) if isinstance(owner, idaapi.tinfo_t) else members.count(owner)
        index, offset = slice(0, count), self.offset

        # If the structure is a type, then we need to use the v9 namespace.
        if isinstance(owner, idaapi.tinfo_t):
            removed = v9members.layout_setslice(owner, index, items, 8 * offset)
            iterable = ((mname, mtype, mbitlocation, mtypeinfo) for mname, mtype, mbitlocation, mtypeinfo, mcomments in removed)
            iterable = ((mname, isinstance(mtype, structure_t), mtype, mbitlocation / 8, mtypeinfo) for mname, mtype, mbitlocation, mtypeinfo in iterable)
            iterable = ((mname, mtype - mtype.offset + int(mlocation) if is_structure else mtype, mlocation, mtypeinfo) for mname, is_structure, mtype, mlocation, mtypeinfo in iterable)
            return [(mname, mtype, mlocation, mtypeinfo) for mname, mtype, mlocation, mtypeinfo in iterable]

        # Otherwise we can use the old namespace to slice-assign the members.
        removed = members.layout_setslice(owner, index, items, offset)
        return [(mname, mtype, mlocation, mtypeinfo) for mname, mtype, mlocation, mtypeinfo, mcomments in removed]

    @property
    def name(self):
        '''Return the name of the structure.'''
        ptr = self.__ptr__

        # if there's no pointer, then use the name that we have cached, but
        # make sure we log a critical message for the user to freak out about.
        if ptr is None:
            cls, name = self.__class__, self.__name__
            logging.critical(u"{:s}({!r}).name : Returning the cached name (\"{:s}\") for a structure that is unavailable and was likely removed from the database.".format('.'.join([__name__, cls.__name__]), name, utils.string.escape(name, '"')))
            return name

        # otherwise we can extract the identifier and get the actual name, but
        # go figure that sometimes IDAPython will return None when the structure
        # was deleted, so we need to check what it actually gave us.
        owner = ptr
        res, sid = naming.get(owner), interface.tinfo.identifier(owner) if isinstance(owner, idaapi.tinfo_t) else owner.id
        if res is not None:
            self.__name__ = res
            return res

        # if the name is undefined, then we actually have to raise an exception.
        cls, name = self.__class__, self.__name__
        if name is None:
            raise E.DisassemblerError(u"{:s}({:#x}).name : The structure with the identifier ({:#x}) is currently unavailable and was likely removed from the database.".format('.'.join([__name__, cls.__name__]), sid, sid))

        # otherwise, we can return the one that's cached while logging a message.
        logging.critical(u"{:s}({!r}).name : Returning the cached name (\"{:s}\") for a structure that is unavailable and was likely removed from the database.".format('.'.join([__name__, cls.__name__]), name, utils.string.escape(name, '"')))
        return name

    @name.setter
    @utils.string.decorate_arguments('string')
    def name(self, string):
        '''Set the name of the structure to `string`.'''
        cls, owner = self.__class__, self.ptr
        sid = interface.tinfo.identifier(owner) if isinstance(owner, idaapi.tinfo_t) else owner.id

        # flatten a tuple into a single string, and then convert the specified
        # string into a format that the disassembler can handle.
        string = interface.tuplename(*string) if isinstance(string, types.ordered) else string
        ida_string = utils.string.to(string)

        # validate the name
        res = interface.name.identifier(ida_string[:] if ida_string else u'')
        if ida_string and ida_string != res:
            logging.info(u"{:s}({:#x}).name({!r}) : Stripping invalid chars from structure name \"{:s}\" resulted in \"{:s}\".".format('.'.join([__name__, cls.__name__]), sid, string, utils.string.escape(string, '"'), utils.string.escape(utils.string.of(res), '"')))
            ida_string = res

        # now we can set the name of the structure. after the name has been set,
        # though, we need to re-fetch the type from the type library.
        expected = ida_string
        if isinstance(owner, idaapi.tinfo_t):
            til, ordinal, name = interface.tinfo.library(owner), interface.tinfo.ordinal(owner), naming.get(owner) or owner.get_type_name()
            if not any([ordinal, name]):
                raise E.LocalTypeNotFoundError(u"{:s}({:#x}).name({!r}) : Refusing request to change the name for the type {!s} to \"{:s}\" due to a missing ordinal ({:d}) and name ({!r}).".format('.'.join([__name__, cls.__name__]), sid, string, interface.tinfo.quoted(owner), utils.string.escape(expected, '"'), ordinal, name))

            # if the current name matches the expected name, then we don't have
            # to do anything and can just abort what we were doing.
            elif name == expected:
                return expected

            oldname = naming.set(owner, expected) if expected else naming.remove(owner)

            # we got an ordinal, so we can use that to get the new type.
            if ordinal:
                newowner = interface.tinfo.for_ordinal(ordinal, til)

            # if the old name still exists, then renaming has failed.
            elif interface.tinfo.has_name(name):
                newowner = owner

            # if the new name exists, then we succeeded at renaming and need to
            # use the new name to grab the new type.
            elif interface.tinfo.has_name(expected):
                newowner = interface.tinfo.for_name(expected)

            # any other case confuses us, so we need to quickly abort.
            else:
                raise E.LocalTypeNotFoundError(u"{:s}({:#x}).name({!r}) : Unable to find a matching local type with the original name \"{:s}\" or the changed name \"{:s}\".".format('.'.join([__name__, cls.__name__]), sid, string, utils.string.escape(oldname, '"'), utils.string.escape(expected, '"')))

            # if the rename was successful and we found the new type, then we
            # need to update our "ptr" attribute with the new renamed type and
            # grab the name that was assigned from it.
            self.__ptr__ = newowner
            assigned = naming.get(newowner) or ''

        # otherwise we're dealing with a `struc_t` which doesn't store a name
        # that we need to refresh due to using an identifier exclusively.
        else:
            oldname = naming.set(owner, expected) if expected else naming.remove(owner)
            assigned = naming.get(owner) or ''

        # if we successfully assigned the new name, then we need to update our
        # cached name with it prior to returning the old name.
        if not expected or assigned == expected:
            self.__name__ = assigned
            return oldname

        # if they didn't match, then log a warning and return what was assigned.
        logging.warning(u"{:s}({:#x}).name({!r}) : The name \"{:s}\" that was assigned to the structure does not match what was requested ({:s}).".format('.'.join([__name__, cls.__name__]), sid, string, utils.string.escape(utils.string.of(assigned), '"'), utils.string.repr(expected)))
        return assigned

    @property
    def comment(self, repeatable=True):
        '''Return the repeatable comment for the structure.'''
        owner = self.ptr
        res = comment.get(owner, repeatable)
        return res or comment.get(self, not repeatable)
    @comment.setter
    @utils.string.decorate_arguments('value')
    def comment(self, value, repeatable=True):
        '''Set the repeatable comment for the structure to `value`.'''
        owner = self.ptr
        sid = interface.tinfo.identifier(owner) if isinstance(owner, idaapi.tinfo_t) else owner.id

        # update the comment or remove it depending on the value.
        res = comment.set(owner, value, repeatable) if value else comment.remove(owner, repeatable)

        # verify the comment was actually assigned, and return the old value.
        assigned = comment.get(owner, repeatable)
        if utils.string.of(assigned) != utils.string.of(value or ''):
            cls = self.__class__
            logging.info(u"{:s}({:#x}).comment(..., repeatable={!s}) : The comment ({:s}) that was assigned to the structure does not match what was requested ({:s}).".format('.'.join([__name__, cls.__name__]), sid, repeatable, utils.string.repr(utils.string.of(assigned)), utils.string.repr(value or '')))
        return res

    @property
    def alignment(self):
        '''Return the alignment of the structure.'''
        cls, owner, shift = self.__class__, self.ptr, pow(2, 7)
        if not isinstance(owner, idaapi.tinfo_t):
            res, _ = divmod(owner.props & idaapi.SF_ALIGN, shift)
            return pow(2, res)

        udt = idaapi.udt_type_data_t()
        if not owner.get_udt_details(udt):
            sid = interface.tinfo.identifier(owner)
            raise E.DisassemblerError(u"{:s}({:#x}).alignment : Unable to get the details for the specified type {!s}.".format('.'.join([__name__, cls.__name__]), sid, interface.tinfo.quoted(owner)))

        res = max(udt.sda, 1) - 1
        return pow(2, res)

    @alignment.setter
    def alignment(self, size):
        '''Modify the alignment of the structure to the specifyed `size`.'''
        cls, owner, shift = self.__class__, self.ptr, pow(2, 7)
        alignment, name = int(size), naming.get(owner)

        # If there's no way to modify the alignment, then abort everything here.
        if isinstance(owner, idaapi.tinfo_t) and not hasattr(owner, 'set_udt_alignment'):
            raise E.UnsupportedVersion(u"{:s}({!r}).alignment({!s}) : Modifying the alignment of a local type is not supported by your version of the disassembler ({!s}).".format('.'.join([__name__, cls.__name__]), name, size, idaapi.__version__))

        # If we are processing an `idaapi.tinfo_t`, then we need to get the
        # alignment and other things using an `idaapi.udt_type_data_t`.
        elif isinstance(owner, idaapi.tinfo_t):
            udt = idaapi.udt_type_data_t()
            sid = interface.tinfo.identifier(owner)

            # Get the details, and then use them to get the alignment.
            if not owner.get_udt_details(udt):
                raise E.DisassemblerError(u"{:s}({:#x}).alignment({!s}) : Unable to get the details for the specified type {!s}.".format('.'.join([__name__, cls.__name__]), sid, size, interface.tinfo.quoted(owner)))
            res = max(udt.sda, 1) - 1

            # Figure out which power of 2 we want to set the alignment to.
            e = math.floor(math.log(alignment, 2)) if alignment > 0 else 0
            if alignment and pow(2, math.trunc(e)) != alignment:
                raise E.InvalidParameterError(u"{:s}({:#x}).alignment({!s}) : Unable to change the alignment ({:+d}) for structure \"{:s}\" to an amount ({:d}) that is not a power of 2.".format('.'.join([__name__, cls.__name__]), sid, size, pow(2, res), utils.string.escape(name, '"'), alignment))

            # Verify that the byte alignment we were given is a valid one.
            elif not (0 <= math.trunc(e) < 32):
                raise E.InvalidTypeOrValueError(u"{:s}({:#x}).alignment({!s}) : The requested alignment ({:+d}) for structure \"{:s}\" cannot be {:s} than {:s}.".format('.'.join([__name__, cls.__name__]), sid, size, pow(2, math.trunc(e)), utils.string.escape(name, '"'), 'smaller' if math.trunc(e) < 32 else 'larger', "{:d}".format(pow(2, 0 if math.trunc(e) < 32 else 31))))

            # Now we can set the alignment to the exponent that we calculated.
            ok = owner.set_udt_alignment(1 + math.trunc(e) if alignment else math.trunc(e))
            if ok != idaapi.TERR_OK:
                errname, errdesc = interface.tinfo.format_type_error(ok)
                description = "{:s} ({:s})".format(errname, errdesc) if errname and errdesc else errname if errname else "({:d})".format(ok)
                raise E.DisassemblerError(u"{:s}({:#x}).alignment({!s}) : Unable to set the alignment for structure \"{:s}\" to the specified power of 2 ({:d}) due to error {!s}.".format('.'.join([__name__, cls.__name__]), sid, size, utils.string.escape(name, '"'), math.trunc(e), description))

            return pow(2, res)

        # Otherwise, we get and set the alignment for an `idaapi.struc_t`.
        res, _ = divmod(owner.props & idaapi.SF_ALIGN, shift)
        sid, e = owner.id, math.floor(math.log(alignment, 2)) if alignment else 0
        if pow(2, math.trunc(e)) != alignment:
            raise E.InvalidParameterError(u"{:s}({:#x}).alignment({!s}) : Unable to change the alignment ({:+d}) for structure \"{:s}\" to an amount ({:d}) that is not a power of 2.".format('.'.join([__name__, cls.__name__]), sid, size, pow(2, res), utils.string.escape(name, '"'), alignment))
        elif not (0 <= math.trunc(e) < 32):
            raise E.InvalidTypeOrValueError(u"{:s}({:#x}).alignment({!s}) : The requested alignment ({:+d}) for structure \"{:s}\" cannot be {:s} than {:s}.".format('.'.join([__name__, cls.__name__]), sid, size, pow(2, math.trunc(e)), utils.string.escape(name, '"'), 'smaller' if math.trunc(e) < 32 else 'larger', "{:d}".format(pow(2, 0 if math.trunc(e) < 32 else 31))))
        elif not idaapi.set_struc_align(owner, math.trunc(e)):
            raise E.DisassemblerError(u"{:s}({:#x}).alignment({!s}) : Unable to set the alignment for structure \"{:s}\" to the specified power of 2 ({:d}).".format('.'.join([__name__, cls.__name__]), sid, size, utils.string.escape(name, '"'), math.trunc(e)))
        return pow(2, res)

    @property
    def size(self):
        '''Return the size of the structure.'''
        owner = self.ptr
        if isinstance(owner, idaapi.tinfo_t):
            return interface.tinfo.size(owner)
        return idaapi.get_struc_size(owner)
    @size.setter
    def size(self, size):
        '''Expand the structure to the new `size` that is specified.'''
        cls, owner = self.__class__, self.ptr
        sid = interface.tinfo.identifier(owner) if isinstance(owner, idaapi.tinfo_t) else owner.id

        # If there is no easy way to expand the size of a type, then abort it.
        if isinstance(owner, idaapi.tinfo_t) and not hasattr(owner, 'expand_udt'):
            raise E.UnsupportedVersion(u"{:s}({:#x}).size({!s}) : Modifying the size of a local type is not supported by your version of the disassembler ({!s}).".format('.'.join([__name__, cls.__name__]), sid, size, idaapi.__version__))

        # If we were given an `idaapi.tinfo_t`, then we need to grab its size,
        # and then resize it. We also grab the structure name so we can log it.
        elif isinstance(owner, idaapi.tinfo_t):
            res, name = interface.tinfo.size(owner), naming.get(owner)

            # Now we calculate the delta size, and then resize the thing.
            before, after = v9members.index_before(owner, 0), v9members.index_after(owner, 0)
            ok = owner.expand_udt(after if size < res else before, size - res, 0)
            if ok != idaapi.TERR_OK:
                errname, errdesc = interface.tinfo.format_type_error(ok)
                description = "{:s} ({:s})".format(errname, errdesc) if errname and errdesc else errname if errname else "({:d})".format(ok)
                raise E.DisassemblerError(u"{:s}({:#x}).size({:#x}) : Unable to resize structure \"{:s}\" from {:#x} bit{:s} to {:#x} bit{:s} due to error {!s}.".format('.'.join([__name__, cls.__name__]), sid, size, utils.string.escape(name, '"'), res, '' if res == 1 else 's', size, '' if size == 1 else 's', description))

            # Verify that the size was changed correctly.
            new = interface.tinfo.size(owner)
            if new != size:
                logging.warning(u"{:s}({:#x}).size({:#x}) : The size ({:#x}) that was assigned to structure \"{:s}\" does not match what was requested ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, size, new, utils.string.escape(name, '"'), size))
            return res

        # First check that the identifier is pointing to a valid structure.
        if not idaapi.get_struc(sid):
            raise E.StructureNotFoundError(u"{:s}({:#x}).size({:#x}) : Unable to find a structure using the specified identifier ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, size, sid))

        # Then we can grab the original structure size and name. We use the size
        # to calculate the difference between the current and desired size.
        res, name = idaapi.get_struc_size(owner), naming.get(owner)
        if not idaapi.expand_struc(owner, 0, size - res, True):
            raise E.DisassemblerError(u"{:s}({:#x}).size({:#x}) : Unable to resize structure \"{:s}\" from {:#x} byte{:s} to {:#x} byte{:s}.".format('.'.join([__name__, cls.__name__]), sid, size, utils.string.escape(name, '"'), res, '' if res == 1 else 's', size, '' if size == 1 else 's'))

        # Afterwards, we just need to verify the size was correctly updated.
        new = idaapi.get_struc_size(owner)
        if new != size:
            logging.warning(u"{:s}({:#x}).size({:#x}) : The size ({:#x}) that was assigned to structure \"{:s}\" does not match what was requested ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, size, new, utils.string.escape(name, '"'), size))
        return res

    @property
    def offset(self):
        '''Return the base offset of the structure.'''
        return self.members.baseoffset
    @offset.setter
    def offset(self, offset):
        '''Set the base offset of the structure to `offset`.'''
        res, self.members.baseoffset = self.members.baseoffset, offset
        return res
    @property
    def index(self):
        '''Return the index of the structure.'''
        owner = self.ptr
        if isinstance(owner, idaapi.tinfo_t):
            return interface.tinfo.ordinal(owner)
        return idaapi.get_struc_idx(self.id)
    @index.setter
    def index(self, index):
        '''Set the index of the structure to `idx`.'''
        cls, owner = self.__class__, self.ptr
        sid = interface.tinfo.identifier(owner) if isinstance(owner, idaapi.tinfo_t) else owner.id

        # if we're not using a structured type, then there's no way to change
        # the ordinal number to something else. so here we need to totally bail.
        if isinstance(owner, idaapi.tinfo_t):
            name, ordinal = naming.get(owner), interface.tinfo.ordinal(owner)
            raise E.InvalidTypeOrValueError(u"{:s}({:#x}).index({:+d}) : Unable to change the index ({:+d}) for structure \"{:s}\" to the specified index ({:d}).".format('.'.join([__name__, cls.__name__]), sid, index, ordinal, utils.string.escape(name, '"'), index))

        # First we ensure that the identifier is pointing to a valid structure.
        if not idaapi.get_struc(sid):
            raise E.StructureNotFoundError(u"{:s}({:#x}).index({:+d}) : Unable to find a structure using the specified identifier ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, index, sid))

        # now we can change the index for the structure.
        res, name = idaapi.get_struc_idx(sid), naming.get(owner)
        if not idaapi.set_struc_idx(owner, index):
            raise E.DisassemblerError(u"{:s}({:#x}).index({:+d}) : Unable to modify the index of structure \"{:s}\" from {:d} to index {:d}.".format('.'.join([__name__, cls.__name__]), sid, index, utils.string.escape(name, '"'), res, index))

        new = idaapi.get_struc_idx(sid)
        if new != index:
            logging.info(u"{:s}({:#x}).index({:+d}) : The index that the structure was moved to ({:#x}) does not match what was requested ({:d}).".format('.'.join([__name__, cls.__name__]), sid, index, new, index))
        return res
    @property
    def ordinal(self):
        '''Return the ordinal number of the structure within the current type library.'''
        owner = self.ptr
        if isinstance(owner, idaapi.tinfo_t):
            return interface.tinfo.ordinal(owner)
        return max(0, owner.ordinal)

    @property
    def typeinfo(self):
        '''Return the type information of the current structure.'''
        cls, owner = self.__class__, self.ptr
        sid = interface.tinfo.identifier(owner) if isinstance(owner, idaapi.tinfo_t) else owner.id

        # If our backing type is an `idaapi.tinfo_t` then we can just return it.
        if isinstance(owner, idaapi.tinfo_t):
            return interface.tinfo.copy(owner)

        # An `idaapi.struc_t` is synced with the local types, we need its name.
        name = naming.get(owner)
        if not has(sid):
            raise E.MissingTypeOrAttribute(u"{:s}({:#x}).typeinfo : Unable to determine the type information for the structure as its identifier ({:#x}) no longer belongs to a structure.".format('.'.join([__name__, cls.__name__]), sid, sid))
        elif interface.tinfo.has_name(name):
            ti = interface.tinfo.for_name(name)
        elif owner.ordinal > 0 and interface.tinfo.has_ordinal(owner.ordinal):
            ti = interface.tinfo.for_ordinal(owner.ordinal)
        else:
            ti = address.type(sid)

        # If there was no type information found for the structure, then raise
        # an exception since structures _are_ types and should never fail.
        if ti is None:
            raise E.MissingTypeOrAttribute(u"{:s}({:#x}).typeinfo : Unable to determine the type information for structure \"{:s}\".".format('.'.join([__name__, cls.__name__]), sid, utils.string.escape(name, '"')))

        # Otherwise it worked and we can return it to the caller.
        return ti
    @typeinfo.setter
    def typeinfo(self, info):
        '''Sets the type information of the current structure to `info`.'''
        cls, owner = self.__class__, self.ptr
        sid = interface.tinfo.identifier(owner) if isinstance(owner, idaapi.tinfo_t) else owner.id

        # A value that is neither a declaration nor a type is never parsed or
        # applied, so both backings report it as an unsupported type up front.
        if not isinstance(info, (idaapi.tinfo_t, types.string)):
            raise E.InvalidTypeOrValueError(u"{:s}({:#x}).typeinfo({!s}) : Unable to assign an unsupported type ({!s}) to the type information for the structure.".format('.'.join([__name__, cls.__name__]), sid, info if info is None else utils.string.repr(info), info.__class__))

        # If our backing type is an `idaapi.tinfo_t`, then we need to parse info
        # to a type, and then we can deserialize from it, and then return it.
        elif isinstance(owner, idaapi.tinfo_t):
            til, name, oldtype = interface.tinfo.library(owner), naming.get(owner), interface.tinfo.copy(owner)
            newtype = info if isinstance(info, idaapi.tinfo_t) else interface.tinfo.parse(til, info, idaapi.PT_SIL)
            if newtype is None:
                raise E.InvalidTypeOrValueError(u"{:s}({:#x}).typeinfo({!s}) : Unable to parse the specified type declaration ({!s}) into a valid type.".format('.'.join([__name__, cls.__name__]), sid, utils.string.repr(info), utils.string.repr(info)))
            raise E.DisassemblerError(u"{:s}({:#x}).typeinfo({!s}) : Unable to apply the specified `{:s}` to structure \"{:s}\" from the type library {!s}.".format('.'.join([__name__, cls.__name__]), sid, utils.string.repr(info), utils.pycompat.fullname(idaapi.tinfo_t), utils.string.escape(name, '"'), interface.tinfo.format_library(til)))

        # XXX: this property being assigned doesn't make sense... but it's a
        #      remnant leftover from older versions of the disassembler. Perhaps
        #      this should be culled from this class entirely...
        newtype = info if isinstance(info, idaapi.tinfo_t) else interface.tinfo.parse(None, info, idaapi.PT_SIL)

        # A declaration that couldn't be parsed is reported as a parsing error.
        if newtype is None:
            raise E.InvalidTypeOrValueError(u"{:s}({:#x}).typeinfo({!s}) : Unable to apply the specified type declaration ({!s}) to the given type ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, utils.string.repr(info), utils.string.repr(info), sid))

        # Otherwise, raise without applying the type. The disassembler refuses
        # to apply it to a structure, but stores an anonymous one anyway.
        name = naming.get(owner)
        raise E.DisassemblerError(u"{:s}({:#x}).typeinfo({!s}) : Unable to apply `{:s}` to structure \"{:s}\".".format('.'.join([__name__, cls.__name__]), sid, utils.string.repr(info), utils.pycompat.fullname(idaapi.tinfo_t), utils.string.escape(name, '"')))

    @property
    def realbounds(self):
        owner = self.ptr
        if isinstance(owner, idaapi.tinfo_t):
            return interface.bounds_t(0, interface.tinfo.size(owner))
        return interface.bounds_t(0, idaapi.get_struc_size(owner))

    @property
    def bounds(self):
        '''Return the boundaries of the entire structure.'''
        bounds, base = self.realbounds, self.members.baseoffset
        return operator.add(bounds, base)

    @property
    def location(self):
        '''Return the location of the entire structure.'''
        owner, offset = self.ptr, self.members.baseoffset
        if isinstance(owner, idaapi.tinfo_t):
            return interface.location_t(offset, interface.tinfo.size(owner))
        return interface.location_t(offset, idaapi.get_struc_size(owner))

    ### Private methods
    def __str__(self):
        '''Render the current structure in a readable format.'''
        sid, name, offset, size, comment, tag = self.id, self.name, self.offset, self.size, self.comment or '', self.tag()
        return "<class '{:s}' name={!s}{:s} size={:#x}>{:s}".format('union' if union(self.ptr) else 'structure', utils.string.repr(name), (" offset={:#x}".format(offset) if offset != 0 else ''), size, " // {!s}".format(utils.string.repr(tag) if '\n' in comment else utils.string.to(comment)) if comment else '')

    def __unicode__(self):
        '''Render the current structure in a readable format.'''
        sid, name, offset, size, comment, tag = self.id, self.name, self.offset, self.size, self.comment or '', self.tag()
        return u"<class '{:s}' name={!s}{:s} size={:#x}>{:s}".format('union' if union(self.ptr) else 'structure', utils.string.repr(name), (" offset={:#x}".format(offset) if offset != 0 else ''), size, " // {!s}".format(utils.string.repr(tag) if '\n' in comment else utils.string.to(comment)) if comment else '')

    def __repr__(self):
        return u"{!s}".format(self)

    def __getattr__(self, name):
        return getattr(self.members, name)

    def __contains__(self, member):
        '''Return whether the specified `member` is contained by this structure.'''
        return member in self.members

    ## Hashable
    def __hash__(self):
        sid, sptr = self.id, self.ptr
        if sid == idaapi.BADADDR:
            fullname = _, name = tuple(map(utils.string.of, [interface.tinfo.library(sptr).name, sptr.get_type_name()]))

            # If the type is named, then we can just use the full name.
            if name:
                return hash(fullname)

            # Otherwise generate an anonymous name since the type is unnamed.
            res = interface.tinfo.concretize(sptr)
            fullname = '', interface.tinfo.anonymous_name(res)
            return hash(fullname)
        return sid

    def __ne__(self, other):
        return not self.__eq__(other)

    def __eq__(self, other):
        if not isinstance(other, structuretypes):
            return False

        # If the identifiers don't match, then they're definitely different.
        sid, oid = self.id, other.id
        if sid != oid:
            return False

        # If they match and aren't `idaapi.BADADDR`, then they're the same.
        elif sid != idaapi.BADADDR:
            return True

        # If they're both `idaapi.BADADDR`, then we use their anonymous name,
        # their library name, or their layout... whatever it takes.
        elif isinstance(other, structure_t):
            natives = [self.ptr, other.ptr]
            libraries = map(interface.tinfo.library, natives)
            names = map(operator.methodcaller('get_type_name'), natives)
            bricks = map(interface.tinfo.concretize, natives)
            fullnames = zip(map(operator.attrgetter('name'), libraries), map(utils.string.of, names))
            anonymousnames = zip(['', ''], map(interface.tinfo.anonymous_name, bricks))
            return operator.eq(*(name if name[-1] else anonymous for name, anonymous in zip(fullnames, anonymousnames)))
        return False

    ## Serialization
    def __getstate__(self):
        cls, sptr = self.__class__, self.ptr

        # grab the index
        idx = idaapi.get_struc_idx(sptr.id)

        # then its name...which we need to check since we wouldn't be able to parse it.
        originalname = naming.get(sptr) or ''
        validname = internal.declaration.mangled.parsable(originalname)
        if originalname != validname:
            logging.warning(u"{:s}({:#x}) : Structure name \"{:s}\" will not be parsable by the disassembler and could be changed to \"{:s}\" during deserialization.".format('.'.join([__name__, cls.__name__]), self.id, utils.string.escape(originalname, '"'), utils.string.escape(validname, '"')))
        name = originalname if originalname == validname else (originalname, validname)

        # decode the comments that we found in the structure
        cmtt, cmtf = map(functools.partial(comment.get, self), [True, False])
        comments = tuple(utils.string.of(cmt) for cmt in [cmtt, cmtf])

        # pack our state into a tuple.
        state = idx, sptr.props, name, comments

        # FIXME: we double-pickle here to ensure the structure gets created before the members
        #        because 15 years ago when i wrote this, i was an idiot and didn't consider
        #        the order of the relationships that pickle infers during deserialization.
        return state, pickle.dumps(self.members)

    def __setstate__(self, state):

        # Restore the index (discarded), properties, name, and comments.
        if len(state) == 2:
            state, members = state
            idx, props, packed_name, (cmtt, cmtf) = state

        # For backwards compatibility...
        else:
            packed_name, (cmtt, cmtf), members = state
            idx, props = -1, 0

        # First check if the name is a tuple, if it isn't then we can use the name as-is.
        if not isinstance(packed_name, tuple):
            name = original = packed_name

        # If it is a tuple, then the structure name will not be parsable in types
        # and we need to figure out whether to use the original or the parsable one.
        else:
            original, parsable = packed_name
            name = parsable if idaapi.get_struc_id(utils.string.to(original)) == idaapi.BADADDR else original

        # try and find the structure in the database by its name. if we couldn't find
        # it and the original doesn't match then we'll need to warn the user about it.
        cls, identifier = self.__class__, idaapi.get_struc_id(utils.string.to(name))
        if identifier == idaapi.BADADDR and name != original:
            logging.warning(u"{:s}({:#x}) : Structure will be created with the name \"{:s}\" instead of the original \"{:s}\" which would not be parsable by the disassembler.".format('.'.join([__name__, cls.__name__]), identifier, utils.string.escape(name, '"'), utils.string.escape(original, '"')))
        elif isinstance(packed_name, tuple) and name == original:
            logging.warning(u"{:s}({:#x}) : Structure with the name \"{:s}\" is not parsable and may cause an issue with local types.".format('.'.join([__name__, cls.__name__]), identifier, utils.string.escape(name, '"')))

        # if we didn't find it, then just add it and notify the user
        if identifier == idaapi.BADADDR:
            logging.info(u"{:s}({:#x}) : Creating structure \"{:s}\" with {:d} fields and the comment \"{:s}\".".format('.'.join([__name__, cls.__name__]), identifier, utils.string.escape(name, '"'), len(members), utils.string.escape(cmtf or cmtt or '', '"')))
            identifier = idaapi.add_struc(idaapi.BADADDR, utils.string.to(name), True if props & idaapi.SF_UNION else False)

        # now we can apply the comments to it
        comment.set(identifier, cmtt, True)
        comment.set(identifier, cmtf, False)

        # set its individual properties (ignoring SF_FRAME and SF_GHOST of course)
        sptr = idaapi.get_struc(identifier)
        idaapi.set_struc_listed(sptr, False if props & idaapi.SF_NOLIST else True)
        idaapi.set_struc_hidden(sptr, True if props & idaapi.SF_HIDDEN else False)
        idaapi.set_struc_align(sptr, (props & idaapi.SF_ALIGN) >> 7)

        # we don't really bother with changing the index, because we
        # want to be able to preserve the order when they're added.
        if False and 0 <= idx < idaapi.get_struc_qty():
            if idaapi.get_struc_by_idx(idx) == idaapi.BADADDR:
                idaapi.set_struc_idx(sptr, idx)

        # and set its attributes properly
        self.__ptr__, self.__name__ = idaapi.get_struc(sptr.id), name
        self.__members__ = pickle.loads(members) if isinstance(members, bytes) else members
        return

    ## operators
    def __operator__(self, operation, other):
        cls, owner, offset = self.__class__, self.ptr, self.members.baseoffset
        if isinstance(other, types.integer):
            res = operation(offset, other)
        elif isinstance(other, member_t):
            res = operation(offset, other.offset)
        elif isinstance(other, cls):
            res = operation(offset, other.size)
        elif hasattr(other, '__int__'):
            res = operation(offset, int(other))
        else:
            sid = interface.tinfo.identifier(owner) if isinstance(owner, idaapi.tinfo_t) else owner.id
            raise TypeError(u"{:s}({:#x}).__operator__({!s}, {!r}) : Unable to perform {:s} operation with type `{:s}` due to a dissimilarity with type `{:s}`.".format('.'.join([__name__, cls.__name__]), sid, operation, other, operation.__name__, other.__class__.__name__, cls.__name__))
        return cls(owner, offset=res)

    # general arithmetic (adjusts base offset)
    def __add__(self, other):
        '''Add `other` to the base offset of the structure.'''
        return self.__operator__(operator.add, other)
    def __sub__(self, other):
        '''Subtract `other` from the base offset of the structure.'''
        return self.__operator__(operator.sub, other)
    def __and__(self, other):
        return self.__operator__(operator.and_, other)
    def __or__(self, other):
        return self.__operator__(operator.or_, other)
    def __xor__(self, other):
        return self.__operator__(operator.xor, other)

    # repetition and multiplication
    def __mul__(self, count):
        '''Return a list of structures with each member arranged contiguously as an array of `count` elements.'''
        cls, owner = self.__class__, self.ptr
        if not isinstance(count, types.integer):
            other, operation = count, operator.mul
            sid = interface.tinfo.identifier(owner) if isinstance(owner, idaapi.tinfo_t) else owner.id
            raise TypeError(u"{:s}({:#x}).__mul__({!s}, {!r}) : Unable to perform {:s} operation with type `{:s}` due to a dissimilarity with type `{:s}`.".format('.'.join([__name__, cls.__name__]), sid, operation, other, operation.__name__, other.__class__.__name__, cls.__name__))

        offset, size = self.members.baseoffset, self.size
        start, stop = sorted([size * count, 0])
        return [ cls(owner, offset=offset + relative) for relative in range(start, stop, size) ]

    def __pow__(self, index):
        '''Return an instance of the structure with its offset adjusted similar to an array element at the specified `index`.'''
        cls, owner = self.__class__, self.ptr
        if not isinstance(index, (types.integer, types.float)):
            other, operation = index, operator.pow
            sid = interface.tinfo.identifier(owner) if isinstance(owner, idaapi.tinfo_t) else owner.id
            raise TypeError(u"{:s}({:#x}).__pow__({!s}, {!r}) : Unable to perform {:s} operation with type `{:s}` due to a dissimilarity with type `{:s}`.".format('.'.join([__name__, cls.__name__]), sid, operation, other, operation.__name__, other.__class__.__name__, cls.__name__))

        offset, relative = self.members.baseoffset, math.trunc(self.size * index)
        return cls(owner, offset=offset + relative)

    def __lshift__(self, count):
        '''Return an instance of the structure shifted `count` times to a lower address.'''
        return self.__pow__(-count)

    def __rshift__(self, count):
        '''Return an instance of the structure shifted `count` times to a higher address.'''
        return self.__pow__(+count)

    # reverse operators (adjusts base offset)
    __radd__ = __add__
    def __rsub__(self, other):
        return self.__operator__(operator.add, operator.neg(other))
    __rand__ = __and__
    __ror__ = __or__
    __rxor__ = __xor__
    __rmul__ = __mul__
    #__rpow__ = __pow__

    # operations
    def __abs__(self):
        '''Return an instance of the structure without an offset.'''
        cls, owner = self.__class__, self.ptr
        return cls(owner)
    def __neg__(self):
        '''Return an instance of the structure with its offset negated.'''
        cls, owner, offset = self.__class__, self.ptr, self.members.baseoffset
        return cls(owner, -offset)
    def __invert__(self):
        '''Return an instance of the structure with its offset inverted.'''
        cls, owner = self.__class__, self.ptr
        offset, size = self.members.baseoffset, self.size
        res = offset + size
        return cls(owner, -res)

# This is just an alias to capture either of the structure types that are
# available in the disassembler. This is intended to be used for defining cases.
structuretypes = (idaapi.struc_t, structure_t) if hasattr(idaapi, 'struc_t') else (structure_t,)

class member_t(object):
    """
    This object is an abstraction around a single member belonging to
    a structure. A member within a structue contains a number of
    properties which this object will expose. Some of these properties
    allow for a user to modify the member's ``type`` or ``name``. The
    ``tag`` method is also provided to allow for a user to annotate the
    member similar to the database or a function's contents. Another
    method, ``refs`` will allow one to enumerate everything in the
    database that references said member.
    """
    __slots__ = ('__parent__', '__index__')

    def __init__(self, parent, index):
        '''Create a member_t for the field in the structure `parent` at `index`.'''
        self.__index__ = index
        self.__parent__ = parent

    @utils.multicase()
    def tag(self):
        '''Return a dictionary of the tags associated with the member.'''
        mowner, mindex = self.parent, self.index
        if isinstance(mowner.ptr, idaapi.tinfo_t):
            return internal.tags.typeinfo_member.get(mowner.ptr, mindex)
        return internal.tags.member.get(self.ptr)
    @utils.multicase(key=types.string)
    @utils.string.decorate_arguments('key')
    def tag(self, key):
        '''Return the tag identified by `key` for the member.'''
        cls, mowner, mindex = self.__class__, self.parent, self.index

        # Figure out what type our owner is backed by and then choose the
        # correct namespace to fetch the tags and info for the current member.
        if isinstance(mowner.ptr, idaapi.tinfo_t):
            mid, mfullname = interface.tinfo.member_identifier(mowner.ptr, mindex), v9member.fullname(mowner.ptr, mindex)
            res = internal.tags.typeinfo_member.get(mowner.ptr, mindex)
        else:
            mid, mfullname = self.ptr.id, member.fullname(self.ptr)
            res = internal.tags.member.get(self.ptr)

        # If the key is in our tags then we can return it. Otherwise we check if
        # it's "__typeinfo__" so that we can secretly return it.
        if key in res:
            return res[key]
        elif key not in {'__typeinfo__', '__name__'}:
            raise E.MissingTagError(u"{:s}({:#x}).tag({!r}) : Unable to read the non-existing tag named \"{:s}\" from the member {:s}.".format('.'.join([__name__, cls.__name__]), mid, key, utils.string.escape(key, '"'), utils.string.repr(mfullname)))

        # This tag is mostly used for tracking, but it's still useful being able
        # to render a member type and its name into a parseable string.
        elif isinstance(mowner.ptr, idaapi.tinfo_t):
            named = v9member.has_name(mowner.ptr, mindex)
            idaname = utils.string.of(v9member.get_name(mowner.ptr, mindex))
            realname = idaname if named else v9member.default_name(mowner.ptr, mindex)
            ti = v9member.get_typeinfo(mowner.ptr, mindex)
        else:
            named, idaname = member.has_name(mid), utils.string.of(member.get_name(mid))
            realname = idaname if named else member.default_name(mowner.ptr, self.ptr)
            ti = member.get_typeinfo(mid)

        # If the key requested is the member name, then go ahead and return it.
        if named and key == '__name__':
            return realname

        elif key == '__name__':
            raise E.MissingTagError(u"{:s}({:#x}).tag({!r}) : Unable to read the non-existing tag named \"{:s}\" from the member {:s}.".format('.'.join([__name__, cls.__name__]), mid, key, utils.string.escape(key, '"'), utils.string.repr(mfullname)))

        # Now we just need to use the name to render our type to a string. Once
        # that's done we can just return the rendered type back to the caller.
        validname = interface.name.member(realname)
        res = idaapi.print_tinfo('', 0, 0, 0, ti, utils.string.to(validname), '')
        return utils.string.of(res)
    @utils.multicase(key=types.string)
    @utils.string.decorate_arguments('key', 'value')
    def tag(self, key, value):
        '''Set the tag identified by `key` to `value` for the member.'''
        mowner, mindex = self.parent, self.index
        if isinstance(mowner.ptr, idaapi.tinfo_t):
            return internal.tags.typeinfo_member.set(mowner.ptr, mindex, key, value)
        return internal.tags.member.set(self.ptr, key, value)
    @utils.multicase(key=types.string, none=types.none)
    @utils.string.decorate_arguments('key')
    def tag(self, key, none):
        '''Remove the tag identified by `key` from the member.'''
        mowner, mindex = self.parent, self.index
        if isinstance(mowner.ptr, idaapi.tinfo_t):
            return internal.tags.typeinfo_member.remove(mowner.ptr, mindex, key, none)
        return internal.tags.member.remove(self.ptr, key, none)

    def refs(self):
        '''Return the operand references from the database that reference this member.'''
        mowner, mindex = self.parent, self.index
        if isinstance(mowner.ptr, idaapi.tinfo_t):
            return v9member.references(mowner.ptr, mindex)
        return member.references(self.ptr)

    ### Properties
    @property
    def ptr(self):
        '''Return the pointer of the ``idaapi.member_t``.'''
        mowner, mindex = self.__parent__, self.__index__
        ns = v9members if isinstance(mowner.ptr, idaapi.tinfo_t) else members
        mowner, mindex, mptr = ns.by_index(mowner.ptr, mindex)
        return mptr
    @property
    def id(self):
        '''Return the identifier of the member.'''
        mowner, mindex = self.parent, self.index
        if isinstance(mowner.ptr, idaapi.tinfo_t):
            return interface.tinfo.member_identifier(mowner.ptr, mindex)
        return self.ptr.id
    @property
    def properties(self):
        '''Return the properties for the current member.'''
        cls, mowner, mindex = self.__class__, self.parent, self.index
        if not isinstance(mowner.ptr, idaapi.tinfo_t):
            return self.ptr.props
        elif hasattr(mowner.ptr, 'has_union'):
            mid = idaapi.BADADDR
        else:
            mid = self.id

        # If the member has an `idaapi.member_t`, then return its properties.
        if mid != idaapi.BADADDR:
            _, _, mptr = members.by_identifier(None, mid)
            return mptr.props

        # Otherwise, use the owner and index to get the member information.
        tinfo, mindex, udm = v9members.by(mowner.ptr, mindex, caller=[__name__, cls.__name__, 'properties'])
        Fhas_union = operator.methodcaller('has_union') if hasattr(tinfo, 'has_union') else lambda ti: any(union(item.type) for _, _, item in v9members.iterate(ti))
        Fdtor = operator.methodcaller('can_be_dtor') if hasattr(udm, 'can_be_dtor') else lambda item: utils.string.of(item.name).startswith('~')

        # Then we'll use what we have to simulate the member properties.
        MF_OK = 1 if tinfo.is_correct() else 0              # is the member ok? (always yes)
        MF_UNIMEM = 2 if union(tinfo) else 0                # is a member of a union?
        MF_HASUNI = 4 if Fhas_union(tinfo) else 0           # has members of type "union"?
        MF_BYTIL = 0                                        # the member was created due to the type system
        MF_HASTI = 0x10                                     # has type information?
        MF_BASECLASS = 0x20 if udm.is_baseclass() else 0    # a special member representing base class
        MF_DTOR = 0x40 if Fdtor(udm) else 0                 # a special member representing destructor
        MF_DUPNAME = 0                                      # duplicate name resolved with _N suffix (N==soff)

        # Join all of the flags together and return an integer.
        flags = [MF_OK, MF_UNIMEM, MF_HASUNI, MF_BYTIL, MF_HASTI, MF_BASECLASS, MF_DTOR, MF_DUPNAME]
        return functools.reduce(operator.or_, flags, 0)
    @property
    def size(self):
        '''Return the size of the member.'''
        cls, mowner, mindex = self.__class__, self.parent, self.index
        if isinstance(mowner.ptr, idaapi.tinfo_t):
            tinfo, mindex, udm = v9members.by(mowner.ptr, mindex, caller=[__name__, cls.__name__, 'realoffset'])
            mbitlocation = interface.location_t(udm.offset, udm.size)
            mbytelocation = _, msize = mbitlocation / 8
            return msize
        return member.size(self.ptr)
    @property
    def realoffset(self):
        '''Return the real offset of the member.'''
        cls, mowner, mindex = self.__class__, self.parent, self.index
        if isinstance(mowner.ptr, idaapi.tinfo_t):
            tinfo, mindex, udm = v9members.by(mowner.ptr, mindex, caller=[__name__, cls.__name__, 'realoffset'])
            mbitlocation = interface.location_t(udm.offset, udm.size)
            mbytelocation = moffset, _ = mbitlocation / 8
            return 0 if union(mowner.ptr) else moffset
        return 0 if union(mowner.ptr) else self.ptr.soff

    @property
    def offset(self):
        '''Return the offset of the member.'''
        mowner, mindex = self.parent, self.index
        return self.realoffset + mowner.members.baseoffset
    @property
    def flag(self):
        '''Return the "flag" attribute of the member.'''
        mowner, mindex = self.parent, self.index

        # Normally we just bail when the owner is backed by an `idaapi.tinfo_t`,
        # but we can grab and return since this is just a "bytes.hpp" flag.
        if isinstance(mowner.ptr, idaapi.tinfo_t):
            mtype = v9member.get_typeinfo(mowner.ptr, mindex)
            mid = interface.tinfo.member_identifier(mowner.ptr, mindex)
            pythonic = interface.typemap.dissolvetype(mid, mtype)
            flag, tid, nbytes = interface.typemap.resolve(pythonic)
            return idaapi.as_uint32(flag & idaapi.DT_TYPE)

        # Otherwise we can just return the flag field from the member property.
        res = self.ptr.flag
        return idaapi.as_uint32(res)
    @property
    def fullname(self):
        '''Return the fullname of the member.'''
        mowner, mindex = self.parent, self.index
        if isinstance(mowner.ptr, idaapi.tinfo_t):
            return v9member.fullname(mowner.ptr, mindex)
        return member.fullname(self.ptr)
    @property
    def typeid(self):
        '''Return the identifier of the type of the member.'''
        cls, mowner, mindex = self.__class__, self.parent, self.index

        # Normally we just bail when the owner is backed by an `idaapi.tinfo_t`,
        # but since this is a type id we can actually grab it and then return.
        if isinstance(mowner.ptr, idaapi.tinfo_t):
            mtype = v9member.get_typeinfo(mowner.ptr, mindex)
            id = interface.tinfo.identifier(mtype)
            return None if id == idaapi.BADADDR else id

        # Otherwise, we need to retrieve the member information so that we can
        # return the type identifier from the union.
        opinfo = idaapi.opinfo_t()
        res = idaapi.retrieve_member_info(self.ptr, opinfo) if idaapi.__version__ < 7.0 else idaapi.retrieve_member_info(opinfo, self.ptr)
        if res:
            return None if res.tid == idaapi.BADADDR else res.tid
        return None
    @property
    def index(self):
        '''Return the index of the member.'''
        return self.__index__
    @property
    def left(self):
        '''Return the beginning offset of the member.'''
        left, _ = self.bounds
        return left
    @property
    def right(self):
        '''Return the ending offset of the member.'''
        _, right = self.bounds
        return right
    @property
    def realbounds(self):
        '''Return the real boundaries of the member.'''
        cls, mowner, mindex = self.__class__, self.parent, self.index

        # If our owner is backed by an `idaapi.tinfo_t`, then we will need to
        # get all of the member information. Then we can extract its dimensions,
        # and calculate the `bounds_t` to return.
        if isinstance(mowner.ptr, idaapi.tinfo_t):
            tinfo, mindex, udm = v9members.by(mowner.ptr, mindex, caller=[__name__, cls.__name__, 'realoffset'])
            mbitoffset, mbits = 0 if union(tinfo) else udm.offset, udm.size
            mleft, _ = divmod(mbitoffset, 8)
            mright, mextra = divmod(mbitoffset + mbits, 8)
            return interface.bounds_t(mleft, 1 + mright if mextra else mright)

        # Otherwise, it's a plain `idaapi.member_t` and we can trust its fields.
        mptr = self.ptr
        return interface.bounds_t(0 if union(mowner.ptr) else mptr.soff, mptr.eoff)
    @property
    def bounds(self):
        '''Return the boundaries of the member.'''
        mowner = self.parent
        bounds, base = self.realbounds, mowner.members.baseoffset
        return operator.add(bounds, base)
    @property
    def location(self):
        '''Return the location of the member.'''
        mowner = self.parent
        bounds, base = self.realbounds, mowner.members.baseoffset
        left, right = bounds
        return interface.location_t(base + left, bounds.size)
    @property
    def parent(self):
        '''Return the structure_t that owns the member.'''
        return self.__parent__
    @property
    def dt_type(self):
        '''Return the `dt_type` attribute of the member.'''
        flag = self.flag
        return idaapi.as_uint32(flag & idaapi.DT_TYPE)
    dtype = dt_type

    ## Readable/Writeable Properties
    @property
    def name(self):
        '''Return the name of the member as a string.'''
        mowner, mindex = self.parent, self.index
        if isinstance(mowner.ptr, idaapi.tinfo_t):
            return v9member.get_name(mowner.ptr, mindex)
        return member.get_name(self.ptr)
    @name.setter
    @utils.string.decorate_arguments('string')
    def name(self, string):
        '''Set the name of the member to the specified `string`.'''
        cls, mowner, mindex = self.__class__, self.parent, self.index
        string = interface.tuplename(*string) if isinstance(string, types.ordered) else string

        # Type safety is fucking valuable, and in python it's an after-thought.
        if not isinstance(string, (types.none, types.string)):
            mid = interface.tinfo.member_identifier(mowner.ptr, mindex)
            raise E.InvalidParameterError(u"{:s}({:#x}).name({!r}) : Unable to assign an unsupported type ({!s}) as the name for the member.".format('.'.join([__name__, cls.__name__]), mid, string, string.__class__))

        # If our owner is backed by an `idaapi.tinfo_t`, then we can go ahead
        # and use the correct namespace. Otherwise fall back to the regular one.
        if isinstance(mowner.ptr, idaapi.tinfo_t):
            return v9member.set_name(mowner.ptr, mindex, string) if string else v9member.remove_name(mowner.ptr, mindex)
        return member.set_name(self.ptr, string) if string else member.remove_name(self.ptr)
    @property
    def comment(self, repeatable=True):
        '''Return the repeatable comment of the member as a string.'''
        mowner, mindex = self.parent, self.index
        if isinstance(mowner.ptr, idaapi.tinfo_t):
            return v9member.get_comment(mowner.ptr, mindex, repeatable)
        return member.get_comment(self.ptr, repeatable)
    @comment.setter
    @utils.string.decorate_arguments('string')
    def comment(self, string, repeatable=True):
        '''Set the repeatable comment of the member to the specified `string`.'''
        mowner, mindex = self.parent, self.index
        if isinstance(mowner.ptr, idaapi.tinfo_t):
            return v9member.set_comment(mowner.ptr, mindex, string, repeatable)
        return member.set_comment(self.ptr, string, repeatable)

    @property
    def type(self):
        '''Return the type of the member in its pythonic form.'''
        mowner, mindex = self.parent, self.index
        if isinstance(mowner.ptr, idaapi.tinfo_t):
            return v9member.get_type(mowner.ptr, mindex, self.offset)
        return member.get_type(self.ptr, self.offset)
    @type.setter
    def type(self, type):
        """Set the type of the member to the given `type` non-destructively.

        If the given `type` is pythonic, then assign it in a non-destructive manner.
        If the given `type` is an ``idaapi.tinfo_t``, then apply it to the member destructively.
        """
        cls, mowner, mindex = self.__class__, self.parent, self.index

        # if we were given anything other than a tinfo_t, then treat is as a
        # pythonic type and assign it to the member.
        if not isinstance(type, (types.string, idaapi.tinfo_t)):
            if isinstance(mowner.ptr, idaapi.tinfo_t):
                return v9member.set_type(mowner.ptr, mindex, type)
            return member.set_type(self.ptr, type)

        # if we were given a tinfo_t or a string to use, then we just use the typeinfo
        # api, but ensure that we use the flags that allow it to destroy other members.
        info = type if isinstance(type, idaapi.tinfo_t) else interface.tinfo.parse(None, type, idaapi.PT_SIL)
        if info is None:
            mid = interface.tinfo.member_identifier(mowner.ptr, mindex)
            mfullname = v9member.fullname(mowner.ptr, mindex) if isinstance(mowner.ptr, idaapi.tinfo_t) else member.fullname(self.ptr)
            raise E.InvalidTypeOrValueError(u"{:s}({:#x}).type({!s}) : Unable to parse the specified type declaration for member \"{:s}\".".format('.'.join([__name__, cls.__name__]), mid, utils.string.repr("{!s}".format(type)), utils.string.escape("{!s}".format(mfullname), '"')))

        # now we need to figure out which namespace to set the type information
        # with. since we're assigning an `idaapi.tinfo_t`, we set the flags so
        # that the applied member type will destroy whatever is underneath it.
        if isinstance(mowner.ptr, idaapi.tinfo_t):
            return v9member.set_typeinfo(mowner.ptr, mindex, info, flags=idaapi.ETF_MAY_DESTROY)
        return member.set_typeinfo(self.ptr, info, flags=idaapi.SET_MEMTI_MAY_DESTROY)

    @property
    def typeinfo(self):
        '''Return the type information that has been applied to the member.'''
        mowner, mindex = self.parent, self.index
        if isinstance(mowner.ptr, idaapi.tinfo_t):
            return v9member.get_typeinfo(mowner.ptr, mindex)
        return member.get_typeinfo(self.ptr)
    @typeinfo.setter
    def typeinfo(self, info):
        '''Set the type information of the member to `info` non-destructively.'''
        cls, mowner, mindex = self.__class__, self.parent, self.index

        # Type safety is fucking valuable, and we are contractually obligated
        # to deliver an exception for anything that doesn't match our needs.
        if not isinstance(info, (idaapi.tinfo_t, types.none, types.string)):
            mid = interface.tinfo.member_identifier(mowner.ptr, mindex) if isinstance(mowner.ptr, idaapi.tinfo_t) else self.ptr.id
            raise E.InvalidParameterError(u"{:s}({:#x}).typeinfo({!s}) : Unable to assign the provided type ({!s}) to the type information for the member.".format('.'.join([__name__, cls.__name__]), mid, info if info is None else utils.string.repr(info), info.__class__))

        # If we're being asked to assign None to the type information, then we
        # remove it..Otherwise, we'll make a compatible attempt to assign it.
        if isinstance(mowner.ptr, idaapi.tinfo_t):
            return v9member.set_typeinfo(mowner.ptr, mindex, info, flags=0) if info else v9member.remove_typeinfo(mowner.ptr, mindex)
        sptr, mindex, mptr = members.by_index(mowner.ptr, mindex)
        return member.set_typeinfo(mptr, info, flags=0) if info else member.remove_typeinfo(mptr)

    ### Private methods
    def __str__(self):
        '''Render the current member in a readable format.'''
        id, name, typ, comment, tag, typeinfo = self.id, self.fullname, self.type, self.comment or '', self.tag(), "{!s}".format(self.typeinfo.dstr()).replace(' *', '*')
        return "<member '{:s}' index={:d} offset={:-#x} size={:+#x}{:s}>{:s}".format(utils.string.escape(name, '\''), self.index, self.offset, self.size, " typeinfo='{:s}'".format(typeinfo) if typeinfo else '', " // {!s}".format(utils.string.repr(tag) if '\n' in comment else utils.string.to(comment)) if comment else '')

    def __unicode__(self):
        '''Render the current member in a readable format.'''
        id, name, typ, comment, tag, typeinfo = self.id, self.fullname, self.type, self.comment or '', self.tag(), "{!s}".format(self.typeinfo.dstr()).replace(' *', '*')
        return u"<member '{:s}' index={:d} offset={:-#x} size={:+#x}{:s}>{:s}".format(utils.string.escape(name, '\''), self.index, self.offset, self.size, " typeinfo='{:s}'".format(typeinfo) if typeinfo else '', " // {!s}".format(utils.string.repr(tag) if '\n' in comment else utils.string.to(comment)) if comment else '')

    def __repr__(self):
        return u"{!s}".format(self)

    ## Hashable
    def __hash__(self):
        mid, mowner, mindex = self.id, self.parent, self.index
        if mid == idaapi.BADADDR:
            return hash((mowner, mindex))
        return mid
    def __ne__(self, other):
        return not self.__eq__(other)
    def __eq__(self, other):
        if not isinstance(other, membertypes):
            return False

        # If the identifiers are different, then they don't match.
        mid, oid = self.id, other.id
        if mid != oid:
            return False

        # If the identifier is not `idaapi.BADADDR` then they're the same.
        elif mid != idaapi.BADADDR:
            return True

        # Otherwise, we need to compare the parents and the index or something.
        elif isinstance(other, member_t):
            return (self.parent, self.index) == (other.parent, other.index)

        # Any `idaapi.member_t` from the database has an identifier, so it
        # can't be the same as a member that is missing its identifier.
        return False

    ## Serialization
    def __getstate__(self):
        parentbase = self.__parent__.members.baseoffset

        # Grab the member information and unpack it so we can serialize its state.
        packed_result = idaapi.get_member_by_id(self.ptr.id)
        if packed_result:
            mptr, fullname, sptr = packed_result

        # If we couldn't get the member tuple, then this is a "lost field" as per
        # the disassembler's naming. So, we need a dummy member of some kind for it.
        else:
            Fnetnode = getattr(idaapi, 'ea2node', utils.fidentity)
            Flost_field_name, Ftry_name = "lost_field_name_{:x}".format, lambda id: internal.netnode.name.get(Fnetnode(id))
            sptr = self.__parent__.ptr
            mptr = sptr.get_member(self.__index__)

            # Get any member attributes that we're able to. we don't have any typeinfo
            # to serialize, but we still need tinfo_t.deserialize to fail successfully.
            comments = tuple(member.get_comment(mptr, item) for item in [True, False])
            msize = idaapi.get_member_size(mptr)
            ty = mptr.flag, idaapi.BADADDR, msize
            typeinfo = ty, (b'', b'')

            # The disassembler uses the prefix "lost_field_name_" for the member name,
            # but since the type is lost there really isn't any other attributes that
            # are relevant other than comments. Instead of using the "lost_field_name_"
            # prefix, we use an empty string. This way, during deserialization we can
            # explicitly check for it and then modify the name using the netnode api.
            mname = Ftry_name(mptr.id) or u''

            # Pack together our parent intermation and member state so that we can
            # return everything that we grabbed.
            parent = Ftry_name(sptr.id), sptr.props, parentbase
            state = mptr.props, mptr.soff, typeinfo, mname, comments
            return parent, self.__index__, state

        # We need to distinguish whether we can deserialize the type correctly, so
        # we grab its typeinfo and check the api for replace_ordinal_typerefs...
        tid = self.typeid
        tid = None if tid is None else new(tid, self.offset) if has(tid) else tid
        flag, size = mptr.flag, idaapi.get_member_size(mptr)
        ty = mptr.flag, tid, size

        # Now we need to get the type information so we can serialize it. If the
        # type has a bad size, then this type is not present and corrupted in some
        # way. In this case, we treat it as a missing type and log a warning.
        ti = member.get_typeinfo(mptr)
        if ti.get_size() == idaapi.BADSIZE:
            description = "index {:d}+{:#x}".format(mptr.soff, size) if union(sptr) else "offset {:#x}".format(mptr.soff) if mptr.soff == mptr.eoff else "offset {:#x}..{:#x}".format(mptr.soff, mptr.eoff)
            logging.warning(u"{:s}({:#x}, index={:d}) : Ignoring serialization of an invalid type that is applied to {:s} member \"{:s}\" at {:s}.".format('.'.join([__name__, self.__class__.__name__]), mptr.id, self.__index__, 'union' if union(sptr) else 'structure', utils.string.escape(fullname, '"'), description))
            typeinfo = ty, ()

        # If the user applied some type information to the member, then we make sure
        # to serialize it (print_tinfo) so we can parse it back into the member.
        elif '__typeinfo__' in self.tag():
            res = idaapi.PRTYPE_1LINE | idaapi.PRTYPE_SEMI | idaapi.PRTYPE_NOARRS | idaapi.PRTYPE_RESTORE
            tname = idaapi.print_tinfo('', 0, 0, res, ti, '', '')
            tinfo = idaapi.print_tinfo('', 0, 0, res | idaapi.PRTYPE_DEF, ti, tname, '')

            # If we can concretize the type due to replace_ordinal_typerefs, then we
            # can include it as part of our list. Older versions will try to re-parse
            # the name, whereas newer versions can trust the deserialized type.
            serialized = [ti.serialize()] if hasattr(idaapi, 'replace_ordinal_typerefs') else []
            typeinfo = ty, [tname, tinfo] + serialized

        # If all the required methods are available, then we can serialize the type
        # without needing any sort of trickery. This requires replace_ordinal_typerefs.
        elif hasattr(idaapi, 'replace_ordinal_typerefs') and all(hasattr(ti, methodname) for methodname in ['serialize', 'get_type_name', 'get_final_type_name']):
            typeinfo = ty, [ti.get_final_type_name() or ti.get_type_name(), "{!s}".format(ti), ti.serialize()]

        # otherwise, we serialize the type into the older version. this shouldn't
        # get applied because there's a chance the type doesn't exist.
        else:
            typeinfo = ty, ti.serialize()

        # grab its comments
        cmtt = member.get_comment(mptr, True)
        cmtf = member.get_comment(mptr, False)
        comments = tuple(utils.string.of(cmt) for cmt in [cmtt, cmtf])

        # grab its parent name along with its name and a parsable name.
        parentname, name = fullname.split('.', 1)
        validname = internal.declaration.mangled.parsable(parentname)

        # now we need to check if the parent name is parsable, because if it isn't
        # then we need to pack both the original and valid name for the parent.
        parent = parentname if parentname == validname else (parentname, validname), sptr.props, parentbase

        # pack up our state
        state = mptr.props, mptr.soff, typeinfo, name, comments

        # combine parent state with our location (index) and state
        return parent, self.__index__, state
    def __setstate__(self, state):
        FF_STRUCT = idaapi.FF_STRUCT if hasattr(idaapi, 'FF_STRUCT') else idaapi.FF_STRU

        # Restore all the attributes we need to deserialize.
        if len(state) == 3:
            parent, index, state = state
            packed_parentname, parentprops, parentbase = parent
            props, soff, typeinfo, name, (cmtt, cmtf) = state

        # In order to remain backwards compatible...
        else:
            packed_parentname, index, name, (cmtt, cmtf), soff, typeinfo = state
            parentprops = props = 0
            parentbase = 0

        # If our parentname is a tuple, then the parent name is non-parsable and
        # we need to figure out if this is what the user explicitly wanted or not.
        if isinstance(packed_parentname, tuple):
            original, parsable = packed_parentname
            parentname = parsable if idaapi.get_struc_id(utils.string.to(original)) == idaapi.BADADDR else original

        # Otherwise the names match and the declaration should be parsable.
        else:
            parentname = original = packed_parentname

        # get the structure owning the member by the name we determined. if we couldn't
        # find it and the original doesn't match, then we need to complain about it.
        cls, identifier, fullname = self.__class__, idaapi.get_struc_id(utils.string.to(parentname)), '.'.join([parentname, name])
        if identifier == idaapi.BADADDR and parentname != original:
            logging.warning(u"{:s}({:#x}, index={:d}) : Field will be created as \"{:s}\" instead of the original \"{:s}\" which had a structure name that is not parsable.".format('.'.join([__name__, cls.__name__]), identifier, index, utils.string.escape(fullname, '"'), utils.string.escape(original, '"')))

        elif isinstance(packed_parentname, tuple) and parentname == original:
            logging.info(u"{:s}({:#x}, index={:d}) : Field being created as \"{:s}\" with an unparsable structure name (\"{:s}\") which may cause an issue with local types.".format('.'.join([__name__, cls.__name__]), identifier, index, utils.string.escape(fullname, '"'), utils.string.escape(parentname, '"')))

        # get the structure owning the member by the name we stored creating it if necessary.
        if identifier == idaapi.BADADDR:
            logging.info(u"{:s}({:#x}, index={:d}) : Creating structure ({:s}) for field named \"{:s}\" with the comment {!r}.".format('.'.join([__name__, cls.__name__]), identifier, index, parentname, utils.string.escape(name, '"'), cmtt or cmtf or ''))
            identifier = idaapi.add_struc(idaapi.BADADDR, utils.string.to(parentname), True if parentprops & idaapi.SF_UNION else False)

        if identifier == idaapi.BADADDR:
            raise E.DisassemblerError(u"{:s}({:#x}, index={:d}) : Unable to get structure ({:s}) for field named \"{:s}\" with the comment {!r}.".format('.'.join([__name__, cls.__name__]), identifier, index, parentname, utils.string.escape(name, '"'), cmtt or cmtf or ''))

        # now we can get our structure and run with it
        sptr = idaapi.get_struc(identifier)
        count = sptr.memqty

        # extract the type information of the member so that we can
        # construct the opinfo_t and later apply the tinfo_t.
        t, ti = typeinfo
        flag, mytype, nbytes = t

        opinfo = idaapi.opinfo_t()
        if mytype is None:
            if flag & idaapi.DT_TYPE == FF_STRUCT:
                logging.warning(u"{:s}({:#x}, index={:d}): Unexpected DT_TYPE was found in flags ({:#x}) for the untyped field \"{:s}\" of structure ({:s}).".format('.'.join([__name__, cls.__name__]), sptr.id, index, flag, utils.string.escape(name, '"'), parentname))

        # if we have an integer or a structure_t, then assign it as the identifier for the opinfo.
        else:
            opinfo.tid = mytype if isinstance(mytype, types.integer) else mytype.id

        # add the member to the database if the name exists, and then check whether
        # there was a naming issue of some sort so that we can warn the user or resolve it.
        res = utils.string.to(name)
        if res:
            mem = idaapi.add_struc_member(sptr, res, idaapi.BADADDR if sptr.props & idaapi.SF_UNION else soff, flag, opinfo, nbytes)

        # now for a trick. since the member name doesn't exist and we need the disassembler to
        # display the name prefixed with "lost_field_name_", we create the member with a placeholder
        # based on the offset. iff we succeed, then we modify the member name using a netnode.
        else:
            Fgenerate_unique_name = lambda recurse, sptr, aggro=u'': (lambda unique_name: unique_name if not idaapi.get_member_by_name(sptr, unique_name) else recurse(recurse, sptr, aggro + u'_'))(unique_name=''.join([u"_{:x}".format(sptr.id), aggro]))
            unique = Fgenerate_unique_name(Fgenerate_unique_name, sptr)
            mem = idaapi.add_struc_member(sptr, unique, idaapi.BADADDR if sptr.props & idaapi.SF_UNION else soff, flag, opinfo, nbytes)

            # If that was successful, then we just need to get our id and then we can rename it. If
            # renaming it resulted in an error, then we bail with a fabricated error code which should
            # be okay because we handle any error that's not equal to STRUC_ERROR_MEMBER_OK below.
            if mem == idaapi.STRUC_ERROR_MEMBER_OK:
                F, mptr = getattr(idaapi, 'ea2node', utils.fidentity), idaapi.get_member(sptr, soff)
                mem = idaapi.STRUC_ERROR_MEMBER_OK if internal.netnode.name.set(mptr.id, res) else -idaapi.BADADDR

        # FIXME: handle these naming errors properly
        # duplicate name
        if mem == idaapi.STRUC_ERROR_MEMBER_NAME:
            mptr = idaapi.get_member_by_name(sptr, res)
            if mptr and mptr.soff != soff:
                newname = u"{:s}_{:x}".format(res, soff)
                logging.warning(u"{:s}({:#x}, index={:d}): Duplicate name found for field \"{:s}\" of {:s} ({:s}), renaming it to \"{:s}\".".format('.'.join([__name__, cls.__name__]), sptr.id, index, utils.string.escape(name, '"'), 'union' if sptr.props & idaapi.SF_UNION else 'structure', parentname, utils.string.escape(newname, '"')))
                member.set_name(mptr, newname)

            elif mptr:
                logging.info(u"{:s}({:#x}, index={:d}): Ignoring field at index {:d} of {:s} ({:s}) with the same name (\"{:s}\") and position ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, index, index, 'union' if sptr.props & idaapi.SF_UNION else 'structure', parentname, utils.string.escape(name, '"'), soff))

            else:
                logging.warning(u"{:s}({:#x}, index={:d}): Field at index {:d} of {:s} ({:s}) could not be found using its expected name (\"{:s}\").".format('.'.join([__name__, cls.__name__]), sptr.id, index, index, 'union' if sptr.props & idaapi.SF_UNION else 'structure', parentname, utils.string.escape(name, '"')))

        # duplicate field (same offset)
        elif mem == idaapi.STRUC_ERROR_MEMBER_OFFSET:
            mptr = idaapi.get_member(sptr, soff)
            if (utils.string.of(idaapi.get_member_name(mptr.id)), mptr.flag, idaapi.get_member_size(mptr)) != (res, flag, nbytes):
                logging.warning(u"{:s}({:#x}, index={:d}): Already existing field found at {:s} ({:s}) with size ({:#x}) and flags ({:#x}), overwriting it with \"{:s}\" of size ({:#x}) and flags ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, index, "index {:d} of union".format(soff) if sptr.props & idaapi.SF_UNION else "offset {:+#x} of structure".format(soff), parentname, idaapi.get_member_size(mptr), mptr.flag, utils.string.escape(name, '"'), nbytes, flag))
                idaapi.set_member_type(sptr, soff, flag, opinfo, nbytes)
                member.set_name(mptr, res)

        # unknown
        elif mem != idaapi.STRUC_ERROR_MEMBER_OK:
            errors = {getattr(idaapi, name): name for name in dir(idaapi) if name.startswith('STRUC_ERROR_')}
            logging.warning(u"{:s}({:#x}, index={:d}): Error {:s} returned while trying to create field \"{:s}\" at {:s} with size ({:#x}) and flags ({:#x}).".format('.'.join([__name__, cls.__name__]), sptr.id, index, "{:s}({:#x})".format(errors[mem], mem) if mem in errors else "code ({:#x})".format(mem), utils.string.escape(fullname, '"'), "index {:d} of union".format(soff) if sptr.props & idaapi.SF_UNION else "offset {:+#x} of structure".format(soff), nbytes, flag))

        # check the index and count, as we've already added it properly (STRUC_ERROR_MEMBER_OK)
        elif index != count:
            logging.warning(u"{:s}({:#x}, index={:d}): The field that was created (\"{:s}\") was expected at index {:d} but was created at index {:d}.".format('.'.join([__name__, cls.__name__]), sptr.id, index, utils.string.escape(fullname, '"'), index, count))
            index = count

        # now that we know our parent exists and the member has been added
        # we can use the soff to grab the the member's mptr.
        mptr = idaapi.get_member(sptr, soff)
        parent = new(sptr.id, offset=parentbase)
        self.__parent__, self.__index__ = parent, index

        # update both of the member's comments prior to fixing its type.
        member.set_comment(mptr, cmtt, True)
        member.set_comment(mptr, cmtf, False)

        # if we're using the newest old tinfo version (a list), then try our
        # hardest to parse it. if we succeed, then we likely can apply it later.
        type_is_trusted = False
        if isinstance(ti, types.list) and len(ti) in {2, 3}:
            tname, tinfo, serialized = ti if len(ti) == 3 else itertools.chain(ti, [()])

            # First, we try to deserialize the type we were given. If it doesn't
            # exist or it fails, then we fall through to the next conditional.
            typeinfo, candidate = None, idaapi.tinfo_t()
            if serialized and len(serialized) in {1, 2, 3}:
                type_is_trusted, typeinfo = (True, candidate) if candidate.deserialize(interface.tinfo.library(), *serialized) else (type_is_trusted, None)

            # If we don't have any serialized data, then fall back to the old
            # variation where we try to parse the name into a primitive type.
            if not typeinfo:
                typeinfo = interface.tinfo.parse(None, tname, idaapi.PT_SIL) if tname else None
                typeinfo = typeinfo if typeinfo else interface.tinfo.parse(None, tinfo, idaapi.PT_SIL)
                None if typeinfo is None else logging.info(u"{:s}({:#x}, index={:d}): Successfully parsed type information for field \"{:s}\" as \"{!s}\".".format('.'.join([__name__, cls.__name__]), sptr.id, index, utils.string.escape(fullname, '"'), typeinfo))

        # otherwise it's the old version (a tuple), and it shouldn't need to
        # exist... but, if we can actually deserialize it then later we can
        # likely apply it...unless it has an ordinal.
        elif ti:
            typeinfo = idaapi.tinfo_t()
            if typeinfo.deserialize(None, *ti):
                logging.debug(u"{:s}({:#x}, index={:d}): Successfully deserialized type information for field \"{:s}\" as \"{!s}\".".format('.'.join([__name__, cls.__name__]), sptr.id, index, utils.string.escape(fullname, '"'), typeinfo))
            else:
                logging.info(u"{:s}({:#x}, index={:d}): Skipping application of corrupted type information ({!r}) for field \"{:s}\".".format('.'.join([__name__, cls.__name__]), sptr.id, index, ti, utils.string.escape(fullname, '"')))
                typeinfo = None

        # if the typeinfo is not defined, then there was an error during serialization.
        else:
            typeinfo = None

        # before we do anything, we need to grab the original type information and check
        # it against what we deserialized in case we don't need to apply anything.
        original = member.get_typeinfo(mptr) if mem in {idaapi.STRUC_ERROR_MEMBER_OK, idaapi.STRUC_ERROR_MEMBER_NAME, idaapi.STRUC_ERROR_MEMBER_OFFSET} else None
        original_typeinfo = "{!s}".format(original if original else idaapi.tinfo_t())
        typeinfo = typeinfo if any([not original, original and not original.present(), original.compare_with(typeinfo, idaapi.TCMP_EQUAL)]) else None

        # If we can trust that the type information was deserialized correctly,
        # with all of its ordinals being referenced by name, then we can just apply
        # it. Otherwise, we are only able to apply it if it doesn't use any ordinals.
        if typeinfo and (type_is_trusted or not any([typeinfo.get_ordinal(), typeinfo.is_array() and typeinfo.get_array_element().get_ordinal()])):

            # FIXME: if the type is a structure (utd), and none of its members were serialized,
            #        then things like field alignment and such are not applied. This results
            #        in a struct->til conversion failed error when trying to calc alignments.
            try:
                original = member.set_typeinfo(mptr, typeinfo, flags=0)

            # if the type is not ideal, then we can pretty much ignore this because
            # the type is already there and IDA thinks that it's okay.
            except E.DisassemblerError as exc:
                if 'type is not ideal' in "{!s}".format(exc):
                    logging.info(u"{:s}({:#x}, index={:d}): Refused to apply the type information \"{!s}\" to the field \"{:s}\" with current type \"{:s}\".".format('.'.join([__name__, cls.__name__]), sptr.id, index, typeinfo, utils.string.escape(fullname, '"'), utils.string.escape(original_typeinfo, '"')))
                    logging.debug(u"{!s}".format(exc))

                # otherwise, we need to warn the user about what happened.
                else:
                    logging.warning(u"{:s}({:#x}, index={:d}): Unable to apply the type information \"{!s}\" to the field \"{:s}\" with current type \"{:s}\".".format('.'.join([__name__, cls.__name__]), sptr.id, index, typeinfo, utils.string.escape(fullname, '"'), utils.string.escape(original_typeinfo, '"')))
                    logging.warning(u"{!s}".format(exc))

            # we're good, it was applied.
            else:
                logging.info(u"{:s}({:#x}, index={:d}): Applied the type information \"{!s}\" to the field \"{:s}\" with original type \"{:s}\".".format('.'.join([__name__, cls.__name__]), sptr.id, index, typeinfo, utils.string.escape(fullname, '"'), utils.string.escape(original_typeinfo, '"')))

        # otherwise, we had type information that was an ordinal which might not
        # exist in our database...so we ask IDA to make a guess at what it is.
        elif typeinfo:
            ti, ok = member.get_typeinfo(mptr), False
            try:
                original = member.set_typeinfo(mptr, ti, flags=0)
                ok = True

            # if the type was not ideal, then this can be ignored because IDA
            # really knows best, and if it says we're wrong..then we're wrong.
            except E.DisassemblerError as exc:
                if 'type is not ideal' in "{!s}".format(exc):
                    logging.info(u"{:s}({:#x}, index={:d}): Refused to apply the guessed type information \"{!s}\" to the field \"{:s}\" with current type \"{:s}\".".format('.'.join([__name__, cls.__name__]), sptr.id, index, typeinfo, utils.string.escape(fullname, '"'), utils.string.escape(original_typeinfo, '"')))
                    logging.debug(u"{!s}".format(exc))

                else:
                    logging.warning(u"{:s}({:#x}, index={:d}): Unable to apply the guesed type information \"{!s}\" to the field \"{:s}\" with current type \"{:s}\".".format('.'.join([__name__, cls.__name__]), sptr.id, index, typeinfo, utils.string.escape(fullname, '"'), utils.string.escape(original_typeinfo, '"')))
                    logging.warning(u"{!s}".format(exc))

            # if we applied it, then we're good.
            else:
                ok and logging.info(u"{:s}({:#x}, index={:d}): Applied the type information \"{!s}\" to the field \"{:s}\" with original type \"{:s}\".".format('.'.join([__name__, cls.__name__]), sptr.id, index, typeinfo, utils.string.escape(fullname, '"'), utils.string.escape(original_typeinfo, '"')))
        return

# This is just an alias to capture either of the members types that might be
# available in the disassembler. This is intended to be used for defining cases.
membertypes = (idaapi.member_t, member_t) if hasattr(idaapi, 'member_t') else (member_t,)

class members_t(object):
    """
    This object is an abstraction around all the members belonging to
    a specific IDA structure. This object is implicitly part of a
    ``structure_t`` and allows one to access each member of the structure
    by its index as well as create new members and remove existing ones
    from the structure.

    To list the different members available in the structure, one can
    use ``structure.list`` with a chosen method of filtering. This will
    list all of the available members that match the keyword that they
    specified. The keywords that are available to filter members are:

        `name` - Filter the structure members by a name or a list of names
        `offset` - Match the structure member by its offset
        `like` - Filter the structure members according to a glob or globs
        `regex` - Filter the structure members with a regular-expression or expressions
        `iregex` - Filter the structure members according to a case-insensitive regular-expression
        `index` - Filter the structure members by an index or a list of indices
        `fullname` - Filter the structure members by matching its full name with a glob or globs
        `comment` or `comments` - Filter the structure members by applying a glob or globs to its comment
        `repeatable`- Filter the structure members by applying a glob or globs to its repeatable comment
        `named` - Filter the structure members for any that use a name specified by the user
        `tagged` - Filter the structure members for any that use the specified tag(s)
        `typed` or `types` - Filter the structure members for any that use the specified type
        `identifier` or `id` - Filter the structure members by an identifier or a list of identifiers
        `bounds` - Match the structure members that overlap with the given boundaries
        `location` - Match the structure members that overlap with the specified location
        `within` - Filter the structure members within the given boundaries
        `greater` or `ge` - Filter the structure members for any after the specified offset (inclusive)
        `gt` - Filter the structure members for any after the specified offset (exclusive)
        `less` or `le` - Filter the structure members for any before the specified offset (inclusive)
        `lt` - Filter the structure members for any before the specified offset (exclusive)
        `size` - Filter the structure members for any of the specified size(s)
        `member` - Filter the structure members by their ``member_t`` or a list of ``member_t``
        `structures` or `struc` - Filter the structure members that use or reference the given structures
        `referenced` - Filter the structure members that are referenced by code in the database
        `arguments` or `args` - Filter the frame members for any that are located within the arguments
        `locals` or `variables` - Filter the frame members for any that are local variables
        `predicate` - Filter the structure members by passing the ``member_t`` to a callable

    Some examples of using these keywords are as follows::

        > st.members.list('field_4*')
        > iterable = st.members.iterate(like='p_*')
        > result = st.members.by(offset=0x2a)

    """
    __slots__ = ('__owner__', 'baseoffset')

    def __init__(self, owner, baseoffset=0):
        self.__owner__ = owner
        self.baseoffset = baseoffset

    @utils.multicase()
    def iterate(self, **type):
        '''Iterate through all of the members in the structure that match the keyword specified by `type`.'''
        owner = self.owner
        if not type: type = {'predicate': lambda item: True}
        iterable = v9members.iterate(owner.ptr) if isinstance(owner.ptr, idaapi.tinfo_t) else members.iterate(owner.ptr)
        listable = [member_t(owner, mindex) for _, mindex, _ in iterable]
        for key, value in type.items():
            listable = [item for item in self.__members_matcher.match(key, value, listable)]
        for item in listable: yield item
    @utils.multicase(string=(types.string, types.ordered))
    @utils.string.decorate_arguments('string', 'suffix')
    def iterate(self, string, *suffix):
        '''Iterate through all of the members in the structure with a name that matches the glob in `string`.'''
        res = string if isinstance(string, types.ordered) else (string,)
        return self.iterate(like=interface.tuplename(*itertools.chain(res, suffix)))
    @utils.multicase(bounds=interface.bounds_t)
    def iterate(self, bounds):
        '''Iterate through all of the members of the structure that overlap the given `bounds`.'''
        return self.iterate(predicate=operator.truth, bounds=bounds)
    @utils.multicase(location=interface.location_t)
    def iterate(self, location):
        '''Iterate through all of the members of the structure that overlap the given `location`.'''
        return self.iterate(predicate=operator.truth, location=location)

    def __call__(self, *string, **type):
        '''Return each of the members within the structure as a list.'''
        return [member for member in self.iterate(*string, **type)]

    @utils.multicase(string=(types.string, types.ordered))
    @utils.string.decorate_arguments('string', 'suffix', 'regex', 'iregex', 'name', 'like', 'fullname', 'comment', 'comments')
    def list(self, string, *suffix, **type):
        '''List any members that match the glob in `string`.'''
        res = string if isinstance(string, types.ordered) else (string,)
        type['like'] = interface.tuplename(*itertools.chain(res, suffix))
        return self.list(**type)
    @utils.multicase(bounds=interface.bounds_t)
    @utils.string.decorate_arguments('regex', 'iregex', 'name', 'like', 'fullname', 'comment', 'comments')
    def list(self, bounds, **type):
        '''List any members that overlap the given `bounds`.'''
        type['bounds'] = bounds
        return self.list(**type)
    @utils.multicase(location=interface.location_t)
    def list(self, location, **type):
        '''List any members that overlap the specified `location`.'''
        type['location'] = location
        return self.list(**type)
    @utils.multicase()
    @utils.string.decorate_arguments('regex', 'iregex', 'name', 'like', 'fullname', 'comment', 'comments')
    def list(self, **type):
        '''List all the members within the structure that match the keyword specified by `type`.'''
        res = [item for item in self.iterate(**type)]

        maxindex = max(builtins.map(utils.fcompose(operator.attrgetter('index'), "{:d}".format, len), res) if res else [1])
        maxoffset = max(builtins.map(utils.fcompose(operator.attrgetter('offset'), "{:x}".format, len), res) if res else [1])
        maxsize = max(builtins.map(utils.fcompose(operator.attrgetter('size'), "{:+#x}".format, len), res) if res else [1])
        maxname = max(builtins.map(utils.fcompose(operator.attrgetter('name'), utils.string.repr, len), res) if res else [1])
        maxtype = max(builtins.map(utils.fcompose(operator.attrgetter('type'), utils.string.repr, len), res) if res else [1])
        maxtypeinfo = max(builtins.map(utils.fcompose(operator.attrgetter('typeinfo'), "{!s}".format, operator.methodcaller('replace', ' *', '*'), len), res) if res else [0])

        for m in res:
            six.print_(u"[{:{:d}d}] {:>{:d}x}:{:<+#{:d}x} {:>{:d}s} {:<{:d}s} {:<{:d}s} (flag={:x},dt_type={:x}{:s}){:s}".format(m.index, maxindex, m.offset, int(maxoffset), m.size, maxsize, "{!s}".format(m.typeinfo.dstr()).replace(' *', '*'), int(maxtypeinfo), utils.string.repr(m.name), int(maxname), utils.string.repr(m.type), int(maxtype), m.flag, m.dt_type, '' if m.typeid is None else ",typeid={:x}".format(m.typeid), u" // {!s}".format(m.tag() if '\n' in m.comment else m.comment) if m.comment else ''))
        return

    @utils.multicase(name=internal.types.string)
    @classmethod
    @utils.string.decorate_arguments('name', 'like', 'iregex', 'regex', 'mangled', 'decorated')
    def search(cls, name, **type):
        '''Search through the members in the structure matching the glob specified by `name`.'''
        type['like'] = name
        return cls.search(**type)
    @utils.multicase()
    @utils.string.decorate_arguments('regex', 'iregex', 'name', 'like', 'fullname', 'comment', 'comments')
    def search(self, **type):
        '''Search through the members in the structure matching the keyword specified by `type`.'''
        searchstring = utils.string.kwargs(type)
        cls, owner = self.__class__, self.owner
        sid = interface.tinfo.identifier(owner.ptr) if isinstance(owner.ptr, idaapi.tinfo_t) else owner.ptr.id

        listable = [item for item in self.iterate(**type)]
        if len(listable) > 1:
            messages = ((u"[{:d}] {:x}{:+#x} {:s} '{:s}' {!r}".format(m.index, m.offset, m.size, "{!s}".format(m.typeinfo.dstr()).replace(' *', '*'), utils.string.escape(m.name, '\''), utils.string.repr(m.type))) for m in listable)
            [ logging.info(msg) for msg in messages ]
            logging.warning(u"{:s}({:#x}).members.by({:s}) : Found {:d} matching results. Returning the member at index {:d} offset {:x}{:+#x} with the name \"{:s}\" and typeinfo \"{:s}\".".format('.'.join([__name__, cls.__name__]), sid, searchstring, len(listable), listable[0].index, listable[0].offset, listable[0].size, utils.string.escape(listable[0].fullname, '"'), utils.string.escape("{!s}".format(listable[0].typeinfo.dstr()).replace(' *', '*'), '"')))

        iterable = (item for item in listable)
        res = next(iterable, None)
        if res is None:
            raise E.SearchResultsError(u"{:s}({:#x}).members.by({:s}) : Found 0 matching results.".format('.'.join([__name__, cls.__name__]), sid, searchstring))
        return res

    @utils.multicase(structure=structuretypes)
    @utils.string.decorate_arguments('name', 'suffix')
    def by(self, structure):
        '''Return the first member referencing the specified `structure`.'''
        return self.search(structure=structure)
    @utils.multicase(type=idaapi.tinfo_t)
    @utils.string.decorate_arguments('name', 'suffix')
    def by(self, type):
        '''Return the first member using the specified `type`.'''
        return self.search(type=type)
    @utils.multicase(name=types.string)
    @utils.string.decorate_arguments('name', 'suffix')
    def by(self, name, *suffix):
        '''Return the member with the specified `name`.'''
        return self.by_name(name, *suffix)
    @utils.multicase(offset=types.integer)
    def by(self, offset):
        '''Return the member at the specified `offset`.'''
        return self.by_offset(offset)
    @utils.multicase(location=interface.location_t)
    def by(self, location):
        '''Return the member at the specified `location`.'''
        cls, owner = self.__class__, self.owner
        sid = interface.tinfo.identifier(owner.ptr) if isinstance(owner.ptr, idaapi.tinfo_t) else owner.ptr.id

        # Unpack the parts from the location and resolve it to an integer.
        offset, size = location
        if isinstance(offset, interface.symbol_t):
            [offset] = (int(item) for item in offset)
        realoffset, realsize = offset - self.baseoffset, size

        # Figure out the backing type so we can figure out the namespace to use.
        if isinstance(owner.ptr, idaapi.tinfo_t):
            candidates = (midx for sptr, midx, _ in v9members.at_offset(owner.ptr, 8 * realoffset))
            iterable = ((midx, v9member.at(owner.ptr, midx, 8 * realoffset)) for midx in candidates if v9member.contains(owner.ptr, midx, 8 * realoffset))

            # Filter out any members that are not aligned along a multiple.
            filtered = [midx for midx, (index, moffset) in iterable if not moffset]
            for midx in filtered:
                tinfo, mindex, udm = v9members.by(owner.ptr, midx, caller=[__name__, cls.__name__, 'has'])
                mtype, mbitoffset, mbits = interface.tinfo.copy(udm.type), udm.offset, udm.size

                # Get the type of the element from the array member type.
                metype, _ = interface.tinfo.array(mtype) if mtype.is_array() else (mtype, 1)
                mbitlocation = interface.location_t(mbitoffset, mbits)

                # Reduce the scale of the location from the bits down into
                # bytes. This will be used to fit the location we were given.
                melement = interface.tinfo.size(metype)
                mlocation = moffset, msize = mbitlocation / 8

                # First check if the location size we were given is a multiple
                # of the element size. Then we'll need to determine the
                # boundaries that our location should be in. The other thing we
                # need to know is if this is a variable-length structure.
                index, remainder = divmod(size, melement)
                is_multiple = False if remainder else True
                left, right = realoffset, realoffset + melement * index
                is_variable = tinfo.is_varstruct() and mbits == 0

                # If the size is a multiple of the element size, and the end of the
                # location is within the boundaries of the member, then we got a match.
                if is_multiple and size > 0 and any([is_variable, right <= moffset + msize]):
                    return member_t(owner, midx)
                continue
            raise E.MemberNotFoundError(u"{:s}({:#x}).members.by({!s}) : Unable to find a {:s} member that is referenced by the specified location ({:s}).".format('.'.join([__name__, cls.__name__]), sid, location, 'union' if union(owner.ptr) else 'frame' if frame(owner.ptr) else 'structure', location))

        # Otherwise we need to use the other namespace to find candidates.
        candidates = ((midx, mptr) for sptr, midx, mptr in members.at_offset(owner.ptr, realoffset))
        iterable = ((midx, mptr, member.at(mptr, realoffset)) for midx, mptr in candidates if member.contains(mptr, realoffset))
        get_data_elsize = idaapi.get_full_data_elsize if hasattr(idaapi, 'get_full_data_elsize') else idaapi.get_data_elsize

        # First we filter the members that are a multiple of the location size.
        filtered = [(midx, mptr) for midx, mptr, (index, moffset) in iterable if not moffset]
        for midx, mptr in filtered:
            opinfo = idaapi.opinfo_t()
            retrieved = idaapi.retrieve_member_info(mptr, opinfo) if idaapi.__version__ < 7.0 else idaapi.retrieve_member_info(opinfo, mptr)
            melement, msize = get_data_elsize(mptr.id, mptr.flag, opinfo if retrieved else None), idaapi.get_member_size(mptr)

            # Now that we have the type information, we need to get the member
            # boundaries, whether it's a multiple of the size, or is a
            # variable-length member belonging to a variable-length structure.
            index, remainder = divmod(size, melement)
            is_multiple = False if remainder else True
            left, right = realoffset, realoffset + melement * index
            is_variable = owner.ptr.props & idaapi.SF_VAR and mptr.soff == mptr.eoff

            # If the size is a multiple and we're still within the member
            # boundaries, then we found a match and can return the member.
            if is_multiple and size > 0 and any([is_variable, right <= mptr.soff + msize]):
                return member_t(owner, midx)
            continue
        raise E.MemberNotFoundError(u"{:s}({:#x}).members.by({!s}) : Unable to find a {:s} member that is referenced by the specified location ({:s}).".format('.'.join([__name__, cls.__name__]), sid, location, 'union' if union(owner.ptr) else 'frame' if frame(owner.ptr) else 'structure', location))

    @utils.multicase(name=(types.string, types.ordered))
    @utils.string.decorate_arguments('name', 'suffix')
    def has(self, name, *suffix):
        '''Return whether a member with the specified `name` exists.'''
        owner, string = self.owner, name if isinstance(name, types.ordered) else (name,)
        if isinstance(owner.ptr, idaapi.tinfo_t):
            return v9members.has_name(owner.ptr, tuple(itertools.chain(string, suffix)))
        return members.has_name(owner.ptr, tuple(itertools.chain(string, suffix)))
    @utils.multicase(location=interface.location_t)
    def has(self, location):
        '''Return whether a member exists exactly at the specified `location`.'''
        get_data_elsize = idaapi.get_full_data_elsize if hasattr(idaapi, 'get_full_data_elsize') else idaapi.get_data_elsize

        # First unpack the location to convert both its components to integers, and
        # then translate them to the structure as if it was based at offset 0.
        offset, size = location
        if isinstance(offset, interface.symbol_t):
            [offset] = (int(item) for item in offset.symbols)
        owner, realoffset, realsize = self.owner, offset - self.baseoffset, size

        # Then we collect all the candidate members that overlap with the
        # realoffset we were given, and get the location of the realoffset with
        # regards to the member. If the offset is exactly at the beginning of
        # the member or any elements of the member, then grab their index.
        if isinstance(owner.ptr, idaapi.tinfo_t):
            candidates = (midx for sptr, midx, _ in v9members.at_offset(owner.ptr, 8 * realoffset))
            iterable = ((midx, v9member.at(owner.ptr, midx, 8 * realoffset)) for midx in candidates if v9member.contains(owner.ptr, midx, 8 * realoffset))
            filtered = [midx for midx, (index, moffset) in iterable if not moffset]

            # Next we get the type for each member, and use that to figure out
            # the element size (if it's an array) and the member size.
            cls = self.__class__
            for midx in filtered:
                tinfo, mindex, udm = v9members.by(owner.ptr, midx, caller=[__name__, cls.__name__, 'has'])
                mtype, mbitoffset, mbits = interface.tinfo.copy(udm.type), udm.offset, udm.size
                metype, _ = interface.tinfo.array(mtype) if mtype.is_array() else (mtype, 1)
                mbitlocation = interface.location_t(mbitoffset, mbits)

                # Get the element and member sizes by converting bits to bytes.
                melement = interface.tinfo.size(metype)
                mlocation = moffset, msize = mbitlocation / 8

                # Next, we use the element and location sizes to calculate
                # whether the location size is a multiple of the member exactly.
                index, remainder = divmod(size, melement)
                is_multiple = False if remainder else True

                # Now we need to determine the boundaries that our location
                # needs to reside in. If it's a variable-length structure and
                # the member has no size, then anything larger than the array
                # could match.
                left, right = realoffset, realoffset + melement * index
                is_variable = tinfo.is_varstruct() and mbits == 0

                # If the size is a multiple of the element size, and the end of the
                # location is within the boundaries of the member, then we got a match.
                if is_multiple and size > 0 and any([is_variable, right <= moffset + msize]):
                    return True
                continue
            return False

        # Otherwise we can use it to get the list of candidates, then we can
        # filter out those that don't align with the realoffset we were given.
        candidates = (mptr for sptr, _, mptr in members.at_offset(owner.ptr, realoffset))
        iterable = ((mptr, member.at(mptr, realoffset)) for mptr in candidates if member.contains(mptr, realoffset))
        filtered = [mptr for mptr, (index, moffset) in iterable if not moffset]

        # Finally, we check each member in our list of candidates against the size.
        for mptr in filtered:
            opinfo = idaapi.opinfo_t()
            retrieved = idaapi.retrieve_member_info(mptr, opinfo) if idaapi.__version__ < 7.0 else idaapi.retrieve_member_info(opinfo, mptr)
            melement, msize = get_data_elsize(mptr.id, mptr.flag, opinfo if retrieved else None), idaapi.get_member_size(mptr)

            # Here we verify that the location size is a multiple of the
            # member's size, and that the size does not go outside the member's
            # boundaries unless it is a variable-length structure. This confirms
            # that the location selects at least one of its elements.
            index, remainder = divmod(size, melement)
            is_multiple = False if remainder else True

            left, right = realoffset, realoffset + melement * index
            is_variable = owner.ptr.props & idaapi.SF_VAR and mptr.soff == mptr.eoff

            # If size is a multiple of the element, and the end of the location
            # is within the boundaries of the member, then we got a match.
            if is_multiple and size > 0 and any([is_variable, right <= mptr.soff + msize]):
                return True
            continue
        return False
    @utils.multicase(offset=types.integer)
    def has(self, offset):
        '''Return whether a member exists at the specified `offset`.'''
        owner, realoffset = self.owner, offset - self.baseoffset
        if isinstance(owner.ptr, idaapi.tinfo_t):
            return v9members.has_offset(owner.ptr, 8 * realoffset)
        return members.has_offset(owner.ptr, realoffset)
    @utils.multicase(start=types.integer, end=types.integer)
    def has(self, start, end):
        '''Return whether any members exist from the offset `start` to the offset `end`.'''
        owner = self.owner
        start, stop = (offset - self.baseoffset for offset in sorted([start, end]))
        if isinstance(owner.ptr, idaapi.tinfo_t):
            return v9members.has_bounds(owner.ptr, 8 * start, 8 * stop)
        return members.has_bounds(owner.ptr, start, stop)
    @utils.multicase(bounds=interface.bounds_t)
    def has(self, bounds):
        '''Return whether any members exist within the specified `bounds`.'''
        owner = self.owner
        start, stop = (offset - self.baseoffset for offset in sorted(bounds))
        if isinstance(owner.ptr, idaapi.tinfo_t):
            return v9members.has_bounds(owner.ptr, 8 * start, 8 * stop)
        return members.has_bounds(owner.ptr, start, stop)
    @utils.multicase(structure=structuretypes)
    def has(self, structure):
        '''Return whether any members uses the specified `structure` as a field or references it as a pointer.'''
        FF_STRUCT = idaapi.FF_STRUCT if hasattr(idaapi, 'FF_STRUCT') else idaapi.FF_STRU
        cls, owner = self.__class__, self.owner
        sid = interface.tinfo.identifier(owner.ptr) if isinstance(owner.ptr, idaapi.tinfo_t) else owner.ptr.id

        # First, we get all the information for the structure parameter. We extract its id,
        # and then try to extract its type. We assume that its type is _always_ a structure.
        candidate_id, candidate_ptr = structure.id, getattr(structure, 'ptr', structure)
        tid = None if candidate_id == idaapi.BADADDR else candidate_id
        candidate_name = naming.get(candidate_ptr)
        candidate_ordinal = interface.tinfo.ordinal(candidate_ptr) if isinstance(candidate_ptr, idaapi.tinfo_t) else candidate_ptr.ordinal
        if candidate_id == idaapi.BADADDR and isinstance(candidate_ptr, idaapi.tinfo_t):
            tinfo = candidate_ptr
        elif not has(candidate_id):
            tinfo = None
        elif interface.tinfo.has_name(candidate_name):
            tinfo = interface.tinfo.for_name(candidate_name)
        elif candidate_ordinal > 0 and interface.tinfo.has_ordinal(candidate_ordinal):
            tinfo = interface.tinfo.for_ordinal(candidate_ordinal)
        else:
            tinfo = address.type(candidate_id)
        stype = None if tinfo is None else interface.tinfo.structure(tinfo)

        # If we're backed by an `idaapi.tinfo_t`, then we need to use a
        # different namespace to match the types.
        if isinstance(owner.ptr, idaapi.tinfo_t):
            for mowner, midx, udm in v9members.iterate(owner.ptr):
                mbitlocation, mtype = interface.location_t(udm.offset, udm.size), interface.tinfo.copy(udm.type)

                # Make sure that we could actually get the type information to
                # compare against the member. Otherwise, skip it if we couldn't
                if any([mtype is None, mowner is None]):
                    continue

                # Try to resolve the member's type to the structure it's based on. We use the
                # exception to assign "None" as the candidate if we couldn't resolve it.
                try: candidate = interface.tinfo.structure(mtype)
                except (E.DisassemblerError, TypeError): candidate = None

                # If there was a candidate and it actually matches, then we can return success.
                if candidate and interface.tinfo.equals(stype, candidate):
                    return True
                continue
            return False

        # Iterate through all of the members and check first if the type
        # identifier matches the structure that we were given as a parameter.
        for sptr, midx, mptr in members.iterate(owner.ptr):
            opinfo = idaapi.opinfo_t()
            res = idaapi.retrieve_member_info(mptr, opinfo) if idaapi.__version__ < 7.0 else idaapi.retrieve_member_info(opinfo, mptr)
            if mptr.flag & idaapi.DT_TYPE == FF_STRUCT and res and res.tid == tid:
                return True

            # Otherwise we need to check if we're able to compare the type information that
            # was applied to the member, so we try to extract it and skip if we couldn't.
            mtype = address.type(mptr.id)
            if any([mtype is None, stype is None]):
                continue

            # Try to resolve the member's type to the structure it's based on. We use the
            # exception to assign "None" as the candidate if we couldn't resolve it.
            try: candidate = interface.tinfo.structure(mtype)
            except (E.DisassemblerError, TypeError): candidate = None

            # If there was a candidate and it actually matches, then we can return success.
            if candidate and interface.tinfo.equals(stype, candidate):
                return True
            continue
        return False
    @utils.multicase(info=idaapi.tinfo_t)
    def has(self, info):
        '''Return whether the types of any of the members are the same as the type information in `info`.'''
        owner = self.owner
        iterable = v9members.iterate(owner.ptr) if isinstance(owner.ptr, idaapi.tinfo_t) else members.iterate(owner.ptr)
        for sptr, midx, mptr in iterable:
            mtype = interface.tinfo.copy(mptr.type) if isinstance(sptr, idaapi.tinfo_t) else member.get_typeinfo(mptr)
            if mtype is not None and interface.tinfo.equals(mtype, info):
                return True
            continue
        return False
    @utils.multicase(member=membertypes)
    def has(self, member):
        '''Return whether the specified `member` is owned by the current structure.'''
        owner = self.owner
        if isinstance(owner.ptr, idaapi.tinfo_t):
            if isinstance(member, member_t) and member.id == idaapi.BADADDR:
                return member.parent.ptr == owner.ptr and v9members.has_index(owner.ptr, member.index)
            return v9members.has_identifier(owner.ptr, member.id)
        return members.has_identifier(owner.ptr, member.id)

    @utils.string.decorate_arguments('name', 'suffix')
    def by_name(self, name, *suffix):
        '''Return the member with the specified `name`.'''
        owner, string = self.owner, name if isinstance(name, types.ordered) else (name,)
        res = utils.string.to(interface.tuplename(*itertools.chain(string, suffix)))
        sptr, mindex, mptr = v9members.by_name(owner.ptr, res) if isinstance(owner.ptr, idaapi.tinfo_t) else members.by_name(owner.ptr, res)
        return member_t(owner, mindex)
    byname = utils.alias(by_name, 'members_t')

    def by_offset(self, offset):
        '''Return the member at the specified `offset` from the base offset of the structure.'''
        cls, owner, realoffset = self.__class__, self.owner, int(offset) - self.baseoffset
        if isinstance(owner.ptr, idaapi.tinfo_t):
            iterable = v9members.in_offset(owner.ptr, 8 * realoffset)
        else:
            iterable = members.in_offset(owner.ptr, realoffset)
        candidates = [item for item in iterable]

        # If we only found one candidate, then that was it and we can return it.
        if len(candidates) == 1:
            [(_, mindex, _)] = candidates
            return member_t(owner, mindex)

        # If it's a union, then there can be multiple members for a given offset. In
        # this situation we could log a warning, but we instead return the first one.
        elif union(owner.ptr) and candidates:
            [(_, mindex, _)] = candidates[:1]
            return member_t(owner, mindex)

        # There's no reason that there should be more than one member, so abort if there is.
        # However, if there are no members then we can just raise an exception and be done.
        left, description = self.baseoffset, "{:#x}".format(offset) if isinstance(offset, types.integer) else "{!s}".format(realoffset)

        # Use the backing type to figure out the namespace we need to use.
        if isinstance(owner.ptr, idaapi.tinfo_t):
            contained = v9members.contains(owner.ptr, 8 * realoffset)
            sid = interface.tinfo.identifier(owner.ptr)
            size = interface.tinfo.size(owner.ptr)
        else:
            contained = members.contains(owner.ptr, realoffset)
            sid = owner.ptr.id
            size = idaapi.get_struc_size(owner.ptr)

        # Figure out which error prevented us from getting the specified member.
        if not contained:
            raise E.OutOfBoundsError(u"{:s}({:#x}).members.by_offset({:s}) : Requested offset ({:+#x}) is outside of the {:s} ({:#x}..{:#x}).".format('.'.join([__name__, cls.__name__]), sid, description, int(offset), 'union' if union(owner.ptr) else 'frame' if frame(owner.ptr) else 'structure', left, left + size - 1))
        elif not size:
            raise E.OutOfBoundsError(u"{:s}({:#x}).members.by_offset({:s}) : Requested offset ({:+#x}) cannot exist within the {:s} due to its size ({:d}).".format('.'.join([__name__, cls.__name__]), sid, description, int(offset), 'union' if union(owner.ptr) else 'frame' if frame(owner.ptr) else 'structure', size))
        raise E.MemberNotFoundError(u"{:s}({:#x}).members.by_offset({:s}) : Unable to locate a member at the specified offset ({:+#x}) of the {:s}.".format('.'.join([__name__, cls.__name__]), sid, description, int(offset), 'union' if union(owner.ptr) else 'frame' if frame(owner.ptr) else 'structure'))
    byoffset = utils.alias(by_offset, 'members_t')

    def by_realoffset(self, offset):
        '''Return the member at the specified `offset` of the structure.'''
        cls, owner, realoffset = self.__class__, self.owner, int(offset)
        if isinstance(owner.ptr, idaapi.tinfo_t):
            iterable = v9members.in_offset(owner.ptr, 8 * realoffset)
        else:
            iterable = members.in_offset(owner.ptr, realoffset)
        candidates = [item for item in iterable]

        # If there was only one result, then there's nothing else to do but return it.
        if len(candidates) == 1:
            [(_, mindex, _)] = candidates
            return member_t(owner, mindex)

        # If our structure is a union, then getting more than one member was expected.
        # So, we will simply trust the order that was determined by `members.in_offset`.
        elif union(owner.ptr) and candidates:
            [(_, mindex, _)] = candidates[:1]
            return member_t(owner, mindex)

        # Now we'll check our current state and figure out which exception needs raising.
        left, description = self.baseoffset, "{:#x}".format(offset) if isinstance(offset, types.integer) else "{!s}".format(offset)

        # Next we need to figure out the backing type so that we can choose the
        # correct namespace and apis to use.
        if isinstance(owner.ptr, idaapi.tinfo_t):
            contained = v9members.contains(owner.ptr, 8 * realoffset)
            sid = interface.tinfo.identifier(owner.ptr)
            size = interface.tinfo.size(owner.ptr)
        else:
            contained = members.contains(owner.ptr, realoffset)
            sid = owner.ptr.id
            size = idaapi.get_struc_size(owner.ptr)

        if not contained:
            raise E.MemberNotFoundError(u"{:s}({:#x}).members.by_realoffset({:s}) : Unable to locate a member at the specified offset ({:+#x}) of the {:s}.".format('.'.join([__name__, cls.__name__]), sid, description, int(offset), 'union' if union(owner.ptr) else 'frame' if frame(owner.ptr) else 'structure'))
        elif not size:
            raise E.OutOfBoundsError(u"{:s}({:#x}).members.by_realoffset({:s}) : Requested offset ({:+#x}) cannot exist within the {:s} due to its size ({:d}).".format('.'.join([__name__, cls.__name__]), sid, description, int(offset), 'union' if union(owner.ptr) else 'frame' if frame(owner.ptr) else 'structure', size))
        raise E.OutOfBoundsError(u"{:s}({:#x}).members.by_realoffset({:s}) : Requested offset ({:+#x}) is outside of the {:s} ({:#x}..{:#x}).".format('.'.join([__name__, cls.__name__]), sid, description, int(offset), 'union' if union(owner.ptr) else 'frame' if frame(owner.ptr) else 'structure', left, left + size - 1))
    byrealoffset = utils.alias(by_realoffset, 'members_t')

    def by_identifier(self, id):
        '''Return the member in the structure that has the specified `id`.'''
        owner = self.owner
        _, mindex, _ = v9members.by_identifier(owner.ptr, id) if isinstance(owner.ptr, idaapi.tinfo_t) else members.by_identifier(owner.ptr, id)
        return member_t(owner, mindex)
    by_id = byid = byidentifier = utils.alias(by_identifier, 'members_t')

    ## Adding and removing members from a structure.
    @utils.multicase(member=membertypes)
    def index(self, member):
        '''Return the index of the specified `member` within the structure.'''
        cls, owner = self.__class__, self.owner
        sid = interface.tinfo.identifier(owner.ptr) if isinstance(owner.ptr, idaapi.tinfo_t) else owner.ptr.id
        if not hasattr(member, 'id'):
            raise E.InvalidParameterError(u"{:s}({:#x}).members.index({!r}) : An invalid type ({!s}) was specified as the member being requested.".format('.'.join([__name__, cls.__name__]), sid, member, member.__class__))

        # Grab the identifier and check if we were given an unidentified type.
        identifier = member.id
        unidentified = isinstance(owner.ptr, idaapi.tinfo_t) and isinstance(member, member_t) and identifier == idaapi.BADADDR

        # A member without an identifier is found at its index, but only if its
        # owner has the same type as the structure and the structure has it.
        if unidentified and member.parent.ptr == owner.ptr and v9members.has_index(owner.ptr, member.index):
            return member.index

        # If it isn't one of our members, then there's no index to return.
        elif unidentified:
            mfullname = v9member.fullname(member.parent.ptr, member.index)
            raise E.MemberNotFoundError(u"{:s}({:#x}).members.index({!r}) : The requested member ({!s}) does not belong to the current {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, member, mfullname, 'union' if union(owner.ptr) else 'frame' if frame(owner.ptr) else 'structure', sid))

        # Iterate through all of the members and find the index that matches.
        try:
            packed = v9members.by_identifier(owner.ptr, identifier) if isinstance(owner.ptr, idaapi.tinfo_t) else members.by_identifier(owner.ptr, identifier)
            _, mindex, _ = packed

        # If anything raised an exception, then try and get the full name of the
        # member so that we can customize the exception that we re-raise.
        except E.MemberNotFoundError:
            if isinstance(owner.ptr, idaapi.tinfo_t):
                mfullname = v9member.fullname(identifier)
            else:
                mfullname = internal.structure.member.fullname(getattr(member, 'ptr', member))
            raise E.MemberNotFoundError(u"{:s}({:#x}).members.index({!s}) : The requested member ({!s}) does not belong to the current {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, "{:#x}".format(identifier) if isinstance(member, membertypes) else "{!r}".format(member), mfullname, 'union' if union(owner.ptr) else 'frame' if frame(owner.ptr) else 'structure', sid))
        return mindex
    @utils.multicase(info=idaapi.tinfo_t)
    def index(self, info):
        '''Return the index of the first member using the type information specified in `info`.'''
        cls, owner = self.__class__, self.owner
        sid = interface.tinfo.identifier(owner.ptr) if isinstance(owner.ptr, idaapi.tinfo_t) else owner.ptr.id
        iterable = v9members.iterate(owner.ptr) if isinstance(owner.ptr, idaapi.tinfo_t) else members.iterate(owner.ptr)
        for sptr, midx, mptr in iterable:
            mtype = interface.tinfo.copy(mptr.type) if isinstance(sptr, idaapi.tinfo_t) else member.get_typeinfo(mptr)
            if mtype is not None and interface.tinfo.equals(mtype, info):
                return midx
            continue
        raise E.MemberNotFoundError(u"{:s}({:#x}).members.index({!r}) : Unable to find a {:s} member that is using the specified type {!s}.".format('.'.join([__name__, cls.__name__]), sid, "{!s}".format(info), 'union' if union(owner.ptr) else 'frame' if frame(owner.ptr) else 'structure', interface.tinfo.quoted(info)))
    @utils.multicase(structure=structuretypes)
    def index(self, structure):
        '''Return the index of the first member using the specified `structure` as a field or referencing it as a pointer.'''
        FF_STRUCT = idaapi.FF_STRUCT if hasattr(idaapi, 'FF_STRUCT') else idaapi.FF_STRU
        cls, owner = self.__class__, self.owner
        sid = interface.tinfo.identifier(owner.ptr) if isinstance(owner.ptr, idaapi.tinfo_t) else owner.ptr.id

        # Start by getting information about the structure parameter. This
        # includes its id and the type which should always be a structure.
        candidate_id, candidate_ptr = structure.id, getattr(structure, 'ptr', structure)
        tid = None if candidate_id == idaapi.BADADDR else candidate_id
        candidate_name = naming.get(candidate_ptr)
        candidate_ordinal = interface.tinfo.ordinal(candidate_ptr) if isinstance(candidate_ptr, idaapi.tinfo_t) else candidate_ptr.ordinal
        if candidate_id == idaapi.BADADDR and isinstance(candidate_ptr, idaapi.tinfo_t):
            tinfo = candidate_ptr
        elif not has(candidate_id):
            tinfo = None
        elif interface.tinfo.has_name(candidate_name):
            tinfo = interface.tinfo.for_name(candidate_name)
        elif candidate_ordinal and interface.tinfo.has_ordinal(candidate_ordinal):
            tinfo = interface.tinfo.for_ordinal(candidate_ordinal)
        else:
            tinfo = address.type(candidate_id)
        stype = None if tinfo is None else interface.tinfo.structure(tinfo)

        # If we're backed by an `idaapi.tinfo_t`, then we use the `v9members`
        # namespace to extract and resolve the type of each member.
        if isinstance(owner.ptr, idaapi.tinfo_t):
            for mowner, midx, udm in v9members.iterate(owner.ptr):
                mbitlocation, mtype = interface.location_t(udm.offset, udm.size), interface.tinfo.copy(udm.type)

                # If we couldn't get any type from the member, then skip it.
                if any([mtype is None, mowner is None]):
                    continue

                # Try and resolve the member's type to a structure of some sort.
                try: candidate = interface.tinfo.structure(mtype)
                except (E.DisassemblerError, TypeError): candidate = None

                # If there was a candidate and it actually matches, then we can return success.
                # If the candidate matches, then we can return the index.
                if candidate and interface.tinfo.equals(stype, candidate):
                    return midx
                continue
            raise E.MemberNotFoundError(u"{:s}({:#x}).members.index({:#x}) : Unable to find a {:s} member that is using the specified structure ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, sid, 'union' if union(owner.ptr) else 'frame' if frame(owner.ptr) else 'structure', sid))

        # Otherwise, we have to do it the old-fashioned way with the `members`
        # namespace. We use it to iterate and retrieve the type information.
        for sptr, midx, mptr in members.iterate(owner.ptr):
            opinfo = idaapi.opinfo_t()
            res = idaapi.retrieve_member_info(mptr, opinfo) if idaapi.__version__ < 7.0 else idaapi.retrieve_member_info(opinfo, mptr)

            # First do an exact match with the type id of the structure type.
            if mptr.flag & idaapi.DT_TYPE == FF_STRUCT and res and res.tid == tid:
                return midx

            # Otherwise verify that we're able to compare the type information.
            mtype = address.type(mptr.id)
            if any([mtype is None, stype is None]):
                continue

            # Now we will try to resolve the type into its raw structure. If an
            # exception occurs, then we basically move onto the next member.
            try: candidate = interface.tinfo.structure(mtype)
            except (E.DisassemblerError, TypeError): candidate = None

            # If we got a matching candidate, then return the member index.
            if candidate and interface.tinfo.equals(stype, candidate):
                return midx
            continue
        raise E.MemberNotFoundError(u"{:s}({:#x}).members.index({:#x}) : Unable to find a {:s} member that is using the specified structure ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, sid, 'union' if union(owner.ptr) else 'frame' if frame(owner.ptr) else 'structure', sid))
    @utils.multicase(location=interface.location_t)
    def index(self, location):
        '''Return the index of the first member matching the specified `location`.'''
        cls, owner = self.__class__, self.owner
        sid = interface.tinfo.identifier(owner.ptr) if isinstance(owner.ptr, idaapi.tinfo_t) else owner.ptr.id

        # Unpack the location and resolve any symbols so that it is an integer.
        offset, size = location
        if isinstance(offset, interface.symbol_t):
            [offset] = (int(item) for item in offset.symbols)
        realoffset, realsize = offset - self.baseoffset, size

        # If we're using an `idaapi.tinfo_t` as the backing, then use the right
        # namespace to collect all candidate members that overlap our offset.
        if isinstance(owner.ptr, idaapi.tinfo_t):
            candidates = (midx for sptr, midx, _ in v9members.at_offset(owner.ptr, 8 * realoffset))
            iterable = ((midx, v9member.at(owner.ptr, midx, 8 * realoffset)) for midx in candidates if v9member.contains(owner.ptr, midx, 8 * realoffset))
            filtered = [midx for midx, (index, moffset) in iterable if not moffset]

            # Now we've filtered all the overlapping members and grabbed their
            # indices. So, we can now explore each one for its type.
            for midx in filtered:
                tinfo, mindex, udm = v9members.by(owner.ptr, midx, caller=[__name__, cls.__name__, 'index'])
                mtype, mbitoffset, mbits = interface.tinfo.copy(udm.type), udm.offset, udm.size

                # Get the type of the element from the array member type.
                metype, _ = interface.tinfo.array(mtype) if mtype.is_array() else (mtype, 1)
                mbitlocation = interface.location_t(mbitoffset, mbits)

                # Reduce the scale of the location from the bits down into
                # bytes. This will be used to fit the location we were given.
                melement = interface.tinfo.size(metype)
                mlocation = moffset, msize = mbitlocation / 8

                # First check if the location size we were given is a multiple
                # of the element size. Then we'll need to determine the
                # boundaries that our location should be in. The other thing we
                # need to know is if this is a variable-length structure.
                index, remainder = divmod(size, melement)
                is_multiple = False if remainder else True
                left, right = realoffset, realoffset + melement * index
                is_variable = tinfo.is_varstruct() and mbits == 0

                # If the size is a multiple of the element size, and the end of the
                # location is within the boundaries of the member, then we got a match.
                if is_multiple and size > 0 and any([is_variable, right <= moffset + msize]):
                    return midx
                continue
            raise E.MemberNotFoundError(u"{:s}({:#x}).members.index({!s}) : Unable to find a {:s} member that is referenced by the specified location ({:s}).".format('.'.join([__name__, cls.__name__]), sid, location, 'union' if union(owner.ptr) else 'frame' if frame(owner.ptr) else 'structure', location))

        # Otherwise we use the other namespace to filter our candidates.
        candidates = ((midx, mptr) for sptr, midx, mptr in members.at_offset(owner.ptr, realoffset))
        iterable = ((midx, mptr, member.at(mptr, realoffset)) for midx, mptr in candidates if member.contains(mptr, realoffset))
        filtered = [(midx, mptr) for midx, mptr, (index, moffset) in iterable if not moffset]
        get_data_elsize = idaapi.get_full_data_elsize if hasattr(idaapi, 'get_full_data_elsize') else idaapi.get_data_elsize

        # Then we can check each candidate against the size.
        for midx, mptr in filtered:
            opinfo = idaapi.opinfo_t()
            retrieved = idaapi.retrieve_member_info(mptr, opinfo) if idaapi.__version__ < 7.0 else idaapi.retrieve_member_info(opinfo, mptr)
            melement, msize = get_data_elsize(mptr.id, mptr.flag, opinfo if retrieved else None), idaapi.get_member_size(mptr)

            # Get the boundaries of the member, and figure out if the member is
            # a multiple of the size from the location. We also verify if the
            # member is a variable-length member that can go on indefinitely.
            index, remainder = divmod(size, melement)
            is_multiple = False if remainder else True
            left, right = realoffset, realoffset + melement * index
            is_variable = owner.ptr.props & idaapi.SF_VAR and mptr.soff == mptr.eoff

            # If the size is a multiple of the element, and the location ending
            # is within the member boundaries, then we're good and can return.
            if is_multiple and size > 0 and any([is_variable, right <= mptr.soff + msize]):
                return midx
            continue
        raise E.MemberNotFoundError(u"{:s}({:#x}).members.index({!s}) : Unable to find a {:s} member that is referenced by the specified location ({:s}).".format('.'.join([__name__, cls.__name__]), sid, location, 'union' if union(owner.ptr) else 'frame' if frame(owner.ptr) else 'structure', location))

    @utils.multicase(index=types.integer)
    def pop(self, index):
        '''Remove the member at the specified `index` of the structure.'''
        cls, owner, base = self.__class__, self.owner, self.baseoffset
        if isinstance(owner.ptr, idaapi.tinfo_t):
            results = v9members.remove_slice(owner.ptr, index, 8 * base, withgaps=True)
        else:
            results = members.remove_slice(owner.ptr, index, base)
        if not results:
            sid = interface.tinfo.identifier(owner.ptr) if isinstance(owner.ptr, idaapi.tinfo_t) else owner.ptr.id
            raise E.DisassemblerError(u"{:s}({:#x}).members.pop({:d}) : Unable to remove the member at index {:d} of the {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, index, index, 'union' if union(owner.ptr) else 'frame' if frame(owner.ptr) else 'structure', sid))
        [(mname, mtype, mlocation, mtypeinfo, mcomments)] = results

        # now we need to translate both the type and the location.
        if isinstance(owner.ptr, idaapi.tinfo_t):
            mbytelocation = mlocation / 8
            if isinstance(mtype, structure_t):
                mtype.offset = int(mbytelocation)
            return mname, mtype, mbytelocation, mtypeinfo
        return mname, mtype, mlocation, mtypeinfo

    @utils.multicase()
    def add(self, **offset):
        '''Append a member with the default type to the end of the structure.'''
        return self.add((), int, **offset)
    @utils.multicase(name=(types.string, types.ordered))
    @utils.string.decorate_arguments('name')
    def add(self, name, **offset):
        '''Append the specified member `name` with the default type to the end of the structure.'''
        return self.add(name, int, **offset)
    @utils.multicase(name=(types.string, types.tuple))
    @utils.string.decorate_arguments('name')
    def add(self, name, type):
        '''Append the specified member `name` with the given `type` to the end of the structure.'''
        owner = self.owner
        is_union = union(owner.ptr)

        # If we're using an `idaapi.tinfo_t` as our backing type, then we need
        # to use the correct namespaces. If it's a union, then we use the number
        # of elements as the index. Otherwise, we use the size of the type.
        if isinstance(owner.ptr, idaapi.tinfo_t):
            if union(owner.ptr):
                count = res = v9members.count(owner.ptr)
            else:
                bitoffset = res = 8 * interface.tinfo.size(owner.ptr)

            _, mindex, _ = v9members.add(owner.ptr, name, type, res)
            return member_t(owner, mindex)

        # If this is a union, then there is no offset and we can use the
        # quantity. Otherwise we use the size as the member location.
        if union(owner.ptr):
            count = res = members.count(owner.ptr)
            _, mindex, _ = members.add(owner.ptr, name, type, count)
        else:
            size = res = idaapi.get_struc_size(owner.ptr)
            _, mindex, _ = members.add(owner.ptr, name, type, res)
        return member_t(owner, mindex)
    @utils.multicase(name=(types.string, types.ordered), offset=types.integer)
    @utils.string.decorate_arguments('name')
    def add(self, name, type, offset):
        '''Add a member at the specified `offset` of the structure with the given `name` and `type`.'''
        cls, owner = self.__class__, self.owner
        sid = interface.tinfo.identifier(owner.ptr) if isinstance(owner.ptr, idaapi.tinfo_t) else owner.ptr.id

        # If this case is being used with a union, then we need
        # to abort. No such thing as an offset within a union.
        if union(owner.ptr):
            cls = self.__class__
            raise E.InvalidParameterError(u"{:s}({:#x}).members.add({!r}, {!s}, {:d}) : Unable to specify the index ({:d}) when adding the member \"{:s}\" to a {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, name, interface.tinfo.quoted(type) if isinstance(type, idaapi.tinfo_t) else "{!s}".format(type), offset, offset, utils.string.escape(name, '"'), 'union' if union(owner.ptr) else 'frame' if frame(owner.ptr) else 'structure', sid))

        elif isinstance(owner.ptr, idaapi.tinfo_t):
            bitoffset = 8 * offset
            if frame(owner.ptr):
                mowner, mindex, mptr = v9members.add(owner.ptr, name, type, bitoffset, owner.baseoffset)
            else:
                mowner, mindex, mptr = v9members.add(owner.ptr, name, type, bitoffset, owner.baseoffset)
            return member_t(owner, mindex)

        # We explicitly trust whatever offset (in bytes) that the user gives us
        # for frames or regular structure-like types.
        elif frame(sid):
            mowner, mindex, mptr = members.add(owner.ptr, name, type, offset, owner.baseoffset)
        else:
            mowner, mindex, mptr = members.add(owner.ptr, name, type, offset, owner.baseoffset)
        return member_t(owner, mindex)

    @utils.multicase(offset=types.integer)
    def remove(self, offset):
        '''Remove the member at the specified `offset` of the structure.'''
        cls, owner, base = self.__class__, self.owner, self.baseoffset
        sid = interface.tinfo.identifier(owner.ptr) if isinstance(owner.ptr, idaapi.tinfo_t) else owner.ptr.id
        realoffset = offset - base

        # Figure out if we're using an `idaapi.tinfo_t` as the backing type, and
        # choose the correct namespace to get all of the members at an offset.
        if isinstance(owner.ptr, idaapi.tinfo_t):
            items = [packed for packed in v9members.at_offset(owner.ptr, 8 * realoffset)]
        else:
            items = [packed for packed in members.at_offset(owner.ptr, realoffset)]

        # If there are no items or more than one at the requested offset than
        # we bail because of there being either no member or it's a union.
        if not items:
            raise E.MemberNotFoundError(u"{:s}({:#x}).members.remove({:+#x}) : Unable to find a member at the specified offset ({:#x}) of the {:s} ({:s}).".format('.'.join([__name__, cls.__name__]), sid, offset, offset, 'union' if union(owner.ptr) else 'frame' if frame(owner.ptr) else 'structure', owner.bounds))

        elif len(items) > 1:
            maximum = 1
            raise E.InvalidTypeOrValueError(u"{:s}({:#x}).members.remove({:+#x}) : Refusing to remove more than {:d} member{:s} ({:d}) at offset {:#x}.".format('.'.join([__name__, cls.__name__]), sid, offset, maximum, '' if len(items) == maximum else 's', len(items), offset))

        # Grab the single item out of our list of results, and remove it.
        [(mowner, mindex, mptr)] = items

        if isinstance(mowner, idaapi.tinfo_t):
            results = v9members.remove_slice(mowner, mindex, 8 * base, withgaps=True)

            # Now we need to scale the bitoffset we were given for the exception
            # that might happen if we couldn't find any results.
            quotient, remainder = divmod(mptr.offset, 8)
            moffset = quotient + 1 if remainder else quotient

        else:
            moffset, results = mptr.soff, members.remove_slice(mowner, mindex, base)

        if not results:
            raise E.DisassemblerError(u"{:s}({:#x}).members.remove({:+#x}) : Unable to remove the member at index {:d} of the {:s} for the specified offset ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, offset, mindex, 'union' if union(owner.ptr) else 'frame' if frame(owner.ptr) else 'structure', self.baseoffset + moffset))

        # Return whatever it was that we just removed. If we are acting directly
        # with an `idaapi.tinfo_t`, then we need to rescale it down to bytes.
        [(mname, mtype, mlocation, mtypeinfo, mcomments)] = results
        if isinstance(mowner, idaapi.tinfo_t):
            mbytelocation = mlocation / 8
            if isinstance(mtype, structure_t):
                mtype.offset = int(mbytelocation)
            return mname, mtype, mbytelocation, mtypeinfo
        return mname, mtype, mlocation, mtypeinfo
    @utils.multicase(bounds=interface.bounds_t)
    def remove(self, bounds):
        '''Remove the members from the structure within the specified `bounds`.'''
        return self.remove(*bounds)
    @utils.multicase(start=types.integer, stop=types.integer)
    def remove(self, start, stop):
        '''Remove the members of the structure from the offset `start` to `stop`.'''
        owner, base = self.owner, self.baseoffset
        # FIXME: this should remove overlapping members

        # If our backing type is an `idaapi.tinfo_t`, then everything is stored
        # in bits and we need to rescale them down into bytes.
        if isinstance(owner.ptr, idaapi.tinfo_t):
            removed = v9members.remove_bounds(owner.ptr, 8 * start, 8 * stop, 8 * base)
            iterable = ((mname, mtype, mbitlocation, mtypeinfo) for mname, mtype, mbitlocation, mtypeinfo, mcomments in removed)
            iterable = ((mname, isinstance(mtype, structure_t), mtype, mbitlocation / 8, mtypeinfo) for mname, mtype, mbitlocation, mtypeinfo in iterable)
            iterable = ((mname, mtype - mtype.offset + int(mlocation) if is_structure else mtype, mlocation, mtypeinfo) for mname, is_structure, mtype, mlocation, mtypeinfo in iterable)
            return [(mname, mtype, mlocation, mtypeinfo) for mname, mtype, mlocation, mtypeinfo in iterable]

        # Otherwise we just need to unpack and repack the fields being returned.
        removed = members.remove_bounds(owner.ptr, start, stop, base)
        return [(mname, mtype, mlocation, mtypeinfo) for mname, mtype, mlocation, mtypeinfo, mcomments in removed]
    @utils.multicase(location=interface.location_t)
    def remove(self, location):
        '''Remove the member at the specified `location` of the structure.'''
        cls, owner, base = self.__class__, self.owner, self.baseoffset
        sid = interface.tinfo.identifier(owner.ptr) if isinstance(owner.ptr, idaapi.tinfo_t) else owner.ptr.id

        # FIXME: The following code takes the given location and returns the
        #        indices of every member that matches it. The intention was so
        #        that we can track references and remove every matching member,
        #        but since removing a member causes the structure to shift
        #        around. This would be greatly simplified if we had utility
        #        functions in `members` and `v9members` that implements the
        #        ability to remove or clear members by index in bulk. Since we
        #        don't, we cheat and use `members.by` and `v9members.by` with
        #        the given location. You can find that at the end of this code.

        # Extract the parts for the location that we're going to remove.
        offset, size = location
        if isinstance(offset, interface.symbol_t):
            [offset] = (int(item) for item in offset)
        realoffset, realsize = offset - self.baseoffset, size

        # Figure out the backing type so we can figure the namespace to use. If
        # we have a local type as the backing type, then use the v9 namespaces.
        indices = []
        if isinstance(owner.ptr, idaapi.tinfo_t):
            candidates = (midx for sptr, midx, _ in v9members.at_offset(owner.ptr, 8 * realoffset))
            iterable = ((midx, v9member.at(owner.ptr, midx, 8 * realoffset)) for midx in candidates if v9member.contains(owner.ptr, midx, 8 * realoffset))

            # If any of these are not aligned across a multiple of our location,
            # then go back through them and verify everything about it.
            filtered = [midx for midx, (index, moffset) in iterable if not moffset]
            for midx in filtered:
                tinfo, mindex, udm = v9members.by(owner.ptr, midx, caller=[__name__, cls.__name__, 'has'])
                mtype, mbitoffset, mbits, mid = interface.tinfo.copy(udm.type), udm.offset, udm.size, interface.tinfo.member_identifier(tinfo, mindex)

                # Now we take the member type and reduce it to just its element
                # if it is an array. We also create a location for the member.
                metype, _ = interface.tinfo.array(mtype) if mtype.is_array() else (mtype, 1)
                mbitlocation = interface.location_t(mbitoffset, mbits)

                # Then we grap the element size and scale down to bytes.
                melement = interface.tinfo.size(metype)
                mlocation = moffset, msize = mbitlocation / 8

                # Now we need to check if the location size is a multiple of the
                # element size, or if it's a variable-length member. We'll need
                # this and the dimensions to see if the location matches.
                index, remainder = divmod(size, melement)
                is_multiple = False if remainder else True
                left, right = realoffset, realoffset + melement * index
                is_variable = tinfo.is_varstruct() and mbits == 0

                # If we found a multiple, the size is non-zero, and the location
                # is within bounds of the element, then we found a candidate.
                if is_multiple and size > 0 and any([is_variable, right <= moffset + msize]):
                    indices.append((mid, midx, mbitoffset))
                continue

            # Now we need to delete all of the indices that we gathered. So, we
            # copy them into a variable representing our selection.
            selected = sorted(indices, key=operator.itemgetter(1))[::-1]

        # If we're using the older structure api, then use the right namespace.
        else:
            candidates = ((midx, mptr) for sptr, midx, mptr in members.at_offset(owner.ptr, realoffset))
            iterable = ((midx, mptr, member.at(mptr, realoffset)) for midx, mptr in candidates if member.contains(mptr, realoffset))
            get_data_elsize = idaapi.get_full_data_elsize if hasattr(idaapi, 'get_full_data_elsize') else idaapi.get_data_elsize

            # First we filter the members that are a multiple of the location size.
            # Before gathering the type information of each member, we filter them
            # and discard the ones that are not lined up with our location.
            filtered = [(midx, mptr) for midx, mptr, (index, moffset) in iterable if not moffset]
            for midx, mptr in filtered:
                opinfo, mid = idaapi.opinfo_t(), mptr.id
                retrieved = idaapi.retrieve_member_info(mptr, opinfo) if idaapi.__version__ < 7.0 else idaapi.retrieve_member_info(opinfo, mptr)
                melement, msize = get_data_elsize(mptr.id, mptr.flag, opinfo if retrieved else None), idaapi.get_member_size(mptr)

                # Now that we have the element type and member sizes, we need to
                # check them against the location we were given. First we verify
                # that it is actually a multiple of the member dimensions. Then we
                # grab the boundaries and check if it's a variable-length member.
                index, remainder = divmod(size, melement)
                is_multiple = False if remainder else True
                left, right = realoffset, realoffset + melement * index
                is_variable = owner.ptr.props & idaapi.SF_VAR and mptr.soff == mptr.eoff

                # If the dimensions are a multiple of the location, and we're still
                # within boundaries, then gather up the index for removal.
                if is_multiple and size > 0 and any([is_variable, right <= mptr.soff + msize]):
                    indices.append((mid, midx, mptr.soff))
                continue

            # Now we can assign the gathered indices so that we can start
            # removing the members that were selected.
            selected = sorted(indices, key=operator.itemgetter(1))[::-1]

        # If we didn't select anything, then raise an exception and abort.
        if not selected:
            raise E.MemberNotFoundError(u"{:s}({:#x}).members.remove({!s}) : Unable to find a {:s} member that is referenced by the specified location ({:s}).".format('.'.join([__name__, cls.__name__]), sid, location, 'union' if union(owner.ptr) else 'frame' if frame(owner.ptr) else 'structure', location))

        # FIXME: We have a list of indices, offsets, and member identifiers that
        #        need to be removed. We should be able to use them to track any
        #        references made in the database, but their removal would cause
        #        all of the references in the structure to shift around. So we
        #        avoid that and only remove an individual matching element.

        # First we grab the member that fits the specified location so that we
        # can grab its index so we can remove the member. For the record, this
        # next method call should not fail if the above code was succesful.
        mptr = self.by(location)
        index = mptr.index

        # Only thing left to do is to figure out which backing we're using to
        # use the right namespace to remove the member.
        if isinstance(owner.ptr, idaapi.tinfo_t):
            removed = v9members.remove_slice(owner.ptr, index, 8 * base, withgaps=True)
        else:
            removed = members.remove_slice(owner.ptr, index, base)

        # If we didn't get any results, then something unexpected happened. This
        # is unfortunate, and as such we are required to raise an exception.
        if not removed:
            raise E.DisassemblerError(u"{:s}({:#x}).members.remove({!s}) : Unable to remove the member for the given location ({:s}) at index {:d} of the {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, location, location, index, 'union' if union(owner.ptr) else 'frame' if frame(owner.ptr) else 'structure', sid))

        # Unpack the result that were removed, as there should be only one. If
        # we're using the v9-backed type, we need to scale down the position
        # information from bits to bytes before returning them to the caller.
        if isinstance(owner.ptr, idaapi.tinfo_t):
            iterable = ((mname, mtype, mbitlocation, mtypeinfo) for mname, mtype, mbitlocation, mtypeinfo, mcomments in removed)
            iterable = ((mname, isinstance(mtype, structure_t), mtype, mbitlocation / 8, mtypeinfo) for mname, mtype, mbitlocation, mtypeinfo in iterable)
            iterable = ((mname, mtype - mtype.offset + int(mlocation) if is_structure else mtype, mlocation, mtypeinfo) for mname, is_structure, mtype, mlocation, mtypeinfo in iterable)
            return [(mname, mtype, mlocation, mtypeinfo) for mname, mtype, mlocation, mtypeinfo in iterable]

        return [(mname, mtype, mlocation, mtypeinfo) for mname, mtype, mlocation, mtypeinfo, mcomments in removed]

    ### Properties
    @property
    def owner(self):
        '''Return the owner ``structure_t`` for this ``members_t``.'''
        return self.__owner__

    @property
    def ptr(self):
        '''Return the pointer to the ``idaapi.member_t`` that contains all the members.'''
        owner = self.owner
        if hasattr(idaapi, 'struc_t') and isinstance(owner.ptr, idaapi.struc_t):
            return owner.ptr.members
        # FIXME: this property should probably be removed.
        return self

    ## Matching
    __members_matcher = utils.matcher()
    __members_matcher.combinator('iregex', utils.fcondition(utils.finstance(types.string))(utils.fcompose(utils.fpartial(re.compile, flags=re.IGNORECASE), operator.attrgetter('match')), utils.fcompose(utils.fpartial(utils.imap, utils.fcompose(utils.fpartial(re.compile, flags=re.IGNORECASE), operator.attrgetter('match'))), utils.funpack(utils.fthrough), utils.frpartial(utils.fcompose, builtins.any))), 'name')
    __members_matcher.combinator('regex', utils.fcondition(utils.finstance(types.string))(utils.fcompose(re.compile, operator.attrgetter('match')), utils.fcompose(utils.fpartial(utils.imap, utils.fcompose(re.compile, operator.attrgetter('match'))), utils.funpack(utils.fthrough), utils.frpartial(utils.fcompose, builtins.any))), 'name')
    __members_matcher.combinator('index', utils.fcondition(utils.finstance(internal.types.integer))(utils.fpartial(utils.fpartial, operator.eq), utils.fcompose(utils.fpartial(utils.iterfilter, utils.finstance(internal.types.integer)), internal.types.set, utils.fpartial(utils.fpartial, operator.contains))), 'index')
    __members_matcher.combinator('identifier', utils.fcondition(utils.finstance(internal.types.integer))(utils.fpartial(utils.fpartial, operator.eq), utils.fcompose(utils.fpartial(utils.iterfilter, utils.finstance(internal.types.integer)), internal.types.set, utils.fpartial(utils.fpartial, operator.contains))), 'id')
    __members_matcher.alias('id', 'identifier')
    __members_matcher.combinator('offset', utils.fcondition(utils.finstance(internal.types.integer))(utils.fpartial(utils.fpartial, operator.eq), utils.fcompose(utils.fpartial(utils.iterfilter, utils.finstance(internal.types.integer)), internal.types.set, utils.fpartial(utils.fpartial, operator.contains))), 'offset')
    __members_matcher.combinator('name', utils.fcondition(utils.finstance(types.string))(utils.fcompose(operator.methodcaller('lower'), utils.fpartial(utils.fpartial, operator.eq)), utils.fcompose(utils.fpartial(utils.itermap, operator.methodcaller('lower')), types.set, utils.fpartial(utils.fpartial, operator.contains))), 'name', operator.methodcaller('lower'))
    __members_matcher.combinator('like', utils.fcondition(utils.finstance(types.string))(utils.fcompose(fnmatch.translate, utils.fpartial(re.compile, flags=re.IGNORECASE), operator.attrgetter('match')), utils.fcompose(utils.fpartial(utils.imap, utils.fcompose(fnmatch.translate, utils.fpartial(re.compile, flags=re.IGNORECASE), operator.attrgetter('match'))), utils.funpack(utils.fthrough), utils.frpartial(utils.fcompose, builtins.any))), 'name')
    __members_matcher.combinator('fullname', utils.fcondition(utils.finstance(types.string))(utils.fcompose(fnmatch.translate, utils.fpartial(re.compile, flags=re.IGNORECASE), operator.attrgetter('match')), utils.fcompose(utils.fpartial(utils.imap, utils.fcompose(fnmatch.translate, utils.fpartial(re.compile, flags=re.IGNORECASE), operator.attrgetter('match'))), utils.funpack(utils.fthrough), utils.frpartial(utils.fcompose, builtins.any))), 'fullname')
    __members_matcher.combinator('comment', utils.fcondition(utils.finstance(types.string), utils.finstance(internal.types.unordered))(utils.fcompose(fnmatch.translate, utils.fpartial(re.compile, flags=re.IGNORECASE), operator.attrgetter('match'), utils.fpartial(utils.fpartial, utils.imap), utils.frpartial(utils.fcompose, builtins.any)), utils.fcompose(utils.fpartial(utils.imap, utils.fcompose(fnmatch.translate, utils.fpartial(re.compile, flags=re.IGNORECASE), operator.attrgetter('match'), utils.fpartial(utils.fpartial, utils.imap), utils.frpartial(utils.fcompose, builtins.any))), utils.funpack(utils.fthrough), utils.frpartial(utils.fcompose, builtins.any)), utils.fcondition(operator.truth)(utils.fconstant(builtins.any), utils.fconstant(utils.fcompose(builtins.any, operator.not_)))), utils.fthrough(utils.fcompose(utils.fcondition(utils.fcompose(operator.attrgetter('parent'), operator.attrgetter('ptr'), utils.finstance(idaapi.tinfo_t)))(utils.fcompose(utils.fthrough(utils.fcompose(operator.attrgetter('parent'), operator.attrgetter('ptr')), operator.attrgetter('index')), utils.funpack(utils.frpartial(v9member.get_comment, False))), utils.fcompose(operator.attrgetter('ptr'), utils.frpartial(member.get_comment, False))), utils.fdefault('')), utils.fcompose(utils.fcondition(utils.fcompose(operator.attrgetter('parent'), operator.attrgetter('ptr'), utils.finstance(idaapi.tinfo_t)))(utils.fcompose(utils.fthrough(utils.fcompose(operator.attrgetter('parent'), operator.attrgetter('ptr')), operator.attrgetter('index')), utils.funpack(utils.frpartial(v9member.get_comment, True))), utils.fcompose(operator.attrgetter('ptr'), utils.frpartial(member.get_comment, True))), utils.fdefault(''))))
    __members_matcher.alias('comments', 'comment')
    __members_matcher.combinator('repeatable', utils.fcondition(utils.finstance(types.string), utils.finstance(internal.types.unordered))(utils.fcompose(fnmatch.translate, utils.fpartial(re.compile, flags=re.IGNORECASE), operator.attrgetter('match')), utils.fcompose(utils.fpartial(utils.imap, utils.fcompose(fnmatch.translate, utils.fpartial(re.compile, flags=re.IGNORECASE), operator.attrgetter('match'))), utils.funpack(utils.fthrough), utils.frpartial(utils.fcompose, builtins.any)), utils.fcondition(operator.truth)(utils.fconstant(operator.truth), utils.fconstant(operator.not_))), utils.fcompose(utils.fcondition(utils.fcompose(operator.attrgetter('parent'), operator.attrgetter('ptr'), utils.finstance(idaapi.tinfo_t)))(utils.fcompose(utils.fthrough(utils.fcompose(operator.attrgetter('parent'), operator.attrgetter('ptr')), operator.attrgetter('index')), utils.funpack(utils.frpartial(v9member.get_comment, True))), utils.fcompose(operator.attrgetter('ptr'), utils.frpartial(member.get_comment, True))), utils.fdefault('')))
    __members_matcher.combinator('bounds', utils.fcondition(utils.finstance(interface.bounds_t))(utils.fpartial(operator.methodcaller, 'overlaps'), utils.fcompose(utils.funpack(interface.bounds_t), utils.fpartial(operator.methodcaller, 'overlaps'))), 'bounds')
    __members_matcher.combinator('location', utils.fcondition(utils.finstance(interface.location_t))(utils.fcompose(operator.attrgetter('bounds'), utils.fpartial(operator.methodcaller, 'overlaps')), utils.fcompose(utils.funpack(interface.location_t), operator.attrgetter('bounds'), utils.fpartial(operator.methodcaller, 'overlaps'))), 'bounds')
    __members_matcher.combinator('within', utils.fcondition(utils.finstance(interface.bounds_t))(utils.fcompose(utils.fpartial(operator.methodcaller, 'contains')), utils.fcompose(utils.funpack(interface.bounds_t), utils.fpartial(operator.methodcaller, 'contains'))), 'bounds')
    __members_matcher.mapping('named', operator.truth, utils.fcondition(utils.fcompose(operator.attrgetter('parent'), operator.attrgetter('ptr'), utils.finstance(idaapi.tinfo_t)))(utils.fcompose(operator.attrgetter('id'), v9member.has_name), utils.fcompose(operator.attrgetter('ptr'), member.has_name)))
    __members_matcher.combinator('tagged', utils.fcompose(utils.fcompose, utils.fcondition(utils.finstance(internal.types.bool, internal.types.integer), utils.finstance(internal.types.string))(utils.fcondition(operator.truth)(utils.fcompose(utils.fdiscard(internal.tags.select.members), utils.fpartial(utils.imap, operator.itemgetter(0)), internal.types.set, utils.fpartial(utils.fpartial, operator.contains)), utils.fcompose(utils.fdiscard(internal.tags.select.members), utils.fpartial(utils.imap, operator.itemgetter(0)), internal.types.set, utils.fpartial(utils.fpartial, utils.fcompose(operator.contains, operator.not_)))), utils.fcompose(internal.tags.select.members, utils.fpartial(utils.itermap, operator.itemgetter(0)), internal.types.set, utils.fpartial(utils.fpartial, operator.contains)), utils.fcompose(utils.fthrough(utils.fconstant('include'), internal.types.set), utils.fpack(internal.types.list), internal.types.dictionary, utils.fkeyword(internal.tags.select.members), utils.fpartial(utils.itermap, operator.itemgetter(0)), internal.types.set, utils.fpartial(utils.fpartial, operator.contains)))), 'id')
    __members_matcher.alias('tag', 'tagged'), __members_matcher.alias('tags', 'tagged')
    __members_matcher.combinator('type', utils.fcondition(utils.finstance(internal.types.string), utils.finstance(internal.types.bool, internal.types.integer), utils.finstance(idaapi.tinfo_t), utils.finstance(structuretypes), utils.finstance(internal.types.unordered))(utils.fcompose(utils.fpartial(interface.tinfo.parse, None), utils.fcompose(utils.fpartial(utils.fpartial, interface.tinfo.equals), utils.fpartial(utils.fcompose, utils.fcondition(utils.fcompose(operator.attrgetter('parent'), operator.attrgetter('ptr'), utils.finstance(idaapi.tinfo_t)))(utils.fcompose(operator.attrgetter('id'), v9member.get_typeinfo), utils.fcompose(operator.attrgetter('ptr'), member.get_typeinfo))))), utils.fcompose(utils.fcompose(operator.truth, utils.fpartial(utils.fpartial, operator.eq)), utils.fpartial(utils.fcompose, utils.fcondition(utils.fcompose(operator.attrgetter('parent'), operator.attrgetter('ptr'), utils.finstance(idaapi.tinfo_t)))(utils.fcompose(operator.attrgetter('id'), v9member.has_typeinfo), utils.fcompose(operator.attrgetter('ptr'), member.has_typeinfo)))), utils.fcompose(utils.fpartial(utils.fpartial, interface.tinfo.equals), utils.fpartial(utils.fcompose, utils.fcondition(utils.fcompose(operator.attrgetter('parent'), operator.attrgetter('ptr'), utils.finstance(idaapi.tinfo_t)))(utils.fcompose(operator.attrgetter('id'), v9member.get_typeinfo), utils.fcompose(operator.attrgetter('ptr'), member.get_typeinfo)))), utils.fcompose(utils.fcondition(utils.fcompose(utils.fthrough(utils.finstance(structure_t), utils.fcompose(operator.attrgetter('owner'), operator.attrgetter('ptr'), utils.finstance(idaapi.tinfo_t))), all))(operator.attrgetter('ptr'), utils.fcompose(operator.attrgetter('id'), address.type)), utils.fpartial(utils.fpartial, interface.tinfo.equals), utils.fpartial(utils.fcompose, utils.fcondition(utils.fcompose(operator.attrgetter('parent'), operator.attrgetter('ptr'), utils.finstance(idaapi.tinfo_t)))(utils.fcompose(operator.attrgetter('id'), v9member.get_typeinfo), utils.fcompose(operator.attrgetter('ptr'), member.get_typeinfo)))), utils.fcompose(utils.fpartial(utils.itermap, utils.fcondition(utils.finstance(structuretypes), utils.finstance(idaapi.tinfo_t))(utils.fcondition(utils.fcompose(utils.fthrough(utils.finstance(structure_t), utils.fcompose(operator.attrgetter('owner'), operator.attrgetter('ptr'), utils.finstance(idaapi.tinfo_t))), utils.funpack(operator.and_)))(operator.attrgetter('ptr'), utils.fcompose(operator.attrgetter('id'), address.type)), utils.fidentity, utils.fcompose(utils.fthrough(utils.fcompose(operator.attrgetter('__class__'), operator.attrgetter('__name__')), utils.fidentity), utils.funpack(utils.fpartial("{:s} : Unable to match the requested filter (\"{:s}\") with an unsupported type \"{:s}\" ({!r}).".format, '.'.join([__name__, 'members_t']), 'type')), utils.fthrow(E.InvalidMatchTypeError)))), utils.fpartial(utils.iterfilter, None), utils.fpartial(utils.itermap, utils.fcompose(utils.fpartial(utils.fpartial, interface.tinfo.equals), utils.fpartial(utils.fcompose, utils.fcondition(utils.finstance(structure_t))(utils.fcondition(utils.fcompose(operator.attrgetter('owner'), operator.attrgetter('ptr'), utils.finstance(idaapi.tinfo_t)))(utils.fcompose(operator.attrgetter('id'), v9member.get_typeinfo), utils.fcompose(operator.attrgetter('ptr'), member.get_typeinfo)), utils.fcompose(operator.attrgetter('id'), address.type))))), utils.funpack(utils.fthrough), utils.frpartial(utils.fcompose, builtins.any)), utils.fcompose(utils.fthrough(utils.fcompose(operator.attrgetter('__class__'), operator.attrgetter('__name__')), utils.fidentity), utils.funpack(utils.fpartial("{:s} : Unable to match the requested filter (\"{:s}\") with an unsupported type \"{:s}\" ({!r}).".format, '.'.join([__name__, 'members_t']), 'type')), utils.fthrow(E.InvalidMatchTypeError))))
    __members_matcher.alias('typed', 'type'), __members_matcher.alias('types', 'type')
    __members_matcher.boolean('ge', operator.le, utils.fthrough(operator.attrgetter('offset'), utils.fcompose(operator.attrgetter('size'), utils.fpartial(operator.add, -1), utils.fpartial(max, 0))), utils.funpack(operator.add)), __members_matcher.alias('greater', 'ge')
    __members_matcher.boolean('gt', operator.lt, utils.fthrough(operator.attrgetter('offset'), utils.fcompose(operator.attrgetter('size'), utils.fpartial(operator.add, -1), utils.fpartial(max, 0))), utils.funpack(operator.add))
    __members_matcher.boolean('le', operator.ge, 'offset')
    __members_matcher.boolean('lt', operator.gt, 'offset'), __members_matcher.alias('less', 'lt')
    __members_matcher.combinator('member', utils.fcondition(utils.finstance(membertypes))(utils.fcompose(operator.attrgetter('id'), utils.fpartial(utils.fpartial, operator.eq)), utils.fcompose(utils.fpartial(filter, utils.finstance(membertypes)), utils.fpartial(utils.itermap, operator.attrgetter('id')), internal.types.set, utils.fpartial(utils.fpartial, operator.contains))), 'id')
    __members_matcher.alias('members', 'member')
    __members_matcher.combinator('structure', utils.fcondition(utils.finstance(internal.types.string), utils.finstance(internal.types.integer), utils.finstance(structuretypes), utils.finstance(idaapi.tinfo_t), utils.finstance(internal.types.unordered))(utils.fcompose( utils.fcompose(utils.string.to, idaapi.get_struc_id) if idaapi.__version__ < 8.4 else utils.fcompose(interface.tinfo.for_name, interface.tinfo.identifier), utils.fcondition(utils.fpartial(operator.ne, idaapi.BADADDR))(utils.fpartial(utils.fpartial, operator.eq), utils.fpartial(utils.fpartial, utils.fconstant(False)))), utils.fpartial(utils.fpartial, operator.eq), utils.fcompose(operator.attrgetter('id'), utils.fpartial(utils.fpartial, operator.eq)), utils.fcompose(utils.fcatch(None)(None)(interface.tinfo.structure), utils.fcondition(utils.fpartial(operator.ne, None))(utils.fcompose(operator.methodcaller('get_type_name'), idaapi.get_struc_id) if idaapi.__version__ < 8.4 else interface.tinfo.identifier, utils.fconstant(idaapi.BADADDR)), utils.fpartial(utils.fpartial, operator.eq)), utils.fcompose(utils.fpartial(utils.itermap, utils.fcondition(utils.finstance(internal.types.string), utils.finstance(internal.types.integer), utils.finstance(structuretypes), utils.finstance(idaapi.tinfo_t))(utils.fcompose(utils.fcompose(utils.string.of, idaapi.get_struc_id) if idaapi.__version__ < 8.4 else utils.fcompose(interface.tinfo.for_name, interface.tinfo.identifier), utils.fcondition(utils.fpartial(operator.ne, idaapi.BADADDR))(utils.fidentity, utils.fpartial(utils.fpartial, utils.fconstant(None)))), utils.fidentity, operator.attrgetter('id'), utils.fcompose(utils.fcatch(None)(None)(interface.tinfo.structure), utils.fcondition(utils.fpartial(operator.ne, None))(utils.fcompose(operator.methodcaller('get_type_name'), idaapi.get_struc_id) if idaapi.__version__ < 8.4 else interface.tinfo.identifier, utils.fidentity)), utils.fcompose(utils.fthrough(utils.fcompose(operator.attrgetter('__class__'), operator.attrgetter('__name__')), utils.fidentity), utils.funpack(utils.fpartial("{:s} : Unable to match the requested filter (\"{:s}\") with an unsupported type \"{:s}\" ({!r}).".format, '.'.join([__name__, 'members_t']), 'structure')), utils.fthrow(E.InvalidMatchTypeError)))), utils.fpartial(filter, utils.fpartial(operator.ne, None)), internal.types.set, utils.fpartial(utils.fpartial, operator.contains)), utils.fcompose(utils.fthrough(utils.fcompose(operator.attrgetter('__class__'), operator.attrgetter('__name__')), utils.fidentity), utils.funpack(utils.fpartial("{:s} : Unable to match the requested filter (\"{:s}\") with an unsupported type {:s} ({!r}).".format, '.'.join([__name__, 'members_t']), 'structure')), utils.fthrow(E.InvalidMatchTypeError))), utils.fcondition(utils.fcompose(operator.attrgetter('parent'), operator.attrgetter('ptr'), utils.finstance(idaapi.tinfo_t)))(utils.fcompose(operator.attrgetter('id'), v9member.get_typeinfo), utils.fcompose(operator.attrgetter('ptr'), member.get_typeinfo)), utils.fcatch(None)(None)(interface.tinfo.structure), utils.fcondition(utils.finstance(idaapi.tinfo_t))(utils.fcompose(operator.methodcaller('get_type_name'), idaapi.get_struc_id) if idaapi.__version__ < 8.4 else interface.tinfo.identifier, idaapi.BADADDR))
    __members_matcher.alias('structures', 'structure'), __members_matcher.alias('struc', 'structure'),
    __members_matcher.mapping('arguments', operator.truth, utils.fcondition(utils.fcompose(operator.attrgetter('id'), has_member))(utils.fcompose(utils.fthrough(utils.fcompose(utils.fcondition(utils.fcompose(operator.attrgetter('parent'), operator.attrgetter('ptr'), utils.finstance(idaapi.tinfo_t)))(utils.fcompose(operator.attrgetter('id'), v9members.by, operator.itemgetter(0)), utils.fcompose(operator.attrgetter('id'), idaapi.get_member_by_id, operator.itemgetter(-1))) if hasattr(idaapi, 'get_member_by_id') else utils.fcompose(operator.attrgetter('id'), v9members.by, operator.itemgetter(0)), interface.function.by_frame, utils.fcondition(bool)(utils.fcompose(idaapi.frame_off_args, functools.partial(functools.partial, operator.le)), functools.partial(functools.partial, utils.fconstant(False)))), utils.fcondition(utils.fcompose(operator.attrgetter('parent'), operator.attrgetter('ptr'), utils.finstance(idaapi.tinfo_t)))(utils.fcompose(operator.attrgetter('id'), v9members.by, operator.itemgetter(-1), operator.attrgetter('offset'), utils.frpartial(operator.floordiv, 8)), utils.fcompose(operator.attrgetter('ptr'), operator.attrgetter('soff')))), utils.funpack(utils.fapplyto())), utils.fconstant(False)))
    __members_matcher.alias('args', 'arguments'), __members_matcher.alias('parameters', 'arguments'),
    __members_matcher.mapping('locals', operator.truth, utils.fcondition(utils.fcompose(operator.attrgetter('id'), has_member))(utils.fcompose(utils.fthrough(utils.fcompose(utils.fcondition(utils.fcompose(operator.attrgetter('parent'), operator.attrgetter('ptr'), utils.finstance(idaapi.tinfo_t)))(utils.fcompose(operator.attrgetter('id'), v9members.by, operator.itemgetter(0)), utils.fcompose(operator.attrgetter('id'), idaapi.get_member_by_id, operator.itemgetter(-1)) if hasattr(idaapi, 'get_member_by_id') else utils.fcompose(operator.attrgetter('id'), v9members.by, operator.itemgetter(0))), interface.function.by_frame, utils.fcondition(bool)(utils.fcompose(idaapi.frame_off_savregs, functools.partial(functools.partial, operator.gt)), functools.partial(functools.partial, utils.fconstant(False)))), utils.fcondition(utils.fcompose(operator.attrgetter('parent'), operator.attrgetter('ptr'), utils.finstance(idaapi.tinfo_t)))(utils.fcompose(operator.attrgetter('id'), v9members.by, operator.itemgetter(-1), operator.attrgetter('offset'), utils.frpartial(operator.floordiv, 8)), utils.fcompose(operator.attrgetter('ptr'), operator.attrgetter('soff')))), utils.funpack(utils.fapplyto())), utils.fconstant(False)))
    __members_matcher.alias('lvars', 'locals'), __members_matcher.alias('variables', 'locals'),
    __members_matcher.mapping('referenced', operator.truth, 'ptr', member.has_references, bool)
    __members_matcher.predicate('predicate'), __members_matcher.predicate('pred')
    __members_matcher.combinator('size', utils.fcondition(utils.finstance(types.integer))(utils.fpartial(utils.fpartial, operator.eq), utils.fcompose(types.set, utils.fpartial(utils.fpartial, operator.contains))), member.size)

    def tags(self):
        '''Return the names of all the tags used by the structure's members.'''
        sid = self.owner.id
        if sid == idaapi.BADADDR:
            iterable = (internal.tags.typeinfo_member.get(mowner, mindex) for mowner, mindex, udm in v9members.iterate(self.owner.ptr))
            return {tag for tag in itertools.chain(*iterable)}
        return internal.tags.reference.members.name(sid)

    @utils.multicase(tag=types.string)
    @utils.string.decorate_arguments('tag', 'And', 'Or', 'require', 'requires', 'required', 'include', 'includes', 'included')
    def select(self, tag, *required, **boolean):
        '''Query the structure members for the given `tag` and any others that may be `required`.'''
        res = {tag} | {item for item in required}
        boolean['required'] = {item for item in boolean.get('required', [])} | res
        return self.select(**boolean)
    @utils.multicase(bounds=interface.bounds_t, tag=types.string)
    @utils.string.decorate_arguments('tag', 'And', 'Or', 'require', 'requires', 'required', 'include', 'includes', 'included')
    def select(self, bounds, tag, *required, **boolean):
        '''Query the structure members within the specified `bounds` for the given `tag` and any others that may be `required`.'''
        res = {tag} | {item for item in required}
        boolean['required'] = {item for item in boolean.get('required', [])} | res
        return self.select(bounds, **boolean)
    @utils.multicase(bounds=interface.bounds_t)
    @utils.string.decorate_arguments('And', 'Or', 'require', 'requires', 'required', 'include', 'includes', 'included')
    def select(self, bounds, **boolean):
        '''Query the structure members within the specified `bounds` for any tags specified by `boolean`.'''
        start, stop = sorted(bounds)
        for member, content in self.select(**boolean):
            mstart, mstop = member.bounds
            if start <= mstop and stop > mstart:
                yield member, content
            continue
        return
    @utils.multicase()
    @utils.string.decorate_arguments('And', 'Or', 'require', 'requires', 'required', 'include', 'includes', 'included')
    def select(self, **boolean):
        """Query the structure members for the tags specified by `boolean` and yield a tuple for each matching member along with selected tags and values.

        If `require` is given as an iterable of tag names then require that each returned member uses them.
        If `include` is given as an iterable of tag names then include the tags for each returned member if available.
        """
        boolean = {key : {item for item in value} if isinstance(value, types.unordered) else {value} for key, value in boolean.items()}
        included, required = ({item for item in itertools.chain(*(boolean.get(B, []) for B in Bs))} for Bs in [['include', 'included', 'includes', 'Or'], ['require', 'required', 'requires', 'And']])

        # Grab the owner, and then figure out its identifier so that we can use
        # it with `internal.tags.select` down below.
        owner = self.owner
        sid = interface.tinfo.identifier(owner.ptr) if isinstance(owner.ptr, idaapi.tinfo_t) else owner.ptr.id

        # If the structure doesn't have an identifier, then it isn't in the tag
        # index. So, we read the tags from each one of its members ourselves.
        if isinstance(owner.ptr, idaapi.tinfo_t) and sid == idaapi.BADADDR:
            iterable = ((mindex, internal.tags.typeinfo_member.get(mowner, mindex)) for mowner, mindex, udm in v9members.iterate(owner.ptr))
            iterable = ((mindex, content) for mindex, content in iterable if required & {tag for tag in content} == required)
            iterable = ((mindex, {key : value for key, value in content.items() if key in included | required} if included | required else content) for mindex, content in iterable)

            # Yield each member that uses any of the tags that were selected.
            for mindex, content in filter(operator.itemgetter(1), iterable):
                yield member_t(owner, mindex), content
            return

        # If we got something to filter the members with, unpack them from the
        # parameter and use them with `internal.tags.select`. Otherwise we can
        # avoid giving parameters to cause it to yield all the tagged results.
        if boolean:
            iterable = internal.tags.select.structure(sid, required, included)
        else:
            iterable = internal.tags.select.structure(sid)

        # Figure which namespace we'll be using to find the member information
        # by checking the type of the owner pointer. Then we can use said
        # information along with the owner to instantiate a `member_t` to yield.
        membersnamespace = v9members if isinstance(owner.ptr, idaapi.tinfo_t) else members
        for mid, res in iterable:
            mowner, mindex, mptr = membersnamespace.by_identifier(owner.ptr, mid)
            yield member_t(owner, mindex), res
        return

    ### Private methods
    def __str__(self):
        '''Render all of the fields within the current structure.'''
        res, owner = [], self.owner
        base, mn, ms, mti, eoff = self.baseoffset, 0, 0, 0, self.baseoffset
        iterable = v9members.iterate(owner.ptr) if isinstance(owner.ptr, idaapi.tinfo_t) else members.iterate(owner.ptr)
        for sptr, mindex, mptr in iterable:
            if isinstance(sptr, idaapi.tinfo_t):
                name, typeinfo, mbits, comment, tag = (F(sptr, mindex) for F in [v9member.get_name, v9member.get_typeinfo, lambda *a: mptr.size, v9member.get_comment, internal.tags.typeinfo_member.get])
                mbitlocation = interface.location_t(0 if union(sptr) else mptr.offset, mbits)
                mlocation = moffset, msize = mbitlocation / 8
                pythonic = v9member.get_type(sptr, mindex, base + moffset)
            else:
                name, typeinfo, msize, comment, tag = (F(mptr) for F in [member.get_name, member.get_typeinfo, idaapi.get_member_size, member.get_comment, internal.tags.member.get])
                mlocation = moffset, msize = interface.location_t(0 if union(sptr) else mptr.soff, msize)
                pythonic = member.get_type(mptr, base + moffset)

            res.append((-1, '', [None, moffset - eoff], None, eoff, moffset - eoff, '', {})) if eoff < moffset else None
            res.append((mindex, name, pythonic, typeinfo, moffset, msize, comment or '', tag))
            mn = max(mn, len(name))
            ms = max(ms, len("{:+#x}".format(moffset)))
            ms = max(ms, len("{:+#x}".format(msize)))
            mti = max(mti, len("{!s}".format(typeinfo.dstr()).replace(' *', '*')))
            eoff = moffset + msize

        mi = len("{:d}".format(len(self) - 1)) if len(self) else 1

        if len(self):
            mo = max(map(len, map("{:x}".format, [self.baseoffset, self[-1].offset + self[-1].size])))
            return "{!r}\n{:s}".format(self.owner, '\n'.join("{:<{:d}s} {:>{:d}x}{:<+#{:d}x} {:>{:d}s} {:<{:d}s} {!s}{:s}".format('' if i < 0 else "[{:d}]".format(i), 2 + mi, base + o, mo, s, ms, "{!s}".format(ti.dstr()).replace(' *','*') if ti else '', mti, '' if i < 0 else utils.string.repr(n), mn + 2, utils.string.repr(t), " // {!s}".format(utils.string.repr(T) if '\n' in c else utils.string.to(c)) if c else '') for i, n, t, ti, o, s, c, T in res))
        return "{!r}".format(self.owner)

    def __unicode__(self):
        '''Render all of the fields within the current structure.'''
        res, owner = [], self.owner
        base, mn, ms, mti, eoff = self.baseoffset, 0, 0, 0, self.baseoffset
        iterable = v9members.iterate(owner.ptr) if isinstance(owner.ptr, idaapi.tinfo_t) else members.iterate(owner.ptr)
        for sptr, mindex, mptr in members.iterate(owner.ptr):
            if isinstance(sptr, idaapi.tinfo_t):
                name, typeinfo, mbits, comment, tag = (F(sptr, mindex) for F in [v9member.get_name, v9member.get_typeinfo, lambda *a: mptr.size, v9member.get_comment, internal.tags.typeinfo_member.get])
                mbitlocation = interface.location_t(0 if union(sptr) else mptr.offset, mbits)
                mlocation = moffset, msize = mbitlocation / 8
                pythonic = v9member.get_type(sptr, mindex, base + moffset)
            else:
                name, typeinfo, msize, comment, tag = (F(mptr) for F in [member.get_name, member.get_typeinfo, idaapi.get_member_size, member.get_comment, internal.tags.member.get])
                mlocation = moffset, msize = interface.location_t(0 if union(sptr) else mptr.soff, msize)
                pythonic = member.get_type(mptr, base + moffset)

            res.append((-1, '', [None, moffset - eoff], None, eoff, moffset - eoff, '', {})) if eoff < moffset else None
            res.append((mindex, name, pythonic, typeinfo, moffset, msize, comment or '', tag))
            mn = max(mn, len(name))
            ms = max(ms, len("{:+#x}".format(moffset - base)))
            ms = max(ms, len("{:+#x}".format(msize)))
            mti = max(mti, len("{!s}".format(typeinfo.dstr()).replace(' *', '*')))
            eoff = base + moffset + msize

        mi = len("{:d}".format(len(self) - 1)) if len(self) else 1

        if len(self):
            mo = max(map(len, map("{:x}".format, (self.baseoffset, self[-1].offset + self[-1].size))))
            return u"{!r}\n{:s}".format(self.owner, '\n'.join("{:<{:d}s} {:>{:d}x}{:<+#{:d}x} {:>{:d}s} {:<{:d}s} {!s}{:s}".format('' if i < 0 else "[{:d}]".format(i), mi, base + o, mo, s, ms, "{!s}".format(ti.dstr()).replace(' *','*') if ti else '', mti, '' if i < 0 else utils.string.repr(n), mn + 2, utils.string.repr(t), " // {!s}".format(utils.string.repr(T) if '\n' in c else utils.string.to(c)) if c else '') for i, n, t, ti, o, s, c, T in res))
        return u"{!r}".format(self.owner)

    def __repr__(self):
        return u"{!s}".format(self)

    def __len__(self):
        '''Return the number of members within the structure.'''
        owner = self.owner
        if isinstance(owner.ptr, idaapi.tinfo_t):
            return v9members.count(owner.ptr)
        return members.count(owner.ptr)

    def __getitem__(self, index):
        '''Return the member at the specified `index`.'''
        cls, owner = self.__class__, self.owner
        sid = interface.tinfo.identifier(owner.ptr) if isinstance(owner.ptr, idaapi.tinfo_t) else owner.ptr.id

        # Check the backing type to figure out which namespace we should use.
        if isinstance(owner.ptr, idaapi.tinfo_t):
            membersnamespace = v9members
        else:
            membersnamespace = members

        # Return the element at the specified index.
        if isinstance(index, types.integer):
            index = membersnamespace.count(owner.ptr) + index if index < 0 else index
            _, mindex, _ = membersnamespace.by_index(owner.ptr, index)
            res = member_t(owner, mindex)

        # Return the element with the specified name.
        elif isinstance(index, types.string):
            _, mindex, _ = membersnamespace.by_name(owner.ptr, index)
            res = member_t(owner, mindex)

        # Return the elements for the specified slice.
        elif isinstance(index, slice):
            left, right, layout = membersnamespace.layout_getslice(owner.ptr, index)
            iterable = (member_or_size for offset, member_or_size in layout)

            iterable_packed = []
            for member_or_size in iterable:
                if isinstance(member_or_size, membertypes):
                    iterable_packed.append(membersnamespace.by_identifier(owner.ptr, member_or_size))
                elif isinstance(member_or_size, types.integer) and membersnamespace.has_identifier(owner.ptr, member_or_size):
                    iterable_packed.append(membersnamespace.by_identifier(owner.ptr, member_or_size))
                else:
                    iterable_packed.append(member_or_size)
                continue

            if isinstance(owner.ptr, idaapi.tinfo_t):
                iterable_versioned = ((owner_index_member // 8 if isinstance(owner_index_member, types.integer) else owner_index_member) for owner_index_member in iterable_packed)
            else:
                iterable_versioned = (owner_index_member for owner_index_member in iterable_packed)

            res = [(owner_index_member if isinstance(owner_index_member, types.integer) else member_t(owner, owner_index_member[1])) for owner_index_member in iterable_versioned]

        else:
            raise E.InvalidParameterError(u"{:s}({:#x}).members.__getitem__({!r}) : An invalid type ({!s}) was specified for the index.".format('.'.join([__name__, cls.__name__]), sid, index, index.__class__))

        if res is None:
            where = "with the specified name (\"{:s}\")".format(index) if isinstance(index, types.string) else "at the given index ({:d})".format(index)
            raise E.MemberNotFoundError(u"{:s}({:#x}).members.__getitem__({:d}) : Unable to find a member {:s}.".format('.'.join([__name__, cls.__name__]), sid, index, where))
        return res

    def __setitem__(self, index, item):
        '''Replace the member(s) within the specified `index` with a copy of the specified `item` or list of items.'''
        cls, owner, base = self.__class__, self.owner, self.baseoffset
        sid = interface.tinfo.identifier(owner.ptr) if isinstance(owner.ptr, idaapi.tinfo_t) else owner.ptr.id

        # Start out by figuring out how many elements we currently contain.
        count = v9members.count(owner.ptr) if isinstance(owner.ptr, idaapi.tinfo_t) else members.count(owner.ptr)

        # If we were given a single index, then translate it and wrap the item
        # in a list, so that only the member at that index is replaced.
        if isinstance(index, types.integer):
            realindex = count + index if index < 0 else index
            if not (0 <= realindex < count):
                description = 'union' if union(owner.ptr) else 'frame' if frame(owner.ptr) else 'structure'
                raise E.IndexOutOfBoundsError(u"{:s}({:#x}).members.__setitem__({:d}, {!r}) : The translated index ({:d}) is out of range ({:d}) for the given {:s} ({:#x}).".format('.'.join([__name__, cls.__name__]), sid, index, item, realindex, count, description, sid))
            index, item = realindex, [item]

        # Slice assign things and make sure to scale the locations of the
        # removed elements from bits into bytes.
        if isinstance(owner.ptr, idaapi.tinfo_t):
            removed = v9members.layout_setslice(owner.ptr, index, item, 8 * base, withgaps=isinstance(index, types.integer))
            iterable = ((mname, mtype, mbitlocation, mtypeinfo) for mname, mtype, mbitlocation, mtypeinfo, mcomments in removed)
            iterable = ((mname, isinstance(mtype, structure_t), mtype, mbitlocation / 8, mtypeinfo) for mname, mtype, mbitlocation, mtypeinfo in iterable)
            iterable = ((mname, mtype - mtype.offset + int(mlocation) if is_structure else mtype, mlocation, mtypeinfo) for mname, is_structure, mtype, mlocation, mtypeinfo in iterable)
            return [(mname, mtype, mlocation, mtypeinfo) for mname, mtype, mlocation, mtypeinfo in iterable]

        # Otherwise we can just do a regular slice assignment for the struc_t.
        removed = members.layout_setslice(owner.ptr, index, item, base)
        return [(mname, mtype, mlocation, mtypeinfo) for mname, mtype, mlocation, mtypeinfo, mcomments in removed]

    def __delitem__(self, index):
        '''Remove the member(s) at the specified `index` non-destructively.'''
        owner, base = self.owner, self.baseoffset

        # If we were given a name, then we convert it to the index of the
        # member that it belongs to, so that we can clear it by its index.
        if isinstance(index, types.string):
            membersnamespace = v9members if isinstance(owner.ptr, idaapi.tinfo_t) else members
            mowner, index, mptr = membersnamespace.by_name(owner.ptr, index)

        # Convert the base into bits and clear out the slice. Then we need to
        # ensure that we scale the locations of the removed elements into bits.
        if isinstance(owner.ptr, idaapi.tinfo_t):
            removed = v9members.clear_slice(owner.ptr, index, 8 * base, withgaps=isinstance(index, types.integer))
            iterable = ((mname, mtype, mbitlocation, mtypeinfo) for mname, mtype, mbitlocation, mtypeinfo, mcomments in removed)
            iterable = ((mname, isinstance(mtype, structure_t), mtype, mbitlocation / 8, mtypeinfo) for mname, mtype, mbitlocation, mtypeinfo in iterable)
            iterable = ((mname, mtype - mtype.offset + int(mlocation) if is_structure else mtype, mlocation, mtypeinfo) for mname, is_structure, mtype, mlocation, mtypeinfo in iterable)
            return [(mname, mtype, mlocation, mtypeinfo) for mname, mtype, mlocation, mtypeinfo in iterable]

        # Otherwise, we can just use a regular structure and return the results.
        removed = members.clear_slice(owner.ptr, index, base)
        return [(mname, mtype, mlocation, mtypeinfo) for mname, mtype, mlocation, mtypeinfo, mcomments in removed]

    def __iter__(self):
        '''Yield all the members within the structure.'''
        owner = self.owner
        iterable = v9members.iterate(owner.ptr) if isinstance(owner.ptr, idaapi.tinfo_t) else members.iterate(owner.ptr)

        # Capture all of the members ahead of time so that the caller can use
        # this method to iterate while modifying the structure members in-place.
        items = [member_t(owner, mindex) for _, mindex, _ in iterable]
        for item in items:
            yield item
        return

    def __contains__(self, other):
        '''Return whether the `other` member is contained by this structure.'''
        cls, owner, base = self.__class__, self.owner, self.baseoffset
        sid = interface.tinfo.identifier(owner.ptr) if isinstance(owner.ptr, idaapi.tinfo_t) else owner.ptr.id

        # If it's a member without an identifier, then we can just use `has`.
        if isinstance(other, member_t) and other.id == idaapi.BADADDR:
            return self.has(other)

        # If we were given another member, then we just needs its identifier.
        elif isinstance(other, membertypes):
            mid = other.id

        # If we were given an identifier, then we already know what to do.
        elif isinstance(other, types.integer) and interface.node.identifier(other):
            mid = other

        # If we were given a type or a structure, then use our `members_t.has`.
        elif isinstance(other, (idaapi.tinfo_t, structuretypes)):
            return self.has(other)

        # If we got a location for a field, then we can use `members_t.has` too.
        elif isinstance(other, interface.location_t):
            return self.has(other)

        # If we're here, then we don't support the type the caller gave us.
        else:
            raise E.InvalidParameterError(u"{:s}({:#x}).members.__contains__({!r}) : Unable to find a member using the unsupported type {!s}.".format('.'.join([__name__, cls.__name__]), sid, other, other.__class__))

        # Go ahead and check to see if we contain the determined identifier.
        if isinstance(owner.ptr, idaapi.tinfo_t):
            return v9members.has_identifier(owner.ptr, mid)
        return members.has_identifier(owner.ptr, mid)

    ## Serialization
    def __getstate__(self):
        owner, items = self.owner, [self[idx] for idx in range(len(self))]
        originalname = naming.get(owner.ptr) or ''
        validname = internal.declaration.mangled.parsable(originalname)
        name = originalname if originalname == validname else (originalname, validname)
        parent = owner.ptr.props, name

        return (parent, self.baseoffset, items)
    def __setstate__(self, state):
        owner, baseoffset, _ = state

        # figure out our parent here.
        if isinstance(owner, types.tuple) and len(owner) == 2:
            sprops, packed_name = owner

        # backwards compatibility
        elif isinstance(owner, types.string):
            sprops, packed_name = 0, owner

        # first check if the name is a tuple, if it isn't then we're good.
        if not isinstance(packed_name, tuple):
            ownername = original = packed_name

        # but if it's a tuple, then the name is not be parsable from the type library
        # and we need to figure out whether to use the original or the parsable one.
        else:
            original, parsable = packed_name
            ownername = parsable if idaapi.get_struc_id(utils.string.to(original)) == idaapi.BADADDR else original

        # grab the structure containing our members so we can instantiate it
        res = utils.string.to(ownername)
        identifier = idaapi.get_struc_id(res)
        if identifier == idaapi.BADADDR:
            cls = self.__class__
            logging.warning(u"{:s}({:#x}) : Creating `members_t` for `structure_t` \"{:s}\" with no members.".format('.'.join([__name__, cls.__name__]), identifier, utils.string.escape(ownername, '"')))
            identifier = idaapi.add_struc(idaapi.BADADDR, res, True if sprops & idaapi.SF_UNION else False)

        # assign the properties for our new member using the instance we figured out
        self.baseoffset = baseoffset
        self.__owner__ = new(identifier, offset=baseoffset)

    ## operators
    def __operator__(self, operation, other):
        result = operation(self.__owner__, other)
        return result.members if isinstance(result, self.__owner__.__class__) else [item.members for item in result]
    def __operation__(self, operation):
        result = operation(self.__owner__)
        return result.members

    # general arithmetic (adjusts base offset)
    def __add__(self, other):
        '''Add `other` to the base offset for the members.'''
        return self.__operator__(operator.add, other)
    def __sub__(self, other):
        '''Subtract `other` from the base offset of the members.'''
        return self.__operator__(operator.sub, other)
    def __and__(self, other):
        return self.__operator__(operator.and_, other)
    def __or__(self, other):
        return self.__operator__(operator.or_, other)
    def __xor__(self, other):
        return self.__operator__(operator.xor, other)
    def __mul__(self, other):
        return self.__operator__(operator.mul, other)
    def __pow__(self, other):
        return self.__operator__(operator.pow, other)

    # reverse operators (adjusts base offset)
    __radd__ = __add__
    def __rsub__(self, other):
        return self.__operator__(operator.add, operator.neg(other))
    __rand__ = __and__
    __ror__ = __or__
    __rxor__ = __xor__
    __rmul__ = __mul__

    # operations
    def __abs__(self):
        '''Return the structure members without an offset.'''
        return self.__operation__(operator.abs)
    def __neg__(self):
        '''Return the structure members with their offset negated.'''
        return self.__operation__(operator.neg)
    def __invert__(self):
        '''Return the structure members with their offset inverted.'''
        return self.__operation__(operator.invert)
