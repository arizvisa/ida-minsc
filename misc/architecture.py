r"""
Architectures module (internal)

This module contains class definitions that are used to track the operand
information for the processors that are currently supported by this plugin.
The contents of this module are not intended to be exposed directly to the
user, as instead the module is staged by the loader so that processor modules
can use this module's provided functionality to register any requirements
that are necessary to support the comprehension of that processor's instructions
and the decoding of its operands. The plugin then uses the information that
was registered for each processor module when detecting the processor used
in a database in order to switch to the correct architecture if the processor
has been properly registered and made available for usage.
"""

import functools, operator, itertools, logging, six
import builtins, math, bisect
import idaapi, internal
from internal import interface, utils, types
logging = logging.getLogger(__name__)

class map_t(object):
    """
    An object used for mapping attribute names to an object. This
    is used for dynamically representing each of the registers
    that available for a given architecture.
    """
    __slots__ = ('__state__',)
    def __init__(self):
        object.__setattr__(self, '__state__', {})

    def __getattr__(self, name):
        if name.startswith('__'):
            return getattr(self.__class__, name)
        res = self.__state__
        if name in res:
            return res[name]
        raise AttributeError(name)

    def __setattr__(self, name, register):
        cls, res = self.__class__, self.__state__
        if not isinstance(register, interface.register_t):
            raise internal.exceptions.InvalidTypeOrValueError(u"{:s}.__setattr__({!r}, {!r}) : Refusing to assign an invalid type ({!s}) to the current architecture as the \"{:s}\" register.".format('.'.join([cls.__module__, cls.__name__]), name, register, register.__class__, utils.string.escape(name, '"')))
        elif name in res and hash(res[name]) != hash(register):
            raise internal.exceptions.DuplicateItemError(u"{:s}.__setattr__({!r}, {!r}) : Refusing to assign an alternative register ({!r}) to the current architecture as \"{:s}\" due to it having already been defined.".format('.'.join([cls.__module__, cls.__name__]), name, register, register, utils.string.escape(name, '"')))
        return res.__setitem__(name, register)

    def __delattr__(self, name):
        cls, res = self.__class__, self.__state__
        raise internal.exceptions.UnsupportedCapability(u"{:s}.__delattr__({!r}) : Refusing to remove the \"{:s}\" register from the current architecture.".format('.'.join([cls.__module__, cls.__name__]), name, utils.string.escape(name, '"')))

    def __contains__(self, name):
        return name in self.__state__

    def __repr__(self):

        # Given a register, traverse its parents until we get to a root node.
        Froot = lambda item: Froot(item.__parent__) if item.__parent__ else item

        # Gather all the children from a given root yielding each item
        # along with it's height inside the tree.
        def Fgather(root, height=0):
            yield height, root
            for position, type in sorted(root.__children__, key=operator.itemgetter(0)):
                child = root.__children__[position, type]
                for h, node in Fgather(child, height + 1):
                    yield h, node
                continue
            return

        # Build a sparse matrix and a height table for each member of a tree.
        def Fheights(root):
            matrix, heights = {}, {}
            for height, node in Fgather(root):
                row = matrix.setdefault(height, {})

                assert not operator.contains(row, node.id)
                row[node.__position__, node.__ptype__] = node

                assert not operator.contains(heights, node.id)
                heights[node] = height
            return matrix, heights

        # Given a list of the root registers, iterate through each one
        # and yield the heights of each element in their tree so that
        # we can sort and display them in some reasonable format.
        def Fiterate(registers):
            for root in map(Froot, registers):
                matrix, items = Fheights(root)
                yield root, matrix, items
            return

        # Needed some way to sort alphanumeric registers somehow.
        def alphanumerickey(item):
            if item.isalpha():
                return (item,)
            runs, iterable = [ch.isdigit() for ch in item], iter(item)
            consumeguide = [(isnumeric, len([item for item in items])) for isnumeric, items in itertools.groupby(runs, bool)]
            parts = []
            for numeric, length in consumeguide:
                part = ''.join(item for _, item in zip(range(length), iterable))
                if numeric:
                    parts.append(int(part))
                else:
                    parts.append(part)
                continue
            return tuple(parts)

        # First we collect the unique roots of all our registers, and then
        # we sort them by name before we group related registers together.
        registers = {Froot(reg) for _, reg in self.__state__.items()}
        roots = [reg for reg in sorted(registers, key=utils.fcompose(operator.attrgetter('name'), alphanumerickey))]

        # Now we need to group our registers together, and then flatten
        # them into essentially an euclidean coordinate to render it.
        results = []
        for root, matrix, regs in Fiterate(roots):
            lines = []
            for height in sorted(matrix):
                items = [(position, reg) for (position, _), reg in matrix[height].items()]
                items = [item for item in sorted(items, key=operator.itemgetter(0))]
                grouped = (map(operator.itemgetter(1), items) for _, items in itertools.groupby(items, key=operator.itemgetter(0)))
                iterable = ([(index, item) for item in items] for index, items in enumerate(grouped))
                lines.extend((height, index, item) for index, item in itertools.chain(*iterable))

            # Figure out the largest register name, and add padding along
            # with other ascii-shit to make it look like it's aligned.
            largest = max(map(len, map("{!s}".format, regs))) if regs else 0
            for height, index, reg in lines:
                reg_s = "{!s}".format(reg)
                results.append(r"{:s} : {:>{:d}s}{:s}{!r}".format("{:>{:d}s}".format(reg_s, 1 + largest) if height else "{:<{:d}s}".format(reg_s, 1 + largest), '\\_' if height else '', 2 * height, '__' * index, reg))
            continue
        return '\n'.join(itertools.chain(["{!s}".format(self.__class__)], results))

    ## Serialization
    def __getnewargs__(self):
        return ()

    def __getstate__(self):
        return {name : register for name, register in self.__state__.items()}

    def __setstate__(self, state):
        validated = {name.replace('.', '_') : register for name, register in state.items()}
        object.__setattr__(self, '__state__', validated)

class architecture_t(object):
    """
    Base class to represent how IDA maps the registers and types
    returned from an operand to a register that's uniquely
    identifiable by the user.

    This is necessary as for some architectures IDA will not include all
    the register names in the processor resulting in the same register
    index being used to represent two registers that are of different
    types. As an example, on the Intel processor module both the `%al`
    and `%ax` registers in an operand are actually returned as an index
    to the "ax" string and it is up to us to figure out which one it is.

    Similarly on the 64-bit version of the same processor module, all
    of the registers `%ax`, `%eax`, and `%rax` use the very same index.
    """
    __slots__ = ('__register__', '__cache__', '__temporary__',)
    __register_type__ = interface.register_t

    @property
    def register(self):
        '''A property that can be used to access any of the registers available for the architecture.'''
        return self.__register__
    reg = register

    def __init__(self, **cache):
        """Instantiate an ``architecture_t`` object which represents the registers available on an architecture.

        If `cache` is defined, then use the specified dictionary to map
        an IDA register's `(name, dtype)` to a string containing the
        more commonly recognized register name.
        """
        self.__register__, self.__cache__ = map_t(), cache.get('cache', {})
        self.__temporary__ = {item for item in []}

    def __getinitargs__(self): return
    def __getstate__(self): return

    @classmethod
    def __get_dtype_by_size__(cls, type, bits):
        '''Return the disassembler data type (``idaapi.dt_*``) for the specified number of `bits` and `type`.'''
        dtype_size, dtype_by_size = (idaapi.get_dtyp_size(op.dtyp), utils.fcompose(idaapi.get_dtyp_by_size, six.byte2int)) if idaapi.__version__ < 7.0 else (idaapi.get_dtype_size, idaapi.get_dtype_by_size)

        # normally we'd just use get_dtype_by_size to map the size to its dtype, but this is
        # actually borked in the disassembler for both tbyte and packreal (10 bytes each). So,
        # we generate tables for looking it up...one for integers, and another for floats.
        borked_dtype_integer = {dtype_size(dtype) : dtype for dtype in {idaapi.dt_tbyte}}
        borked_dtype_float = {dtype_size(dtype) : dtype for dtype in {getattr(idaapi, 'dt_half', idaapi.dt_word), idaapi.dt_float, idaapi.dt_double, idaapi.dt_packreal}}

        # add "long double", but only if it has a different size than the others.
        borked_dtype_float.setdefault(dtype_size(idaapi.dt_ldbl), idaapi.dt_ldbl)

        # now we just figure out which type, and then use it to select the correct table.
        # then we can fetch the dtype from a table or fall back to get_dtype_by_size.
        borked = borked_dtype_float if type is types.float else borked_dtype_integer
        return idaapi.dt_bitfild if bits < 8 else borked.get(bits // 8, dtype_by_size(bits // 8))

    def new(self, name, bits, idaname=None, **kwargs):
        """Add a new register with the given `name` and `bits` to the current architecture's register cache.

        If `idaname` is a string, then use it to identify the disassembler register instead of `name`.
        """
        register = self.__register_type__
        attributes = {"__{:s}__".format(item) : kwargs.pop(item) for item in ['scope', 'reserved'] if item in kwargs}
        key = name if idaname is None else idaname

        # now we just figure out which ptype, and then we can use it to
        # determine the dtype if we weren't given one explicitly.
        ptype = builtins.next((kwargs[item] for item in ['ptype'] if item in kwargs), int)
        dtype = builtins.next((kwargs[item] for item in ['dtyp', 'dtype', 'type'] if item in kwargs), self.__get_dtype_by_size__(ptype, bits))

        # check if the key has already been registered in the cache.
        if (key, dtype) in self.__cache__ or key in self.__cache__:
            cls, realname_description = self.__class__, '' if idaname is None else " for \"{:s}\"".format(utils.string.escape(idaname, '"')) if isinstance(idaname, internal.types.string) else " ({:d})".format(idaname)
            raise internal.exceptions.DuplicateItemError(u"{:s}.new({!r}, {:d}, {!r}{:s}) : Unable to create the \"{:s}\" register{:s} with dtype {:d} as there is one that already exists.".format('.'.join([cls.__module__, cls.__name__]), name, bits, idaname, ", {:s}".format(utils.string.kwargs(kwargs)) if kwargs else '', utils.string.escape(name, '"'), realname_description, dtype))

        # now we can come up with the namespace and create the register.
        namespace = {key : value for key, value in interface.register_t.__dict__.items()}
        if register is not interface.register_t:
            namespace.update({item : value for item, value in register.__dict__.items()})
        namespace.update({'__name__':name, '__parent__':None, '__children__':{}, '__dtype__':dtype, '__position__':0, '__size__':bits, '__ptype__':ptype})
        namespace['realname'] = idaname
        namespace['alias'] = kwargs.get('alias', {item for item in []})
        namespace['architecture'] = self

        # for a scoped temporary, bake its owning scope and reserved backing width in at construction.
        namespace.update(attributes)

        # create the register and assign it into our namespace.
        res = type(name, (register,), namespace)()
        self.__register__.__state__[name] = res

        # now we need to update the cache so that the register name can be looked up. we
        # register the default key also so that grabbing the name gives us the root register.
        self.__cache__[key, dtype] = self.__cache__[key] = name
        return res

    def child(self, parent, name, position, bits, idaname=None, **kwargs):
        """Add a register with the specified `name`, `position`, and `bits` to the architecture cache as a child of the given `parent` register.

        If `idaname` is a string, then use it to identify the disassembler register instead of `name`.
        """
        assert(isinstance(parent, interface.register_t))
        register = self.__register_type__
        attributes = {"__{:s}__".format(item) : kwargs.pop(item) for item in ['scope', 'reserved'] if item in kwargs}

        # grab the type from the parameter if it exists, and then try to
        # calculate the dtype with it if we weren't given one explicitly.
        ptype = builtins.next((kwargs[item] for item in ['ptype'] if item in kwargs), int)
        dtype = builtins.next((kwargs[item] for item in ['dtyp', 'dtype', 'type'] if item in kwargs), self.__get_dtype_by_size__(ptype, bits))

        # confirm that the key hasn't already beeen used to register something else.
        key = name if idaname is None else idaname
        if (key, dtype) in self.__cache__:
            cls, realname_description = self.__class__, '' if idaname is None else " for \"{:s}\"".format(utils.string.escape(idaname, '"')) if isinstance(idaname, internal.types.string) else " ({:d})".format(idaname)
            raise internal.exceptions.DuplicateItemError(u"{:s}.child({!s}, {!r}, {:d}, {:d}, {!r}{:s}) : Unable to create the \"{:s}\" register{:s} with dtype {:d} as there is one that already exists.".format('.'.join([cls.__module__, cls.__name__]), parent, name, position, bits, idaname, ", {:s}".format(utils.string.kwargs(kwargs)) if kwargs else '', utils.string.escape(name, '"'), realname_description, dtype))

        # populate the namespace for the child register, and then use it.
        namespace = {key : value for key, value in interface.register_t.__dict__.items() }
        if register is not interface.register_t:
            namespace.update({item : value for item, value in register.__dict__.items()})
        namespace.update({'__name__':name, '__parent__':parent, '__children__':{}, '__dtype__':dtype, '__position__':position, '__size__':bits, '__ptype__':ptype})
        namespace['realname'] = idaname
        namespace['alias'] = kwargs.get('alias', {item for item in []})
        namespace['architecture'] = self

        # for a scoped temporary, adds its scope and reservation width.
        namespace.update(attributes)

        # create the child register, add it to our namespace, and update its parent
        # to reference it so that we can traverse downard from the parent to it.
        res = type(name, (register,), namespace)()
        self.__register__.__state__[name] = res
        parent.__children__[position, ptype] = res

        # we now need to register the child into the cache. we conditionally register the
        # default key so that we don't overwrite a root register that may already exist.
        self.__cache__[key, dtype] = name
        self.__cache__.setdefault(key, name)

        return res

    def pseudoregister(self, name, bits, pseudo_t, idaname=None, **kwargs):
        """Add a new pseudo-register of the specified `name` and `bits` to the architecture's register cache using the class `pseudo_t`.

        If `idaname` is a string, then use it to identify the disassembler register instead of `name`.
        """
        ptype = builtins.next((kwargs.pop(item) for item in ['ptype'] if item in kwargs), int)
        dtype = builtins.next((kwargs.pop(item) for item in ['dtyp', 'dtype', 'type'] if item in kwargs), self.__get_dtype_by_size__(ptype, bits))

        # check if the key has already been registered in the cache.
        key = name if idaname is None else idaname
        if (key, dtype) in self.__cache__ or key in self.__cache__:
            cls = self.__class__
            raise internal.exceptions.DuplicateItemError(u"{:s}.pseudo({!r}, {:d}, {!s}{:s}) : Unable to create the \"{:s}\" pseudo-register with dtype {:d} as there is one that already exists.".format('.'.join([cls.__module__, cls.__name__]), name, bits, pseudo_t, ", {:s}".format(utils.string.kwargs(kwargs)) if kwargs else '', utils.string.escape(name, '"'), dtype))

        # prepare the register's namespace for attachment.
        namespace = {key : value for key, value in pseudo_t.__dict__.items() }
        namespace.update({'__name__': name, '__parent__': None, '__children__': {}, '__dtype__': dtype, '__position__': 0, '__size__': bits, '__ptype__': ptype})
        namespace['realname'] = None
        namespace['alias'] = kwargs.pop('alias', {item for item in []})
        namespace['architecture'] = self

        res = type(name, (pseudo_t,), namespace)(**kwargs)
        self.__register__.__state__[name] = res
        self.__cache__[key, dtype] = self.__cache__[key] = name
        return res

    def add(self, name, bits, idaname=None, **kwargs):
        """Add a temporary register with the given `name` and `bits` to the architecture.

        If `idaname` is a string or an integer, then use it to identify the disassembler register instead of `name`.
        """
        res = self.new(name, bits, idaname, **kwargs)
        self.__temporary__.add(res)
        return res

    def remove(self, register):
        '''Remove the specified temporary `register` from the architecture.'''
        cls = self.__class__

        # Start by trying to find the register to remove.
        if isinstance(register, types.integer):
            selected = self.by_index(register)
        elif isinstance(register, types.string):
            selected = self.by_name(register)
        elif not isinstance(self, uarchitecture_t) and isinstance(register.realname, types.integer) and hasattr(idaapi, 'mreg2reg'):
            index, dtype = idaapi.mreg2reg(register.id, register.size), register.dtype
            selected = self.by_indextype(index, dtype) if self.has_indextype(index, dtype) else register
        elif isinstance(self, uarchitecture_t) and isinstance(register.realname, types.string) and hasattr(idaapi, 'reg2mreg'):
            index, dtype = idaapi.reg2mreg(register.id), register.dtype
            selected = self.by_indextype(index, dtype) if self.has_indextype(index, dtype) else register
        else:
            selected = register

        # If it's not a temporary register, or has children, then abort.
        if selected not in self.__temporary__:
            raise internal.exceptions.InvalidParameterError(u"{:s}.remove({!r}) : Refusing to remove the register \"{:s}\" as it was not added as a temporary register.".format('.'.join([cls.__module__, cls.__name__]), register, utils.string.escape(selected.name, '"')))
        elif selected.__children__:
            raise internal.exceptions.InvalidParameterError(u"{:s}.remove({!r}) : Refusing to remove the register \"{:s}\" as it still has {:d} child register{:s} that depend on it.".format('.'.join([cls.__module__, cls.__name__]), register, utils.string.escape(selected.name, '"'), len(selected.__children__), '' if len(selected.__children__) == 1 else 's'))

        # If the selected is a child, then detach it from its parent.
        parent = selected.__parent__
        parent and parent.__children__.pop((selected.__position__, selected.__ptype__), None)

        # Empty the cache for anything related to this register.
        name, dtype = selected.name, selected.dtype
        key = name if selected.realname is None else selected.realname
        self.__cache__.pop(key, None), self.__cache__.pop((key, dtype), None)

        # Now we just need to update the register state for the removal.
        self.__register__.__state__.pop(name, None)
        self.__temporary__.discard(selected)
        return selected

    def by_index(self, index):
        """Return a register from the given architecture by its `index`.

        The default size is based on the architecture that IDA is using.
        """
        cls, names = self.__class__, idaapi.ph.regnames
        if 0 <= index < len(names):
            return self.by_name(names[index])
        raise internal.exceptions.RegisterNotFoundError(u"{:s}.by_index({:d}) : Unable to find a register for the specified index ({:d}) in the database ({!s}).".format('.'.join([cls.__module__, cls.__name__]), index, index, '..'.join(map("{:d}".format, [0, len(names)]))))
    byindex = utils.alias(by_index)

    def by_indextype(self, index, dtype):
        """Return a register from the given architecture by its `index` and `dtype`.

        Some examples of dtypes: idaapi.dt_byte, idaapi.dt_word, idaapi.dt_dword, idaapi.dt_qword, idaapi.dt_bitfild
        """
        register, bits = self.by_index(index), 8 * idaapi.get_dtype_size(dtype)

        # Reach for the register using the specified number of bits.
        selected = self.__reach_for(register, bits)
        if not selected and register.dtype in {dtype, idaapi.dt_bitfild}:
            return register

        # If we reached a valid register with the right bits, then return it.
        elif selected:
            return selected

        # We couldn't find a matching register, so abort with an exception.
        cls = self.__class__
        raise internal.exceptions.RegisterNotFoundError(u"{:s}.by_indextype({:d}, {:d}) : Unable to find a register with the specified dtype ({:d}) for the given index ({:d}).".format('.'.join([cls.__module__, cls.__name__]), index, dtype, dtype, index))
    byindextype = utils.alias(by_indextype)

    def by_name(self, name):
        '''Return a register from the given architecture by its `name`.'''
        original = name[1:] if name.startswith(('%', '$', '@')) else name    # at&t/mips/windbg
        key = original.lower()
        if key in self.__register__:
            name = key
        elif hasattr(self.__register__, key):
            name = key
        elif original in self.__register__:
            name = original
        elif hasattr(self.__register__, original):
            name = original
        elif key in self.__cache__:
            name = self.__cache__[key]
        else:
            matched = [available for available in self.__register__.__state__ if available.lower() == key]
            if len(matched) != 1:
                cls = self.__class__
                raise internal.exceptions.RegisterNotFoundError(u"{:s}.by_name({!r}) : Unable to find a register with the given name \"{:s}\".".format('.'.join([cls.__module__, cls.__name__]), name, utils.string.escape(name, '"')))
            name = matched[0]
        return getattr(self.__register__, name)
    byname = utils.alias(by_name)

    def by_indexsize(self, index, size):
        '''Return a register from the given architecture by its `index` and `size`.'''
        cls = self.__class__
        register = self.by_index(index)
        selected = self.__reach_for(register, 8 * size)
        if selected is None:
            raise internal.exceptions.RegisterNotFoundError(u"{:s}.by_indexsize({:d}, {:d}) : Unable to find a register for the specified index ({:d}) with the specified size ({:d}).".format('.'.join([cls.__module__, cls.__name__]), index, size, index, size))
        return selected
    byindexsize = utils.alias(by_indexsize)

    @utils.multicase(name=(types.string, types.integer), offset=types.integer, size=types.integer)
    def by_partial(self, name, offset, size):
        '''Return a `register_t` or `partialregister_t` for the register with the given `name` starting at `offset` up to the maximum `size`.'''
        register = self.by(name)
        return self.by_partial(register, offset, size)
    @utils.multicase(register=interface.register_t, offset=types.integer, size=types.integer)
    def by_partial(self, register, offset, size):
        '''Return a `register_t` or `partialregister_t` for the given `register` starting at `offset` up to the maximum `size`.'''
        ptype, clamped = register.__ptype__, max(0, offset)
        def recurse(register, left, right):
            left, position = max(0,  left), register.__position__
            if right > register.bits and register.__parent__:
                return recurse(register.__parent__, left + position, right + position)
            for (cposition, ctype), child in register.__children__.items():
                if ctype == ptype and cposition <= left and right <= cposition + child.bits:
                    return recurse(child, left - cposition, right - cposition)
                continue
            if (left, right) == (0, register.bits):
                return register
            return interface.partialregister_t(register, left, min(register.bits - left, right - left))
        left, right, eight = clamped, clamped + size, functools.partial(operator.mul, 8)
        return recurse(register, *map(eight, [left, right]))

    @utils.multicase(name=types.string)
    def by(self, name):
        '''Return a register from the given architecture by its `name`.'''
        return self.by_name(name)
    @utils.multicase(index=types.integer)
    def by(self, index):
        '''Return a register from the given architecture by its `index`.'''
        return self.by_index(index)
    @utils.multicase(index=types.integer, size=types.integer)
    def by(self, index, size):
        '''Return a register from the given architecture by its `index` and `size`.'''
        return self.by_indexsize(index, size)
    @utils.multicase(register=interface.register_t)
    def by(self, register):
        '''Return the specified `register` from the given architecture.'''
        cls = self.__class__

        # If it's a regular register, then we can trust its id and type.
        if isinstance(register.realname, types.string):
            return self.by_indextype(register.id, register.dtype)

        # If it's a uarchitecture register, then we need to use its size
        # to convert it in order to get to the actual register index.
        elif isinstance(register.realname, types.integer) and hasattr(idaapi, 'mreg2reg'):
            ridx = idaapi.mreg2reg(register.id, register.size)
            return self.by_indextype(ridx, register.dtype)

        # Temporary registers have no index. So, if it was created for this
        # architecture, then go ahead and return it as-is.
        elif register.realname is None and getattr(register, 'architecture', None) is self:
            return register

        raise internal.exceptions.RegisterNotFoundError(u"{:s}.by({!s}) : Unable to find the specified register ({!s}).".format('.'.join([cls.__module__, cls.__name__]), register, register))

    @utils.multicase(register=interface.register_t, size=types.integer)
    def by(self, register, size):
        '''Return the specified `register` from the given architecture by its `size`.'''
        type, _ = register.type
        dtype = register.dtype if size == register.size else self.__get_dtype_by_size__(type, 8 * size)

        # If it's a regular register, then we can trust its id and type.
        if isinstance(register.realname, types.string):
            return self.by_indextype(register.id, dtype)

        # If it's a uarchitecture register, then we need to
        # convert it to get to the actual register index.
        elif isinstance(register.realname, types.integer) and hasattr(idaapi, 'mreg2reg'):
            ridx = idaapi.mreg2reg(register.id, size)
            return self.by_indextype(ridx, dtype)

        # If there's no index for the register, it belongs to this architecture,
        # and the register is the same size as requested, then return it.
        elif register.realname is None and getattr(register, 'architecture', None) is self and register.size == size:
            return register

        cls = self.__class__
        raise internal.exceptions.RegisterNotFoundError(u"{:s}.by({!s}, {:d}) : Unable to find the specified register ({!s}) in the given size ({:d}).".format('.'.join([cls.__module__, cls.__name__]), register, size, register, size))

    @classmethod
    def __climb_parent(cls, register):
        iterable = [register.__parent__]
        ordered = [parent for parent in iterable if parent is not None]
        return ordered

    @classmethod
    def __descend_children(cls, register):
        iterable = register.__children__.items()
        unpacked = ((key, value, value.__position__, value.__position__ + value.bits, value.bits) for key, value in iterable)
        filtered = ((key, value) for key, value, left, right, bits in unpacked if 0 <= left and right <= register.bits and bits < register.bits)
        ordered = sorted((value for _, value in filtered), key=operator.attrgetter('__position__'))
        return ordered

    @classmethod
    def __reach_for(cls, register, bits):
        '''Return the register of exactly `bits` reachable from `register` by climbing or descending the register tree, or ``None`` if no such register exists.'''
        selected = register

        # reach for a parent.
        if selected.bits < bits:
            while selected and selected.bits < bits:
                iterable = (parent for parent in cls.__climb_parent(selected))
                selected = next(iterable, None)
            return selected if selected and selected.bits == bits else None

        # reach for a specific child.
        while selected and selected.bits > bits:
            iterable = (child for child in cls.__descend_children(selected))
            selected = next(iterable, None)
        return selected if selected and selected.bits == bits else None

    @utils.multicase(name=types.string)
    def has(self, name):
        '''Return true if a register with the given `name` exists within the architecture.'''
        original = name[1:] if name.startswith(('%', '$', '@')) else name   # at&t, mips, windbg
        key = original.lower()
        if key in self.__cache__:
            return True
        elif key in self.__register__:
            return True
        elif hasattr(self.__register__, key):
            return True
        elif original in self.__register__:
            return True
        elif hasattr(self.__register__, original):
            return True
        elif any(available.lower() == key for available in self.__register__.__state__):
            return True
        return False
    @utils.multicase(index=types.integer)
    def has(self, index):
        '''Return true if a register at the given `index` exists within the architecture.'''
        names = idaapi.ph.regnames
        return 0 <= index < len(names)
    @utils.multicase(register=interface.register_t)
    def has(self, register):
        '''Return true if the specified `register` exists within the architecture.'''

        # If it's a regular register, then we can trust its id as the index.
        # However, if it's a uarchitecture register, then we need to use the
        # API to get the index. Afterwards we can just recurse for the result.
        if isinstance(register.realname, types.string):
            ridx = register.id
        elif isinstance(register.realname, types.integer) and hasattr(idaapi, 'mreg2reg'):
            ridx = idaapi.mreg2reg(register.id, register.size)
        elif register.realname is None and getattr(register, 'architecture', None) is self:
            return True
        else:
            ridx = -1
        return self.has(ridx)
    @utils.multicase(register=(interface.register_t, types.integer, types.string), bits=types.integer)
    def has(self, register, bits):
        '''Return true if the specified `register` exists within the architecture at the size specified by `bits`.'''
        if isinstance(register, types.integer):
            selected = self.by_index(register)
        elif isinstance(register, types.string):
            selected = self.by_name(register)
        elif not isinstance(self, uarchitecture_t) and isinstance(register.realname, types.integer) and hasattr(idaapi, 'mreg2reg'):
            index, dtype = idaapi.mreg2reg(register.id, register.size), register.dtype
            selected = self.by_indextype(index, dtype) if self.has_indextype(index, dtype) else register
        elif isinstance(self, uarchitecture_t) and isinstance(register.realname, types.string) and hasattr(idaapi, 'reg2mreg'):
            index, dtype = idaapi.reg2mreg(register.id), register.dtype
            selected = self.by_indextype(index, dtype) if self.has_indextype(index, dtype) else register
        elif register.realname is None and getattr(register, 'architecture', None) is not self:
            return False
        else:
            selected = register

        # Determine whether a register of the requested size is reachable from the
        # selected register by navigating the tree instead of the cache.
        return self.__reach_for(selected, bits) is not None

    def has_indextype(self, index, dtype):
        '''Return true if the register for the given `index` and `dtype` exists within the architecture.'''
        if self.has(index):
            res = self.__reach_for(self.by_index(index), 8 * idaapi.get_dtype_size(dtype))
            return True if res else False
        return False

    def promote(self, register, bits=None):
        '''Promote the specified `register` to its next larger size as specified by `bits`.'''
        if isinstance(register, types.integer):
            selected = self.by_index(register)
        elif isinstance(register, types.string):
            selected = self.by_name(register)
        elif not isinstance(self, uarchitecture_t) and isinstance(register.realname, types.integer) and hasattr(idaapi, 'mreg2reg'):
            index, dtype = idaapi.mreg2reg(register.id, register.size), register.dtype
            selected = self.by_indextype(index, dtype) if self.has_indextype(index, dtype) else register
        elif isinstance(self, uarchitecture_t) and isinstance(register.realname, types.string) and hasattr(idaapi, 'reg2mreg'):
            index, dtype = idaapi.reg2mreg(register.id), register.dtype
            selected = self.by_indextype(index, dtype) if self.has_indextype(index, dtype) else register
        else:
            selected = register

        # Guard the promotion of a temporary register beyond its reserve size.
        reserved = getattr(selected, '__reserved__', 0)
        if bits is None:
            pass
        elif not isinstance(selected, interface.uregister_t):
            pass
        elif reserved and bits > reserved:
            cls = self.__class__
            raise internal.exceptions.InvalidParameterError(u"{:s}.promote({!s}{:s}) : Refusing to promote the temporary microregister {!r} beyond its reserved allocation bits ({:d}).".format('.'.join([cls.__module__, cls.__name__]), register, '' if bits is None else ", bits={:d}".format(bits), selected, reserved))

        # Go ahead and try to promote the selected register to the given bits.
        try:
            iterable = iter(self.__climb_parent(selected))
            if bits is None:
                parent = next(iterable)
                if parent.bits <= selected.bits:
                    raise StopIteration
                return parent
            return selected if selected.bits == bits else self.promote(next(iterable), bits=bits)
        except StopIteration:
            pass

        # If we received an exception from not finding anything then re-raise.
        cls, RegisterNotFoundError = self.__class__, internal.exceptions.MicroRegisterNotFoundError if isinstance(self, uarchitecture_t) else internal.exceptions.RegisterNotFoundError 
        if bits is None:
            raise RegisterNotFoundError(u"{:s}.promote({!s}{:s}) : Unable to promote the specified register ({!s}) to a size larger than {!r}.".format('.'.join([cls.__module__, cls.__name__]), register, '' if bits is None else ", bits={:d}".format(bits), selected, selected))
        raise RegisterNotFoundError(u"{:s}.promote({!s}{:s}) : Unable to find a register of the required number of bits ({:d}) to promote {!r}.".format('.'.join([cls.__module__, cls.__name__]), register, '' if bits is None else ", bits={:d}".format(bits), bits, selected))

    def demote(self, register, bits=None, type=None):
        '''Demote the specified `register` to its next smaller size as specified by `bits`.'''
        if isinstance(register, types.integer):
            selected = self.by_index(register)
        elif isinstance(register, types.string):
            selected = self.by_name(register)
        elif not isinstance(self, uarchitecture_t) and isinstance(register.realname, types.integer) and hasattr(idaapi, 'mreg2reg'):
            index, dtype = idaapi.mreg2reg(register.id, register.size), register.dtype
            selected = self.by_indextype(index, dtype) if self.has_indextype(index, dtype) else register
        elif isinstance(self, uarchitecture_t) and isinstance(register.realname, types.string) and hasattr(idaapi, 'reg2mreg'):
            index, dtype = idaapi.reg2mreg(register.id), register.dtype
            selected = self.by_indextype(index, dtype) if self.has_indextype(index, dtype) else register
        else:
            selected = register

        # Start traversing children to find a child register of the given size.
        try:
            iterable = iter(self.__descend_children(selected))
            if bits is None:
                return next(iterable)
            elif bits == selected.bits:
                return selected
            return self.demote(next(iterable), bits=bits)
        except StopIteration: pass

        # If we couldn't find a matching child, then go and raise an exception.
        cls, RegisterNotFoundError = self.__class__, internal.exceptions.MicroRegisterNotFoundError if isinstance(self, uarchitecture_t) else internal.exceptions.RegisterNotFoundError 
        if bits is None:
            raise RegisterNotFoundError(u"{:s}.demote({!s}{:s}) : Unable to demote the specified register ({!s}) to a size smaller than {!r}.".format('.'.join([cls.__module__, cls.__name__]), register, '' if bits is None else ", bits={:d}".format(bits), selected, selected))
        raise RegisterNotFoundError(u"{:s}.demote({!s}{:s}) : Unable to find a register of the required number of bits ({:d}) to demote {!r}.".format('.'.join([cls.__module__, cls.__name__]), register, '' if bits is None else ", bits={:d}".format(bits), bits, selected))

    def select(self, register, *bits):
        '''Return the specified `register` selected at the size specified by `bits`.'''
        if isinstance(register, types.integer):
            selected = self.by_index(register)
        elif isinstance(register, types.string):
            selected = self.by_name(register)
        elif not isinstance(self, uarchitecture_t) and isinstance(register.realname, types.integer) and hasattr(idaapi, 'mreg2reg'):
            index, dtype = idaapi.mreg2reg(register.id, register.size), register.dtype
            if self.has_indextype(index, dtype):
                reg = self.by_indextype(index, dtype)
            elif self.has(register.name):
                reg = self.by_name(register.name)
            else:
                reg = None
            selected = reg
        elif isinstance(self, uarchitecture_t) and isinstance(register.realname, types.string) and hasattr(idaapi, 'reg2mreg'):
            index, dtype = idaapi.reg2mreg(register.id), register.dtype
            if self.has_indextype(index, dtype):
                reg = self.by_indextype(index, dtype)
            elif self.has(register.name):
                reg = self.by_name(register.name)
            else:
                reg = None
            selected = reg
        else:
            selected = self.by(register)

        # If the architecture doesn't have it, then there's nothing to select.
        if selected is None:
            cls, RegisterNotFoundError = self.__class__, internal.exceptions.MicroRegisterNotFoundError if isinstance(self, uarchitecture_t) else internal.exceptions.RegisterNotFoundError
            raise RegisterNotFoundError(u"{:s}.select({!s}{:s}) : Unable to select the specified register ({!s}) as it does not exist within the architecture.".format('.'.join([cls.__module__, cls.__name__]), register, ", {:d}".format(*bits) if bits else '', register))

        # Now we just need to figure out how to select the register.
        [res] = bits[:1] if bits else [selected.bits]
        if res < selected.bits:
            return self.demote(selected, res)
        elif res > selected.bits:
            return self.promote(selected, res)
        return selected

    def select_partial(self, register, *bits):
        '''Return a `register_t` or `partialregister_t` for the specified `register` at the given `bits`.'''
        partial = register

        # If we were given `interface.partialregister_t`, then we need to
        # reslice the register in order to change the size of the partial.
        if isinstance(partial, interface.partialregister_t):
            [requested] = bits if bits else [partial.bits]
            size, _ = divmod(requested, 8)
            offset, _ = divmod(partial.position, 8)
            selected = self.select(partial.register)
            return self.by_partial(selected, offset, size)

        # Go ahead and try to select the regular register we were given.
        try:
            result = self.select(register, *bits)

        # If we couldn't select the register, then we need to find a partial.
        except internal.exceptions.RegisterNotFoundError as E:
            [requested] = bits if bits else [None]
            if requested is None:
                raise E

            # Convert the requested number of bits to bytes.
            size, _ = divmod(requested, 8)
            return self.by_partial(register, 0, size)
        return result
    selectpartial = utils.alias(select_partial)

    def full(self, register):
        '''Return the register that is responsible for containing the specified `register`.'''
        if isinstance(register, types.integer):
            selected = self.by_index(register)
        elif isinstance(register, types.string):
            selected = self.by_name(register)
        elif not isinstance(self, uarchitecture_t) and isinstance(register.realname, types.integer) and hasattr(idaapi, 'mreg2reg'):
            index, dtype = idaapi.mreg2reg(register.id, register.size), register.dtype
            selected = self.by_indextype(index, dtype) if self.has_indextype(index, dtype) else register
        elif isinstance(self, uarchitecture_t) and isinstance(register.realname, types.string) and hasattr(idaapi, 'reg2mreg'):
            index, dtype = idaapi.reg2mreg(register.id), register.dtype
            selected = self.by_indextype(index, dtype) if self.has_indextype(index, dtype) else register
        else:
            selected = self.by(register)

        # Traverse upward from the selected register until we get to a base.
        result = selected
        while selected:
            result = selected
            iterable = iter(self.__climb_parent(selected))
            parent = next(iterable, None)
            if parent is None:
                selected = parent
            elif 0 <= selected.__position__ and selected.__position__ + selected.bits <= parent.bits:
                selected = parent
            else:
                selected = None
            continue
        return result

## Hex-Rays (decompiler) architecture
try:
    import ida_hexrays

# If we couldn't import the "ida_hexrays" module, then we can only assume
# that Hex-Rays isn't available for us to actually use.
except ImportError:
    logging.debug(u"{:s} : Ignoring the Hex-Rays (decompiler) microcode architecture due to a missing \"{:s}\" module.".format(__name__, 'ida_hexrays'))

# Use the architecture_t class we defined as a base class for the ucode
# architecture in order to support the micro-registers from Hex-Rays.
else:
    class uarchitecture_t(architecture_t):
        """
        An implementation of all the registers available for the Hex-Rays
        microarchitecture that is part of its decompiler.

        Similar to the generally available architectures, this class keeps track
        of the relationships between registers allowing one to promote or demote
        a register to the different sizes that may be available. The registers
        within this class are typically represented by an index which is considered
        a micro-index (midx). This allows the decompiler to better identify the
        part of a register that is actually being modified by a micro-instruction.

        The architecture that is created is actually based on the architecture
        that is currently selected and can be changed by simply providing the
        architecture instance as the first parameter to this class' constructor.

        Some of the methods within this class may return a tuple that is of the
        `partialregister_t` type. The semantics of this type is exactly how it
        sounds and intends to represent a portion of a complete register.
        """
        __register_type__ = interface.uregister_t

        # 0..7: condition codes
        # 8..n: all processor registers (including fpu registers, if necessary) this range may also include temporary registers used during the initial microcode generation
        # n.. : so called kernel registers; they are used during optimization see is_kreg()
        prefix = ''

        @utils.require_attribute(ida_hexrays, 'rlist_t')
        @utils.multicase(rlist=getattr(ida_hexrays, 'rlist_t', object))
        def by_rlist(self, rlist):
            '''Yield each register (partial and complete) that is represented by the ``ida_hexrays.rlist_t`` specified in `rlist`.'''
            return self.by_rlist([item for item in rlist])
        @utils.multicase(bitset=types.ordered)
        def by_rlist(self, bitset):
            '''Yield each register (partial and complete) that is represented by the indices specified in `bitset`.'''
            dtype_by_size = utils.fcompose(idaapi.get_dtyp_by_size, six.byte2int) if idaapi.__version__ < 7.0 else idaapi.get_dtype_by_size
            byteset = [item for item in bitset]

            # iterate through all of our contiguous points in the interval.
            offset = 0
            for _, points in itertools.groupby(enumerate(byteset), utils.funpack(operator.sub)):
                points = [n for n in map(operator.itemgetter(1), points)]
                logging.debug(u"bitset {:+d} : found {:d} contiguous points in rlist: {!s}".format(offset, len(points), points))

                run = points[:]
                while run:
                    result = self.by_partial(run[0], len(run))
                    size = result.size
                    logging.debug(u"bitset {:+d} : decoded {:d} run as {!s} : {!r} : left {!r}".format(offset, size, result, run[:size], run[size:]))
                    yield result
                    slice, run[:] = run[:size], run[size:]
                offset += len(points)
            return
        @utils.require_attribute(ida_hexrays, 'vivl_t')
        @utils.multicase(vivl=getattr(ida_hexrays, 'vivl_t', object))
        def by_interval(self, vivl):
            '''Yield each register (partial and complete) that is represented by ``ida_hexrays.vivl_t`` specified as `vivl`.'''
            voffset, vtype, vsize = vivl.off, vivl.type, vivl.size

            # if we're a stack offset, then we simply return the location for our interval.
            # we pretty much expect the caller to convert this to a location_t.
            if vtype in {ida_hexrays.mop_S}:
                yield interface.location_t(voffset, vsize)

            # if it's not a register, then we bail since we don't know what type it is.
            elif vtype not in {ida_hexrays.mop_r}:
                cls = self.__class__
                raise internal.exceptions.InvalidTypeOrValueError("{:s}.by_interval({!s}) : Unable to process an interval of an unknown type ({:d}) with the offset ({:d}) and size ({:+d}).".format('.'.join([__name__, cls.__name__]), vivl, vtype, voffset, vsize))

            # otherwise, this is a value interval and we need to continue to yield registers
            # until we meet the expected size.
            else:
                size = 0
                while size < vsize:
                    item = self.by_partial(voffset + size, vsize - size)
                    yield item
                    size += item.size
                return
            return

        @utils.multicase(register=(types.string, interface.register_t, types.integer), size=types.integer)
        def by_partial(self, register, size):
            '''Return a `register_t` or `partialregister_t` for the given `register` up to the maximum `size`.'''
            return self.by_partial(register, -1, size)
        @utils.multicase(register=(types.string, interface.register_t), size=types.integer)
        def by_partial(self, register, offset, size):
            '''Return a `register_t` or `partialregister_t` for the given `register` from `offset` up to the maximum `size`.'''
            reg = self.by(register)
            return self.by_partial(reg.realname, offset, size)
        @utils.multicase(index=types.integer, size=types.integer)
        def by_partial(self, index, offset, size):
            '''Return a `register_t` or `partialregister_t` for the register at the specified `index` up to the maximum `size`.'''
            midx = index + max(0, offset)

            # Start by grabbing our maximum register width and the positions of
            # all of the microregisters that we initialized this class with.
            width, positions = self.__positions__

            # Then we fast-path by trying to find an exact match from whatever
            # it was that the user requested. If we found it, we're good to go.
            for realsize, key in positions.get(midx, []):
                if realsize == size:
                    return self.by_indextype(*key)
                continue

            # Otherwise we will need to scan backwards using the positions to
            # find the narrowest whole register that completely contains the
            # register interval. If nothing fits, then we take the one that is
            # farthest from the `midx` as a fallback to slice it as a partial.
            narrowest = fallback = ()
            for ridx in range(midx, max(-1, midx - width), -1):
                for rsize, key in positions.get(ridx, []):
                    if ridx + rsize <= midx:
                        continue
                    space = ridx + rsize - midx

                    # First figure out the fallback register that we will slice
                    # a partial from in case we can't find a sub-register. We
                    # reach as far as we can into the register from the index.
                    fallback = csize, cidx, _ = fallback if fallback else (space, ridx, key)
                    if space > csize:
                        fallback = space, ridx, key
                    elif space == csize and ridx > cidx:
                        fallback = space, ridx, key

                    # Now we need to figure out the most narrow register. If
                    # there isn't enough space, then skip to the next one.
                    if space < size:
                        continue

                    # If we don't have the narrowest register yet, then grab it
                    # immediately since at this point we're sure that it fits.
                    elif not narrowest:
                        narrowest = rsize, ridx, key
                        continue

                    # Now we try to find the most narrow register for our space.
                    csize, cidx, _ = narrowest
                    if rsize < csize:
                        narrowest = rsize, ridx, key
                    elif rsize == csize and ridx > cidx:
                        narrowest = rsize, ridx, key
                    continue

            # If we couldn't find a matching register, then abort everything.
            if not narrowest and not fallback:
                raise internal.exceptions.MicroRegisterNotFoundError(u"{:s}.by_partial({:d}, {:d}, {:d}) : Unable to identify a base register containing the specified microregister ({:d}).".format('.'.join([__name__, self.__class__.__name__]), index, offset, size, midx))

            # Determine the register that we will use to slice a partial out of.
            rsize, ridx, (base, dtype) = narrowest or fallback
            choice = self.by_indextype(base, dtype)
            position = midx - ridx
            if position >= choice.size:
                raise internal.exceptions.MicroRegisterNotFoundError(u"{:s}.by_partial({:d}, {:d}, {:d}) : The specified offset ({:d}) is not within the size ({:d}) of the containing register {!s} ({:d}).".format('.'.join([__name__, self.__class__.__name__]), midx, offset, size, position, choice.size, choice, ridx))

            # Figure out the remaining size from the distance between the index
            # and the chosen register size. If the position starts at 0, and its
            # size covers the register, then it's a whole register.  Otherwise,
            # it's a partial register for the determined offset.
            rsize = min(size, choice.size - position)
            if position == 0 and rsize == choice.size:
                return choice
            return interface.partialregister_t(choice, 8 * position, 8 * rsize)

        @utils.multicase(name=types.string)
        def has(self, name):
            '''Return whether the architecture contains a microregister with the specified `name`.'''
            return super(uarchitecture_t, self).has(name)
        @utils.multicase(index=types.integer)
        def has(self, index):
            '''Return whether the architecture contains a microregister with the specified `index`.'''
            return index in self.__cache__
        @utils.multicase(register=interface.register_t)
        def has(self, register):
            '''Return whether the architecture contains the specified `register`.'''
            if isinstance(register.realname, types.string) and hasattr(idaapi, 'reg2mreg'):
                return ida_hexrays.reg2mreg(register.id) in self.__cache__
            elif isinstance(register.realname, types.integer):
                return register.realname in self.__cache__
            elif register.realname is None and getattr(register, 'architecture', None) is self:
                return True
            return False
        @utils.multicase(register=(interface.register_t, types.integer, types.string), bits=types.integer)
        def has(self, register, bits):
            '''Return true if the specified `register` exists within the architecture at the size specified by `bits`.'''
            if isinstance(register, types.integer):
                selected = self.by_index(register)
            elif isinstance(register, types.string):
                selected = self.by_name(register)
            elif isinstance(register.realname, types.string) and hasattr(idaapi, 'reg2mreg'):
                index, dtype = idaapi.reg2mreg(register.id), register.dtype
                selected = self.by_indextype(index, dtype) if self.has_indextype(index, dtype) else register
            else:
                selected = register
            return super(uarchitecture_t, self).has(selected, bits)
        @utils.multicase(mba=ida_hexrays.mba_t, register=(interface.register_t, types.integer, types.string))
        def has(self, mba, register):
            '''Return true if the specified `register` exists within the architecture for the microcode specified by `mba`.'''
            scope = mba.entry_ea, mba.maturity
            if isinstance(register, types.integer):
                mreg = register
            elif isinstance(register, types.string):
                return self.has(register)
            elif isinstance(register.realname, types.string) and hasattr(idaapi, 'reg2mreg'):
                mreg = idaapi.reg2mreg(register.id)
            elif isinstance(register.realname, types.integer):
                mreg = register.realname
            else:
                cls = self.__class__
                raise internal.exceptions.InvalidParameterError(u"{:s}.has({:#x}, {!r}) : Unable check for the existence of the specified microregister ({!r}) due to the type ({!s}) being unsupported.".format('.'.join([cls.__module__, cls.__name__]), mba.entry_ea, register, register, register.__class__))

            # if it's a valid temporary register, then check the references. if
            # it isn't, then check that the register is in the regular cache.
            if hasattr(idaapi, 'is_kreg') and idaapi.is_kreg(mreg):
                references = getattr(self, '__references__', {})
                return (scope, mreg) in references
            return mreg in self.__cache__

        def has_indextype(self, index, dtype):
            '''Return true if the microregister for the given `index` and `dtype` exists within the architecture.'''
            if hasattr(self.__register__, self.__cache__.get((index, dtype), '')):
                return True
            elif not super(uarchitecture_t, self).has_indextype(index, dtype):
                return False
            register = super(uarchitecture_t, self).by_indextype(index, dtype)
            return register.realname == index

        def by_index(self, index):
            '''Return the (complete) microregister for the given `index`.'''
            cls, res = self.__class__, self.__cache__.get(index, '')
            if index in self.__cache__:
                if hasattr(self.__register__, res):
                    return getattr(self.__register__, res)
                return self.by_name(res)
            raise internal.exceptions.MicroRegisterNotFoundError(u"{:s}.by_index({!r}) : Unable to find a microregister for the specified index ({!r}).".format('.'.join([cls.__module__, cls.__name__]), index, index))
        byindex = utils.alias(by_index)

        def by_indextype(self, index, dtype):
            '''Return the (complete) microregister for the given `index` and `dtype`.'''
            cls, name = self.__class__, self.__cache__.get((index, dtype), '')
            if name and hasattr(self.__register__, name):
                return getattr(self.__register__, name)

            # Reaching for a register can end up at one that contains the index
            # that was requested, instead of at one that begins there.
            register = super(uarchitecture_t, self).by_indextype(index, dtype)
            if register.realname == index:
                return register
            raise internal.exceptions.MicroRegisterNotFoundError(u"{:s}.by_indextype({:d}, {:d}) : Unable to find a microregister with the specified dtype ({:d}) at the given index ({:d}).".format('.'.join([cls.__module__, cls.__name__]), index, dtype, dtype, index))
        byindextype = utils.alias(by_indextype)

        def by_indexsize(self, index, size):
            '''Return the (complete or partial) microregister for the given `index` and `size`.'''
            dtype_by_size = utils.fcompose(idaapi.get_dtyp_by_size, six.byte2int) if idaapi.__version__ < 7.0 else idaapi.get_dtype_by_size
            dtype = dtype_by_size(size)

            # a temporary register can have a size without a dtype which would
            # result in us getting only one of its parts that has a dtype.
            if hasattr(idaapi, 'is_kreg') and idaapi.is_kreg(index) and idaapi.get_dtype_size(dtype) != size:
                return self.by_partial(index, size)

            # if a whole register of the dtype exists, then return it. we
            # consult the register tree to ensure we get the correct register.
            elif self.has_indextype(index, dtype):
                return self.by_indextype(index, dtype)

            # otherwise, this is a part of a uregister and we need to return that.
            return self.by_partial(index, size)
        byindexsize = utils.alias(by_indexsize)

        def __init__(self, architecture, **cache):
            self.__owner__ = owner = architecture
            self.prefix = getattr(owner, 'prefix', '')
            super(uarchitecture_t, self).__init__()
            getitem, setitem = self.__register__.__getattr__, self.__register__.__setattr__

            # check to see if the hexrays microcode api is actually available.
            if not all(hasattr(ida_hexrays, name) for name in ['reg2mreg', 'mreg2reg', 'get_mreg_name', 'is_kreg']):
                cls = self.__class__
                raise internal.exceptions.UnsupportedCapability("{:s} : Unable to instantiate architecture due to the microcode api for the Hex-Rays decompiler being unavailable.".format('.'.join([__name__, cls.__name__])))

            # do some trickery to figure out what our largest contiguous register size is.
            midx = ida_hexrays.reg2mreg(0)
            bits, bytes = (32, 4) if ida_hexrays.mreg2reg(midx, 8) < 0 else (64, 8)
            # FIXME: is it safe to assume that the reg at index 0 is always sizable?

            # some tools for dealing with a tree of registers on intel. i'm probably shooting
            # myself in the foot here as i'm not sure if uregs are in an actual tree on all archs.
            Froot = lambda item: Froot(item.__parent__) if item.__parent__ else item
            def Fgather(root, height=0):
                yield height, root
                for position, type in sorted(root.__children__, key=operator.itemgetter(0)):
                    child = root.__children__[position, type]
                    for h, node in Fgather(child, height + 1):
                        yield h, node
                    continue
                return

            def Fheights(root):
                matrix, heights = {}, {}
                for height, node in Fgather(root):
                    row = matrix.setdefault(height, {})

                    assert not operator.contains(row.get((node.__position__, node.__ptype__), {}), node)
                    row.setdefault((node.__position__, node.__ptype__), set()).add(node)

                    assert not operator.contains(heights, node)
                    heights[node] = height
                return matrix, heights

            def Frecursechildren(root):
                for register in root.__children__.values():
                    for child in Frecursechildren(register):
                        yield child
                    continue
                yield root

            # start by counting exactly how many regs we have available which we
            # can do by taking from an infinite range until is_kreg() is true.
            iterable = itertools.dropwhile(utils.fcompose(ida_hexrays.is_kreg, operator.not_), itertools.count(0))
            count = next(iterable)

            # first we do the non-architecture registers like temporary and kregs. neither
            # of these should need to be stored as a tree since they're only temporary and
            # should only be used as an intermediary before storing to a concrete register.
            powers = range(1 + math.trunc(math.log2(bytes)))
            pow2 = utils.fcompose(functools.partial(pow, 2), math.trunc)

            # now we need to build our index of all the mregs. we need to do the condition
            # codes (1-8) first, because they're required to exist. these can overlap with
            # concrete storage, so any logic that follows this should end up fixing it.
            mregindex = {}
            for midx in range(8):
                name = idaapi.get_mreg_name(midx, 1)

                # if our next mreg is part of ours (cc on intel), then scan for the size.
                if idaapi.get_mreg_name(midx + 1, 1).startswith(name):
                    size = next(idx for idx in itertools.count(1) if '^' not in ida_hexrays.get_mreg_name(+idx + midx, 1))
                    setitem(name, self.new(name, 8 * size, idaname=midx, ptype=int))

                # otherwise, each flag is just a byte in size and we can add it.
                else:
                    setitem(name, self.new(name, 8, idaname=midx, ptype=int))
                continue
            # XXX: should we ensure these _all_ become part of the flags register on intel?

            # we are about to scan the entire mregspace for all the registers
            # that are available. unfortunately, `ida_hexrays.get_mreg_name` can
            # SIGSEGV for register numbers depending on the architecture that is
            # selected. so, we set some bounds to avoid hitting any landmines.
            pnum = interface.database.processor_id()
            if pnum in {idaapi.PLFM_386}:
                Fselected = utils.fconstant(True)

            # XXX: for some reason microregisters from 400 - 416 are poisonous.
            #      in an attempt to be version-independent, we will use the
            #      "count" from `is_kreg` to determine the number of available
            #      registers so that we can assume the first 16 are reserved.
            elif pnum in {idaapi.PLFM_ARM}:
                Fselected = functools.partial(operator.gt, count - 16)

            # assume that all the MIPS decompiler registers are safe too.
            elif pnum in {idaapi.PLFM_MIPS}:
                Fselected = utils.fconstant(True)

            # assume that all the other decompiler registers are safe.
            else:
                Fselected = utils.fconstant(True)

            # now we'll scan the entire mregspace for all other variable-byte registers
            # that "we" know about, but hexrays doesn't. (heh)
            iterable = ((ida_hexrays.get_mreg_name(midx, 1), midx) for midx in filter(Fselected, range(count)))
            iterable = ((name, midx) for name, midx in iterable if ida_hexrays.get_mreg_name(midx, bytes).lower() == name.lower())
            iterable = ((owner.by_name(name), midx) for name, midx in iterable if owner.has(name))
            mregindex.update({reg : midx for reg, midx in iterable if idaapi.reg2mreg(reg.id) < 0})

            for reg, midx in mregindex.items():
                logging.debug(u"seeded index for register {!r} with uregister {:d}".format(reg, midx))

            # firstly, we iterate through all of the registers so we can use their
            # realname in an index. afterwards, we then build another index of all
            # of the concrete registers that are available for the architecture.
            cls = self.__class__
            registers = {reg.name if reg.realname is None else reg.realname : reg for _, reg in architecture.register.__state__.items()}
            for idx, name in enumerate(idaapi.ph.regnames):
                midx = ida_hexrays.reg2mreg(idx)
                if name not in registers:
                    logging.warning(u"{:s}.__init__({!s}) : Skipping collection of the specified register ({!r}) due to it not being registered in the catalog ({!r}).".format('.'.join([cls.__module__, cls.__name__]), architecture, name, __import__('__catalog__')))
                elif 0 > midx:
                    logging.info(u"{:s}.__init__({!s}) : Skipping collection of the specified register ({!r}) due to it not being available in the decompiler.".format('.'.join([cls.__module__, cls.__name__]), architecture, name))
                else:
                    reg = registers[name]
                    mregindex[reg] = midx
                continue

            # go through the microregisters, and gather only the full ones.
            # build an index for all of the fullly named registers.
            fullindex = {}
            for midx in filter(Fselected, range(count)):
                for width in map(pow2, powers):
                    name = ida_hexrays.get_mreg_name(midx, width)
                    fullindex.setdefault((name.lower(), width), midx) if name and '^' not in name else fullindex
                continue

            # now we can use the full index to update our mregindex,
            for name, reg in architecture.register.__state__.items():
                if reg in mregindex:
                    continue
                elif not isinstance(reg.bits, types.integer):
                    continue
                elif reg.bits < 8:
                    continue

                # if the register is in the index, then copy it into mregindex.
                key = reg.name.lower(), reg.size
                if key in fullindex:
                    mregindex[reg] = fullindex[key]
                    logging.debug(u"updated the index for register \"{:s}\" ({!r}) using the matching uregister ({:d})".format(utils.string.escape(name, '"'), reg, midx))
                continue

            # iterate through all of the registers in the index and group all of
            # them by the register index and the dtype.
            contended = {}
            for reg, midx in mregindex.items():
                contended.setdefault((midx, reg.dtype), []).append(reg)

            # iterate through the contended registers and grab their decompiler
            # name so that we can compare it against the other registers.
            iterable = ((key, regs) for key, regs in contended.items() if len(regs) > 1)
            for (midx, dtype), regs in iterable:
                root, keep = regs[0], {reg for reg in []}
                canonical = ida_hexrays.get_mreg_name(midx, root.size) or ''

                # scan all of the registers that have a matching name.
                keep, iterable = {reg for reg in []}, regs if canonical else []
                for reg in regs:
                    if reg.name.lower() == canonical.lower():
                        keep.add(reg)
                    continue

                # now that we know the registers to keep, remove the ones that
                # we don't want from the microregister index.
                for reg in regs:
                    if reg not in keep:
                        logging.debug(u"unregistering aliased register {!r} from the index for microregister {:d} named by the decompiler as {!r}".format(reg, midx, canonical))
                        mregindex[reg] = -1
                    continue
                continue

            # now we need all of the roots for each mreg in mregindex
            available = {reg for reg in mregindex}
            results, roots = {}, {item for item in map(Froot, mregindex)}
            for root in sorted(roots, key=operator.attrgetter('name')):
                matrix, heights = Fheights(root)
                assert {root} == set(itertools.chain(*matrix[0].values()))
                common = available.union(Frecursechildren(root)) & {node for node in heights}
                used = sorted({heights[reg] for reg in common})
                assert used

                # create all nodes that do not have an mreg. however, we still need to figure out
                # which realname that these registers are associated with since hexrays wants a size.
                midx = mregindex[root] if root in mregindex else mregindex.get(registers[root.realname or root.name], -1)
                head = results[root] = self.new(root.name, root.bits, idaname=None if midx < 0 else midx, ptype=root.__ptype__, dtype=root.__dtype__)
                for hidx in range(1, used[0]):
                    for (position, ptype), regs in matrix[hidx].items():
                        for reg in regs:
                            assert(reg not in mregindex)
                            dreg = registers[reg.name if reg.realname is None else reg.realname]
                            midx = mregindex.get(dreg, -1)
                            parent = results[reg.__parent__]
                            results[reg] = self.child(parent, reg.name, position, reg.bits, idaname=None if midx < 0 else midx, ptype=reg.__ptype__, dtype=reg.__dtype__)
                        continue
                    continue
                used.pop(0) if used[0] in {0} else used

                # that should give us all our dependencies, and now we just need to go
                # through and assign the ones that actually have an mreg associated with them.
                for hidx in used:
                    for (position, ptype), regs in matrix[hidx].items():
                        for reg in regs:
                            midx = mregindex[reg] if reg in mregindex else mregindex.get(registers[reg.name if reg.realname is None else reg.realname], -1)
                            parent = results[reg.__parent__]
                            if midx < 0:
                                logging.debug(u"skipping register {!r} ({!s}) due to there being no corresponding uregister ({:d})".format(reg, ptype, midx))
                            results[reg] = self.child(parent, reg.name, position, reg.bits, idaname=None if midx < 0 else midx, ptype=reg.__ptype__, dtype=reg.__dtype__)
                        continue
                    continue
                continue

            # that should be literally all of the registers we inherited from our owner,
            # so we will need to attach them to our register state.
            assert len({ureg.name for _, ureg in results.items()}) == len(results)
            [ setitem(ureg.name, ureg) for _, ureg in results.items() ]

            # this closure will take a decompiler register name and split off
            # the offset from it so that we can determine its base register.
            def Fsplit_carated_register(name):
                base, carat, offset = name.rpartition('^')
                return (base, int(offset)) if carat else (name, 0)

            # this closure is responsible for adding a region of registers using
            # the full name to determine the base so that we can attach all of
            # its available sub-registers to it.
            def Fadd_region(indices):
                views = {}
                for midx in indices:
                    name = ida_hexrays.get_mreg_name(midx, bytes)
                    if name and owner.has(name):
                        continue
                    for width in map(pow2, powers):
                        name = ida_hexrays.get_mreg_name(midx, width)
                        if not name:
                            continue

                        # check if we have the register already.
                        ridx, rbits = views[name] if name in views else (-1, 0)
                        if ridx < 0 or width > rbits:
                            views[name] = midx, width
                        continue
                    continue

                # grab all the base registers that we collected, and build a
                # table for looking them up so that we can add them properly.
                parsed = {name : Fsplit_carated_register(name) for name in views}
                roots = {base : name for name, (base, offset) in parsed.items() if offset == 0}

                # now we need the interval or range for each of the registers so
                # that we can figure out which are related and how to add them.
                parents, queue = {}, []
                iterable = ((name, views[name]) for name, (base, offset) in parsed.items() if offset == 0)
                ranges = [(name, ridx, ridx + rbits) for name, (ridx, rbits) in iterable]
                sortkey = lambda name, left, right: (left, left - right, name)
                ordered = sorted(ranges, key=lambda packed: sortkey(*packed))
                for name, left, right in ordered:
                    _, sleft, sright = queue[-1] if queue else ('', 0, 0)
                    while queue and not (sleft <= left and right <= sright):
                        _, sleft, sright = queue.pop()

                    # iterate through all all the ranges in our queue, and grab
                    # the parent register from them if they match.
                    res = None
                    for sname, sleft, sright in queue[::-1]:
                        if sleft <= left and right <= sright and (sleft, sright) != (left, right):
                            res = sname
                            break
                        continue

                    # now we update our parents, and queue the current register.
                    parents[name] = res
                    queue.append((name, left, right))

                # go back through the ranges for the base registers and create
                # them so that we can actually reference them later.
                node = {}
                for name, left, right in ordered:
                    midx, width = views[name]
                    if parents.get(name) is None:
                        node[name] = self.new(name, 8 * width, idaname=midx, ptype=int)
                    else:
                        node[name] = self.child(node[parents[name]], name, 0, 8 * width, idaname=midx, ptype=int)
                    setitem(name, node[name])

                # iterate through all of the registers we parsed, so that we can
                # actually add them to our current register state.
                for name, (base, offset) in parsed.items():
                    if offset == 0:
                        continue
                    midx, width = views[name]
                    if base in roots:
                        parent = node[roots[base]]
                    elif owner.has(base) and owner.by_name(base) in results:
                        parent = results[owner.by_name(base)]
                    else:
                        parent = None

                    # if we found a parent for the current register, then we can
                    # create the register as a child. otherwise, the register
                    # stands alone and we need to just create it as a new one.
                    if parent:
                        mreg = self.child(parent, name, 8 * offset, 8 * width, idaname=midx, ptype=int)
                    else:
                        mreg = self.new(name, 8 * width, idaname=midx, ptype=int)

                    # finally we can just add the new register to our stae.
                    node[name] = mreg
                    setitem(name, mreg)
                return

            # finally we can go ahead and add all of the temporary registers.
            mlist = idaapi.get_temp_regs()
            assert mlist.mem.count() == 0
            Fadd_region(mlist.reg)

            # and then we can add a few kernel registers so that the user can
            # access them in case they actually need to.
            iterable = map(functools.partial(operator.add, count), range(0x10))
            Fadd_region([midx for midx in iterable])

            # The very last thing we need to do is to build an index for each of
            # the registers added. This is for mapping the register index to the
            # sizes that are available so that we can backwards-scan to a whole
            # register from a sub-register with each lookup being O(1) time.
            positions = {}

            # First we need to filter out any of the registers that are not even
            # associated with a microregister as dictated by the decompiler, or
            # a default root register since we only care for the sized ones.
            for midx, dtype in filter(utils.finstance(tuple), self.__cache__):
                if isinstance(midx, types.string):
                    continue

                # Next, we normalize the name and check if we actually have it
                # within our registers. If not, then continue to the next one.
                name = self.__cache__[midx, dtype]
                key = name.lower()
                if name in self.__register__ or hasattr(self.__register__, name):
                    res = name
                elif key in self.__register__ or hasattr(self.__register__, key):
                    res = key
                elif name in self.__cache__:
                    res = self.__cache__[name]
                else:
                    continue

                # Now we can get the register dimensions, and stash them with
                # the correct key that is associated with each register size.
                register = getattr(self.__register__, res)
                integers = ridx, rsize = register.realname, register.size
                if all(isinstance(integer, types.integer) for integer in integers) and rsize > 0:
                    positions.setdefault(ridx, {}).setdefault(rsize, (midx, dtype))
                continue

            # Now that we've got the dimensions, sort the sizes for each so that
            # we can query them later. To assist with backwards-scanning for a
            # candidate register, we grab the maximum width from all the sizes.
            positions = {ridx : sorted(sizes.items()) for ridx, sizes in positions.items()}
            iterable = itertools.chain(*(sizes for _, sizes in positions.items()))
            sizes = {rsize for rsize, _ in iterable}
            width = max(sizes) if sizes else 0

            # We got it done.... so, attach it to the instance.
            self.__positions__ = width, positions

            # Precalculate the mapping of every microregister that is associated
            # with a physical disassembler register so that its easy to query.
            physical, state = {}, self.__register__.__state__
            for _, register in state.items():
                midx, ridx, dtype = register.id, ida_hexrays.mreg2reg(register.id, register.size), register.dtype
                if isinstance(register.realname, types.integer) and ridx >= 0:
                    physical[midx, dtype] = ridx
                continue
            self.__physical__ = physical

        @property
        def physical(self):
            '''Return every microregister that is associated with a disassembler register.'''
            cache, physical, register = self.__cache__, self.__physical__, self.__register__
            iterable = (cache[key] for key in physical)
            return {getattr(register, rname) for rname in iterable}

        @utils.multicase(string=types.string)
        def by(self, string):
            '''Return the (complete) microregister identified by the name specified in `string`.'''
            return self.by_name(string)
        @utils.multicase(integer=types.integer)
        def by(self, integer):
            '''Return the (complete) microregister identified by the index specfied in `integer`.'''
            return self.by_index(integer)
        @utils.multicase(register=interface.register_t)
        def by(self, register):
            '''Return the (complete) microregister that represents the specified `register`.'''
            return self.by(register, register.size)
        @utils.multicase(register=interface.register_t, size=types.integer)
        def by(self, register, size):
            '''Return the (complete) microregister for the specified `size` based on the given `register`.'''
            dtype_by_size = utils.fcompose(idaapi.get_dtyp_by_size, six.byte2int) if idaapi.__version__ < 7.0 else idaapi.get_dtype_by_size
            cls, dtype = self.__class__, register.dtype if size == register.size else dtype_by_size(size)

            if isinstance(register.realname, types.string):
                realname = ida_hexrays.reg2mreg(register.id)
                return self.by_indextype(realname, dtype)

            # If we were given a uarchitecture register, then just scale it up
            # according to whatever the requested size is.
            elif isinstance(register.realname, types.integer):
                if getattr(register, 'architecture', None) is self and size == register.size:
                    return register
                ridx = ida_hexrays.mreg2reg(register.id, size)
                if hasattr(ida_hexrays, 'is_kreg') and ida_hexrays.is_kreg(register.id):
                    return self.by_indextype(register.id, dtype)
                elif self.has_indextype(register.id, dtype):
                    return self.by_indextype(register.id, dtype)
                elif ridx < 0:
                    raise internal.exceptions.MicroRegisterNotFoundError(u"{:s}.by({!s}, {:d}) : Unable to find the specified register ({!s}) for the given size ({:d}).".format('.'.join([cls.__module__, cls.__name__]), register, size, register, size))
                base = self.by_name(idaapi.ph.regnames[ridx])
                return self.by_indextype(base.id, dtype)

            # If we're too small, then promote it as far as we can.
            elif register.size < size:
                return self.promote(register, 8 * size)

            # If there is no index for the register and it is owned by this
            # architecture, then it is a temporary one for us to return.
            elif register.realname is None and getattr(register, 'architecture', None) is self:
                return register

            # Otherwise we couldn't find a matching register. So throw it up.
            raise internal.exceptions.MicroRegisterNotFoundError(u"{:s}.by({!s}, {:d}) : Unable to find the specified register ({!s}) in the given size ({:d}).".format('.'.join([cls.__module__, cls.__name__]), register, size, register, size))
        @utils.multicase(mba=ida_hexrays.mba_t, register=(interface.register_t, types.integer, types.string))
        def by(self, mba, register):
            '''Return the scratch microregister for `register` if it is cached for the microcode specified by `mba`.'''
            scope = mba.entry_ea, mba.maturity
            if isinstance(register, types.integer):
                mreg, size = register, -1
            elif isinstance(register, types.string):
                return self.by_name(register)
            elif isinstance(register.realname, types.string) and hasattr(idaapi, 'reg2mreg'):
                mreg, size = idaapi.reg2mreg(register.id), register.size
            elif isinstance(register.realname, types.integer):
                mreg, size = register.realname, register.size
            else:
                cls = self.__class__
                raise internal.exceptions.InvalidParameterError(u"{:s}.by({:#x}, {!r}) : Unable return the specified microregister ({!r}) due to the type ({!s}) being unsupported.".format('.'.join([cls.__module__, cls.__name__]), mba.entry_ea, register, register, register.__class__))

            # check if it is a valid temporary register and get its key.
            if not hasattr(idaapi, 'is_kreg'):
                return self.by_index(mreg) if size < 0 else self.by_indexsize(mreg, size)
            elif idaapi.is_kreg(mreg):
                pass
            else:
                return self.by_index(mreg) if size < 0 else self.by_indexsize(mreg, size)

            # if the scope and register is in our references, then return it.
            references = getattr(self, '__references__', {})
            if (scope, mreg) in references:
                count, width, register = references[scope, mreg]
                return register if size < 0 else self.select(register, 8 * size)

            # otherwise, we couldn't find the register requested by the caller.
            cls, description = self.__class__, "{!s}".format(register) if isinstance(register, types.integer) else "{!r}".format(register)
            raise internal.exceptions.MicroRegisterNotFoundError(u"{:s}.by({:#x}, {!s}) : Unable to find the specified register ({!s}) for the given microcode ({:#x}).".format('.'.join([cls.__module__, cls.__name__]), mba.entry_ea, description, description, mba.entry_ea))

        @utils.multicase(index=types.integer, bits=types.integer)
        def add(self, index, bits, **kwargs):
            '''Add a temporary microregister for the specified `index` with the given `name` and `bits` to the architecture.'''
            return self.__add_temporary(index, bits, None, **kwargs)
        @utils.multicase(none=types.none, index=types.integer, bits=types.integer)
        def add(self, none, index, bits, **kwargs):
            '''Add an synthetic root microregister for the specified `index` with the given `name` and `bits` to the architecture.'''
            return self.__add_temporary(index, bits, None, **kwargs)
        @utils.multicase(mba=ida_hexrays.mba_t, index=types.integer, bits=types.integer)
        def add(self, mba, index, bits, **kwargs):
            '''Add a temporary microregister scoped to the microcode specified by `mba` for the specified `index` with the given `name` and `bits`.'''
            scope = mba.entry_ea, mba.maturity
            root = self.__add_temporary(index, bits, scope, **kwargs)
            references = self.__references__ = getattr(self, '__references__', {})
            count, width, register = references[scope, index] if (scope, index) in references else (0, root.size, root)
            references[scope, index] = count, root.size, root
            return root
        @utils.multicase(parent=interface.register_t, position=types.integer, bits=types.integer)
        def add(self, parent, position, bits, **kwargs):
            '''Add a synthetic child register with the specified `position`, and `bits` within the temporary register `parent`.'''
            return self.__add_temporary_child(parent, position, bits, **kwargs)

        def __add_temporary(self, index, bits, scope, name=None, **kwargs):
            '''Mint a temporary microregister for the given `index` and `bits` for the specified `scope`.'''
            ptype = builtins.next((kwargs[item] for item in ['ptype'] if item in kwargs), int)
            bytes, _ = divmod(bits, 8)

            # Figure out the default dtype for the specific number of bits. If
            # an explicit dtype was not specified, then we choose the default.
            candidate = self.__get_dtype_by_size__(ptype, bits)
            default = candidate if idaapi.get_dtype_size(candidate) == bytes else idaapi.dt_void
            dtype = builtins.next((kwargs[item] for item in ['dtyp', 'dtype', 'type'] if item in kwargs), default)

            # Temporary registers cannot be smaller than a byte. So, if we're
            # being asked to create one, we can just reject it outright.
            if bytes < 1:
                cls, minimum, minimumbits = self.__class__, 1, 8
                raise internal.exceptions.InvalidParameterError(u"{:s}.add({!r}, {:d}{:s}) : Unable to add a temporary microregister with the specified number of bits ({:d}) due to it being smaller than {:d} byte{:s} or {:d} bit{:s}.".format('.'.join([cls.__module__, cls.__name__]), index, bits, '' if name is None else ", name={!r}".format(name), bits, minimum, '' if minimum == 1 else 's', minimumbits, '' if minimumbits == 1 else 's'))

            # If we're supposed to use a default name, and the register already
            # exists, then we can juse use the cache to get the register.
            elif not name and (index, dtype) in self.__cache__:
                realname, state, stale = self.__cache__[index, dtype], self.__register__.__state__, []
                existing, realscope = self.by_name(realname), scope or (idaapi.BADADDR, idaapi.MMAT_ZERO)

                # If the register has already been scoped or it is an unscoped
                # or global register, then go ahead and return it to the caller.
                existingscope = getattr(existing, '__scope__', (idaapi.BADADDR, idaapi.MMAT_ZERO))
                if existingscope == realscope and existing.bits == bits:
                    return existing

                # Since it doesnt exist, we ensure that we purge every entry for
                # the register index so that we can mint a fresh register.
                matching = []
                for key in self.__cache__:
                    if isinstance(key, types.tuple):
                        cacheindex, cachedtype = key
                        matching.append(key) if cacheindex == index else matching
                    elif key == index:
                        matching.append(key)
                    continue
                for key in matching:
                    stale.append(self.__cache__.pop(key))
                removed = [state.pop(realname) for realname in stale if realname in state]
                [self.__temporary__.discard(register) for register in removed]

            # Create a closure for naming a register using the given name or
            # deriving it from the default register name.
            if name is None:
                Fname = lambda size: ida_hexrays.get_mreg_name(index, size) or "k{:d}_{:d}".format(index, 8 * size)
            else:
                Fname = lambda size: "{:s}_{:d}".format(name, 8 * size)

            # Figure out the name for the root register and register it as a
            # temporary register using our parent class.
            if name is None:
                username = ida_hexrays.get_mreg_name(index, bytes) or "k{:d}_{:d}".format(index, bits)
            else:
                username = name
            kwargs.setdefault('ptype', ptype)

            # Assign the attributes for the scope we were given as a parameter,
            # and then we can use the parent class to add the custom register.
            scoped = {} if scope is None else {'scope': scope, 'reserved': bits}
            iterable = ((key, value) for key, value in itertools.chain(*(keywords.items() for keywords in [scoped, kwargs])))
            attributes = {key : value for key, value in iterable}
            iterable = itertools.chain(((key, value) for key, value in attributes.items() if key != 'dtype'), [('dtype', dtype)])
            root = super(uarchitecture_t, self).add(username, bits, idaname=index, **{key : value for key, value in iterable})

            # Define a closure for splicing a register into the position index
            # which gets used to find all of its sub-registers.
            width, positions = self.__positions__
            def Fsplice(register):
                iterable = ((realsize, key) for realsize, key in positions.get(register.realname, []))
                sizes = {realsize : key for realsize, key in iterable if key != (index, register.dtype)}
                sizes[register.size] = index, register.dtype
                positions[register.realname] = sorted(sizes.items())
                return register.size
            maximum = Fsplice(root)

            # Use each subwidth to add a child register of the previous one.
            iterable = map(functools.partial(pow, 2), range(1 + math.trunc(math.log2(bytes))))
            parent, subwidths = root, [size for size in iterable if 8 * size < bits]
            for size in subwidths[::-1]:
                child = self.child(parent, Fname(size), 0, 8 * size, idaname=index, **attributes)
                self.__temporary__.add(child), Fsplice(child)
                parent = child

            # Update the maximum width in our positions index.
            self.__positions__ = max(width, maximum), positions
            return root

        def __add_temporary_child(self, parent, position, bits, name=None, **kwargs):
            '''Add a synthetic child register `bits` wide at the bit-`position` within the temporary register `parent`.'''
            cls = self.__class__
            ptype = builtins.next((kwargs[item] for item in ['ptype'] if item in kwargs), int)

            # Climb to the root of the specified parent's hierarchy.
            root = parent
            while root.__parent__ is not None:
                root = root.__parent__
            if root not in self.__temporary__:
                raise internal.exceptions.InvalidParameterError(u"{:s}.add({!s}, {:d}, {:d}{:s}) : Refusing to add a synthetic child to the register \"{:s}\" as its root register \"{:s}\" is not a temporary register.".format('.'.join([cls.__module__, cls.__name__]), parent, position, bits, '' if name is None else ", name={!r}".format(name), utils.string.escape(parent.name, '"'), utils.string.escape(root.name, '"')))

            # Make sure that the child actually fits within the parent.
            if not (0 <= position and position + bits <= parent.bits and bits < parent.bits):
                raise internal.exceptions.InvalidParameterError(u"{:s}.add({!s}, {:d}, {:d}{:s}) : Unable to add a synthetic child that does not fit strictly within the parent register \"{:s}\" ({:d} bits).".format('.'.join([cls.__module__, cls.__name__]), parent, position, bits, '' if name is None else ", name={!r}".format(name), utils.string.escape(parent.name, '"'), parent.bits))

            # ...and double-check that the slot for the child is free.
            elif (position, ptype) in parent.__children__:
                raise internal.exceptions.DuplicateItemError(u"{:s}.add({!s}, {:d}, {:d}{:s}) : Unable to add a synthetic child to the parent register \"{:s}\" as it already has a child of the same type at position {:d}.".format('.'.join([cls.__module__, cls.__name__]), parent, position, bits, '' if name is None else ", name={!r}".format(name), utils.string.escape(parent.name, '"'), position))

            # Set some properties for the synthetic child register.
            sentinel = idaapi.BADADDR, idaapi.MMAT_ZERO
            scope = getattr(parent, '__scope__', sentinel)
            username = name if name is not None else "{:s}_{:d}".format(parent.name, bits)
            kwargs.setdefault('ptype', ptype)

            # Assign the attributes for the given scope, and then we can wire
            # the child with it under the parent and register it as temporary.
            scoped = {} if scope == sentinel else {'scope': scope, 'reserved': getattr(parent, '__reserved__', bits)}
            iterable = ((key, value) for key, value in itertools.chain(*(keywords.items() for keywords in [scoped, kwargs])))
            attributes = {key : value for key, value in iterable}
            res = self.child(parent, username, position, bits, idaname=None, **attributes)
            self.__temporary__.add(res)
            return res

        def remove(self, register):
            '''Remove the temporary microregister specified by `register` from the architecture.'''
            cls = self.__class__

            # Figure out how to find the register to remove from the parameter.
            if isinstance(register, types.integer):
                selected = self.by_index(register)
            elif isinstance(register, types.string):
                selected = self.by_name(register)
            elif not isinstance(self, uarchitecture_t) and isinstance(register.realname, types.integer) and hasattr(idaapi, 'mreg2reg'):
                index, dtype = idaapi.mreg2reg(register.id, register.size), register.dtype
                selected = self.by_indextype(index, dtype) if self.has_indextype(index, dtype) else register
            elif isinstance(self, uarchitecture_t) and isinstance(register.realname, types.string) and hasattr(idaapi, 'reg2mreg'):
                index, dtype = idaapi.reg2mreg(register.id), register.dtype
                selected = self.by_indextype(index, dtype) if self.has_indextype(index, dtype) else register
            else:
                selected = register

            # If it wasn't a temporary register that we added, then abort.
            if selected not in self.__temporary__:
                raise internal.exceptions.InvalidParameterError(u"{:s}.remove({!r}) : Refusing to remove the selected register \"{:s}\" as it was not added as a temporary register.".format('.'.join([cls.__module__, cls.__name__]), register, utils.string.escape(selected.name, '"')))

            # Create a closure that descends into a register and yields each
            # node depth first so that we can remove them in order.
            def Fdescendants(register):
                for child in register.__children__.values():
                    for node in Fdescendants(child):
                        yield node
                    continue
                yield register

            # Use the closure to get the entire chain of registers to remove.
            root = self.full(selected)
            chain = [node for node in Fdescendants(root)]
            remaining = [node for node in chain if node not in self.__temporary__]
            if remaining:
                raise internal.exceptions.InvalidParameterError(u"{:s}.remove({!r}) : Refusing to remove the root register \"{:s}\" as {!s} register{:s} in its hierarchy {:s} not temporary.".format('.'.join([cls.__module__, cls.__name__]), register, utils.string.escape(root.name, '"'), 'the one' if len(remaining) == 1 else "{:d}".format(len(remaining)), '' if len(remaining) == 1 else 's', 'is' if len(remaining) == 1 else 'are'))

            # Iterate through every register in our chain and remove it. For
            # every real register, we pop it out of the position index and
            # continue through the rest of the chain.
            width, positions = self.__positions__
            result = None
            for register in chain:
                ridx, rsize = register.realname, register.size
                res = super(uarchitecture_t, self).remove(register)
                result = res if result is None or register is root else result
                if isinstance(ridx, types.integer) and ridx in positions:
                    remaining = [(realsize, key) for realsize, key in positions[ridx] if realsize != rsize]
                    if remaining:
                        positions[ridx] = remaining
                    else:
                        positions.pop(ridx)
                    continue
                continue

            # Update the maximum width using the width from every one remaining.
            available = {realsize for _, sizes in positions.items() for realsize, _ in sizes}
            width = max(available) if available else 0
            self.__positions__ = width, positions
            return result

        def new(self, name, bits, idaname=None, **kwargs):
            '''Add a new uregister to the current architecture's register cache overwriting the old one if it already exists.'''
            key = name if idaname is None else idaname

            # similar to our parent, architecture_t.new, we need the dtype for registration.
            ptype = builtins.next((kwargs[item] for item in ['ptype'] if item in kwargs), int)
            dtype = builtins.next((kwargs[item] for item in ['dtyp', 'dtype', 'type'] if item in kwargs), self.__get_dtype_by_size__(ptype, bits))

            # now we can check the cache, remove any registers that exist, and chain to the parent.
            [self.__cache__.pop(item) for item in [(key, dtype), key] if item in self.__cache__]
            res = super(uarchitecture_t, self).new(name, bits, idaname, **kwargs)

            # last thing to do is to ensure its registered in the cache. we overwrite any
            # previous instances with the new register due to the way they get created.
            self.__cache__[key, dtype] = self.__cache__[key] = name
            return res

        def child(self, parent, name, position, bits, idaname=None, **kwargs):
            '''Add a new child uregister to the current architecture's register cache overwriting the old one if it already exists.'''
            key = name if idaname is None else idaname

            # here we do the same dance as architecture_t.child in order to get the dtype for registration.
            ptype = builtins.next((kwargs[item] for item in ['ptype'] if item in kwargs), int)
            dtype = builtins.next((kwargs[item] for item in ['dtyp', 'dtype', 'type'] if item in kwargs), self.__get_dtype_by_size__(ptype, bits))

            # go through the cache removing any other registers so that we can chain to the parent method.
            [self.__cache__.pop(item) for item in [(key, dtype), key] if item in self.__cache__]
            res = super(uarchitecture_t, self).child(parent, name, position, bits, idaname, **kwargs)

            # all we need to do is to ensure its registered. uregisters are pretty much
            # guaranteed to be unique since we use their index. so we overwrite everything.
            self.__cache__[key, dtype] = self.__cache__[key] = name
            return res

    logging.debug(u"{:s} : Successfully defined Hex-Rays (decompiler) microcode architecture.".format(__name__))

class microarchitecture(object):
    """
    This class is basically a place for containing whatever `uarchitecture_t`
    is currently instantiated. This way a hook can be used to synchronize it
    with whatever architecture is being used by the decompiler. If the
    decompiler is not available, then this class doesn't do anything.

    This class is similar to the `module` class found at the end of this file.
    """

    __slots__ = {'__object__', '__update__', '__empty__'}
    __slots__ |= {'__hexrays_module__', '__hexrays_ready__'}
    __slots__ |= {'__processor__', '__processor_ready__'}

    __required_plugins__ = {'Hex-Rays Decompiler'}

    def __init__(self, update):
        self.__update__ = update
        self.__processor__ = -1
        self.__processor_ready__ = False

        # First we'll do a smoke-test to ensure the Hexrays api is accessible
        # and then preserve it as an attribute. This way we'll always have it
        # available when the processor changes.
        try:
            import ida_hexrays
        except Exception:
            cls = self.__class__
            raise internal.exceptions.UnsupportedCapability(u"{:s} : Unable to instantiate class due to missing module ({:s}).".format('.'.join([__name__, cls.__name__]), 'ida_hexrays'))
        else:
            self.__hexrays_module__ = module = ida_hexrays
        finally:
            self.__hexrays_ready__ = False

        # Now we'll define a dummy type that we can use as a placeholder.
        description = '''
        Microarchitecture module ({:s})

        This module contains utilities for interacting with the microregisters
        that are used by the decompiler. These registers are based on the
        registers that are available in the processor selected by the database.

        Due to {:s}, this module is currently empty.
        '''

        if hasattr(self, '__hexrays_module__'):
            reason = 'no processor'
            complaint = 'no processor being selected'
        else:
            reason = 'no decompiler'
            complaint = 'the decompiler being unavailable'

        # Back up our type so we can swap back to it when the plugin is unloaded.
        self.__empty__ = instance_t = type('uarchitecture_t', (object,), {'__doc__': description.format(reason, complaint)})

        # Instantiate our type and then send it to the proxy module.
        self.__object__ = instance = instance_t()
        self.__update__(instance)

    @property
    def object(self):
        '''Return the current instance that is contained within this class.'''
        return self.__object__

    def instantiate(self, processor):
        '''Attempt to instantiate a `uarchitecture_t` and apply it to the proxy module.'''
        if not hasattr(self, '__hexrays_module__'):
            return False
        elif not self.__processor_ready__:
            return False
        elif not self.__hexrays_ready__:
            return False

        # All of our flags have been checked. Now we can just import the current
        # selected architecture from the architecture proxy module, instantiate
        # our uarchitecture_t object, and then we can update its proxy module.
        import architecture
        self.__object__ = instance = uarchitecture_t(architecture)
        self.__update__(instance)

        return True

    def reason(self):
        if not hasattr(self, '__hexrays_module__'):
            return "the `{:s}` module containing the decompiler api not being importable".format('ida_hexrays')
        elif not self.__processor_ready__:
            return 'the disassembler not yet selecting a processor for the current database'
        elif not self.__hexrays_ready__:
            return 'the decompiler plugin not being loaded for the current database'
        return "successfully instantiating the object ({!r})".format(self.__object__)

    ## The following hooks are for ensuring that this class will only work when
    ## the decompiler plugin has been loaded and initialized. This is done by
    ## toggling the "__hexrays_ready__" attribute.

    def __plugin_loaded__(self, plugin_info):
        if not hasattr(self, '__hexrays_module__'):
            return

        # If it's not the right plugin, then we just keep aborting until it is.
        elif plugin_info.name not in self.__required_plugins__:
            return

        # Now that the plugin has been loaded and the hexrays module assigned,
        # we'll use the module to attempt initialization.
        module = self.__hexrays_module__
        if not module.init_hexrays_plugin():
            cls = self.__class__
            raise internal.exceptions.DisassemblerError(u"{:s} : Failure while trying initialize the Hex-Rays plugin ({:s}).".format('.'.join([__name__, cls.__name__]), 'init_hexrays_plugin'))

        # If that was successful, then we can turn on this class and attempt to
        # instantiate our uarchitecture_t. The processor selection event should
        # have already happened, so at this point we should be good to go.
        self.__hexrays_ready__ = True

        ok = self.instantiate(self.__processor__)
        if not ok:
            cls, description = self.__class__, self.reason()
            logging.debug(u"{:s}.__plugin_loaded__({!r}) : Unable to instantiate {:s} class due to {:s}.".format('.'.join([__name__, cls.__name__]), plugin_info.name, utils.pycompat.fullname(uarchitecture_t), description))
        return

    def __plugin_unloading__(self, plugin_info):
        if not hasattr(self, '__hexrays_module__'):
            return

        # If it isn't the plugin we're looking for, then simply abort.
        elif plugin_info.name not in self.__required_plugins__:
            return

        # Now we need to turn off the class, by marking our flag as not ready,
        # and then we can clear the instance from the proxy module.
        self.__hexrays_ready__ = False
        self.__update__(self.__empty__)

    ## The next set of hooks is used to actually instantiate the uarchitecture
    ## whenever the processor gets changed. We're assuming that the decompiler
    ## will also switch. Afterwards, we preserve a reference to the new instance
    ## so that we can send it to our microarchitecture proxy module.

    # XXX: It's important that we execute our processor hook _after_ the regular
    #      architecture was chosen since we base the microarchitecture one on
    #      whatever the contents are of the architecture module.

    def nw_newprc(self, nw_code, is_old_database):
        pnum = idaapi.ph_get_id()
        return self.newprc(pnum)

    def ev_newprc(self, pnum, keep_cfg):
        return self.newprc(pnum)

    def newfile(self, fname):
        pnum = idaapi.ph_get_id()
        return self.newprc(pnum)
    ev_newfile = newfile

    def newprc(self, id):
        """
        Instantiate a `uarchitecture_t` using whatever architecture is loaded
        into the `architecture` proxy, and preserve its instance in our class.
        """
        if not hasattr(self, '__hexrays_module__'):
            return

        # Preserve the processor id that we were called with, and set the
        # processor ready flag to signal that we're good to go.
        self.__processor__ = id
        self.__processor_ready__ = True

        # Now we'll try to instantiate our uarchitecture_t. Usually this won't
        # work since the plugin gets loaded long after the processor selection.
        ok = self.instantiate(id)
        if not ok:
            cls, description = self.__class__, self.reason()
            logging.debug(u"{:s}.newprc({:d}) : Unable to instantiate {:s} class due to {:s}.".format('.'.join([__name__, cls.__name__]), id, utils.pycompat.fullname(uarchitecture_t), description))
        return

class operands(object):
    """
    This object is a registration table for the operand type decoders
    that are available for each processor. Once the operands have
    been registered by a processor module, this object can then be
    used to look up information about an operand according to its
    processor and operand type.
    """
    def __init__(self):
        self.cache = {}

    def define(self, processor, type, ptype=None):
        '''Register the operand decoder for the specfied `processor` and `type`'''
        def registered_decoder(fn):
            res = processor, type
            self.cache.setdefault(res, (fn, ptype))
            return fn
        return registered_decoder

    __call__ = utils.alias(define, 'operands')

    def lookup(self, type, processor=None):
        '''Lookup the operand decoder and type for a specific `type` and `processor`.'''
        try: Fdecoder, ptype = self.cache[processor or idaapi.ph.id, type]
        except KeyError: Fdecoder, ptype = self.cache[0, type]
        return Fdecoder, ptype

    def decode(self, insn, op, processor=None):
        '''Using the specified `processor`, decode the operand `op` for the specified instruction `insn`.'''
        F, _ = self.lookup(op.type, processor=processor)
        return F(insn, op)

    def type(self, op, processor=None):
        '''Return the operand decoder type's name for the specified `processor` and `op`.'''
        F, _ = self.lookup(op.type, processor=processor)
        return F.__name__

    def ptype(self, op, processor=None):
        '''Return the pythonic type for the specified `processor` and `op`.'''
        _, t = self.lookup(op.type, processor=processor)
        return t

    def size(self, op, processor=None):
        '''Return the size of the operand identified by `op` for the specified `processor`.'''
        if idaapi.__version__ < 7.0:
            return idaapi.get_dtyp_size(op.dtyp)
        return idaapi.get_dtype_size(op.dtype)

class processors(object):
    """
    This object is a registration table for the processors that can be loaded
    when a database has been either created or opened by the user. Once the
    object has been instantiated, each processor implementation is then
    responsible for registering itself with this object. After the processor
    implementation has been registered, this object will initialize the processor
    state when the disassembler has figured out which processor it wants to use.
    """

    def __init__(self):
        self.cache = {}

    def register(self, processor):
        """Register a callable for the specified `processor` that returns an ``interface.architecture_t``.

        Each registered callable gets inserted to the front of a list and is called with
        the processor id that is detected by the disassembler. If the callable returns an
        an ``interface.architecture_t`` then it will be used. If ``None`` is returned by
        the callable, then the next registered callable will be tried until none are left.
        """
        def registered_architecture(callable):
            self.cache.setdefault(processor, []).insert(0, callable)
        return registered_architecture

    __call__ = utils.alias(register, 'processors')

    def unregister(self, processor):
        '''Unregister the callable at the end of the queue for the specified `processor`.'''
        if self.cache.get(processor, []):
            return self.cache[processor].pop()
        cls = self.__class__
        return internal.exceptions.ItemNotFoundError("{:s}.unregister({:d}) : No architectures are registered for the processor with the specified id ({:d}).".format('.'.join([__name__, cls.__name__]), processor, processor))

    def choose(self, processor):
        '''Return a new instance of the architecture for the specified `processor` along with its description.'''
        for callable in self.cache.get(processor, []):
            res = callable(processor)
            if res:
                description = utils.pycompat.function.documentation(callable)
                return res, description
            continue
        return

class module(object):
    """
    This is a utility namespace that maintains references to the different
    processor-specific objects that are provided by the plugin. This
    is intended to be used by the loader to provide a module representing
    the currently chosen architecture and expose tools that may be used
    internally by the plugin.
    """
    __slots__ = {'__processor__', '__operand__', '__update__', '__lazyattributes__', '__attributes__'}
    def __init__(self, update, **constructors):
        self.__processor__ = processors()
        self.__operand__ = operands()
        self.__update__ = update

        # create a temporary instance containing basic documentation that can be
        # sent to the proxy and help'd when no architecture has been selected.
        description = '''
        Architecture module (no processor)

        This module contains utilities for interacting with the registers
        available for the current processor selected by the database. This can
        allow for querying the dimensions or relationships of said registers.

        Due to no processor having been selected, this module is empty.
        '''
        instance_t = type('architecture_t', (object,), {'__doc__': description})
        instance = instance_t()
        update(instance)

        # the following is a hack that allows us to attach arbitrary objects to
        # this class as an attribute by providing the constructor for it.
        self.__lazyattributes__ = constructors
        self.__attributes__ = {}

    def __getattr__(self, attribute):
        if attribute in self.__attributes__:
            return self.__attributes__[attribute]

        # If the attribute wasn't cached, but we have a constructor for it, then
        # call it (if it's callable) and assign the new instance to our cache.
        elif attribute in self.__lazyattributes__:
            cons = self.__lazyattributes__[attribute]
            res = cons() if callable(cons) else cons
            self.__attributes__[attribute] = res
            return res

        cls = self.__class__
        raise AttributeError("{!r} object has no attribute {!r}".format(cls.__name__, attribute))

    @property
    def processor(self):
        '''Return the processor registration table.'''
        return self.__processor__

    @property
    def operand(self):
        '''Return the operand registration table.'''
        return self.__operand__

    @property
    def update(self):
        '''Return a callable that will be called when a processor has been determined by this object.'''
        return self.__update__
    @update.setter
    def update(self, callable):
        '''Modify the callable that will be executed when a processor has been determined by this object.'''
        self.__update__ = callable

    def nw_newprc(self, nw_code, is_old_database):
        pnum = idaapi.ph_get_id()
        return self.newprc(pnum)

    def ev_newprc(self, pnum, keep_cfg):
        return self.newprc(pnum)

    def newfile(self, fname):
        pnum = idaapi.ph_get_id()
        return self.newprc(pnum)
    ev_newfile = newfile

    def newprc(self, id):
        """
        Determine the architecture from the current processor and use it to initialize
        the globals (``architecture`` and ``register``) within this module.
        """
        plfm = idaapi.ph.id

        # We need to explicitly fetch the processor id since not all versions of IDA
        # give us the correct processor id in our parameter.
        result = self.processor.choose(plfm)
        if result is None:
            cls = self.__class__
            logging.warning(u"{:s}.newprc({:d}) : Unsupported processor type {:d} was specified. Tools that use the instruction module might not work properly.".format('.'.join([__name__, cls.__name__]), id, plfm))
            return

        # Unpack the instance and our documentation from the result and log it.
        instance, description = result
        logging.warning(u"Detected processor module : {:s} ({:d})".format(description, plfm))

        # Now we have a new instance of the architecture and can simply swap it
        # into the proxy object with the callable we were instantiated with and
        # inject it into the "instruction" module for backwards compatibility.
        instance = self.update(instance)
        self.inject(instance)

    def inject(self, instance):
        '''Inject the chosen `instance` into the necessary modules for compatibility.'''
        res, m = instance, __import__('instruction')

        # if the instruction module has a hook function defined, then just dispatch
        # directly into it so that we don't interfere with logic that still exists.
        if hasattr(m, '__newprc__'):
            return m.__newprc__(idaapi.ph.id)

        # assign our required globals
        m.architecture, m.register = res, res.register

        # assign some aliases so that it's much shorter to type
        m.arch, m.reg = m.architecture, m.register

# Last thing to do is to update the name for the class so the documentation looks okay.
module.__name__ = 'architecture'
