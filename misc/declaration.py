"""
Declaration module (internal)

This module contains some tools used for extracting information out of
function and type declarations.

TODO: Implement parsers for some of the C++ symbol manglers in order to
      query them for specific attributes or type information.
"""
import functools, operator, itertools, logging, builtins
import bisect, re, zlib, string as _string
logging = logging.getLogger(__name__)

import internal, idaapi, ida, ctypes
from internal import utils, exceptions, types

# Update the signatures for declaration-related functionality from `ida`.
if hasattr(ida, 'demangle_name'):
    ida.demangle_name.restype = ctypes.c_int32
    ida.demangle_name.argtypes = ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32, ctypes.c_int

### c declaration stuff
def function(ea):
    '''Returns the C function declaration at the address `ea`.'''
    res = idaapi.idc_get_type(ea)
    if res is None:
        raise exceptions.MissingTypeOrAttribute(u"The function {:x} does not have a declaration.".format(ea))
    return res

def arguments(ea):
    '''Returns an array of all of the arguments within the prototype of the function at `ea`.'''
    decl = function(ea)
    args = decl[ decl.index('(') + 1 : decl.rindex(')') ]
    return [ arg.strip() for arg in args.split(',')]

def size(string):
    '''Returns the size of a type described by a C declaration in `string`.'''
    til = idaapi.cvar.idati if idaapi.__version__ < 7.0 else idaapi.get_idati()

    string = string.strip()
    if string.lower() == 'void':
        return 0
    elif string.startswith('class') and string.endswith('&'):
        res = idaapi.idc_parse_decl(til, 'void*;', 0)
    else:
        semicoloned = string if string.endswith(';') else "{:s};".format(string)
        res = idaapi.idc_parse_decl(til, utils.string.to(semicoloned), 0)

    if res is None:
        raise exceptions.DisassemblerError(u"Unable to parse the specified C declaration (\"{:s}\").".format(utils.string.escape(string, '"')))
    _, type, _ = res
    f = idaapi.get_type_size0 if idaapi.__version__ < 6.8 else idaapi.calc_type_size
    return f(til, type)

@utils.string.decorate_arguments('string')
def demangle(string):
    '''Given a mangled C++ `string`, demangle it back into a human-readable symbol.'''
    if idaapi.__version__ < 7.0:
        res = idaapi.demangle_name(utils.string.to(string), idaapi.cvar.inf.long_demnames)
    else:
        res = idaapi.demangle_name(utils.string.to(string), idaapi.cvar.inf.long_demnames, idaapi.DQT_FULL)
    return string if res is None else utils.string.of(res)

def mangledQ(string):
    '''Return true if the provided `string` has been mangled.'''
    return any(string.startswith(item) for item in ['?', '__'])

@utils.string.decorate_arguments('info')
def parse(info):
    '''Parse the string `info` into an ``idaapi.tinfo_t``.'''
    if idaapi.__version__ < 7.0:
        til, ti = idaapi.cvar.idati, idaapi.tinfo_t(),
    else:
        til, ti = idaapi.get_idati(), idaapi.tinfo_t(),

    # Convert info to a string if it's a tinfo_t
    info_s = "{!s}".format(info) if isinstance(info, idaapi.tinfo_t) else info

    # Firstly we need to ';'-terminate the type the user provided in order
    # for IDA's parser to understand it.
    terminated = info_s if info_s.endswith(';') else "{:s};".format(info_s)

    # Ask IDA to parse this into a tinfo_t for us. We pass the silent flag so
    # that we're responsible for raising an exception if there's a parsing
    # error of some sort. If it succeeds, then we can return our typeinfo.
    # Otherwise we return None because of the inability to parse it.
    if idaapi.__version__ < 6.9:
        return None if idaapi.parse_decl2(til, terminated, None, ti, idaapi.PT_SIL) is None else ti
    elif idaapi.__version__ < 7.0:
        return None if idaapi.parse_decl2(til, terminated, ti, idaapi.PT_SIL) is None else ti
    return None if idaapi.parse_decl(ti, til, terminated, idaapi.PT_SIL) is None else ti

def string(ti):
    prefix = ''
    name, indent = '', 4
    cmt, cindent = '', 4
    flags = idaapi.PRTYPE_DEF | idaapi.PRTYPE_MULTI
    return idaapi.print_tinfo(prefix, indent, cindent, flags, ti, name, cmt)

def unmangle_name(name):
    '''Return the function name from a prototype to be used for rendered an ``idaapi.tino_t``.'''

    # Check to see if our name is demangled. If not, then we can just return it.
    demangled = demangle(name)
    if not name or demangled == name:
        return demangled

    # If so, then we need to do some trickery to extract the name.
    has_parameters = any(item in demangled for item in '()')
    noparameters = demangled[:demangled.find('(')] if has_parameters else demangled

    # Strip out all templates
    notemplates, count = '', 0
    for item in noparameters:
        if item in '<>':
            count += +1 if item in '<' else -1
        elif count == 0:
            notemplates += item
        continue

    # Now we need to remove the calling convention as it should be in the typeinfo.
    items = notemplates.split(' ')
    conventions = {'__cdecl', '__stdcall', '__fastcall', '__thiscall', '__pascal', '__usercall', '__userpurge'}
    try:
        ccindex = next(idx for idx, item in enumerate(items) if any(item.endswith(cc) for cc in conventions))
        items = items[1 + ccindex:]

    # We couldn't find a calling convention, so there's no real work to do.
    except StopIteration:
        items = items[:]

    # Strip out any backticked components, operators, and other weirdness.
    foperatorQ = lambda string: string.startswith('operator') and any(string.endswith(invalid) for invalid in _string.punctuation)
    joined = ' '.join(items)
    if '::' in joined:
        components = joined.split('::')
        components = (item for item in components if not item.startswith('`'))
        components = ('operator' if foperatorQ(item) else item for item in components)
        joined = '::'.join(components)

    # Check to see if this is some operator of some kind.
    if joined.count(' ') > 0 and joined.rsplit(' ', 2)[-2].endswith('operator'):
        return '_'.join(joined.rsplit(' ', 2)[-2:])

    # Now we can drop everything before the last space, and then return it.
    return joined.rsplit(' ', 1)[-1]

def unmangle_arguments(ea, info):
    if not info.present():
        raise ValueError(info)

    # Grab the parameters from the idc type as it includes more information
    parameters = extract.arguments("{!s}".format(idaapi.idc_get_type(ea))) or extract.arguments("{!s}".format(info))
    param_s = parameters.lstrip('(').rstrip(')')

    index, indices, iterable = 0, [], ((idx, item) for idx, item in enumerate(param_s))
    for argi in builtins.range(info.get_nargs()):
        arg = info.get_nth_arg(argi)
        arg_s = "{!s}".format(arg)

        index, ch = next(iterable, (1 + index, ','))
        while ch in ' ':
            index, ch = next(iterable)

        while ch != ',':
            for item in arg_s:
                index, ch = next(iterable)
                if ch != item: break

            count = 0
            while ch != ',' or count > 0:
                index, ch = next(iterable, (1 + index, ','))
                if ch in '()':
                    count += -1 if ch in ')' else +1
                continue

            indices.append(index)

    pos, res = 0, []
    for argi, index in enumerate(indices):
        arg = info.get_nth_arg(argi)
        arg_s = "{!s}".format(arg)

        item = param_s[pos : index].strip()
        pos = 1 + index

        t, name = item[:len(arg_s)], item[len(arg_s):]
        res.append((t.strip(), name.strip()))
    return res

class extract(object):
    """
    This namespace is responsible for extracting specific parts of an
    unmangled C++ name using the tree that has been parsed and created
    by either the `nested` or `token` namespace. The functions within
    the namespace do not return strings directly, but rather a tuple
    that contains the slice of the string that is being acted upon.
    """
    @staticmethod
    def declaration(string):
        return demangle(string)

    @staticmethod
    def convention(string):
        types = {'__cdecl', '__stdcall', '__thiscall', '__fastcall'}
        res = string.split(' ')
        return res[0]

    @staticmethod
    def fullname(string):
        decl = extract.declaration(string)
        return decl[:decl.find('(')].split(' ', 3)[-1] if any(item in decl for item in ['(', ' ']) else decl

    @staticmethod
    def name(string):
        fn = extract.fullname(string)
        return fn.rsplit(':', 2)[-1] if ':' in fn else fn

    @staticmethod
    def arguments(string):
        res, count = '', 0
        for item in string[::-1]:
            if item in '()':
                count += +1 if item in ')' else -1
                res += item
            elif count > 0:
                res += item
            elif count == 0:
                break
            continue
        return str().join(reversed(res))

    @staticmethod
    def result(string):
        decl = extract.declaration(string)
        decl = decl[:decl.find('(')].rsplit(' ', 1)[0]
        return decl.split(':', 1)[1].strip() if ':' in decl else decl.strip()

    @staticmethod
    def scope(string):
        decl = extract.declaration(string)
        decl = decl[:decl.find('(')].rsplit(' ', 1)[0]
        return decl.split(':', 1)[0].strip() if ':' in decl else ''

    ## XXX: all of the `extract` classmethods defined before this are mad ancient,
    ##      and more importantly can be treated as complete garbage. this class is
    ##      only used by `unmangle_arguments` and thus both should be killed together.

    @classmethod
    def trimmed(cls, string, range, segments, whitespace=' '):
        '''Return a token for the given `string` with the characters in `whitespace` removed using both `range` and `segments`.'''
        left, right = range if isinstance(range, tuple) and range else (0, len(string))
        original = string[left : right]
        start, stop = (len(original) - len(F(*whitespace)) for F in [original.lstrip, original.rstrip])
        if not(all(string[left : right] in whitespace for left, right in segments[:start])):
            raise internal.exceptions.InvalidFormatError(u"{:s}.trimmed({!r}, {!s}, {!r}, whitespace={!r}) : Error occurred due to stripping non-whitespace characters from the beginning of the given string.".format('.'.join([__name__, cls.__name__]), string, "{:d}..{:d}".format(*range), segments, whitespace))
        if stop and not(all(string[left : right] in whitespace for left, right in segments[-stop:])):
            raise internal.exceptions.InvalidFormatError(u"{:s}.trimmed({!r}, {!s}, {!r}, whitespace={!r}) : Error occurred due to stripping non-whitespace characters from the end of the given string.".format('.'.join([__name__, cls.__name__]), string, "{:d}..{:d}".format(*range), segments, whitespace))
        if all(len(original) > item for item in [start, stop]):
            return (left + start, right - stop), segments[+start : -stop] if stop else segments[start:]
        bounds = (left, right - stop) if len(original) <= stop else (left + start, right)
        return bounds, segments[+start : -stop] if stop else segments[start:]

    @classmethod
    def parameters(cls, tree, string, range=None, assertion={'()', '<>', '{}'}, delimiter={','}):
        '''Use the given `tree` to yield a token for each item within the given `range` of `string` that is separated by `delimiter` and wrapped by `assertion`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        if assertion and not(string[start:][:+1] + string[:stop][-1:] in assertion):
            sortable = sorted(assertion)
            raise internal.exceptions.InvalidFormatError(u"{:s}.parameters({!r}, {!r}, {!s}, assertion={!r}, delimiter={!r}) : Error verifying parameters \"{:s}\" due to them not being surrounded by group{:s} {!s}.".format('.'.join([__name__, cls.__name__]), tree, string, "{:d}..{:d}".format(*range) if range else range, assertion, delimiter, utils.string.escape(string[start : stop], '"'), '' if len(sortable) == 1 else 's', ', '.join(itertools.chain(map("\"{:s}\"".format, sortable[:-1]), ["or \"{:s}\"".format(*sortable[-1:])])) if len(sortable) > 1 else "\"{:s}\"".format(*sortable)))

        adjustment, listable = 1 if assertion else 0, [(segment, items) for segment, items in token.split(string, range, tree[start], delimiter)]

        # start at the first list item and adjust the segment past the first
        # parenthese. if there's no items left, then adjust the ending too.
        segment, items = listable.pop(0)
        left, right = segment
        if listable:
            yield (left + adjustment, right), items
        else:
            yield (left + adjustment, right - adjustment), items

        # continue consuming items until we have at least one element left.
        while len(listable) > 1:
            segment, items = listable.pop(0)
            yield segment, items
        if not(len(listable) <= 1):
            raise internal.exceptions.InvalidFormatError(u"{:s}.parameters({!r}, {!r}, {!s}, assertion={!r}, delimiter={!r}) : Unable to consume the parameters from the given string as only 0 or 1 parameter was expected to be remaining.".format('.'.join([__name__, cls.__name__]), tree, string, "{:d}..{:d}".format(*range) if range else range, assertion, delimiter))

        # the very last item should contain the closing parenthese..
        # hence, we need to adjust the segment we yield to cull it.
        while listable:
            segment, items = listable.pop(0)
            left, right = segment
            if right - adjustment > left:
                yield (left, right - adjustment), items
            continue
        return

    @classmethod
    def braces(cls, string, range, segments, group={'()', '<>', '{}'}):
        '''Use the given `tree` to split a trailing `group` using the given `range` and `segments` from `string`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        segments = segments[:]

        # extract the last component and select the range out of the string.
        left, right = segments.pop(-1) if segments else (stop, stop)
        braced = string[left : right]

        # if the sliced string is cuddled by a pairs, then we can return the
        # range with segments. Otherwise, return exactly what we were given.
        checked = braced[:1] + braced[-1:] in group
        range = (start, left) if checked else (start, stop)
        result = range, segments if checked else segments + [(left, right)]
        return result, (left, right) if checked else (right, right)

    @classmethod
    def elements(cls, string, range, segments, pairs={'[]'}):
        '''Yield each segment from a `string` selected bv the provided `range` and `segments` that is aligned contiguously and cuddled by any of the specified `pairs`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        iterable = ((1 + index, string[left : right]) for index, (left, right) in enumerate(segments[::-1]))
        filtered = (rindex for rindex, item in iterable if item[:+1] + item[-1:] in pairs)

        # Loop through filtered while each segment is contiguous to the previous one.
        count, rindex, point = 0, next(filtered, 0), stop
        left, right = segments[-rindex] if rindex else (stop, stop)
        while rindex and point == right:
            point, count = left, count + 1
            rindex = next(filtered, 0)
            left, right = segments[-rindex] if rindex else (start, start)

        # Now we should have a count that we can use to yield each segment.
        selected = segments[-count:] if count else []
        for left, right in selected:
            yield left, right
        return

    @classmethod
    def __locate_parameters(cls, tree, string, range, segments):
        '''Use the given `tree` with `range` on the prototype in `string` to return a tuple containing the parameters range, the preceding selection, and its segments.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        segments = segments[:]

        # keep popping away segments until we get to a parenthesized segment.
        while segments:
            left, right = segments[-1]
            if string[left : left + 1] + string[right - 1 : right] == '()':
                break
            segments.pop()

        # if no segments remain, there there aren't any parameters here..
        if not segments:
            return (stop, stop), (start, stop), segments

        # if we already found what we were looking for in the last segment, then
        # just go ahead and return it.
        left, right = candidate = segments[-1]
        if string[left + 1 : left + 2] not in {'*', '&', '('}:
            return candidate, (start, left), segments[:-1]

        # otherwise, a function can be inside a result. so, we seek through it
        # trying to find a nested parentheses. if we did find one, then we just
        # need to get the very last parenthesized child and return it.
        nested = [(cleft, cright) for cleft, cright in tree.get(left, []) if string[cleft : cleft + 1] + string[cright - 1 : cright] == '()']
        if nested:
            pleft, pright = nested[-1]
            before = [(cleft, cright) for cleft, cright in tree.get(left, []) if cright <= pleft]
            return (pleft, pright), (left + 1, pleft), before

        # if it wasn't a result, then the candidate we already grabbed is the
        # parameter list that we can return.
        return candidate, (start, left), segments[:-1]

    __exception_characters = frozenset('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_')
    @classmethod
    def exception(cls, string, range, segments):
        '''Use the given `range` and `segments` with `string` to return a pair of segments containing the exception information and its group.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))

        # first scan the segments looking for the exception specification.
        specification = ()
        for left, right in segments[::-1]:
            if not (start <= left and right <= stop):
                continue
            if string[left : left + 1] + string[right - 1 : right] != '()':
                continue

            # skip all whitespace and any naming characters used the exception.
            point = end = start + len(string[start : left].rstrip(' '))
            while point > start and string[point - 1] in cls.__exception_characters:
                point -= 1

            # select the segment if we found an exception-related word.
            specification = (point, (left, right)) if string[point : end] in {'throw', 'noexcept'} else specification
            break

        # if we didn't find an exception specification in a segment, then just
        # check the selected string to see if the specification is at the end.
        # if we didn't find one containing a segment,
        trimmed = string[start : stop].rstrip()
        if not specification and trimmed.endswith('noexcept'):
            point = start + len(trimmed) - len('noexcept')
            specification = (point, (stop, stop)) if point == start or string[point - 1] not in cls.__exception_characters else specification

        # include any whitespace before the exception word, and return that
        # keyword as a segment stretched to the end of the range and type.
        point, group = specification if specification else (stop, (stop, stop))
        point = start + len(string[start : point].rstrip(' ')) if specification else stop
        return (point, stop), group

    @classmethod
    def prototype(cls, tree, string, range=None):
        '''Use the given `tree` with `range` on the prototype in `string` to return a tuple containing the result type with convention, name, segment for parameters, and list of segments for qualifiers.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        ignored, symbols = {'', ' '}, {' ', '*', '&'}

        # start by extracting away the qualifiers that we need to return and
        # in exchange we'll have the declaration that we need to interpret.
        declaration, qualifiers = cls.declaration(string, range, tree[start or None])
        (start, stop), segments = declaration
        (point, _), _ = cls.exception(string, (start, stop), segments)
        segments = [(left, right) for (left, right) in segments if right <= point]

        # normally the last segment of our declaration is our parameters.
        left, right = segments[-1] if segments else (len(string), len(string))
        if string[left : left + 1] + string[right - 1 : right] == '()':
            parameters_range = stop, _ = segments.pop() if segments else (len(string), len(string))

            # XXX: we're using a hack to deal with "`adjustor(x)' ", due to not being in
            # a demangled name. we can just pop the last segment (with the " ") to deal.
            segments.pop() if string[stop - 2 : stop] == "' " else None

        # otherwise, the function was declared inside a result and its
        # parameters are nested. so we locate the parameters with a best-effort.
        else:
            parameters_range, (start, stop), segments = cls.__locate_parameters(tree, string, (start, stop), segments)

        # since we should be being used to parse output from the disassembler,
        # we can assume that everything up to the first whitespace is the name.
        beginning, name = cls.ending(string, (start, stop), segments, delimiters=' ')
        (start, stop), segments = beginning

        # loop in order to consume any of the trailing whitespace that's in the
        # ignored set, that should trim the convention and we should be done.
        point = stop
        while segments:
            left, right = segments[-1]
            if string[right : point] not in ignored:
                break

            # consume all whitespace within a segment.
            _, point = segments[-1]
            if string[left : right] not in ignored:
                break

            # remove the last segment, and set the pointer to its beginning.
            point, _ = segments.pop()

        # that should be it.. we have every component and can return them.
        result_and_convention = (start, point), segments
        return result_and_convention, name, parameters_range, qualifiers

    @classmethod
    def declaration(cls, string, range, segments, qualifiers={'const', 'volatile', 'throw()', 'throw(void)', 'noexcept', '[clone]'}):
        '''Use the given `range` and `segments` with `string` to return a tuple containing the selection for the type and a list of segments for its qualifiers.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        ignored = {item for item in itertools.chain([''], (qualifier[qualifier.rindex('('):] for qualifier in qualifiers if qualifier[-1] in ')'))}
        symbols, requested = {'*', '&'}, {'*', '&'} | qualifiers

        # most of the work is handled when stripping out the qualifiers.
        decl, quals = cls.qualifiers(string, (start, stop), segments, qualifiers=qualifiers)

        # we just need to clean up the qualifiers and convert them
        # from a selection into the segments that we care about.
        (start, stop), segments = quals
        iterable = ((string[left : right], (left, right)) for left, right in segments)
        iterable = (segment for item, segment in iterable if item[:1] + item[-1:] not in ignored)
        result = [(left, right) for left, right in token.segments((start, stop), iterable) if string[left : right] in requested]

        # now we can return the declaration along with the segments for the qualifiers.
        return decl, result

    @classmethod
    def qualifiers(cls, string, range, segments, qualifiers={'const', 'volatile', 'throw()', 'throw(void)', 'noexcept', '[clone]'}):
        '''Return a tuple containing the selections for the declaration and qualifiers using the given `range` and `segments` with `string`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        symbols, cuddled = {'', ' ', '*', '&'}, {item for item in itertools.chain((qualifier[qualifier.rindex('('):] for qualifier in qualifiers if qualifier[-1] in ')'))}
        cuddled_qualifiers = cuddled | qualifiers

        # special case: if the whole string is a qualifier, then return it.
        if string[start : stop] in qualifiers:
            declaration = (start, start), []
            qualifiers = (start, stop), segments
            return declaration, qualifiers

        # loop while each element is contiguous and a symbol or a candidate.
        rindex, leftover = 0, segments[:]
        point = left = stop
        while left > start:
            left, right = leftover.pop() if leftover else (start, start)

            # if it's a valid qualifier, then adjust our point to the next contiguous
            # one so that the following contiguity(?) check will actually pass.
            if string[right : point] in qualifiers:
                point = right

            # if the segment is non-contiguous, then it's either a qualifier or
            # it's not. in this case, due to the previous check, it's not one.
            if point != right:
                break

            # if it's a symbol, then shift to the next contigous position.
            elif string[left : right] in symbols:
                point, pivot = left, right

            # if it's a candidate qualifier, then peek at the next segment and try
            # to confirm it. if we didn't confirm, then we can abort processing.
            elif string[left : right] in cuddled_qualifiers:
                pivot, left = leftover[-1] if leftover else (start, start)
                if string[left : right] not in qualifiers:
                    point = right
                    break
                point = right = left

            # if it was nothing we know about, then we can also just abort.
            else:
                point = right
                break
            rindex += 1

        # now we can use the determined point as a pivot, and slice up the segments.
        declaration = (start, point), segments[:-rindex] if rindex else segments
        qualifiers = (point, stop), segments[-rindex:] if rindex else []
        return declaration, qualifiers

    @classmethod
    def declaration_and_name(cls, string, range, segments):
        '''Use the given `range` on the trimmed `string` with `segments` to return a selection of its declaration and segment for its name.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        ignored, symbols = {'', ' '}, {' ', '*', '&'}

        # scan for the name until we get to a symbol to pivot from.
        iterable = (1 + index for index, (left, right) in enumerate(segments[::-1]) if string[left : right] in symbols)
        pivot = next(iterable, 0)
        (_, point) = segments[-pivot] if pivot else (stop, stop)
        name_segment = (point, stop)

        # now we can scan left from the pivot to identify any whitespace.
        iterable = segments[:] if not pivot else itertools.chain(segments[:-pivot], [segments[-pivot]]) if pivot < len(segments) else []
        selection = [(left, right) for left, right in iterable]

        index, rindex, stop = 0, 1, point
        while rindex <= len(selection) and string[slice(*selection[-rindex])] in ignored:
            left, right = selection[-rindex]
            if stop != right:
                break
            stop, index, rindex = left, rindex, rindex + 1

        # we have the name and the slice for the type which we can return.
        declaration = (start, stop), selection[:-index] if index else selection[:]
        return declaration, name_segment

    @classmethod
    def keyword(cls, string, range, segments, delimiters={' '}, keywords={'class', 'struct', 'union', 'enum'}):
        '''Use the given `string` with `range` and `segments` to return a tuple with the requested `keywords` prior to `delimiters` and the resulting selection.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))

        # scan for the very first delimiter and grab its index.
        iterable = (index for index, (left, right) in enumerate(segments) if string[left : right] in delimiters)
        index = next(iterable, len(segments))

        # use the index of the delimiter to check if we start with a valid
        # keyword. if we found one, then we need to strip it from the selection.
        point, _ = segments[index] if index < len(segments) else (start, start)
        candidate = string[start : point]
        if candidate in keywords:
            _, point = segments[index] if index < len(segments) else (stop, stop)
            result = (point, stop), segments[index + 1:]
            return candidate, result

        # otherwise we just return exactly what we were given.
        selection = (start, stop), segments
        return '', selection

    @classmethod
    def beginning(cls, string, range, segments, delimiters={' ', '*', '&'}):
        '''Use the given `string` with `range` and `segments` to return a tuple containing the selections before and after the first instance of any `delimiters`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))

        # scan forwards until we encounter one of the given delimiters.
        iterable = (index for index, (left, right) in enumerate(segments) if string[left : right] in delimiters)
        index = next(iterable, len(segments))

        # select our result and pivot around the discovered point (exclusive).
        selected = segments[:index] if index < len(segments) else segments[:]
        point, _ = segments[index] if index < len(segments) else (stop, stop)
        result = (start, point), selected

        # everything we didn't process contains the ending, so slice
        # it up so that we can also return it with the selection.
        ending = (point, stop), segments[len(selected):]
        return result, ending

    @classmethod
    def ending(cls, string, range, segments, delimiters={' ', '*', '&'}):
        '''Use the given `string` with `range` and `segments` to return a tuple containing the selections before and after the last instance of any `delimiters`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))

        # scan backwards until we encounter one of the chosen delimiters.
        iterable = (1 + index for index, (left, right) in enumerate(segments[::-1]) if string[left : right] in delimiters)
        index = next(iterable, 0)

        # now we can select our result and pivot around the discovered point.
        selected = segments[-index:] if index else segments[:]
        _, point = selected.pop(0) if index else (start, start)
        result = (point, stop), selected

        # everything in front of the point is the beginning, so
        # we can just return that along with our selection.
        beginning = (start, point), segments[:-len(selected)] if selected else segments[:]
        return beginning, result

    @classmethod
    def pointer(cls, string, range, segments, pointers={'*', '&'}, qualifiers={'const', 'volatile'}):
        '''Use the given `string` with `range` and `segments` to return a tuple with the list of pointer, reference, and cv-qualifier segments.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        decorations, ignored = pointers | qualifiers, {'', ' '}

        # get the gaps for the selection we were given, and create some
        # closures for matching the different parts for extraction.
        segments = [item for item in token.segments((start, stop), segments)]
        Fdecoration = lambda left, right: string[left : right] in decorations
        Ftransparent = lambda left, right: string[left : right] in decorations or string[left : right] in ignored

        # scan forwards across the segments at the beginning.
        leading, index = [], 0
        while index < len(segments) and Ftransparent(*segments[index]):
            leading.append(segments[index]) if Fdecoration(*segments[index]) else leading
            index += 1

        # scan backwards across the segments from the end.
        trailing, rindex = [], len(segments)
        while rindex > index and Ftransparent(*segments[rindex - 1]):
            trailing.insert(0, segments[rindex - 1]) if Fdecoration(*segments[rindex - 1]) else trailing
            rindex -= 1

        # whatever is remaining between the scan is the type, so we only need
        # pivot the selection around those remaining segments.
        inner = segments[index : rindex]
        if inner:
            (left, _), (_, right) = inner[0], inner[-1]
            declaration = (left, right), inner
        else:
            left, _ = segments[index] if index < len(segments) else (stop, stop)
            declaration = (left, left), []

        # now we can return the declaration and the selected segments.
        return declaration, leading + trailing

    @classmethod
    def name_and_template(cls, string, range, segments, delimiter={'::'}, template='<>'):
        '''Use the given `range` on the trimmed `string` with `segments` to yield each component of a name delimited by `delimiter` as a tuple composed of the range for the name and its template parameters.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        ignored, delimiters = {'', ' '}, {' ', '*', '&'}

        # first we need to figure out where the name begins
        # by scanning for the very first delimiter (space).
        iterable = (1 + index for index, (left, right) in enumerate(segments[::-1]) if string[left : right] in delimiters)
        index = next(iterable, 0)
        selected = segments[-index:] if index else segments[:]
        _, start = selected.pop(0) if index else (start, start)

        # now we have the range and segments for the entire name. we just need
        # to check if it's a template, and extract its parameters if it is.
        for (left, right), segments in token.split(string, (start, stop), selected, delimiter):
            tail = start, stop = segments.pop() if segments else (right, right)
            item = string[start : stop]
            tail = point, _ = tail if item[:1] + item[-1:] == template and string[left : start].strip('~') else (right, right)
            yield (left, point), tail
        return

    @classmethod
    def function_pointer(cls, string, range, segments):
        '''Use the given `range` on the trimmed `string` with `segments` to return a tuple containing the result type, and the segments of both the calling convention and parameters.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        ignored, symbols = {'', ' '}, {' ', '*', '&'}

        # first we strip out any exception information that is being referenced.
        (point, _), _ = cls.exception(string, (start, stop), segments)
        segments, stop = [(left, right) for left, right in segments if right <= point], point

        # then we should be good to go and find the parameters.
        iterable = (1 + index for index, (left, right) in enumerate(segments[::-1]) if string[left] + string[left : right][-1] == '()')
        parameters_index = next(iterable)
        if not(all(string[left : right] in ignored for left, right in segments[-parameters_index:][1:])):
            raise internal.exceptions.InvalidFormatError(u"{:s}.function_pointer({!r}, {!s}, {!r}) : An error occurred while scanning the parameters due to the string containing non-whitespace characters at its end.".format('.'.join([__name__, cls.__name__]), string, "{:d}..{:d}".format(*range) if range else range, segments))

        # then we continue to find the convention, pointer, and name. if we couldn't
        # find another pair of parentheses, then this is a functor and has no convention.
        pointer_index = next(iterable, parameters_index)
        if not(all(string[left : right] in ignored for left, right in segments[-pointer_index : -parameters_index:][1:])):
            raise internal.exceptions.InvalidFormatError(u"{:s}.function_pointer({!r}, {!s}, {!r}) : An error occurred while scanning the specified string for its pointer due to the string containing non-whitespace characters before the parameters.".format('.'.join([__name__, cls.__name__]), string, "{:d}..{:d}".format(*range) if range else range, segments))

        # next we need to skip any whitespace to find the range of the result.
        result_segments, (stop, _) = segments[:-pointer_index], segments[-pointer_index]
        index, rindex = 0, 1
        while rindex <= len(result_segments) and string[slice(*result_segments[-rindex])] in ignored:
            left, right = result_segments[-rindex]
            if stop != right:
                break
            stop, index, rindex = left, rindex, rindex + 1

        # that was it, just need to pack the result and return each part.
        result = (start, stop), result_segments[:-index] if index else result_segments[:]
        return result, (stop, stop) if pointer_index == parameters_index else segments[-pointer_index], segments[-parameters_index]

    @classmethod
    def function_pointer_convention(cls, string, range, segments, assertion={'()'}, symbols={'*', '&'}, whitespace={' '}):
        '''Use the given `range` on both `string` and `segments` to return a tuple containing the calling convention, the segments of each symbol, and the tokens that compose the name.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        if assertion and not(string[start:][:+1] + string[:stop][-1:] in assertion):
            sortable = sorted(assertion)
            raise internal.exceptions.InvalidFormatError(u"{:s}.function_pointer_convention({!r}, {!s}, {!r}, assertion={!r}, symbols={!r}, whitespace={!r}) : Error verifying function pointer convention \"{:s}\" due to it not being surrounded by group{:s} {!s}.".format('.'.join([__name__, cls.__name__]), string, "{:d}..{:d}".format(*range) if range else range, segments, assertion, symbols, whitespace, utils.string.escape(string[start : stop], '"'), '' if len(sortable) == 1 else 's', ', '.join(itertools.chain(map("\"{:s}\"".format, sortable[:-1]), ["or \"{:s}\"".format(*sortable[-1:])])) if len(sortable) > 1 else "\"{:s}\"".format(*sortable)))
        adjustment, ignored, spaces = 1 if assertion else 0, {item for item in symbols} | whitespace | {''}, whitespace | {''}

        # now we can shrink our range excluding the parentheses, and then extract
        # the convention from the start up to the very first space or symbol.
        start, stop = start + adjustment, stop - adjustment
        left, right = segments[0] if segments else (start, start)

        # next, we keep consuming tokens while they're whitespace, this should
        # give us any space-separated conventions found at the beginning.
        index, point = 0, start
        while index < len(segments) and string[left : right] in spaces:
            left, right = segments[index]
            if string[left : right] not in spaces:
                break
            point, index = left, index + 1

        # that should've given us the convention, so now we need to setup the
        # range and remaining segments so that we can extract the qualifiers.
        selected = segments[:index]
        selected_convention = (start, point), selected[:-1]
        remaining = segments[index:] if index < len(segments) else segments[:]
        left, right = segments[index] if index < len(segments) else (point, point)
        point = left if string[point : left] in whitespace else point

        # now, whatever we have left should be the name. function pointers look
        # exactly like pointer-to-member operators. so unfortunately, the name
        # that we return as a selection can also be the target of that operator.
        selected_name, selected_qualifiers = cls.qualifiers(string, (point, stop), remaining)

        # that should give us the name along with any valid qualifiers. we just
        # need to return both the convention and qualifiers as lists of segments.
        convention = [(left, right) for left, right in token.segments(*selected_convention)]
        qualifiers = [(left, right) for left, right in token.segments(*selected_qualifiers)]
        return convention, qualifiers, selected_name

    @classmethod
    def names(cls, tree, string, range, parameters):
        '''Use the given `tree` and `range` to return the segments of all the names in `parameters` from the prototype specified by `string`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        range_description = "{!r}".format(range)

        # define a recursive function that can be used to parse each of the
        # parameters within a function prototype. we take care to process both
        # nested function pointers and structures from the prototype arguments.
        def parse_reversed_tree(reversed, range, retree, reordered):
            '''This recursive function will parse the parameters for a function prototype.'''
            start, stop = range if isinstance(range, tuple) else (0, len(reversed))

            # adjust the range if it is cuddled by parentheses.
            assertion = reversed[start] + reversed[:stop][-1]
            adjustment = 1 if assertion in {')(', '}{'} else 0
            (left, right) = (start + adjustment, stop - adjustment)

            # iterate through all the segments and scan the temporary names
            # for the parameters in reverse. we do it in reverse, because a
            # temporary name will always be the very first character at the
            # the very beginning of the string or in front of a delimiter.
            position, positionindex, structurename = left, 0, ()
            nameindex, segments, sizes = 0, retree[start], {}
            for index, segment in enumerate(segments):
                point, skip = segment

                # if the segment specifies braces, then we fall on through.
                if reversed[point] + reversed[:skip][-1] == '}{':
                    reversed[point:skip][::-1]
                    pass

                # if the segment is a "," or a ";", then also fall through.
                elif reversed[point : skip] not in {',', ';'}:
                    continue

                # if we just processed a structure, then we need to update the
                # one that we just added to sizes[key] with its new end point.
                elif structurename:
                    key, structurename = structurename, ()
                    (comma, _), nested = sizes[key]
                    sizes[key] = (comma, point), nested
                    position = skip
                    continue

                # if the position to the segment is empty, then skip over it.
                elif not(position < point):
                    position = skip
                    continue

                # figure out the parameter name, and slice our parameter out.
                key, sliced = reordered[nameindex][::-1], reversed[position : point]
                space = len(sliced) - len(sliced.rstrip())

                # if the entire slice matches our name, then we have a struct.
                if sliced.rstrip().rstrip('*') == reordered[nameindex]:
                    nested = parse_reversed_tree(reversed, (point, skip), retree, reordered[1 + nameindex:])
                    sizes[key] = (position, skip), nested
                    structurename = key  # this is used to update sizes[key] when we hit a ","
                    nameindex += 1 + len(nested)
                    continue

                # otherwise, if the slice starts with our name, then we store
                # the slice and continue onto the next segment.
                elif sliced.rstrip().startswith(reordered[nameindex]):
                    sizes[key] = (position, point - space), {}

                # if we have a function pointer in our slice that starts with a
                # parentheses, then recursively parse the parameters from it.
                elif sliced.rstrip().startswith(')'):
                    iterable = ((left, right) for (left, right) in segments[positionindex:] if left == position)
                    nested = parse_reversed_tree(reversed, next(iterable), retree, reordered[nameindex:])
                    key = reordered[nameindex + len(nested)][::-1]
                    sizes[key] = (position, point - space), nested
                    nameindex += len(nested)

                else:
                    raise internal.exceptions.InvalidFormatError(u"{:s}.names({!s}, {!r}, {!s}, {!r}) : Unable to match the given name \"{:s}\" against the current token ({!r}).".format('.'.join([__name__, cls.__name__]), '...', string, range_description, parameters, internal.utils.string.escape(reordered[nameindex][::-1], '"'), sliced[::-1]))

                # move on... to the next iteration.
                position, positionindex, nameindex = skip, index, nameindex + 1

            # if we processed all the segments, then we have one more segment to
            # add to our list of sizes. if the last segment processed was a
            # structure, then the remaining string is its entire segment.
            key, sliced = structurename if structurename else reordered[nameindex][::-1], reversed[position : stop - adjustment]
            if structurename:
                key, structurename = structurename, ()
                (comma, _), nested = sizes[key]
                sliced = reversed[comma : stop - adjustment][::-1]
                sizes[key] = (comma, stop - adjustment), nested

            # if the name can be found at the beginning of the slice, then this
            # is a regular parameter and we can just store its segment. the
            # condition where there's just a name can be ignored because our
            # loop up above won't exit until all the segments are consumed.
            elif sliced.rstrip().startswith(reordered[nameindex]):
                sizes[key] = (position, stop - adjustment), {}

            # if our slice starts with parentheses, instead of a name, then we
            # have a function pointer. we recurse for this one too.
            elif sliced.rstrip().startswith(')'):
                #range = position, stop - adjustment
                iterable = ((left, right) for (left, right) in segments[positionindex:] if left == position)
                nested = parse_reversed_tree(reversed, next(iterable), retree, reordered[nameindex:])
                key = reordered[nameindex + len(nested)]
                sizes[key] = (position, stop - adjustment), nested

            else:
                raise internal.exceptions.InvalidFormatError(u"{:s}.names({!s}, {!r}, {!s}, {!r}) : Unable to match the given name \"{:s}\" against the final token ({!r}).".format('.'.join([__name__, cls.__name__]), '...', string, range_description, parameters, internal.utils.string.escape(reordered[nameindex][::-1], '"'), sliced[::-1]))
            return sizes

        # Reverse all of our inputs so that we can process them in reverse since
        # C-like languages include the name at the end of each parameter.
        reversed, reordered, retree = string[::-1], [name[::-1] for name in parameters[::-1]], internal.declaration.token.reversed(string, tree)
        range = rleft, rright = len(string) - stop, len(string) - start
        results = parse_reversed_tree(reversed, (rleft, rright), retree, reordered)

        def normalize_results(string, dictionary):
            '''Reverse the specified `dictionary` of sizes for the specified reversed `string`.'''
            inverted, Finvert = {}, functools.partial(operator.sub, len(string))
            for key in dictionary:
                range, sub = dictionary[key]
                invertedrange = builtins.tuple(map(Finvert, range))[::-1]
                invertedsub = normalize_results(string, sub)
                inverted[key] = invertedrange, invertedsub
            return inverted
        return normalize_results(string, results)

    @classmethod
    def enclosure(cls, string, range, segments, group='()', exclude=functools.partial(operator.contains, [])):
        '''Use the `range` on the trimmed `string` with `segments` to return the trailing range closing the pairs specifed by `group`.

        If a callable or list is specified in `exclude`, then use it to exclude
        a matching segment from the result.
        '''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        iterable = (getattr(re, attribute) for attribute in ['_pattern_type', 'Pattern'] if hasattr(re, attribute))
        Fexclude = exclude.search if isinstance(exclude, next(iterable, types.none)) else exclude if callable(exclude) else functools.partial(operator.contains, frozenset(exclude)) if isinstance(exclude, types.ordered) else None
        for left, right in segments[::-1]:
            if string[left : left + 1] + string[right - 1 : right] != group:
                pass
            elif Fexclude and Fexclude(string[start : left].rstrip()):
                pass
            else:
                return left, right
            continue
        return start, start

    # the modifiers that precede the pointer that they modify, the qualifiers
    # that follow a pointer, and the qualifiers that follow a parameter list.
    __declarator_modifiers = frozenset({'near', 'far', 'huge'})
    __declarator_qualifiers = frozenset({'const', 'volatile', '__restrict', 'restrict', '__unaligned', '__ptr64', '__ptr32', '__sptr', '__uptr'})
    __declarator_function_qualifiers = frozenset({'const', 'volatile', 'noexcept', 'throw', '__ptr64', '__ptr32', '__restrict', '__unaligned', 'restrict', 'near', 'far', 'huge'})
    __declarator_conventions = frozenset({'__cdecl', '__stdcall', '__thiscall', '__fastcall', '__pascal', '__vectorcall', '__regcall', '__saveregs', '__clrcall', '__eabi'})
    __declarator_glyphs = frozenset({'*', '&', '&&'})
    __declarator_groups = frozenset({'()', '[]', '<>', '{}', "`'"})
    __declarator_pointee = frozenset({'const', 'volatile'})
    __declarator_callables = frozenset({'decltype', 'typeof', '__typeof', '__typeof__', 'sizeof', 'alignof', '__alignof', '__alignof__', '__declspec', '__attribute__', 'throw', 'noexcept'})
    __declarator_preceding = frozenset({'near', 'far', 'huge', 'restrict'})

    @classmethod
    def __declarator_operator_names(cls, tree, string, level, range=None):
        '''Use the given `string` and `tree` to return the range of each operator name at the specified `level` within the given `range`.'''
        start, stop = range if isinstance(range, types.tuple) and range else (0, len(string))

        # if we found an operator, then isolate its branch.
        if 'operator' in string[start : stop]:
            substring, subtree = nested.subrange(string, tree, range, level)
        else:
            return []

        # each is found after the previous with it ending at the parameters.
        ranges, resume = [], 0
        while resume < len(substring):
            left, right = cls.operator(subtree, substring, (resume, len(substring)))
            if not (resume <= left < right):
                break
            ranges.append((start + left, start + right))
            resume = right
        return ranges

    @classmethod
    def level(cls, tree, string, range=None, index=None):
        '''Use the specified `tree` with `range` to return the selection from one level of a declarator from the given `string` for the group at `index`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        names = cls.__declarator_operator_names(tree, string, index, (start, stop))
        segments = [(left, right) for left, right in tree.get(index, []) if start <= left and right <= stop]
        for nleft, nright in names:
            remaining = []
            for left, right in segments:
                if left < nleft or nright < right:
                    remaining.append((left, right))
                continue
            segments = remaining
        return (start, stop), sorted(segments)

    @classmethod
    def tokens(cls, string, range, segments):
        '''Use the specified `range` and `segments` to return the range of each token from the given `string`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))

        # every gap between a segment is a word that can be either a group, a
        # glyph, a separator, or the whitespace that is not a token.
        result = []
        for left, right in token.segments((start, stop), segments):
            [(pleft, pright)] = result[-1:] if result else [(left, left)]
            if not string[left : right].strip():
                pass
            elif string[left : right] == '&' and string[pleft : pright] == '&' and pright == left:
                result[-1:] = [(pleft, right)]
            else:
                result.append((left, right))
            continue
        return result

    @classmethod
    def __declarator_kind(cls, string, tokens, index):
        '''Return the kind of the token at `index` of the `tokens` in `string`.'''
        if not(0 <= index < len(tokens)):
            return ''
        left, right = tokens[index]
        text = string[left : right]
        pair, unbracketed = text[:+1] + text[-1:], text[+1 : -1]
        if len(text) >= 2 and pair in cls.__declarator_groups:
            split = unbracketed.split()
            if pair == '[]' and split[:1] == ['clone']:
                return 'word'
            return pair
        elif text in {'*', '&', '&&', '::', ','}:
            return text
        return 'word'

    @classmethod
    def __declarator_member(cls, string, tokens, index):
        '''Return the range of the host, the glyph, and the next index when the specified `tokens` start a member pointer.'''
        cursor, count = index, len(tokens)
        while cursor < count:
            left, right = tokens[cursor]
            [(_, previous)] = tokens[cursor - 1 : cursor] if cursor > index else [(left, left)]
            kind, following = (cls.__declarator_kind(string, tokens, item) for item in [cursor, cursor + 1])
            [(ltail, rtail)] = tokens[cursor + 1 : cursor + 2] if cursor + 1 < count else [(-1, -1)]
            if kind not in {'word', '::', '<>', "`'"}:
                return ()
            elif previous != left:
                return ()
            elif kind == '::' and following == '*' and ltail == right:
                [(point, _)] = tokens[index : index + 1]
                host = (point if cursor > index else left, left)
                return host, (left, rtail), cursor + 2
            cursor += 1
        return ()

    @classmethod
    def __declarator_modifier(cls, string, tokens, index, modifiers):
        '''Return the number of the specified `tokens` from `index` that are each one of the `modifiers` for the pointer operator that follows them.'''
        cursor = index

        # skip over each of the modifiers that lead the operator, such as the
        # "restrict" and the "near" that IDA writes before a Microsoft pointer.
        while cls.__declarator_kind(string, tokens, cursor) == 'word' and string[slice(*tokens[cursor])] in modifiers:
            cursor += 1

        # the modifiers only belong to a pointer operator that follows them.
        if cursor == index:
            return 0
        elif cls.__declarator_kind(string, tokens, cursor) in cls.__declarator_glyphs:
            return cursor - index
        elif cls.__declarator_member(string, tokens, cursor):
            return cursor - index
        return 0

    @classmethod
    def __declarator_cuddled(cls, string, tokens, index):
        '''Return whether the group at `index` of `tokens` belongs to a name instead of a declarator, which is the argument of a word such as "decltype", or the parameters of a function that a "::" follows, since that function is the scope of a local entity.'''
        start, stop = tokens[index]
        kind = cls.__declarator_kind(string, tokens, index - 1)
        [(tleft, tright)] = tokens[index - 1 : index] if index > 0 else [(-1, -1)]
        first, last = cls.__declarator_scope(string, tokens, index)
        if first < last:
            return True
        return tright == start and kind == 'word' and string[tleft : tright] in cls.__declarator_callables

    @classmethod
    def __declarator_qualifier(cls, string, tokens, index):
        '''Return whether the token at `index` of the `tokens` in `string` is able to qualify a member function.'''
        kind = cls.__declarator_kind(string, tokens, index)
        [(left, right)] = tokens[index : index + 1] if kind else [(0, 0)]
        if kind in {'&', '&&'}:
            return not string[:left].endswith('operator')
        return kind == 'word' and string[left : right] in cls.__declarator_qualifiers

    @classmethod
    def __declarator_scope(cls, string, tokens, index):
        '''Return the range of the `tokens` in `string` from the qualifiers around the group at `index` up to the "::" that follows them, which is empty when the group is not followed by one.'''
        first, last = index, index + 1

        # skip each of the qualifiers that follow the group.
        while cls.__declarator_qualifier(string, tokens, last):
            last += 1

        # only the parameters of a function that is a scope precede the "::".
        if cls.__declarator_kind(string, tokens, last) != '::':
            return index, index

        # the qualifiers are before the parameters for a function that is in
        # another function, such as with "f(int)::S::g const(char)::x".
        while cls.__declarator_qualifier(string, tokens, first - 1):
            first -= 1
        return first, last

    @classmethod
    def scopes(cls, tree, string, range, segments):
        '''Use the given `tree` with `range` and `segments` to yield the end of the name, the range of the parameters, and the range of the "::" for each function in the given `string` that is the scope of a local entity.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))

        # without any parentheses, there is not a function for us to look for.
        if not any(string[left : left + 1] == '(' for left, right in segments):
            return

        # use the tokens from the string to extract the operator names.
        tokens = cls.tokens(string, (start, stop), segments)
        names = cls.__declarator_operator_names(tree, string, None, (start, stop))
        for index, (left, right) in enumerate(tokens):
            if cls.__declarator_kind(string, tokens, index) != '()':
                continue
            elif any(nleft < left < nright for nleft, nright in names):
                continue

            # a group is only a list of parameters if there is a name in front
            # of it, which there is not for one like "(anonymous namespace)".
            first, last = cls.__declarator_scope(string, tokens, index)
            if not (first < last):
                continue
            elif cls.__declarator_kind(string, tokens, first - 1) in {'', '::'}:
                continue

            # the parameters are cuddled to the name or to its qualifiers, and
            # the name is never a word such as "decltype" that takes a group.
            [(nleft, point)], [(_, previous)] = tokens[first - 1 : first], tokens[index - 1 : index]
            [delimiter] = tokens[last : last + 1]
            if previous == left and string[nleft : point] not in cls.__declarator_callables:
                yield point, (left, right), delimiter
            continue
        return

    @classmethod
    def __declarator_upcoming(cls, string, tokens, index):
        '''Return the kind of the first `tokens` from `index` that is not a cv-qualifier.'''
        for cursor, (left, right) in enumerate(tokens[index:], index):
            kind = cls.__declarator_kind(string, tokens, cursor)
            if kind != 'word':
                return kind
            elif string[left : right] not in cls.__declarator_qualifiers:
                return kind
            continue
        return ''

    @classmethod
    def __declarator_start(cls, string, tokens, prefixed):
        '''Return the index of the first declarator token from the top level `tokens` anchored in the `prefixed` Itanium style.'''
        modifiers = cls.__declarator_modifiers if prefixed else cls.__declarator_preceding
        cores, parameters, scoped = [], {item for item in []}, {item for item in []}
        for index, _ in enumerate(tokens):
            kind, following = (cls.__declarator_kind(string, tokens, item) for item in [index, index + 1])
            first, last = cls.__declarator_scope(string, tokens, index) if kind == '()' else (index, index)
            scoped.update(range(first, last))
            if index in parameters:
                continue
            elif kind == '()' and following in {'()', '[]'} and not cls.__declarator_cuddled(string, tokens, index):
                cores.append(index)
                parameters |= {index + 1} if following == '()' else {item for item in []}
            continue

        # the core that the declarator is anchored at depends on the style.
        if prefixed:
            [anchor] = cores[-1:] if cores else [-1]
        else:
            [anchor] = cores[:1] if cores else [-1]

        # the declarator starts at a pointer operator, a member pointer, or a
        # group that is not a part of its own name or the scope of that name.
        first = len(tokens)
        for index, _ in enumerate(tokens):
            kind = cls.__declarator_kind(string, tokens, index)
            if index in scoped:
                continue
            elif kind in cls.__declarator_glyphs:
                first = index if index > anchor else anchor
                break
            elif cls.__declarator_modifier(string, tokens, index, modifiers):
                first = index if index > anchor else anchor
                break
            elif cls.__declarator_member(string, tokens, index):
                first = index if index > anchor else anchor
                break
            elif kind == '()' and not cls.__declarator_cuddled(string, tokens, index):
                first = anchor if anchor >= 0 else index
                break
            elif kind == '[]' and index > 0:
                first = anchor if 0 <= anchor < index else index
                break
            continue
        return first if first > 0 else len(tokens)

    @classmethod
    def base(cls, string, range, segments, scheme=''):
        '''Use the specified `range` and `segments` to return the range of the type from the given `string` that the top-level declarator applies in the specified `scheme`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        tokens = cls.tokens(string, (start, stop), segments)
        first = cls.__declarator_start(string, tokens, scheme == 'itanium')

        # the conventions that end the base belong to the declarator after it.
        while first > 0 and string[slice(*tokens[first - 1])] in cls.__declarator_conventions:
            first -= 1

        # the base runs from its first token to the last one before that.
        [(left, _)] = tokens[:1] if first > 0 else [(start, start)]
        [(_, right)] = tokens[first - 1 : first] if first > 0 else [(start, start)]
        iterable = ((sleft, sright) for sleft, sright in segments if right <= sleft)
        return (left, right), ((right, stop), [segment for segment in iterable])

    @classmethod
    def keywords(cls, string, range, segments, keywords):
        '''Use the `range` and `segments` to return the range of each token at its beginning of the given `string` that is one of the given `keywords`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))

        # collect each token at the beginning while it is one of the keywords.
        result = []
        for left, right in cls.tokens(string, (start, stop), segments):
            if string[left : right] not in keywords:
                break
            result.append((left, right))

        # the remaining selection starts after the last keyword that was found.
        [(_, point)] = result[-1:] if result else [(start, start)]
        iterable = ((left, right) for left, right in segments if point <= left)
        return result, ((point, stop), [segment for segment in iterable])

    @classmethod
    def indirection(cls, string, range, segments, modifiers=__declarator_modifiers, qualifiers=__declarator_qualifiers):
        '''Use the `range` and `segments` to return the pointer-operator decorations from the given `string`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        tokens = cls.tokens(string, (start, stop), segments)
        count = cls.__declarator_modifier(string, tokens, 0, modifiers)
        member = cls.__declarator_member(string, tokens, count)
        kind = cls.__declarator_kind(string, tokens, count)

        # the glyph is the "::*" of a member pointer after its host.
        if member:
            host, glyph, cursor = member
        elif kind in cls.__declarator_glyphs:
            [(left, right)] = tokens[count : count + 1]
            host, glyph, cursor = (left, left), (left, right), count + 1
        else:
            return [], (start, start), ((start, stop), segments)

        # the qualifiers of the pointer follow whatever its glyph is.
        decorations = tokens[:count]
        decorations.append(glyph)
        while cursor < len(tokens) and string[slice(*tokens[cursor])] in qualifiers | modifiers and not cls.__declarator_modifier(string, tokens, cursor, modifiers):
            decorations.append(tokens[cursor])
            cursor += 1

        # the remaining selection starts after the last decoration.
        [(_, point)] = decorations[-1:]
        iterable = ((left, right) for left, right in segments if point <= left)
        return decorations, host, ((point, stop), [segment for segment in iterable])

    @classmethod
    def core(cls, string, range, segments):
        '''Use the `range` and `segments` to return the range of the group in the given `string` that is followed by a suffix.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        tokens = cls.tokens(string, (start, stop), segments)
        kind, following = (cls.__declarator_kind(string, tokens, index) for index in [0, 1])

        # only a group of parentheses that a suffix follows can be a core.
        if kind != '()':
            return (start, start), ((start, stop), segments)
        elif following not in {'()', '[]'}:
            return (start, start), ((start, stop), segments)

        # the core is the group, and the selection resumes right after it.
        [(left, right)] = tokens[:1]
        iterable = ((sleft, sright) for sleft, sright in segments if right <= sleft)
        return (left, right), ((right, stop), [segment for segment in iterable])

    @classmethod
    def qualified(cls, string, range, segments):
        '''Use the `range` and `segments` to return the range of the qualified name at the beginning of the given `string`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        tokens = cls.tokens(string, (start, stop), segments)

        # a qualified name starts with a word or a quoted name.
        if cls.__declarator_kind(string, tokens, 0) not in {'word', "`'"}:
            return (start, start), ((start, stop), segments)

        # the name continues through each token that is cuddled to the last.
        [(left, right)] = tokens[:1]
        for index, (nleft, nright) in enumerate(tokens[1:], 1):
            if cls.__declarator_kind(string, tokens, index) not in {'::', '<>', 'word', "`'"} or nleft != right:
                break
            right = nright
        iterable = ((sleft, sright) for sleft, sright in segments if right <= sleft)
        return (left, right), ((right, stop), [segment for segment in iterable])

    @classmethod
    def suffix(cls, string, range, segments, pairs={'()', '[]'}, scheme=''):
        '''Use the `range` and `segments` to return the range of the suffix for the given `pairs` at the beginning of the `string` in the given `scheme`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        tokens, prefixed = cls.tokens(string, (start, stop), segments), scheme == 'itanium'
        kind = cls.__declarator_kind(string, tokens, 0)

        # the brackets of an array are a suffix that never takes qualifiers.
        if kind == '[]' and kind in pairs:
            [(left, right)] = tokens[:1]
            iterable = ((sleft, sright) for sleft, sright in segments if right <= sleft)
            return (left, right), [], ((right, stop), [segment for segment in iterable])

        # any other token is not a suffix, so we leave it alone to be parsed.
        elif kind != '()':
            return (start, start), [], ((start, stop), segments)
        elif kind not in pairs:
            return (start, start), [], ((start, stop), segments)

        # the qualifiers of a function follow its parameters. in the prefix
        # style they are cuddled and never a pointee's cv or a reference.
        [(left, closing)] = tokens[:1]
        qualifiers, cursor = [], 1
        while cursor < len(tokens):
            qkind, gkind = (cls.__declarator_kind(string, tokens, index) for index in [cursor, cursor + 1])
            qleft, qright = tokens[cursor]
            [(_, gright)] = tokens[cursor + 1 : cursor + 2] if gkind else [(qright, qright)]
            word = string[qleft : qright] if qkind == 'word' else ''
            if qkind not in {'&', '&&'} and word not in cls.__declarator_function_qualifiers:
                break
            elif prefixed and qkind in {'&', '&&'}:
                break
            elif prefixed and not qualifiers and qleft != closing:
                break
            elif prefixed and qualifiers and cls.__declarator_upcoming(string, tokens, cursor) in cls.__declarator_glyphs:
                break
            elif word == 'throw' and gkind == '()':
                qualifiers.append((qleft, gright))
                cursor += 2
                continue
            qualifiers.append((qleft, qright))
            cursor += 1

        # the remaining selection starts after the last qualifier or the group.
        [(_, point)] = qualifiers[-1:] if qualifiers else [(left, closing)]
        iterable = ((sleft, sright) for sleft, sright in segments if point <= sleft)
        return (left, closing), qualifiers, ((point, stop), [segment for segment in iterable])

    @classmethod
    def declarator(cls, tree, string, range, scheme, *index):
        '''Use the `tree` with `range` to return the prefix, middle, and suffix of a declarator level at the given `index` of the `string` in the specified `scheme`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        top, prefixed, empty = not index, scheme == 'itanium', {item for item in []}
        modifiers = cls.__declarator_modifiers if prefixed else cls.__declarator_preceding
        selection = cls.level(tree, string, (start, stop), *index)

        # the top level starts with its base, and the conventions that lead an
        # inner level belong to the function of the level that encloses it.
        base, selection = cls.base(string, *selection, scheme=scheme) if top else ((start, start), selection)
        conventions, selection = cls.keywords(string, *selection, keywords=cls.__declarator_conventions)
        leading, conventions = ([], conventions) if top else (conventions, [])

        # the cv-qualifiers that lead an inner level are the pointee that its
        # first operator holds, such as for "(const *)", when one follows.
        pointee, held = ([], selection) if top else cls.keywords(string, *selection, keywords=cls.__declarator_pointee)
        decorations, host, following = cls.indirection(string, *held, modifiers=modifiers) if pointee else ([], (start, start), held)
        operators, selection = ([(decorations, host)], following) if decorations else ([], selection)

        # each pointer operator has its modifier, glyph, and qualifiers, and
        # the conventions after them belong to the function of the level.
        decorations, host, following = cls.indirection(string, *selection, modifiers=modifiers)
        while decorations:
            operators.append((decorations, host))
            selection = following
            decorations, host, following = cls.indirection(string, *selection, modifiers=modifiers)
        more, selection = cls.keywords(string, *selection, keywords=cls.__declarator_conventions)
        conventions.extend(more)

        # we never print a function type with an empty core, so if it is then
        # grab everything that comes after it.
        (point, _), _ = selection
        core, following = cls.core(string, *selection)
        (left, right), name = core, (point, point)
        if left < right and not prefixed and not string[left + 1 : right - 1].strip():
            middle = (point, point), (point, point)
            return (base, leading, operators, conventions), middle, ([], [], [], cls.tokens(string, *selection))
        elif left < right:
            selection = following
        elif not top and not prefixed:
            name, selection = cls.qualified(string, *selection)

        # an inner level of the prefix style never holds a list of parameters.
        suffixes, pairs = [], {'[]'} if prefixed and not top else {'()', '[]'}
        (left, right), qualifiers, following = cls.suffix(string, *selection, pairs=pairs, scheme=scheme)
        while left < right:
            suffixes.append(((left, right), qualifiers))
            selection = following
            (left, right), qualifiers, following = cls.suffix(string, *selection, pairs=pairs, scheme=scheme)

        # the itanium scheme can have declarators printed after it, so we
        # collect any of them along with the cv-qualifier that terminates it.
        trailing, appended = [], []
        while top and prefixed:
            pointee, held = cls.keywords(string, *selection, keywords=cls.__declarator_qualifiers)
            decorations, host, following = cls.indirection(string, *held, modifiers=empty, qualifiers=empty)
            if not decorations:
                appended, selection = pointee, held
                break

            # an appended operator can also be followed with its own qualifiers.
            qualifiers, rest = cls.keywords(string, *following, keywords=cls.__declarator_qualifiers)

            # qualifiers before another operator are held by that one operator.
            upcoming = cls.__declarator_kind(string, cls.tokens(string, *rest), 0)
            if upcoming in cls.__declarator_glyphs:
                trailing.append((decorations, host))
                selection = following

            # otherwise they qualified the operator that we are appending.
            else:
                trailing.append((decorations + qualifiers, host))
                selection = rest
            continue
        return (base, leading, operators, conventions), (core, name), (suffixes, trailing, appended, cls.tokens(string, *selection))

class nested(object):
    """
    This namespace contains basic utilities for processing a string
    containing a nested set of characters. This intends to allow one
    to either select or modify the nested string in a depth-first order.

    Although the functions declared within can be consolidated into
    a single and individual function, it is broken down into multiple
    components for readability purposes and to allow another class
    to inherit and modify its functionality.
    """

    @classmethod
    def indices(cls, string, characters):
        '''Yield each index of the matching `characters` from the given `string`.'''
        iterable = (string.find(character) for character in characters)
        current, index = 0, min([index for index in iterable if 0 <= index] or [-1])
        while 0 <= index:
            yield current + index, 1
            current, string = current + 1 + index, string[1 + index:]
            iterable = [string.find(character) for character in characters]
            index = min([index for index in iterable if 0 <= index] or [-1])
        return

    @classmethod
    def indices(cls, string, characters, patterns={}):
        '''Yield each index of the matching `characters` from the given `string`.'''
        key, charset = frozenset(characters), {character for character in characters if character}
        if key in patterns:
            pattern = patterns[key]
        elif charset:
            pattern = patterns[key] = re.compile("[{:s}]".format(str().join(map(re.escape, charset))))
        else:
            return
        for match in pattern.finditer(string):
            yield match.start(), 1
        return

    @classmethod
    def parse(cls, string, pairs):
        '''Return a list of ranges, a tree, and a list of indices for the errors when parsing the given character `pairs` out of `string`.'''
        open, close, openers = {pair[0] for pair in pairs}, {pair[1] for pair in pairs}, {pair[-1] : pair[0] for pair in pairs}
        stack, errors, tree, order = [], [], {}, []
        for index, length in cls.indices(string, [character for character in itertools.chain(*pairs)]):
            if string[index] in open:
                stack.append(index)
            elif string[index] in close and stack and string[stack[-1]] == openers[string[index]]:
                #segment = stack.pop(), index + 1
                segment = left, right = stack.pop(), index + length
                depth, layer = len(stack), tree.setdefault(stack[-1] if stack else None, [])
                order.append((depth, segment)), layer.append(segment), tree.setdefault(left, [])
            else:
                errors.append((len(stack), index))
            continue
        if stack:
            iterable = itertools.chain(enumerate(stack), errors)
            return order, tree, sorted(iterable, key=operator.itemgetter(1))
        return order, tree, errors

    @classmethod
    def verify(cls, tree, ordered, index=None):
        '''Verify a `tree` of character ranges against a mutable `ordered` list of ranges.'''
        ok = True
        for item in tree.get(index, []):
            start, stop = item
            if start in tree:
                ok = ok and cls.verify(tree, ordered, start)
            depth, slice = ordered.pop(0)
            ok = ok and item == slice
        return ok

    @classmethod
    def augment(cls, index, segments):
        '''Return the given `segments` starting at `index` into a list of sizes that can be used for iterating through the tokens in a string.'''
        (start, _) = index if isinstance(index, tuple) else (index, index)
        skip, result = start or 0, []
        for left, right in segments:
            key, skip, size = left, left - skip, right - left   # what makes this list special is that we're preserving
            result.append((skip, key, size))                    # "left" since it's used as an index into the tree.
            skip = right
        return result

    @classmethod
    def unaugment(cls, index, augment):
        '''Return the list of sizes given by `augment` as a range and list of segments that start at `index`.'''
        (start, _) = index if isinstance(index, tuple) else (index, index)
        position, result = start or 0, []
        for skip, index, size in augment:
            position += skip
            if not(position == index):
                raise IndexError(u"{:s}.unaugment({:d}, {!r}) : The calculated position ({:d}) does not correspond to the key index ({:d}) from the augmented segments.".format('.'.join([__name__, cls.__name__]), start, augment, position, index))
            result.append((position, position + size))
            position += size
        return (start or 0, position), result

    @classmethod
    def reversedselection(cls, string, range, segments):
        '''Return the specified `range` and `segments` translated for the reversed version of the given `string`.'''
        (start, stop) = range if isinstance(range, tuple) and range else (0, len(string) if hasattr(string, '__len__') else string)
        result, point = [], len(string)
        for left, right in segments:
            result.append((point - right, point - left))
        return (point - stop, point - start), result[::-1]

    @classmethod
    def duplicates(cls, string, order):
        '''Using the given `string` with the ordered segments in `order`, return a dictionary containing each index and the segments it matches with.'''
        collection = {}

        # find all the unique segments within the string so that we can reduce
        # the amount of work we'll need to do when we need to transform it.
        [collection.setdefault(string[left : right], []).append((depth, (left, right))) for depth, (left, right) in order]

        # use our collection to build a lookup table for each and every segment. each
        # value in the table will reference the same list if they're the same string.
        iterable = itertools.chain(*(segments for _, segments in collection.items()))
        return {left : collection[string[left : right]] for left, right in map(operator.itemgetter(-1), iterable)}

    @classmethod
    def unique(cls, duplicates):
        '''Process a dictionary of `duplicates` and yield each unique segment in order from deepest to most shallow.'''
        depths, unique = {}, {id(items) : index for index, items in duplicates.items()}
        [depths.setdefault(max(map(operator.itemgetter(0), duplicates[index])), []).append(index) for _, index in unique.items()]

        # iterate through each depth from the deepest to the most shallow,
        # in order to yield its index and a sample segment of the string.
        for depth in sorted(depths)[::-1]:
            for index in depths[depth]:
                _, segment = duplicates[index][-1]
                yield segment
            continue
        return

    #def modify(string, augmented, index=None):
    #    result, pos = [], 0
    #    for skip, key, size in augmented.get(index, []):
    #        skipped, pos = string[pos : pos + skip], pos + skip

    #        original = string[pos : pos + size]
    #        if key in tree:
    #            modified = modify(original, augmented, key)
    #            replaced = modified[:]
    #        else:
    #            replaced = original[:]

    #        _, pos = result.extend([skipped, replaced]), pos + size
    #    result.append(string[pos:])
    #    return ''.join(result)

    @classmethod
    def process(cls, callable, string, augmented, index=None):
        '''Process the nested contents of `string` using the given `callable` and the sizes specified by the tree in `augmented`.'''
        result, position = [], 0
        for skip, key, size in augmented.get(index, []):
            skipped, position = string[position : position + skip], position + skip
            original = string[position : position + size]
            modified = callable(cls.process(callable, original, augmented, key) if key in augmented else original)
            _, position = result.extend([skipped, original if modified is None else modified]), position + size
        result.append(string[position:])
        return ''.join(result)

    @classmethod
    def last(cls, string, characters):
        '''Return the range of nested `characters` at the end of the given `string`.'''
        reversed = string[::-1]
        start, stop, counter = reversed.find(characters[1]), -1, 0
        iterable = cls.indices(reversed, characters) if start >= 0 else []

        # Iterate through all of our indices that were found.
        for index, length in iterable:
            character = reversed[index : index + length]
            if character == characters[1]:
                counter = counter + 1
            elif character == characters[0] and counter > 1:
                counter = counter - 1
            elif character == characters[0] and counter:
                counter, stop = 0, index + len(characters[0])
            if not counter:
                break
            continue

        # If the counter is not 0 or we didn't find any trailers, then we return equal
        # values. The only thing left to do is to with the result is to invert it.
        start, stop = (start, start) if stop <= start or counter else (start, stop)
        corrected = (0 if index < 0 else index for index in [stop, start])
        return tuple(len(string) - index for index in corrected)

    @classmethod
    def first(cls, string, characters):
        '''Return the range of nested `characters` at the beginning of the given `string`.'''
        start, stop, counter = string.find(characters[0]), -1, 0
        iterable = cls.indices(string, characters) if start >= 0 else []
        for index, length in iterable:
            character = string[index : index + length]
            if character == characters[0]:
                counter = counter + 1
            elif character == characters[1] and counter > 1:
                counter = counter - 1
            elif character == characters[1] and counter:
                counter, stop = 0, index + len(characters[1])
            if not counter:
                break
            continue

        # If the counter is not 0 or we didn't find any trailers, then we return equal
        # values. The only thing left to do is to with the result is to invert it.
        start, stop = (start, start) if stop <= start or counter else (start, stop)
        return tuple(0 if index < 0 else index for index in [start, stop])

    @classmethod
    def coroutine(cls, string, tokens):
        '''Return a coroutine that yields each of the components nested by `tokens` for the given `string` while yielding the final string at the end.'''

        # This closure is pretty much the "process" classmethod refactored into a
        # coroutine so that the user does not need to create their own closure to
        # process the nested characters within the string.
        def closure(Fappend, string, augmented, index=None):
            position = 0
            for skip, key, size in augmented.get(index, []):
                skipped, position = string[position : position + skip], position + skip
                original = string[position : position + size]

                # Make a list that we'll use to gather results from processing our
                # string. If the key we got from iterating through "augmented" exists,
                # then we'll need to recurse to collect any modifications from the user.
                processed = []
                if key in tree:
                    coroutine = closure(processed.append, original, augmented, key)
                    process, changed = True, next(coroutine, original)

                # Otherwise we don't need to recurse or process anything, so append our
                # original slice to our "processed" list so we can join it at the end.
                else:
                    processed.append(original)
                    process, changed = False, original

                # While we're "supposed" to process the original, continue forever
                # consuming whatever was sent to us and forwarding that result directly
                # to the coroutine to add items changed by the user to our collection.
                try:
                    while process:
                        changed = coroutine.send((yield changed))
                except StopIteration:
                    pass

                # Now we can take the items that we collected and join it into a string.
                finally:
                    modified = (yield ''.join(processed))

                # Append the characters we skipped and the modification we were sent
                # using the callable we were given in the first parameter.
                [Fappend(component) for component in [skipped, modified]]
                position = position + size

            # Then we can add the rest of the string and be done with it.
            Fappend(string[position:])

        # First we need to parse our string for the ranges we'll use to process
        # it, and then convert our tree from ranges into sizes.
        ordered, tree, errors = cls.parse(string, tokens)
        augmented = {index : cls.augment(segments) for index, segments in tree.items()}

        #assert(verify(tree, ordered) and len(ordered) == 0)
        #assert(sum(string.count(token) for token in tokens) == sum(map(len, tokens)) * sum(map(len, tree.values())) + len(errors))

        # Our closure uses lists, so we need to gather our results into one
        # so that we can join it into a string at the end and yield it.
        result = []
        coro = closure(result.append, string, augmented)
        try:
            component = next(coro)
            while True:
                suggestion = (yield component)
                component = coro.send(component if suggestion is None else suggestion)
        except StopIteration:
            pass

        # Now we should have our transformed result and just need to
        # join it back into a string before we yield it to the caller.
        yield ''.join(result)

    @classmethod
    def segments(cls, range, segments=None):
        '''Yield each segment within the given `range` using the points defined by `segments`.'''
        start, stop = range
        if not(start <= stop):
            raise internal.exceptions.InvalidParameterError(u"{:s}.segments({!s}, {!s}) : An invalid range {!s} was specified as a parameter.".format('.'.join([__name__, cls.__name__]), "{:d}..{:d}".format(*range), "{!s}".format(segments or []), "{:d}..{:d}".format(*range)))
        for item in segments or []:
            point, _ = item
            point = max(point, start)
            if start < point:
                yield start, min(point, stop)
            _, start = item
            start = min(start, stop)
            yield point, start
        if start < stop:
            yield start, stop
        return

    @classmethod
    def split(cls, string, range, segments, tokens={}):
        '''Use the `range` and `segments` associated with `string` to yield each selection that is delimited by any of the given `tokens`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        if not(start <= stop):
            raise internal.exceptions.InvalidParameterError(u"{:s}.split({!r}, {!s}, {!s}, tokens={!r}) : An invalid range {!s} was specified as a parameter.".format('.'.join([__name__, cls.__name__]), string, "{:d}..{:d}".format(*range), "{!s}".format(segments or []), tokens, "{:d}..{:d}".format(*range)))
        result = []
        for item in segments:
            left, right = item
            # ignore any tokens that do not start in range.
            if not (start <= left < stop):
                continue
            # if we matched, yield our state and reset.
            elif string[left : right] in tokens:
                yield (start, left), result
                result, start = [], right
            # only collect tokens that stop within range.
            elif start < right <= stop:
                result.append((left, right))
            continue
        yield (start, stop), result

    @classmethod
    def reversed(cls, string, tree):
        '''Return a new version of the specified `tree` translated for the reversed version of the given `string`.'''
        new, invert = {}, functools.partial(operator.sub, len(string))

        nodes, mapped = [None], {}
        while nodes:
            key, segments = nodes.pop(), []
            for left, right in tree[key][::-1]:
                segments.append(builtins.tuple(map(invert, [right, left])))
                mapped[left] = right
                if left in tree:
                    nodes.append(left)
                continue
            new[key if key is None else invert(mapped[key])] = segments
        return new

class token(nested):
    """
    This namespace contains basic utilities for processing a string
    containing a nested set of tokens and is based on the recently
    declared ``nested`` class. This class allows one to select or
    modify the nested parts of a string in a depth-first order.
    """

    @classmethod
    def indices(cls, string, tokens):
        '''Yield each index and corresponding length for the matching `tokens` from `string`.'''
        current, iterable = 0, ((string.find(token), len(token)) for token in tokens)
        index, skip = min([(index, length) for index, length in iterable if 0 <= index] or [(-1, 1)])
        while 0 <= index:
            yield current + index, skip
            current, string = current + skip + index, string[skip + index:]
            iterable = ((string.find(token), len(token)) for token in tokens)
            index, skip = min([(index, length) for index, length in iterable if 0 <= index] or [(-1, 1)])
        return

    @classmethod
    def indices(cls, string, tokens, patterns={}):
        '''Yield each index and corresponding length for the matching `tokens` from `string`.'''
        key, ordered = frozenset(tokens), sorted({token for token in tokens if token}, key=len)
        if key in patterns:
            pattern = patterns[key]
        elif ordered:
            pattern = patterns[key] = re.compile('|'.join(map(re.escape, ordered)))
        else:
            return
        for match in pattern.finditer(string):
            yield match.start(), match.end() - match.start()
        return

    @classmethod
    def parse(cls, string, tokens):
        '''Return a list of ranges, a tree, and a list of tuples for the errors when parsing the given `tokens` out of `string`.'''
        groups = {length: [{token for token in group} for group in zip(*pairs)] for length, pairs in itertools.groupby(sorted(tokens, key=len), len)}
        layer, [capture], (open, close) = (groups.pop(length, length * [()]) for length in builtins.range(3))
        assert(not groups), u"{:s}.parse({!r}, {!r}) : Unexpected error while processing the specified token groups ({!r}) prior to parsing the given string.".format('.'.join([__name__, cls.__name__]), string, tokens, groups)

        # We first need a stack that will store the index of the beginning of
        # each pair. We also store two tables for tracking mismatches. One tracks
        # stacks specific to a pair, the other maps a close token to an open one.
        stack, pairs = [], {pair[-1] : pair[0] for pair in tokens if len(pair) == 2}
        locations = {token : list for token, list in itertools.chain(*((lambda pair, listref: [(pair[0], listref), (pair[-1], listref)])(pair, []) for pair in filter(None, tokens)))}

        # Now we can enter the main loop that packs each grouped pair into a
        # tree. We maintain two stacks so we can check them against each other.
        owner, tree, order, errors = [None], {None : layer}, [], []
        for index, length in cls.indices(string, locations):
            token = string[index : index + length]
            if token in open:
                stack.append(index), locations[token].append(index), owner.append(index)
            elif token in close and locations[token] and locations[token][-1] == stack[-1] and string[stack[-1]] == pairs[token]:
                segment = stack.pop(), index + length
                depth, layer = len(stack), tree.setdefault(stack[-1] if stack else None, [])
                order.append((depth, segment)), layer.append(segment), tree.setdefault(locations[token].pop(), []), owner.pop()
            elif token in capture:
                segment = index, index + length
                tree.setdefault(owner[-1], []).append(segment)
            else:
                error = depth, segment = len(stack), (index, index + length)
                errors.append(error)
            continue

        # If the stack isn't empty, then we encountered some mismatched pairs
        # (errors) in the beginning of the string and we need to return them first.
        if stack:
            iterable = ([(index, index + len(token)) for index in locations[token]] for token in open)
            leftover = {left : (left, right) for left, right in itertools.chain(*iterable)}

            # Eat the cost of a sort to ensure the errors are ordered by position. This is
            # just in case someone wants to use the depth from the order and errors to repair
            # the nesting issues in the tree. This is an error handling case anyways...
            iterable = ((depth, leftover[index]) for depth, index in enumerate(stack))
            unsorted = [item for item in iterable] + errors
            return order, tree, sorted(unsorted, key=operator.itemgetter(1))
        return order, tree, errors

class unmangled(object):
    """
    This namespace provides tools that interact with an unmangled name and
    specifically for transforming a declaration in its unmangled form. This
    is primarily used for stripping invalid characters from different name
    components which might not be parsable by the disassembler.
    """

    # XXX: this declarations are definitely not accurate and need some
    #      research done (by someone else) to their correct names.
    _declaration_rules = {
        "`anonymous namespace'":                            'anonymous',
        "`base-instance'":                                  'base_instance',
        "`class constructor`":                              'constructor',
        "`class destructor`":                               'destructor',
        "`construction vtable for'":                        'construction_vtable_',
        "`copy constructor closure'":                       'copy_constructor_closure',
        "`copy-region-'":                                   'copy_region_',
        "`covariant return thunk to'":                      'covariant_return_',
        "`default constructor closure'":                    'constructor_closure',
        "`dynamic atexit destructor for '":                 'dynamic_atexit_',
        "`dynamic initializer for '":                       'initializer_',
        "`eh vector constructor iterator'":                 'eh::__vec_ctor',
        "`eh vector copy constructor iterator'":            'eh::__vec_copy',
        "`eh vector destructor iterator'":                  'eh::__vec_dtor',
        "`eh vector vbase constructor iterator'":           'eh::__vec_ctor_vb',
        "`eh vector vbase copy constructor iterator'":      'eh::__vec_copy_vb',
        "`global constructor keyed to'":                    'constructor_',
        "`global destructor keyed to'":                     'destructor_',
        "`guard variable for'":                             'guard_variable_',
        "`local static destructor helper'":                 'static_destructor_helper',
        "`local static guard'":                             'static_guard',
        "`local static thread guard'":                      'static_thread_guard',
        "`local vftable constructor closure'":              'vftable_constructor_closure',
        "`local vftable'":                                  'vftable',
        "`managed vector constructor iterator'":            'managed::__vec_ctor',
        "`managed vector copy constructor iterator'":       'managed::__vec_copy',
        "`managed vector destructor iterator'":             'managed::__vec_dtor',
        "`non-virtual thunk to'":                           'static_thunk_',
        "`omni callsig'":                                   'omni_callsig',
        "`placement delete[] closure'":                     'placement_delete_array_closure',
        "`placement delete closure'":                       'placement_delete_closure',
        "`scalar deleting destructor'":                     'scalar_deleting_destructor',
        "`static-initialization-fun'":                      'static_initialization',
        "`static-termination-fun'":                         'static_termination',
        "`string literal'":                                 'string',
        "`string'":                                         'string',
        "`template-parameter'":                             'template_parameter',
        "`template static data member constructor helper'": 'static_template_helper_constructor',
        "`template static data member destructor helper'":  'static_template_helper_destructor',
        "`temp-'":                                          'temp_',
        "`typeinfo for'":                                   'typeinfo_',
        "`typeinfo name for'":                              'typename_',
        "`typeof'":                                         'typeof',
        "`udt returning'":                                  'udt_returning',
        "`vbase destructor'":                               'vbase_destructor',
        "`vbtable'":                                        'vbtable',
        "`vcall'":                                          'vcall',
        "`vector constructor iterator'":                    '__vec_ctor',
        "`vector copy constructor iterator'":               '__vec_copy',
        "`vector deleting destructor'":                     '__vec_dtor',
        "`vector destructor iterator'":                     '__vec_dtor',
        "`vector vbase constructor iterator'":              '__vec_ctor_vb',
        "`vector vbase copy constructor iterator'":         '__vec_copy_vb',
        "`vftable'":                                        'vftable',
        "`virtual-base-instance'":                          'vbaseinstance',
        "`virtual-base-ptr'":                               'vbaseptr',
        "`virtual displacement map'":                       'vdispmap',
        "`virtual-fn-table-ptr-table'":                     'vfunctable_ptrt',
        "`virtual-fn-table-ptr'":                           'vfunctable_ptr',
        "`virtual thunk to'":                               'thunk_',
        "`vtable for'":                                     'vtable_',
        "`vtbl'":                                           'vtable',
        "`VTT for'":                                        'vtt_',

        # runtime-type information
        #"`RTTI ":                               'rtti_',
        "`RTTI Base Class Descriptor at ":      'rtti_base_descriptor_',
        "`RTTI Base Class Array'":              'rtti_base_array_',
        "`RTTI Class Hierarchy Descriptor'":    'rtti_descriptor',
        "`RTTI Complete Object Locator'":       'rtti_locator',

        # unknown
        "`__vdthk__'": '__vdthk__',

        # XXX: pragmas i guess?
        #"`adjustor{": '',
        #"`vtordisp{": '',
    }

    # pre-calculate the prefixes and suffixes that we'll use to trim and match each component
    _declaration_prefix_suffix = {item[:1] : item[-1:] for item in _declaration_rules}

    # scopes
    _declaration_scopes = { 'private: ', 'protected: ', 'public: ' , '[thunk]: ', '[thunk]:private: ', '[thunk]:protected: ', '[thunk]:public: ' }

    # random keywords that aren't worth anything other than unnecessary whitespace (really).
    _declaration_keywords = {'enum ', 'struct ', 'union ', 'class ', 'const ', 'volatile '}

    # the scopes from `_declaration_scopes` should already be processed prior
    # to filtering out keywords, but the disassembler's demangler can leave
    # them within a backticked template parameter. so, to avoid the situation
    # where a scope is inside a template, we ensure its removed as a keyword.
    _declaration_keywords |= _declaration_scopes

    # operators
    _declaration_operators = {
        'operator new':         'new',
        'operator delete':      'delete',
        'operator new[]':       'new_array',
        'operator delete[]':    'delete_array',

        'operator=':            'assign',
        'operator[]':           'subscript',
        'operator->':           'pointer',
        'operator->*':          'pointer_member',
        'operator,':            'comma',
        'operator()':           'call',

        'operator++':           'increment',
        'operator--':           'decrement',
        'operator+':            'add',
        'operator-':            'subtract',
        'operator*':            'multiply',
        'operator/':            'divide',
        'operator%':            'remainder',
        'operator<<':           'shiftleft',
        'operator>>':           'shiftright',

        'operator!':            'not',
        'operator==':           'equal',
        'operator!=':           'notequal',
        'operator<':            'less',
        'operator<=':           'lessequal',
        'operator>':            'greater',
        'operator>=':           'greaterequal',
        'operator<=>':          'spaceship',

        'operator&&':           'and',
        'operator||':           'or',

        'operator~':            'bnot',
        'operator&':            'band',
        'operator|':            'bor',
        'operator^':            'bxor',

        'operator+=':           'add_assign',
        'operator-=':           'subtract_assign',
        'operator*=':           'multiply_assign',
        'operator/=':           'divide_assign',
        'operator%=':           'remainer_assign',
        'operator<<=':          'shiftleft_assign',
        'operator>>=':          'shiftright_assign',

        'operator&=':           'band_assign',
        'operator|=':           'bor_assign',
        'operator^=':           'bxor_assign',
    }

    @classmethod
    def keyword(cls, string):
        '''Return the given `string` with any known keywords or qualifiers removed.'''
        iterable = (keyword for keyword in cls._declaration_keywords if keyword in string)
        return functools.reduce(lambda string, keyword: string.replace(keyword, ''), iterable, string).strip()

    @classmethod
    def name(cls, string):
        '''Return a parsable variation of `string` if it is a known function or type.'''
        if string[:1] not in cls._declaration_prefix_suffix:
            return string

        # we slice up the string like this so that we can do lookups in O(1).
        suffix = cls._declaration_prefix_suffix[string[:1]]
        stop = 1 + string[1:].find(suffix)
        key = string[:stop + 1]
        return cls._declaration_rules.get(key, key) + string[stop + 1:] if stop > 0 else string

    @classmethod
    def operator(cls, string):
        '''Return a parsable variation of `string` if it is a known operator`.'''
        return cls._declaration_operators.get(string, string)

    @classmethod
    def scope(cls, string):
        '''Return the given `string` without its scope if one was found at its beginning.'''
        index = string.find(': ')
        start = index + 2
        return string if index < 0 else string[start:] if string[:start] in cls._declaration_scopes else string

    @classmethod
    def variable(cls, string):
        '''Return the name and type specifier of the variable declaration in `string`.'''
        Fvalidate = idaapi.validate_name2 if idaapi.__version__ < 7.0 else utils.frpartial(idaapi.validate_name, idaapi.VNT_TYPE, idaapi.SN_IDBENC)
        ignored = {character for character in "~'`<>{}"}

        # Replace any whitespace at the beginning with underscores since there
        # needs to be at least one character representing the variable name.
        stripped = string.rstrip()
        string = stripped + '_' * (len(string) - len(stripped))

        # Use validate_name (in a very inefficient way) until we encounter an index to stop at.
        name, reversed = utils.string.to('_'), utils.string.to(string[::-1])
        for index, _ in enumerate(reversed):
            name += reversed[index : index + 1]
            validated = Fvalidate(name)
            if validated != name and name[-1] not in ignored:
                break
            elif validated != name:
                name = name[:-1] + '_'
            continue

        # If we completed processing the entire string, then the string is not a declaration
        # with a name and type. So, we just assume that was the name..and return it typeless.
        else:
            return string, ''

        # Now we can slice our variable name out, and use its length to slice out the type.
        variable_name = string[-len(reversed[:index]):] if index > 0 else ''
        return Fvalidate(variable_name), string[:-len(variable_name)] if len(variable_name) else string

    @classmethod
    def parameters(cls, string):
        '''Parse a comma-separated `string` containing function parameters or template specifiers and return them as a list.'''
        _, tree, _ = token.parse(string, ['()', '<>', ',', "`'"])
        indices = [start for start, stop in tree.get(None, []) if stop - start == 1][::-1]

        # Gather all of the ranges for each parameter inside the "," characters.
        result, left, right = [], 1 if string[:1] in "()<>`'" else 0, len(string)
        for index in indices[::-1]:
            _, left = result.append((left, index)), index + 1
        result.append((left, len(string)))

        # Use the results to return a list of strings containing each parameter.
        return [string[left : right] for left, right in result]

    __parsable_valid = {character for character in itertools.chain(_string.ascii_letters, _string.digits, u'_$:')}
    @classmethod
    def parsable(cls, string):
        '''Transform the given `string` to the required characters for it to be parseable without complaints.'''
        original = string
        string = cls.scope(original)

        # first check if there's any unmangled characters within our symbol. if there aren't any, then
        # we explicitly check for any constructors/destructors and replace it if it matches the typename.
        if not any(string.count(character) for character in "<>`'() "):
            destructor = string.split('::~')
            string = '::'.join([destructor[0], 'destructor']) if len(destructor) == 2 and destructor[0].endswith(destructor[1]) else string
            constructor = string.split('::')
            components = constructor[:-1] + ['constructor'] if len(constructor) > 1 and constructor[-2].endswith(constructor[-1]) else constructor

            # check individual components for valid symbols before joining them back together.
            iterable = (''.join(ch if ch in cls.__parsable_valid else '_' for ch in item) for item in components)
            return internal.utils.string.of('::'.join(iterable))

        # remove all stupid keywords and then parse our string to figure out where a templates might be at.
        string = cls.keyword(string)
        order, tree, _ = nested.parse(string, ['<>'])
        depth, (_, stop) = order[-1] if order else (0, (0, len(string.strip()[:-1])))

        # if there's a closing-parenthesis within the last slice, then we need to strip out some parameters.
        # FIXME: it is because of this that function names might not be unique. it'll probably be better to
        #        encode these parameters with single-character codes rather than stripping them.
        if ')' in string[stop:]:
            open, close = nested.last(string, '()')
            string = string[:open] + string[close:] if open < close else string

        # now we can use strip_templates to strip out any and all templates depth-first.
        stripper = cls.__strip_templates(string)
        string = nested.process(stripper.send, next(stripper), {index : nested.augment(index, segments) for index, segments in tree.items()})

        # if there's any other parentheses in the string, then they're unbalanced and need filtering.
        anti_parenthesis = {character : '_' for character in '()'}
        if any(character in string for character in anti_parenthesis):
            string = ''.join(itertools.starmap(anti_parenthesis.get, zip(string, string)))

        # then we fix up each individual component and extract the type to remove it.
        string = '::'.join(cls.operator(cls.name(item)) for item in string.split('::'))
        string, type = cls.variable(string.replace(',', '_')) if ' ' in string else (string, '')

        # that should be it and all we need to do is replace all spaces with underscores.
        if any(string.count(character) for character in "<>`'()"):
            raise internal.exceptions.InvalidFormatError(u"{:s}.parsable({!r}) : An unexpected error occurred due to discovering an invalid character ({!s}) that should have been removed from the current string \"{:s}\".".format('.'.join([__name__, cls.__name__]), original, "\"{:s}\"".format("<>`'()"), utils.string.escape(string, '"')))
        return cls.parsable('_'.join(string.split(' ')))

    @classmethod
    def __strip_function_type(cls, string):
        '''Internal function that strips all unparsable characters from a function pointer type definition.'''
        if any(character in string for character in '()'):
            left, right = nested.last(string, '()')
            type_and_pointer, parameters, qualifier = string[:left], string[left : right], string[right:]

            if not(parameters):
                raise internal.exceptions.InvalidFormatError(u"{:s}.__strip_function_type({!r}) : Unable to find any parenthesized parameters in the given string.".format('.'.join([__name__, cls.__name__]), string))

            # go through all of the parameters separated by a ',' to strip out qualifiers and types.
            parameters = [item.replace(' ', '').replace(' *', '_ptr') for item in cls.parameters(parameters[+1 : -1])]

            # split up the type and pointer by deleting the pointer and removing spaces.
            left, right = nested.last(type_and_pointer, '()')
            type = type_and_pointer[:left] if left <= right else type_and_pointer
            type = type.replace(' ', '').replace('*', '_ptr')

            # FIXME: rather than replacing parameters like we are, it would be a significant
            #        improvement to encode them somehow so that we can preserve their value.

            # join all this crap back together again and cull out all the spaces.
            return '$'.join(["funcptr{:d}${:s}".format(1 + len(parameters), type)] + parameters)
        return string

    @classmethod
    def __strip_templates(cls, string):
        '''Internal coroutine that will strip out the different parts of a template definition.'''
        start = string = string
        while True:
            string = (yield string)
            if not string:
                continue

            # if we received an empty string, then there's nothing to do.
            if not string:
                continue

            # first we'll trim out the '<>' from the entire component
            if not (string[0], string[-1]) == ('<', '>'):
                raise internal.exceptions.InvalidFormatError(u"{:s}.__strip_templates({!r}) : Unable to find any angled brackets for specifying templates in the current string ({!r}).".format('.'.join([__name__, cls.__name__]), start, string))
            trimmed = string[+1 : -1]

            # go through all parts separated by a "," to strip out any qualifiers,
            # replace all pointers, method-names, and operators with parsable variations.
            iterable = (item.strip() for item in cls.parameters(trimmed))
            iterable = (item.replace(' *', '_ptr') for item in iterable)
            iterable = (cls.__strip_function_type(item) for item in iterable)
            iterable = (cls.operator(cls.name(item)) for item in iterable)

            # FIXME: rather than stripping parameters...a better idea would be to encode
            #        them so that way we can preserve their uniqueness.

            # now we join everything back together, replacing the "<>" with "$$".
            string = '$$' + '$'.join(iterable) + '$$'
        return

class convention(object):
    """
    This namespace exists for converting the user's specification
    of a calling convention to the codes that the disassembler
    uses. This way the special calling conventions used by the
    disassembler can be interpreted by us, or specified by the
    user in shorthand.
    """

    # 1-1 mapping of the user's choice to the convention code.
    available = {
        '__cdecl': idaapi.CM_CC_CDECL,
        '__stdcall': idaapi.CM_CC_STDCALL,
        '__thiscall': idaapi.CM_CC_THISCALL,
        '__fastcall': idaapi.CM_CC_FASTCALL,
        '__pascal': idaapi.CM_CC_PASCAL,

        # special conventions that we actually support
        '__usercall': idaapi.CM_CC_SPECIAL,     # preserves stack
        '__userpurge': idaapi.CM_CC_SPECIALP,   # purges stack

        # the following conventions are special, and aren't really well supported by us.
        #'__usercall': idaapi.CM_CC_SPECIALE,    # includes ellipsis
    }

    # list that the user is allowed to choose from and match with.
    choice = {
        '__cdecl': {idaapi.CM_CC_CDECL, idaapi.CM_CC_VOIDARG, idaapi.CM_CC_ELLIPSIS},
        '__stdcall': {idaapi.CM_CC_STDCALL, idaapi.CM_CC_VOIDARG},
        '__thiscall': {idaapi.CM_CC_THISCALL},
        '__fastcall': {idaapi.CM_CC_FASTCALL},
        '__pascal': {idaapi.CM_CC_PASCAL},
        '__unknown': {idaapi.CM_CC_UNKNOWN, idaapi.CM_CC_INVALID},

        # XXX: __usercall is special as it represents the prototype of both the
        #      preserved stack and the the same kind with an ellipsis.
        '__usercall': {idaapi.CM_CC_SPECIAL, idaapi.CM_CC_SPECIALE},
        '__userpurge': {idaapi.CM_CC_SPECIALP},

        # XXX: __userspecial is a catch-all which we interpret it as either
        #      greater or equal than CM_CC_MANUAL or larger than CM_CC_SWIFT on
        #      newer versions. we also exclude CM_CC_GOLANG if it exists.
        '__userspecial': {cc & idaapi.CM_CC_MASK for cc in builtins.range(idaapi.CM_CC_SWIFT if hasattr(idaapi, 'CM_CC_SWIFT') else getattr(idaapi, 'CM_CC_MANUAL', 0x90), 0x100)},
    }

    # aliases that can resolve to one of our choices.
    aliases = {
        '__cdecl': ['cdecl'],
        '__stdcall': ['std', 'stdcall'],
        '__pascal': ['pascal'],
        '__fastcall': ['fast', 'fastcall'],
        '__thiscall': ['this', 'thiscall'],
        idaapi.CM_CC_VOIDARG: ['void', 'voidarg'],
        '__usercall': ['user', 'usercall'],
        '__userpurge': ['purge', 'userpurge'],
        '__unknown': ['unknown'],

    # these are all integers that the user can alias if they want.
        idaapi.CM_CC_ELLIPSIS: ['...', 'dotdotdot', Ellipsis],
        idaapi.CM_CC_UNKNOWN: ['?', None],
    }

    # if CM_CC_GOLANG is defined, then add it and remove it from
    # our fake __userspecial set. we also need to add its alias too.
    if hasattr(idaapi, 'CM_CC_GOLANG'):
        available['__golang'] = idaapi.CM_CC_GOLANG
        choice['__golang'] = {idaapi.CM_CC_GOLANG}
        choice['__userspecial'] -= {idaapi.CM_CC_GOLANG}
        aliases['__golang'] = ['go', 'golang']

    # if CM_CC_SWIFT is defined (8.3), then add it and remove it
    # from __userspecial sorta like how we handle CM_CC_GOLANG.
    if hasattr(idaapi, 'CM_CC_SWIFT'):
        available['__swiftcall'] = idaapi.CM_CC_SWIFT
        choice['__swiftcall'] = {idaapi.CM_CC_SWIFT}
        choice['__userspecial'] -= {idaapi.CM_CC_SWIFT}
        aliases['__swiftcall'] = ['swift', 'swiftcall']

    # now we'll just do some functional tricks to update our
    # list of choices and mappings with each of their aliases.
    # XXX: we need a lambda to capture our dicts because python devers are
    # retarded and they couldn't figure out how to avoid leaking locals.
    # this is discussed in python/cpython#47942, but i'm not holding my breath.
    (lambda choice, iterable: [functools.reduce(utils.freverse(choice.setdefault), aliases, choice.get(key, {key})) for key, aliases in iterable])(choice, aliases.items())
    (lambda available, iterable: [functools.reduce(utils.freverse(available.setdefault), aliases, available.get(key, key)) for key, aliases in iterable])(available, aliases.items())

    # collect a inverted table that we can use to map the CM_CC_ value to a string.
    descriptions = (lambda choice, aliases: {value : key for value, key in itertools.chain(*(zip(choice[key], [key] * len(choice[key])) for key in choice if key in aliases or key in {'void'}))})(choice, aliases)

    @classmethod
    def matches(cls, *conventions):
        '''Return a closure that when compared against an ``idaapi.CM_CC_*`` code will return true if matching one of the user's `conventions`.'''
        iterable = (cls.choice.get(convention, {convention}) for convention in conventions)
        result = functools.reduce(operator.or_, iterable, {empty for empty in []})
        return functools.partial(operator.contains, result)

    @classmethod
    def get(cls, convention):
        '''Return the ``idaapi.CM_CC_*`` code for the specified `convention` given as an integer or a string.'''
        result = cls.available.get(convention, convention)
        if isinstance(result, types.integer) and result & idaapi.CM_CC_MASK == result:
            return result
        cclookup = {item for item in cls.available if isinstance(item, types.string) and item.startswith('__')}
        raise internal.exceptions.InvalidParameterError(u"{:s}.get({!r}) : The convention that was specified ({:s}) is not one of the known types ({:s}).".format('.'.join([__name__, cls.__name__]), convention, "{:d}".format(convention) if isinstance(convention, types.integer) else "{!r}".format(convention), ', '.join(cclookup)))

    @classmethod
    def describe(cls, code):
        '''Return the given `code` as a string describing the calling convention it represents.'''
        if code in cls.descriptions:
            return cls.descriptions[code]
        elif code & idaapi.CM_CC_MASK == code:
            return '__unknown' if code == idaapi.CM_CC_UNKNOWN else "__unknown({:d})".format(code >> 4)
        return "__error({:d})".format(code)

    @classmethod
    def has(cls, code):
        '''Return whether the given `code` is an available calling convention.'''
        return code in cls.descriptions

    @classmethod
    def general(cls, code):
        '''Return whether the given `code` is a general calling convention used by the configured compiler.'''
        return not(code in cls.choice['__usercall']) if code in cls.descriptions else False

    @classmethod
    def unknown(cls, code):
        '''Return whether the given `code` represents an invalid or unknown calling convention.'''
        return code in {idaapi.CM_CC_INVALID, idaapi.CM_CC_UNKNOWN}

    @classmethod
    def variable(cls, code):
        '''Return whether the given `code` is a calling convention containing a variable number of arguments.'''
        return code in {idaapi.CM_CC_ELLIPSIS, idaapi.CM_CC_SPECIALE}

    @classmethod
    def user(cls, code):
        '''Return whether the given `code` is a user-specified calling convention.'''
        return code in cls.choice['__usercall']

    @classmethod
    def special(cls, code):
        '''Return whether the given `code` is a special calling convention.'''
        return code in cls.choice['__userspecial']

class preciser(object):
    """
    This class exists for simplifying the complexity of the `item_preciser_t` so
    that we can avoid having to remember constants and where they are applied.
    It was basically written with the assistance of an LLM which bruteforced all
    of the available `ida_hexrays.citem_t` (other than `ida_hexrays.cot_comma`
    which turned out to be pesky) against all of the available `item_preciser_t`
    enumerator values. I didn't really need to use one, but I thought it was
    going to be more complicated than I had anticipated. Basically, it tries to
    introduce some shorthand that is simpler to predict location-wise.

    The supported locations are as follows:

        `above` - above the item, an anterior comment.
        `after` - trailing the item, coming after a semicolon.
        `open` - at the opening brace "{".
        `close` - at the closing brace "}".
        `do` - for a "do-while" loop; at the "do".

    The ``ida_hexrays.item_preciser_t`` integer constants from the SDK as
    specified using the ``ida_hexrays.ITP_*`` enumerations are also supported.

    Some of the functions in this namespace were brute-forced with Claude.
    """

    locations = {'above', 'after', 'open', 'close', 'do'}
    arguments = {"arg{:d}".format(1 + index) : idaapi.ITP_ARG1 + index for index in builtins.range(0, 64)}
    locations = locations | {argument for argument in arguments}

    # some basic aliases for the where a comment should be applied.
    aliases = {
        'block-open': 'open',
        'block-close': 'close',
        'semi': 'after', 'semicolon': 'after',
        'anterior': 'above',
        'do-while': 'do',
    }

    instructions = {
        idaapi.cit_expr: idaapi.ITP_SEMI,
        idaapi.cit_return: idaapi.ITP_SEMI,
        idaapi.cit_break: idaapi.ITP_SEMI,
        idaapi.cit_continue: idaapi.ITP_SEMI,
        idaapi.cit_goto: idaapi.ITP_SEMI,
        idaapi.cit_do: idaapi.ITP_SEMI,        # this would be trailing `} while(...)`.
        idaapi.cit_if: idaapi.ITP_BRACE2,
        idaapi.cit_for: idaapi.ITP_BRACE2,
        idaapi.cit_while: idaapi.ITP_BRACE2,
        idaapi.cit_switch: idaapi.ITP_BRACE2,
        idaapi.cit_block: idaapi.ITP_CURLY1,
        idaapi.cit_empty: idaapi.ITP_SEMI,
        idaapi.cit_asm: idaapi.ITP_CURLY2,
    }

    fixed = {
        'open': idaapi.ITP_CURLY1,
        'close': idaapi.ITP_CURLY2,
        'do': idaapi.ITP_DO,
    }

    simple = {idaapi.cit_expr, idaapi.cit_return, idaapi.cit_goto, idaapi.cit_break, idaapi.cit_continue, idaapi.cit_asm}

    inversed = {
        idaapi.ITP_BLOCK1: 'above',
        idaapi.ITP_CURLY1: 'open',
        idaapi.ITP_CURLY2: 'close',
        idaapi.ITP_DO: 'do',
        idaapi.ITP_SEMI: 'after',
        idaapi.ITP_BRACE2: 'after',
        idaapi.ITP_BLOCK2: 'after',
        idaapi.ITP_COLON:  'after',
    }

    for name, itp in arguments.items():
        inversed[itp] = name
    del(name, itp)

    @classmethod
    def preferred(cls, cfunc, index):
        '''Return the preferred ``ida_hexrays.item_preciser_t`` for the item at the specified `index` of the decompiled function `cfunc`.'''
        if isinstance(index, idaapi.citem_t):
            citem = index
        elif 0 <= index < cfunc.treeitems.size():
            citem = cfunc.treeitems[index]
        else:
            return None
        if not citem.is_expr():
            return None if citem.ea == idaapi.BADADDR else cls.instructions[citem.op]
        res = cls.ancestor(cfunc, citem)
        if res is not None:
            op = cfunc.treeitems[res].op
            return cls.instructions.get(op)
        return None

    @classmethod
    def ancestor(cls, cfunc, item):
        '''Return the first ancestor containing an address for the specified `item` from the decompiled function `cfunc`.'''
        F = lambda item: not item.is_expr() and item.ea != idaapi.BADADDR
        if isinstance(item, idaapi.citem_t):
            cindex = item.index
        elif 0 <= item < cfunc.treeitems.size():
            cindex = item
        else:
            return None
        iterable = itertools.chain([cindex] if F(cfunc.treeitems[cindex]) else [], internal.hexrays.ctree.climb(cfunc, cindex, F))
        return next(iterable, None)

    @classmethod
    def descend(cls, cfunc, item):
        '''Return the smallest address contained within the subtree of the specified `item` from the decompiled function `cfunc`.'''
        if isinstance(item, idaapi.citem_t):
            cindex = item.index
        elif 0 <= item < cfunc.treeitems.size():
            cindex = item
        else:
            return None
        iterable = itertools.chain([cindex], internal.hexrays.ctree.down(cfunc, cindex))
        addresses = [cfunc.treeitems[index].ea for index in iterable if cfunc.treeitems[index].ea != idaapi.BADADDR]
        return min(addresses) if addresses else None

    @classmethod
    def leaves(cls, cfunc, item, result=None):
        '''Collect each addressable simple statement within the subtree of the specified `item` from the decompiled function `cfunc`.'''
        result = [] if result is None else result
        citem = item if isinstance(item, idaapi.citem_t) else cfunc.treeitems[item]
        if citem.op == idaapi.cit_block:
            cblock = citem.cinsn.cblock
            [ cls.leaves(cfunc, cblock.at(index), result) for index in builtins.range(cblock.size()) ]
        elif citem.op == idaapi.cit_if:
            cif = citem.cinsn.cif
            if cif.ithen: cls.leaves(cfunc, cif.ithen, result)
            if cif.ielse: cls.leaves(cfunc, cif.ielse, result)
        elif citem.op in {idaapi.cit_for, idaapi.cit_while, idaapi.cit_do}:
            body = citem.cinsn.cfor.body if citem.op == idaapi.cit_for else citem.cinsn.cwhile.body if citem.op == idaapi.cit_while else citem.cinsn.cdo.body
            if body: cls.leaves(cfunc, body, result)
        elif citem.op == idaapi.cit_switch:
            cswitch = citem.cinsn.cswitch
            [ cls.leaves(cfunc, cswitch.cases[index], result) for index in builtins.range(cswitch.cases.size()) ]
        elif citem.op in cls.simple and citem.ea != idaapi.BADADDR:
            result.append(citem)
        return result

    @classmethod
    def resolve(cls, cfunc, item, location='above'):
        '''Return the first ancestor containing an address for the specified `item` from the decompiled function `cfunc`.'''
        where, length = cls.aliases.get(location.lower(), location.lower()) if isinstance(location, types.string) else location, cfunc.treeitems.size()
        if isinstance(item, idaapi.citem_t):
            citem = item
        elif isinstance(item, types.integer) and 0 <= item < length:
            citem = cfunc.treeitems[item]
        elif isinstance(item, types.integer):
            description = location if isinstance(location, types.integer) else "{!r}".format(location)
            raise internal.exceptions.InvalidParameterError(u"{:s}.resolve({:#x}, {:d}, {!s}) : Cannot determine the specified `{!s}` due to its index ({:d}) being out of bounds ({!s}).".format('.'.join([__name__, cls.__name__]), cfunc.entry_ea, item, description, utils.pycompat.fullname(idaapi.citem_t), item, '..'.join(map("{:d}".format, [0, length]))))
        else:
            description = location if isinstance(location, types.integer) else "{!r}".format(location)
            raise internal.exceptions.InvalidParameterError(u"{:s}.resolve({:#x}, {!s}, {!s}) : Cannot determine the specified `{!s}` due to its type ({!s}) being unsupported.".format('.'.join([__name__, cls.__name__]), cfunc.entry_ea, "{!r}".format(item), description, utils.pycompat.fullname(idaapi.citem_t), item))

        # start checking if we are acting on a switch and given the right type.
        if citem.op == idaapi.cit_switch and not isinstance(where, (types.integer, types.string)):
            description = location if isinstance(location, types.integer) else "{!r}".format(location)
            raise internal.exceptions.InvalidParameterError(u"{:s}.resolve({:#x}, {:d}, {!s}) : Cannot resolve the specified location ({!s}) due to its type ({!s}) being unsupported.".format('.'.join([__name__, cls.__name__]), cfunc.entry_ea, citem.index, description, description, where.__class__))

        # special case for the switch statements since we have case numbers.
        elif citem.op == idaapi.cit_switch and isinstance(where, types.integer):
            cswitch = citem.cinsn.cswitch

            # FIXME: figure out how to extract the type from the following
            #        expression. that should allow us to clamp the values.
            cexpr = cswitch.expr

            # enumerate all of the cases and values within this `cswitch_t`. we
            # will need to use the expression for the switch to figure out the
            # result type so that we can clamp the values to the correct size.
            cases = [cswitch.cases[index] for index in builtins.range(cswitch.cases.size())]
            iterable = ([case.value(index) for index in builtins.range(case.size())] for index, case in enumerate(cases))
            values = {value for value in itertools.chain(*iterable)}
            inversed = sorted(values)

            # now we'll check to see if the user specified a valid value, a
            # numeric index into the cases, or we throw up an exception.
            if where in values:
                res = where
            elif 0 <= where < len(inversed):
                res = inversed[where]
            else:
                description = location if isinstance(location, types.integer) else "{!r}".format(location)
                raise internal.exceptions.InvalidParameterError(u"{:s}.resolve({:#x}, {:d}, {!s}) : The location {!s} is invalid for the `{:s}` of type `{:s}` at index {:d}.".format('.'.join([__name__, cls.__name__]), cfunc.entry_ea, citem.index, description, "{:d} ({:#x})".format(where, where) if isinstance(where, types.integer) else "{!r}".format(where), utils.pycompat.fullname(idaapi.cinsn_t), '.'.join(['ida_hexrays', 'cit_switch']), citem.index))
            return citem.ea, res | idaapi.ITP_CASE

        # if we were given an integer, then just use it as-is.
        elif isinstance(where, types.integer):
            if citem.ea == idaapi.BADADDR:
                return citem.ea, where
            return citem.ea, where

        # if it's not a valid location, throw an error up into the sky.
        elif where not in cls.locations:
            locations = [location for location in sorted(cls.locations)]
            choices = (itertools.chain([locations[:-1]], map("or {:s}".format, locations[-1:])))
            description = location if isinstance(location, types.integer) else "{!r}".format(location)
            raise internal.exceptions.InvalidParameterError(u"{:s}.resolve({:#x}, {:d}, {!s}) : The specified location {!s} is invalid and must be {:s}.".format('.'.join([__name__, cls.__name__]), cfunc.entry_ea, citem.index, description, description, ', '.join(choices)))

        # if targeting an argument index, then clamp it to the argument list
        # size. if we can't, then we can fallthrough to using "after".
        elif where.startswith('arg'):
            res = cls.arguments[where]
            if citem.op != idaapi.cot_call:
                description = location if isinstance(location, types.integer) else "{!r}".format(location)
                raise internal.exceptions.InvalidTypeOrValueError(u"{:s}.resolve({:#x}, {:d}, {!s}) : Cannot specify a location for an argument of a `{:s}` that is not an `{:s}` expression ({:d}).".format('.'.join([__name__, cls.__name__]), cfunc.entry_ea, citem.index, description, utils.pycompat.fullname(idaapi.citem_t), '.'.join(['idaapi', 'cot_call']),idaapi.cot_call))
            carglist = citem.cexpr.a
            if res < carglist.size():
                return citem.ea, res
            where = 'after'

        # if we're targeting a case block from a switch instruction, and it
        # doesn't have any braces, then a majority of the available positions
        # would cause the comment to orphan. to avoid that we try to find the
        # first or last statement in the case that is addressable.
        if citem.op == idaapi.cit_block and where in {'open', 'close', 'after', 'do'}:
            parent = next(internal.hexrays.ctree.climb(cfunc, citem.index, lambda item: True), None)
            if parent is not None and cfunc.treeitems[parent].op == idaapi.cit_switch:
                statements = cls.leaves(cfunc, citem)
                if statements and where in {'open', 'do'}:
                    [target] = statements[:1]
                elif statements:
                    [target] = statements[-1:]
                else:
                    target = None
                if target is not None:
                    return cls.resolve(cfunc, target, 'after')
                address = cls.descend(cfunc, citem)
                if address is not None:
                    return address, idaapi.ITP_SEMI
                return cls.resolve(cfunc, citem, 'above')

        # figure out the preferred position to appear on the same line as the
        # item. if this is not possible, then we fall back to using "above".
        if where in {'after'}:
            res = cls.preferred(cfunc, citem)
            if res:
                anchor = cls.ancestor(cfunc, citem)
                target = citem if anchor is None else cfunc.treeitems[anchor]

                # if it's braced with a single block, we will always need to
                # know it's body for the comment to be on the same line.
                if res in {idaapi.ITP_CURLY1, idaapi.ITP_CURLY2} and target.op == idaapi.cit_block and target.cinsn.cblock.size() <= 1:
                    front = target.cinsn.cblock.front() if target.cinsn.cblock.size() else None
                else:
                    front = None
                return (target.ea, res) if front is None else cls.resolve(cfunc, front, 'after')

            # we couldn't find a preferred position.. so, we always fall back to
            # "above" unless we can descend into the treeitem.
            if citem.is_expr():
                position = 'above'
            elif citem.ea != idaapi.BADADDR:
                position = 'above'
            elif citem.op not in cls.simple:
                position = 'above'
            else:
                address = cls.descend(cfunc, citem)
                if address is not None:
                    return address, idaapi.ITP_SEMI
                position = 'above'
            where = position

        # if the requested position is above the treeitem, then we need to try
        # to figure out which ancestor is the best for us to use.
        if where in {'above'}:
            res = cls.ancestor(cfunc, citem)
            if res is None:
                description = location if isinstance(location, types.integer) else "{!r}".format(location)
                raise internal.exceptions.ItemNotFoundError(u"{:s}.resolve({:#x}, {:d}, {!s}) : Cannot find the ancestor for the `{!s}` at index {:d} of the decompiled function ({:#x})".format('.'.join([__name__, cls.__name__]), cfunc.entry_ea, citem.index, description, utils.pycompat.fullname(idaapi.citem_t), citem.index, cfunc.entry_ea))
            return cfunc.treeitems[res].ea, idaapi.ITP_BLOCK1

        # otherwise the position is a "do" or a brace of some kind, then we need
        # to handle the available treeitem types explicitly.
        elif where in {'open', 'close', 'do'}:
            if where in {'do'}:
                if citem.op == idaapi.cit_do:
                    return citem.ea, cls.fixed[where]
                return cls.resolve(cfunc, citem, 'after')

            # if it's a switch, then we can just use the fixed position for it.
            elif citem.op == idaapi.cit_switch:
                return citem.ea, cls.fixed[where]

            # if there is more than one block, then we can also used a fixed
            # position for it.
            elif citem.op == idaapi.cit_block:
                if citem.cinsn.cblock.size() > 1:
                    return citem.ea, cls.fixed[where]
                front = citem.cinsn.cblock.front() if citem.cinsn.cblock.size() else None
                return cls.resolve(cfunc, front, 'after') if front is not None else (citem.ea, idaapi.ITP_CURLY1)

            # for a compound statement of any kind, we need to choose the right
            # property in order to get the body of the statement to attach to.
            body = None
            if citem.op == idaapi.cit_if:
                body = citem.cinsn.cif.ithen
            elif citem.op == idaapi.cit_for:
                body = citem.cinsn.cfor.body
            elif citem.op == idaapi.cit_while:
                body = citem.cinsn.cwhile.body
            elif citem.op == idaapi.cit_do:
                body = citem.cinsn.cdo.body
            if body is not None and body.op == idaapi.cit_block and body.cblock.size() > 1:
                return body.ea, cls.fixed[where]
            return cls.resolve(cfunc, citem, 'after')

        # we shouldn't ever get here, but just in case.
        return citem.ea, cls.fixed[where]

    @classmethod
    def contained(cls, cfunc, intervals, ea):
        '''Return the index of the item from `intervals` that contains the address specified by `ea`.'''
        Fstart = lambda key: (lambda bounds, index: bounds.left)(*key)
        index = bisect.bisect_right(intervals, ea, key=Fstart)  # FIXME: Py3-only.
        covering = [((start, -stop), (1 if cfunc.treeitems[res].ea == ea else 0), res) for (start, stop), res in itertools.islice(intervals, 0, index) if start <= ea < stop]
        if not covering:
            return None
        _, _, res = max(covering)
        return res

    @classmethod
    def nearest(cls, intervals, ea):
        '''Return the index of the item from `intervals` nearest to the address specified by `ea`.'''
        Fstart = lambda key: (lambda bounds, index: bounds.left)(*key)

        # Collect our intervals into dictionaries for extracting each field.
        boundsmapping, treemapping = {}, {}
        for key in intervals:
            boundsmapping[key], treemapping[key] = key

        # Find the lowest bound from our intervals.
        index = bisect.bisect_right(intervals, ea, key=Fstart) - 1  # FIXME: Py3-only.
        if index < 0:
            below = []
        else:
            below = [(ea - boundsmapping[intervals[index]].right + 1, treemapping[intervals[index]])]

        # Find the highest bound from our intervals.
        index = bisect.bisect_right(intervals, ea, key=Fstart) - 1  # FIXME: Py3-only.
        if index + 1 < len(intervals):
            above = [(boundsmapping[intervals[1 + index]].left - ea, treemapping[intervals[1+index]])]
        else:
            above = []

        # Combine both of them into a list.
        candidate = below + above
        if not candidate:
            return None

        # Then we can find the minimum, unpack our index, and then return it.
        _, res = min(candidate) if candidate else ((), None)
        return res

    @classmethod
    def locate(cls, cfunc, intervals, ea, itp=None):
        '''Return the index of the item from `intervals` that best matches the address specified by `ea`.'''
        '''Return the treeitem index best matching `ea`, preferring the enclosing statement when `ea` is not an exact anchor.'''
        index = cls.at(cfunc, ea, itp) if itp is not None else None
        if index is not None and cfunc.treeitems[index].ea == ea:
            return index

        # If there are no intervals, then we have to explicitly trust the index.
        elif not intervals:
            return index

        # Otherwise find the treeitem that contains the specified address.
        res = cls.contained(cfunc, intervals, ea)
        return cls.nearest(intervals, ea) if res is None else res

    @classmethod
    def caseindex(cls, cfunc, index, itp):
        '''Translate the case preciser `itp` on the ``ida_hexrays.cit_switch`` at `index` into a 0-based case index.'''
        cswitch = cfunc.treeitems[index].cinsn.cswitch
        target = idaapi.as_signed(itp, 32)

        # Grab every case and build an index for mapping the address to index.
        cases = [cswitch.cases[index] for index in builtins.range(cswitch.cases.size())]
        iterable = ([case.value(index) for index in builtins.range(case.size())] for case in cases)
        values = sorted({value for value in itertools.chain(*iterable)})

        # now we can just scan the index of values for our target address.
        iterable = enumerate(values)
        iterable = (index for index, value in enumerate(values) if idaapi.as_signed(value | idaapi.ITP_CASE, 32) == target)
        return next(iterable, itp)

    @classmethod
    def where(cls, cfunc, intervals, ea, location):
        '''Return the index and location for the address `ea` of the decompiled function `cfunc` with the preciser or desired position specified by `location`.'''
        itp = location

        # if we were given an address and a location, we can use the intervals
        # to locate the treeitem that is nearest to the given address.
        if isinstance(location, types.string):
            where = cls.aliases.get(location.lower(), location.lower())
            if where not in cls.locations:
                raise internal.exceptions.InvalidParameterError(u"{:s}.where({:#x}, {:#x}, {!r}) : The location ({!r}) is not one of the supported locations ({:s}).".format('.'.join([__name__, cls.__name__]), cfunc.entry_ea, ea, location, location, ', '.join(sorted(cls.locations))))
            index = cls.locate(cfunc, intervals, ea, None)
            if index is None:
                raise internal.exceptions.DecompilerError(u"{:s}.where({:#x}, {:#x}, {!r}) : Could not locate a treeitem for the given address within the decompiled function {:#x}.".format('.'.join([__name__, cls.__name__]), cfunc.entry_ea, ea, location, cfunc.entry_ea))
            return index, where

        # if we were given an integer location, then we need to do our very best
        # to convert it back into one of the available verbal locations.
        is_case = True if itp & idaapi.ITP_CASE else False
        is_inner = (not is_case) and (idaapi.ITP_EMPTY <= itp & ~(idaapi.ITP_SIGN | idaapi.ITP_CASE) <= idaapi.ITP_BRACE1)
        index = cls.locate(cfunc, intervals, ea, itp if (is_inner or is_case) else None)
        if index is None:
            raise internal.exceptions.DecompilerError(u"{:s}.where({:#x}, {:#x}, {:d}) : Could not locate a treeitem for the given address within the decompiled function {:#x}.".format('.'.join([__name__, cls.__name__]), cfunc.entry_ea, ea, itp, cfunc.entry_ea))
        if (not is_case) and itp in cls.inversed:
            return index, cls.inversed[itp]
        elif is_case and cfunc.treeitems[index].op == idaapi.cit_switch:
            return index, cls.caseindex(cfunc, index, itp)
        return index, itp

    @classmethod
    def at(cls, cfunc, ea, itp):
        '''Return the index for the at the address `ea` of the decompiled function `cfunc` with the preciser specified by `itp`.'''
        is_case = True if itp & idaapi.ITP_CASE else False
        base_itp = itp & ~(idaapi.ITP_SIGN | idaapi.ITP_CASE)
        is_arg = (not is_case) and (idaapi.ITP_ARG1 <= itp & 0xFFFFFFFF <= idaapi.ITP_ARG64)
        is_inner = (not is_case) and (idaapi.ITP_EMPTY <= itp & 0xFFFFFFFF <= idaapi.ITP_BRACE1)

        # Define a closure for ranking an item if we couldn't find its address.
        def rank(index):
            '''Return the ranking of the ``ida_hexrays.citem_t`` at the specified `index`.'''
            citem = cfunc.treeitems[index]
            exact = 1 if citem.ea == ea else 0
            if is_case:
                base = 2 if citem.op == idaapi.cit_switch else 0
            elif is_arg and citem.op == idaapi.cot_call:
                base = 2
            elif is_arg:
                base = 1 if citem.is_expr() else 0
            elif is_inner:
                base = 1 if citem.is_expr() else 0
            else:
                base = 0 if citem.is_expr() else 2
            return exact, base

        # If it's not an argument, then go ahead and try getting the treeitem
        # index for the address we were given directly.
        candidates = [] if is_inner else internal.hexrays.ctree.at(cfunc, ea)
        if candidates:
            return max(candidates, key=lambda index: (rank(index), index))

        # Iterate through the citems to find the best rankings for the items
        # that can match the address that was requested by the caller.
        best = below = above = None
        for index in builtins.range(cfunc.treeitems.size()):
            address = cfunc.treeitems[index].ea
            if address == idaapi.BADADDR:
                continue
            if address == ea:
                key = rank(index), index
                if best is None:
                    best = (key, index)
                    continue
                ranking, _ = best
                if key > ranking:
                    best = (key, index)
                continue
            elif address < ea:
                if below is None:
                    below = ea - address, index
                    continue
                ranking, _ = below
                if ea - address < ranking:
                    below = ea - address, index
                continue
            else:
                if above is None:
                    above = address - ea, index
                    continue
                ranking, _ = above
                if address - ea < ranking:
                    above = address - ea, index
                continue
            continue

        # Now we can return the index of the item that was the closest.
        res = None
        if best is not None:
            _, index = best
            if not (is_inner or is_case) and cfunc.treeitems[index].is_expr():
                F = lambda it: not it.is_expr() and it.ea != idaapi.BADADDR
                return next(internal.hexrays.ctree.climb(cfunc, index, F), index)
            res = index
        elif below is not None:
            _, res = below
        elif above is not None:
            _, res = above
        return res

    @classmethod
    def exactly(cls, cfunc, ea, itp):
        '''Return the index and location for the item at address `ea` of the decompiled function `cfunc` with the preciser specified by `itp`.'''
        index = cls.at(cfunc, ea, itp)
        if itp in cls.inversed:
            return index, cls.inversed[itp]
        elif cfunc.treeitems[index].op == idaapi.cit_switch and (itp & idaapi.ITP_CASE):
            return index, cls.caseindex(cfunc, index, itp)
        return index, itp

class mangled(object):
    """
    This class processes a mangled symbol in a number of
    ways. It is intended as a base class and provides
    general functionality to infer information from a
    mangled and demangled symbol.
    """

    # First we need a classmethod that can be used to identify the type
    # of mangled name that works independent of the disassembler version.
    @classmethod
    def __type_alternative__(cls, string):
        '''Return the type of the mangled `string` as either ``idaapi.MANGLED_DATA``, ``idaapi.MANGLED_CODE``, or ``idaapi.MANGLED_UNKNOWN``.'''
        string = idaapi.demangle_name(utils.string.to(string), 0x06000207)  # MNG_NOPOSTFC | MNG_PTRMASK | MNG_IGN_ANYWAY | MNG_IGN_JMP
        return cls.MANGLED_CODE if string[-1:] == ')' else cls.MANGLED_DATA if string else cls.MANGLED_UNKNOWN

    MANGLED_CODE, MANGLED_DATA, MANGLED_UNKNOWN = getattr(idaapi, 'MANGLED_CODE', 0), getattr(idaapi, 'MANGLED_DATA', 1), getattr(idaapi, 'MANGLED_UNKNOWN', 2)
    type = staticmethod(utils.fcompose(utils.string.to, idaapi.get_mangled_name_type)) if hasattr(idaapi, 'get_mangled_name_type') else __type_alternative__

    # Now a staticmethod that's the gateway to our disassembler api.
    decode = staticmethod(utils.fcompose(utils.fpack(utils.fmap(utils.fcompose(operator.itemgetter(0), utils.string.to), utils.fcompose(operator.itemgetter(1), int))), utils.funpack(idaapi.demangle_name2 if hasattr(idaapi, 'demangle_name2') else idaapi.demangle_name), utils.string.of))

    # This is a list of all of the types known by the disassembler's COMP_MS(1) compiler demangler.
    #itertools.chain(*(map(fmt, string.ascii_uppercase + string.digits) for fmt in ["{:s}".format, "_{:s}".format, "__{:s}".format]))
    _declaration_types = [
        'signed char',
        'char',
        'unsigned char',
        'short',
        'unsigned short',
        'int',
        'unsigned int',
        'long',
        'unsigned long',
        '__segment',
        'float',
        'double',
        'long double',
        'void',
        '__int8',
        'unsigned __int8',
        '__int16',
        'unsigned __int16',
        '__int32',
        'unsigned __int32',
        '__int64',
        'unsigned __int64',
        '__int128',
        'unsigned __int128',
        'bool',
        'char8_t',
        'char16_t',
        'char32_t',
        'wchar_t',
        'schar',
        'char',
        'uchar',
        'short',
        'ushort',
        'int',
        'uint',
        'long',
        'ulong',
        '__segment',
        'float',
        'double',
        'long double',
        'void',
        '__int8',
        'unsigned __int8',
        '__int16',
        'unsigned __int16',
        '__int32',
        'unsigned __int32',
        '__int64',
        'unsigned __int64',
        '__int128',
        'unsigned __int128',
        'bool',
        'char8_t',
        'char16_t',
        'char32_t',
        'wchar_t',
    ]

    _declaration_scopes = {
        'private:',
        'protected:',
        'public:',
        '[thunk]:',
        '[thunk]:private:',
        '[thunk]:protected:',
        '[thunk]:public:',
    }

    _declaration_specifiers = {
        '__declspec(dllimport)',    # "__imp_" prefix
        '__declspec(dllexport)',
        'declspec(dllimport)',
        'declspec(dllexport)',
        '`non-virtual thunk to\'',
        '`virtual thunk to\'',
        '`covariant return thunk to\'',
        'inline', 'virtual', 'explicit', 'static',
    }

    _declaration_conventions = {'__cdecl', '__pascal', '__thiscall', '__stdcall', '__fastcall', '__saveregs'}

    _declaration_operators = {
        'operator new':         'new',
        'operator delete':      'delete',
        'operator new[]':       'new_array',
        'operator delete[]':    'delete_array',

        'operator=':            'assign',
        'operator[]':           'subscript',
        'operator->':           'pointer',
        'operator->*':          'pointer_member',
        'operator,':            'comma',
        'operator()':           'call',

        'operator++':           'increment',
        'operator--':           'decrement',
        'operator+':            'add',
        'operator-':            'subtract',
        'operator*':            'multiply',
        'operator/':            'divide',
        'operator%':            'remainder',
        'operator<<':           'shiftleft',
        'operator>>':           'shiftright',

        'operator!':            'not',
        'operator==':           'equal',
        'operator!=':           'notequal',
        'operator<':            'less',
        'operator<=':           'lessequal',
        'operator>':            'greater',
        'operator>=':           'greaterequal',
        'operator<=>':          'spaceship',

        'operator&&':           'and',
        'operator||':           'or',

        'operator~':            'bnot',
        'operator&':            'band',
        'operator|':            'bor',
        'operator^':            'bxor',

        'operator+=':           'add_assign',
        'operator-=':           'subtract_assign',
        'operator*=':           'multiply_assign',
        'operator/=':           'divide_assign',
        'operator%=':           'remainer_assign',
        'operator<<=':          'shiftleft_assign',
        'operator>>=':          'shiftright_assign',

        'operator&=':           'band_assign',
        'operator|=':           'bor_assign',
        'operator^=':           'bxor_assign',

        # XXX: IDA's demangler seems to swap the operator symbols around, so
        #      we include both in case they decide to fix it or leave it as-is.
        'operator=!':           'notequal',
        'operator=<':           'lessequal',
        'operator=>':           'greaterequal',

        'operator=+':           'add_assign',
        'operator=-':           'subtract_assign',
        'operator=*':           'multiply_assign',
        'operator=/':           'divide_assign',
        'operator=%':           'remainer_assign',
        'operator=<<':          'shiftleft_assign',
        'operator=>>':          'shiftright_assign',

        'operator=&':           'band_assign',
        'operator=|':           'bor_assign',
        'operator=^':           'bxor_assign',
    }

    # Mapping containing the rules to transform the known backticked operator types.
    # XXX: Most of these are non-terminated and the full names depends on the typename.
    _declaration_backticks = {
        "`anonymous namespace'":                            'anonymous',
        "`base-instance'":                                  'base_instance',
        "`class constructor`":                              'constructor',
        "`class destructor`":                               'destructor',
        "`construction vtable for'":                        'construction_vtable_',
        "`copy constructor closure'":                       'copy_constructor_closure',
        "`copy-region-'":                                   'copy_region_',
        "`covariant return thunk to'":                      'covariant_return_',
        "`default constructor closure'":                    'constructor_closure',
        "`dynamic atexit destructor for '":                 'dynamic_atexit_',
        "`dynamic initializer for '":                       'initializer_',
        "`eh vector constructor iterator'":                 'eh::__vec_ctor',
        "`eh vector copy constructor iterator'":            'eh::__vec_copy',
        "`eh vector destructor iterator'":                  'eh::__vec_dtor',
        "`eh vector vbase constructor iterator'":           'eh::__vec_ctor_vb',
        "`eh vector vbase copy constructor iterator'":      'eh::__vec_copy_vb',
        "`global constructor keyed to'":                    'constructor_',
        "`global destructor keyed to'":                     'destructor_',
        "`guard variable for'":                             'guard_variable_',
        "`local static destructor helper'":                 'static_destructor_helper',
        "`local static guard'":                             'static_guard',
        "`local static thread guard'":                      'static_thread_guard',
        "`local vftable constructor closure'":              'vftable_constructor_closure',
        "`local vftable'":                                  'vftable',
        "`managed vector constructor iterator'":            'managed::__vec_ctor',
        "`managed vector copy constructor iterator'":       'managed::__vec_copy',
        "`managed vector destructor iterator'":             'managed::__vec_dtor',
        "`non-virtual thunk to'":                           'static_thunk_',
        "`omni callsig'":                                   'omni_callsig',
        "`placement delete[] closure'":                     'placement_delete_array_closure',
        "`placement delete closure'":                       'placement_delete_closure',
        "`scalar deleting destructor'":                     'scalar_deleting_destructor',
        "`static-initialization-fun'":                      'static_initialization',
        "`static-termination-fun'":                         'static_termination',
        "`string literal'":                                 'string',
        "`string'":                                         'string',
        "`template-parameter'":                             'template_parameter',
        "`template static data member constructor helper'": 'static_template_helper_constructor',
        "`template static data member destructor helper'":  'static_template_helper_destructor',
        "`temp-'":                                          'temp_',
        "`typeinfo for'":                                   'typeinfo_',
        "`typeinfo name for'":                              'typename_',
        "`typeof'":                                         'typeof',
        "`udt returning'":                                  'udt_returning',
        "`vbase destructor'":                               'vbase_destructor',
        "`vbtable'":                                        'vbtable',
        "`vcall'":                                          'vcall',
        "`vector constructor iterator'":                    '__vec_ctor',
        "`vector copy constructor iterator'":               '__vec_copy',
        "`vector deleting destructor'":                     '__vec_dtor',
        "`vector destructor iterator'":                     '__vec_dtor',
        "`vector vbase constructor iterator'":              '__vec_ctor_vb',
        "`vector vbase copy constructor iterator'":         '__vec_copy_vb',
        "`vftable'":                                        'vftable',
        "`virtual-base-instance'":                          'vbaseinstance',
        "`virtual-base-ptr'":                               'vbaseptr',
        "`virtual displacement map'":                       'vdispmap',
        "`virtual-fn-table-ptr-table'":                     'vfunctable_ptrt',
        "`virtual-fn-table-ptr'":                           'vfunctable_ptr',
        "`virtual thunk to'":                               'thunk_',
        "`vtable for'":                                     'vtable_',
        "`vtbl'":                                           'vtable',
        "`VTT for'":                                        'vtt_',

        # runtime-type information
        #"`RTTI ":                               'rtti_',
        "`RTTI Base Class Descriptor at ":      'rtti_base_descriptor_',
        "`RTTI Base Class Array'":              'rtti_base_array_',
        "`RTTI Class Hierarchy Descriptor'":    'rtti_descriptor',
        "`RTTI Complete Object Locator'":       'rtti_locator',

        # unknown
        "`__vdthk__'": '__vdthk__',

        # XXX: pragmas i guess?
        #"`adjustor{": '',
        #"`vtordisp{": '',
    }

    # These flags seem to be required on earlier versions of the disassembler.
    __required_flags = getattr(idaapi, 'MNG_IGN_ANYWAY', 0x02000000) | getattr(idaapi, 'MNG_IGN_JMP', 0x04000000)

    def __init__(self, symbol, mask, Ftransform=None):
        '''Initialize an object for the mangled `symbol` using the flags specified by `mask`.'''
        string, order, _, errors = self.__init_mangled__(symbol, mask, Ftransform)
        self.__duplicates__ = {} if errors else token.duplicates(string, order)

    def __init_mangled__(self, symbol, mask, Ftransform=None):
        '''Initialize an object for the mangled `symbol` using the flags specified by `mask`.'''
        self.__encoded = encoded = symbol
        attempt = encoded if self.type(encoded) == self.MANGLED_UNKNOWN else self.decode(encoded, self.__required_flags | mask)
        if not attempt:
            cls = self.__class__
            raise internal.exceptions.InvalidFormatError(u"{:s}(\"{:s}\", {:#x}{:s}) : Unable to demangle the specified symbol (type {:d}) using the disassembler.".format('.'.join([__name__, cls.__name__]), utils.string.escape(symbol, '"'), mask, '' if Ftransform is None else utils.string.kwargs({'Ftransform': utils.pycompat.fullname(Ftransform)}), self.type(symbol)))
        decoded = self.__extract_specifiers__(self.__extract_scope_(attempt))
        transformed = Ftransform(decoded) if Ftransform else decoded
        self.__decoded = transformed
        self.tokens = tokens = self.tokens[:] if hasattr(self, 'tokens') else []
        order, result, errors = token.parse(transformed, tokens)
        self.__tree__, self.__mangled = result, True if errors else False
        return transformed, order, result, errors

    def __extract_specifiers__(self, string, breaking_characters={string[-1:] for string in _declaration_specifiers if string[-1:] not in _string.ascii_letters}, specifier_tokens={string for string in _declaration_specifiers if string[-1:] in _string.ascii_letters}):
        '''Remove a declaration specifier "__declspec" from the beginning of the unmangled `string` if it exists.'''
        index, _ = next(token.indices(string, breaking_characters), (-1, None)) if len(breaking_characters) > 1 else (string.find(*breaking_characters), 1)

        point = 1 + index
        if string[:point] in self._declaration_specifiers:
            self.__declaration_specifier__ = string[:point]
            return string[point:].lstrip()

        # try the whitespace next...
        index = string.find(' ')
        if 0 <= index and string[:index] in self._declaration_specifiers:
            self.__declaration_specifier__ = string[:index]
            return string[index:].lstrip()

        # ...and then we give up.
        self.__declaration_specifier__ = ''
        return string

    def __extract_scope_(self, string):
        '''Remove a scope from the beginning of an unmangled `string` if it exists.'''
        point = 1 + string.find(': ')
        if string[:point] in self._declaration_scopes:
            self.__declaration_scope__ = string[:point]
            return string[point:].lstrip()

        self.__declaration_scope__ = ''
        return string

    @property
    def encoded(self):
        '''Return the mangled string before it was decoded.'''
        return self.__encoded

    @property
    def string(self):
        '''Return the decoded string after being demangled.'''
        return self.__encoded if self.__mangled else self.__decoded

    @property
    def scope(self):
        '''Return the scope of the decoded string after being demangled.'''
        return self.__declaration_scope__

    @property
    def specifier(self):
        '''Return the declaration specifier of the decoded string after being demangled.'''
        return self.__declaration_specifier__

    def has(self, index):
        '''Return whether the specified `index` contains tokens inside of it.'''
        return index in self.__tree__

    def branch(self, index):
        '''Return a list of the segments within the demangled string at the specified `index`.'''
        index, _ = index if isinstance(index, tuple) else (index, index)
        return self.__tree__.get(index, [])

    def name(self):
        '''Yield the name and a selection for the template parameters belonging to each component of the name from the decoded string.'''
        raise NotImplementedError

    def result(self):
        '''Return the type from the decoding string after being demangled.'''
        raise NotImplementedError

class function(mangled):
    """
    This class processes a mangled function name in a number of ways
    and is specific to the demangler that the disassembler provides.
    After the name has been demangled and lexed into its segments,
    some of the attributes about the demangled function can be inferred.

    This class does not implement a full parser (for performance reasons),
    or a full demangler to avoid having to maintain them for all of
    the compilers supported by the disassembler.
    """
    tokens = ['()', '<>', '[]', '{}', "`'", ' ', ',', '*', '&', ['::']]

    # Default flags that we'll use for demangling a function name.
    flags = [
        getattr(idaapi, 'MNG_NOPTRTYP', 0x00000007),    # fear, near, __ptr64 : no way to keep ptr64

        getattr(idaapi, 'MNG_ZPT_SPACE', 0x00400000),
        getattr(idaapi, 'MNG_SHORT_S', 0x00100000),     # signed int -> sint
        getattr(idaapi, 'MNG_SHORT_U', 0x00200000),     # unsigned int -> uint

        #getattr(idaapi, 'MNG_NOECSU', 0x00002000),     # class/struct/union/enum : decided to keep this.
        #getattr(idaapi, 'MNG_NOSTVIR', 0x00001000),    # static/virtual : decided to keep this.
        getattr(idaapi, 'MNG_NOTHROW', 0x00000800),
        getattr(idaapi, 'MNG_NOPOSTFC', 0x00000200),    # const suffix

        getattr(idaapi, 'MNG_NOCLOSUR', 0x00008000),    # __closure
        getattr(idaapi, 'MNG_NOUNALG', 0x00010000),     # __unaligned
        getattr(idaapi, 'MNG_NOMANAGE', 0x00020000),    # managed underscores
    ]

    # These operators have unnested spaces. So if we want to preserve parameter
    # information it's just easier to join them together into a single token.
    _declaration_operators_with_spaces = {
        'operator new':         'new',
        'operator delete':      'delete',
        'operator new[]':       'new_array',
        'operator delete[]':    'delete_array',
        'operator co_await':    'coro_await',

        ' *':                   'pointer_member',   # this is special, like "operator {type:s} *"
        'operator""':           'doublequote',      # this is another special-case, 'operator"" {type:s}'
    }

    # Add all of the known "basic" type operators...
    # FIXME: technically any kind of type can be declared after this and we really
    #        should be distinguishing the complex type for the operator first...
    _declaration_operators_with_spaces.update({"operator {:s}".format(_type) : '_'.join(['cast', _type.replace(' ', '_')]) for _type in mangled._declaration_types})

    # These operators will always return an error due to them using the same tokens
    # as a template which will be unbalanced without having a full parser. Thus this
    # dictionary is for identifying fixing the things that we know will error.
    _declaration_operators_with_errors = {

        # we expect these operators to have exactly one error.
        'operator->':           'pointer',
        'operator->*':          'pointermember',

        'operator<':            'less',
        'operator<=':           'lessequal',
        'operator>':            'greater',
        'operator>=':           'greaterequal',

        # these operators should always have two errors.
        'operator<<':           'shiftleft',
        'operator>>':           'shiftright',
        'operator<<=':          'shiftleftassign',
        'operator>>=':          'shiftrightassign',

        # just in case the demangler wants to switch these around.
        'operator=<<':          'shiftleftassign',

        'operator=>>':          'shiftrightassign',

        # this operator is...perfect.
        #'operator<=>':          'spaceship',
    }

    _declaration_qualified_operator = {' ' + qualifier : 1 + len(qualifier) for qualifier in {'const', 'volatile', '__unaligned', 'restrict', 'far', 'near', '*', '&'}}

    # Miscellaneous tuples that cache the different parts of a prototype.
    __cache_prototype = __cache_result_and_convention = __cache_parameters = ()
    __flags = functools.reduce(operator.or_, flags, getattr(idaapi, 'MNG_NOPTRTYP', 7))

    def __init__(self, mangled):
        if self.type(mangled) != self.MANGLED_CODE:
            cls = self.__class__
            raise internal.exceptions.InvalidTypeOrValueError(u"{:s}(\"{:s}\") : Unable to demangle the given string as a function due to it being a non-code type ({:d}).".format('.'.join([__name__, cls.__name__]), utils.string.escape(mangled, '"'), self.type(mangled)))

        # Figure out the default flags that are needed to demangle just the name. Some
        # compilers chosen by the disassembler will return None wihout the correct flags.
        MNG_IGN_JMP, MNG_NODEFINIT, MNG_NOECSU = (getattr(idaapi, attribute, default) for attribute, default in [('MNG_IGN_JMP', 0x04000000), ('MNG_NODEFINIT', 0x00000008), ('MNG_NOECSU', 0x00002000)])
        name_flags = functools.reduce(operator.or_, [MNG_IGN_JMP, MNG_NODEFINIT], self.__flags & 0x00F00000)

        # First we need to do a "test" demangle to determine if the "'" token has two
        # meanings. This only happens with the "`'" segments and always ends in "''".
        just_name = self.decode(mangled, name_flags)
        if not just_name:
            logging.info(u"{:s}(\"{:s}\") : Unable to demangle symbol using {:s}(\"{:s}\", {:#0{:d}x}).".format('.'.join([__name__, self.__class__.__name__]), utils.string.escape(mangled, '"'), '.'.join(item.__name__ for item in [idaapi, idaapi.demangle_name] if hasattr(item, '__name__')), utils.string.escape(mangled, '"'), name_flags, 2 + 8))
            just_name = self.__init__guess_name(mangled, self.__flags)
        if not just_name:
            raise internal.exceptions.InvalidFormatError(u"{:s}(\"{:s}\") : Unable to parse out the name from the demangled symbol returned by {:s}(\"{:s}\", {:#0{:d}x}).".format('.'.join([__name__, self.__class__.__name__]), utils.string.escape(mangled, '"'), '.'.join(item.__name__ for item in [idaapi, idaapi.demangle_name] if hasattr(item, '__name__')), utils.string.escape(mangled, '"'), self.__flags, 2 + 8))
        operator_string = 'operator'
        result = just_name.rfind(operator_string)
        index = result if result >= 0 else len(just_name)
        just_operator = just_name[index:]
        result = just_name.rfind(' ')
        index = result if result >= 0 else len(just_name)
        just_space = just_name[index:]

        # If we cleanly extracted the operator and it's in our dictionary of known
        # operators, then save its transformation so that we can replace it later.
        clean_operator = self._declaration_operators.get(just_operator, '')

        # Now we need to do some special-case checks for the single-quote meanings, operator
        # double-meaning for "<" or ">", operators with spaces, anything with expected errors.
        single_quote, double_quote = just_name.endswith("''"), just_operator.startswith('operator"" ')
        expected_errors = just_operator in self._declaration_operators_with_errors
        expected_spaces = just_operator in self._declaration_operators_with_spaces
        qualified_with_spaces = just_space in self._declaration_qualified_operator or (not any([single_quote, expected_spaces, single_quote, double_quote]) and just_operator.startswith(('operator ', 'operator"" ')))
        null_parameters = just_name[-1:] in {'{', '}'}

        # Before decoding, we need to build a dictionary of strings that we're
        # going to expect so that we can handle them during parsing.
        expected_operators = {}
        if expected_errors:
            expected_operators[just_operator] = "operator_{:s}".format(self._declaration_operators_with_errors[just_operator])
        if expected_spaces:
            expected_operators[just_operator] = "operator_{:s}".format(self._declaration_operators_with_spaces[just_operator])

        # We also need to specially handle the situation where quotes or unbalanced characters can
        # interfere with the name. We accomplish this by transforming the string prior to parsing.
        kwargs = {}
        if single_quote or double_quote:
            kwargs['Ftransform'] = functools.partial(self.__clean_quotes, len(just_operator) if double_quote else 0)
        elif expected_operators:
            kwargs['Ftransform'] = functools.partial(self.__clean_unbalanced, len(just_operator), expected_operators)
        elif null_parameters:
            kwargs['Ftransform'] = functools.partial(self.__clean_parameters, just_name[1 + just_name.rfind(' '):])
        elif qualified_with_spaces and not(self.__flags & MNG_NOECSU):
            kwargs['Ftransform'] = functools.partial(self.__guess_qualified_operator, just_operator)
        elif qualified_with_spaces and self.__flags & MNG_NOECSU:
            kwargs['Ftransform'] = functools.partial(self.__clean_qualified_operator, len(just_operator))

        # If we were able to extract the operator cleanly, then we can just
        # replace it. If we don't have a match, then it's definitely typed.
        elif clean_operator:
            kwargs['Ftransform'] = functools.partial(self.__clean_replacement, just_operator, "operator_{:s}".format(clean_operator))
        elif just_operator:
            pass    # FIXME: this should probably be implemented at some point.

        # That should be all of the special cases, so now we just
        # need to decode the mangled symbol and parse it.
        decoded, order, tree, errors = self.__init_mangled__(mangled, self.__flags, **kwargs)

        # If we encountered some errors, then complain about it so
        # that the user will know why we can't do shit with it.
        if errors:
            just_operator, target, segment = _, _, (left, right) = self.__init__busted_operator(decoded)
            expected_operators[just_operator] = decoded[left : right]
            Ftransform = functools.partial(self.__clean_segment, segment, "operator_{:s}{:s}".format(self._declaration_operators_with_errors[just_operator], target))
            decoded, order, tree, errors = self.__init_mangled__(mangled, self.__flags, Ftransform=Ftransform)
            self.__operator_target = just_operator, target

        # If there weren't any errors, then there isn't a special case and we should be fine.
        else:
            self.__operator_target = ()

        # If we still have an error, then it's because the prototype in unparsable (by us).
        if errors:
            cls = self.__class__
            logging.warning(u"{:s}(\"{:s}\") : Unable to parse the mangled string \"{:s}\" after it was decoded to \"{:s}\".".format('.'.join([__name__, cls.__name__]), utils.string.escape(mangled, '"'), utils.string.escape(mangled, '"'), utils.string.escape(decoded, '"')))

        # If we already figured out what operator it is, then store that too.
        self.__operator = just_operator if double_quote or expected_operators or qualified_with_spaces or clean_operator else ''

        # Identify any duplicate segments in case we need to translate this string.
        self.__duplicates__ = {} if errors else token.duplicates(decoded, order)

    def __init__guess_name(self, mangled, flags):
        '''Attempt to guess the function name from the decoded string specified by `mangled`.'''
        decoded = self.decode(mangled, flags)
        if not decoded:
            cls = self.__class__
            raise internal.exceptions.InvalidFormatError(u"{:s}(\"{:s}\", {:#x}) : Unable to demangle the specified symbol (type {:d}) using the disassembler.".format('.'.join([__name__, cls.__name__]), utils.string.escape(mangled, '"'), flags, self.type(mangled)))

        # We pre-parse all of the tokens, just so we can pass the tree directly
        # to extract.prototype and assume that it correctly figured out the name.
        order, result, errors = token.parse(decoded, self.tokens)
        result_and_convention, name, parameters, qualifiers = extract.prototype(result, decoded)

        # Now we should have the range and segments for the name. Unpack the
        # range and use it with the decoded string to return the proper name.
        (left, right), segments = name
        return decoded[left : right]

    def __init__busted_operator(self, decoded):
        '''Initialize the class for a typed operator in `decoded` which contains unbalanced symbols.'''
        reversed = decoded[::-1]

        # I realized during testing of the `extract` namespace, that it makes more sense to
        # do the tokenization in reverse, similar to the clockwise spiral rule, but figured
        # I could still get away with it since I wanted to iterate through the parameters
        # left-to-right for all types without having to hold onto a list. Now I'm realizing
        # that was a mistake. Oh well..
        order, rtree, errors = token.parse(reversed, [token[::-1] if len(token) > 1 else token for token in self.tokens])

        # Start at the last index and find the very first point that references
        # a segment in the tree. If none of them are in the tree, then we can
        # make an assumption where the operator is actually located.
        iterable = ((index, segment) for index, (_, segment) in enumerate(errors[::-1]))
        error_index = next((1 + index for index, (point, _) in iterable if point in rtree), 0)

        # The first item should definitely be a type specifier of some sort which is bounded
        # by "<>". Once we confirm that, then we can check to see if it's an error operator.
        iterable = ((index, reversed[left : right]) for index, (left, right) in enumerate(rtree.get(None, [])))
        index = next((1 + index for index, rstring in iterable if rstring[-1:] + rstring[:1] == '<>'), 0)
        if not(index):
            cls = self.__class__
            raise internal.exceptions.InvalidFormatError(u"{:s}.__init__busted_operator({!r}) : Unable to find a type specifier bounded with angle brackets at the end of the given string.".format('.'.join([__name__, cls.__name__]), decoded))
        rsegments = rtree[None][:index]

        # If we didn't find an error point within the tree, then we know that our operator
        # and its target are within the first layer of the tree and we can simply extract it.
        left, point = rsegments[-1]
        if not error_index:
            right, _ = rtree[None][index] if index < len(rtree[None]) else (len(reversed), None)
            operator, target = reversed[point : right][::-1], reversed[left : point][::-1]

        # Otherwise, this is probably a operator cast of some kind and we need to use
        # the determined error point as a pivot between the operator and its target.
        else:
            _, (error_point, _) = errors[-error_index]
            right, _ = rtree[error_point][0]
            operator, target = reversed[point : right][::-1], reversed[left : point][::-1]

        # Now unless our demangled type is seriously busted we should have
        # the segment containing the type that the operator is targeting.
        nsegment = len(decoded) - right, len(decoded) - left
        return operator, target, nsegment

    def __clean_quotes(self, operator_length, string):
        '''Return a transformed `string` with its single-quotes or double-quotes fixed using the given `operator_length`.'''
        dquote_string = 'operator"" '

        # if we found some double-quotes, then we'll just use "{}" to nest the type.
        if operator_length:
            left = string.rindex(dquote_string)
            if not(left >= 0):
                cls = self.__class__
                raise internal.exceptions.InvalidFormatError(u"{:s}.__clean_quotes({:d}, {!r}) : Unable to find the double-quote operator ({:s}) in the given decoded string.".format('.'.join([__name__, cls.__name__]), operator_length, string, dquote_string))
            middle, right = left + len(dquote_string), left + operator_length
            return string[:left] + 'operator""{' + string[middle : right] + '}' + string[right:]

        # otherwise we have single-quotes with two different semantics,
        # and we need to scan backwards to find it and then fix it.
        [operator, parameters] = string.rsplit("''", 1)
        index = operator.rindex("'")
        return operator[:index] + '{' + operator[1 + index:] + "}'" + parameters

    def __clean_unbalanced(self, operator_length, replacements, string):
        '''Return a transformed `string` with its unbalanced symbols replaced using `operator_length` and a dictionary of `replacements`.'''
        keyword = 'operator'
        left = string.rindex(keyword)
        if not(left >= 0):
            cls = self.__class__
            raise internal.exceptions.InvalidFormatError(u"{:s}.__clean_unbalanced({:d}, {!r}, {!r}) : Unable to find the index of keyword \"{:s}\" at the end of the decoded string.".format('.'.join([__name__, cls.__name__]), operator_length, replacements, string, keyword))
        elif not (string[max(0, left - 1) : left + len(keyword)] in {':operator', ' operator', 'operator'}):
            cls = self.__class__
            raise internal.exceptions.InvalidFormatError(u"{:s}.__clean_unbalanced({:d}, {!r}, {!r}) : Unable to find a valid operator ({!s}) at the end of the decoded string.".format('.'.join([__name__, cls.__name__]), operator_length, replacements, string, ', '.join("\"{:s}\"".format(utils.string.escape(keyword, '"')) for keyword in sorted({':operator', ' operator', 'operator'}))))
        right = left + operator_length
        return string[:left] + replacements[string[left : right]] + string[right:]

    def __clean_segment(self, segment, replacement, string):
        '''Return a transformed `string` with the specified `segment` replaced with `replacement`.'''
        left, right = segment
        return string[:left] + replacement + string[right:]

    def __clean_parameters(self, name, string):
        '''Return a transformed `string` with empty parameters added after the given prototype `name`.'''
        needs_parentheses = string[-len(name):] == name
        return string + '()' if needs_parentheses else string

    def __clean_qualified_operator(self, operator_length, string):
        keyword = 'operator'
        left = string.rindex(keyword)
        if not(left >= 0):
            cls = self.__class__
            raise internal.exceptions.InvalidFormatError(u"{:s}.__clean_qualified_operator({:d}, {!r}) : Unable to find the index of keyword \"{:s}\" at the end of the decoded string.".format('.'.join([__name__, cls.__name__]), operator_length, string, keyword))
        elif not(string[max(0, left - 1) : left + len(keyword)] in {':operator', ' operator', 'operator'}):
            cls = self.__class__
            raise internal.exceptions.InvalidFormatError(u"{:s}.__clean_qualified_operator({:d}, {!r}) : Unable to find a valid operator ({!s}) at the end of the decoded string.".format('.'.join([__name__, cls.__name__]), operator_length, string, ', '.join("\"{:s}\"".format(utils.string.escape(keyword, '"')) for keyword in sorted({':operator', ' operator', 'operator'}))))

        # We probably should walk backwards and tally up the qualifiers, but it's
        # easier to transform the entire operator with braces and eat the cost later.
        type = string[left + len(keyword) + 1 : left + operator_length]
        return string[:left] + "operator{{{:s}}}".format(type) + string[left + operator_length:]

    def __guess_qualified_operator(self, operator_name, string):
        keyword = 'operator'
        start = string.rindex(keyword)
        if not(start >= 0):
            cls = self.__class__
            raise internal.exceptions.InvalidFormatError(u"{:s}.__guess_qualified_operator({!r}, {!r}) : Unable to find the index of keyword \"{:s}\" at the end of the decoded string.".format('.'.join([__name__, cls.__name__]), operator_name, string, keyword))
        elif not(string[max(0, start - 1) : start + len(keyword)] in {':operator', ' operator', 'operator'}):
            cls = self.__class__
            raise internal.exceptions.InvalidFormatError(u"{:s}.__guess_qualified_operator({!r}, {!r}) : Unable to find a valid operator ({!s}) at the end of the decoded string.".format('.'.join([__name__, cls.__name__]), operator_name, string, ', '.join("\"{:s}\"".format(utils.string.escape(keyword, '"')) for keyword in sorted({':operator', ' operator', 'operator'}))))

        # FIXME: This is pretty inefficient since we're doing this twice, and we
        #        essentially repeat the exact same logic later for a third time.
        height, _, errors = token.parse(operator_name, self.tokens)
        if errors:
            cls = self.__class__
            raise internal.exceptions.InvalidFormatError(u"{:s}.__guess_qualified_operator({!r}, {!r}) : Error encountered while trying to parse the operator name ({!r}) with the given tokens ({:s}).".format('.'.join([__name__, cls.__name__]), operator_name, string, operator_name, ', '.join("\"{:s}\"".format(utils.string.escape(token, '"')) for token in sorted(self.tokens))))
        count = sum(1 for index, segment in height if index == 0)

        height, _, errors = token.parse(string, self.tokens)
        if errors:
            cls = self.__class__
            raise internal.exceptions.InvalidFormatError(u"{:s}.__guess_qualified_operator({!r}, {!r}) : Error encountered while trying to parse the specified string with the given tokens ({:s}).".format('.'.join([__name__, cls.__name__]), operator_name, string, ', '.join("\"{:s}\"".format(utils.string.escape(token, '"')) for token in sorted(self.tokens))))
        filtered_heights = [segment for index, segment in height if index == 0]
        point, right = filtered_heights.pop()
        parameters = string[point : right]
        if not(parameters[:1] + parameters[-1:] in {'()'}):
            cls = self.__class__
            raise internal.exceptions.InvalidFormatError(u"{:s}.__guess_qualified_operator({!r}, {!r}) : Error encountered while extracing the  parameters found in \"{:s}\" due to them not being parenthesized.".format('.'.join([__name__, cls.__name__]), operator_name, string, utils.string.escape(parameters, '"'),))

        target = string[start + len(keyword) + 1 : point]
        return string[:start] + "operator{{{:s}}}".format(target) + string[point:]

    def __clean_replacement(self, keyword, replacement, string):
        '''Return a transformed `string` with the specified `keyword` substituted by `replacement`.'''
        point = string.rindex(keyword)
        return string[:point] + replacement + string[point + len(keyword):]

    @property
    def __prototype_components(self):
        '''Return a cached tuple containing the extracted components of a function prototype.'''
        if self.__cache_prototype:
            return self.__cache_prototype
        result_and_convention, name, parameters, qualifiers = extract.prototype(self.__tree__, self.string)
        result = self.__cache_prototype = result_and_convention, name, parameters, qualifiers
        return result

    @property
    def qualifiers(self):
        '''Return a list of the qualifiers that follow the function prototype.'''
        _, _, _, qualifiers = self.__prototype_components
        return [self.string[left : right] for left, right in qualifiers]

    @property
    def __result_and_convention(self):
        '''Return a cached tuple containing the extracted components of the result and calling convention.'''
        if self.__cache_result_and_convention:
            return self.__cache_result_and_convention

        # Unpack the result and convention from the components of the prototype, and
        # extract the segment that contains the the very last token.
        result_and_convention, _, _, _ = self.__prototype_components
        result_untrimmed, convention_candidate = extract.ending(self.string, *result_and_convention)

        # If our ending token matches a convention exactly, then track its boundaries
        # and assign a tuple that splits up the result token from the convention segment.
        (left, right), segments = convention_candidate
        if not segments and self.string[left : right] in self._declaration_conventions:
            result_trimmed = extract.trimmed(self.string, *result_untrimmed)
            result = self.__cache_result_and_convention = result_trimmed, (left, right)
            return result

        # Otherwise, there is no convention and we store an empty segment for it.
        (left, right), _ = result_and_convention
        result = self.__cache_result_and_convention = result_and_convention, (right, right)
        return result

    @property
    def convention(self):
        '''Return the calling convention of the decoded string if available.'''
        _, (left, right) = self.__result_and_convention
        return self.string[left : right]

    @property
    def result(self):
        '''Return the result of the decoded string if available.'''
        result, _ = self.__result_and_convention
        return qualified_declaration_or_function_pointer(self.__tree__, self.string, *result)

    @property
    def name(self):
        '''Return a list for each name component from the decoding string containing both the name and segment for the component's template parameters.'''
        _, prototype_name, _, _ = self.__prototype_components
        return fullname(self.__tree__, self.string, *prototype_name)

    @property
    def operator(self):
        '''Return the operator for the decoded prototype if it describes one.'''
        if self.__operator:
            return self.__operator

        # Unpack the name and extract all of its components into a list.
        _, prototype_name, _, _ = self.__prototype_components
        components = [item for item in token.split(self.string, *prototype_name, tokens={'::'})]

        # If the number of components are less than 2, then we just need
        # to check that the last token is a known operator or not.
        if len(components) < 2:
            return self.__extract_operator(components) if components else ''

        # All we need to do is check if the last 2 components are exactly
        # the same. If they are, it's a constructor or a destructor.
        [namespace, method] = (self.string[left : right] for (left, right), _ in components[-2:])
        if namespace == method:
            return 'constructor'

        elif '~' + namespace == method:
            return 'destructor'

        return self.__extract_operator(components)

    def __extract_operator(self, components):
        '''Return the operator from the selections given by the list of `components` if available.'''
        if not components: return ''
        (left, right), items = components[-1]
        string = self.string[left : right]

        # If it's a known operator, then we can just return it.
        if string in self._declaration_operators:
            return string

        # If it's backticked then we can return that too.
        elif string[:1] + string[-1:] == "`'":
            return string

        # If it's backticked, but also braced then we return it as well.
        elif string[:1] in '`' and len(items) and (lambda string: string[:1] + string[-1:] in '{}')(string[slice(*items[-1])]):
            return string

        # Otherwise, it's nothing we know about and we use a string check.
        return string if string.startswith('operator') else ''

    def details(self):
        '''Return a tuple containing the unpacked details contained by the operator or backticked function name.'''
        operator_name = self.operator
        _, prototype_name, _, _ = self.__prototype_components
        (start, stop), segments = prototype_name
        iterable = (1 + index for index, (left, right) in enumerate(segments[::-1]) if self.string[left : right] == '::')
        index = next(iterable, 0)
        (_, point) = segments[-index] if index else (start, start)

        # Define a closure that pops off the operator from the name, and returns
        # a declaration fro the object that the operator belongs to.
        def guess_declaration(segments, count):
            adjusted = segments[:-count] if count else segments[:]
            beginning, selected_operator = extract.ending(self.string, (start, stop), adjusted, delimiters={'::'})
            (_, point), newsegments = beginning
            left, right = newsegments.pop() if newsegments else (start, start)
            if not(self.string[left : right] in {'::', ''}):
                cls, tokenized = self.__class__, [self.string[left : right] for left, right in token.segments(*prototype_name)]
                raise internal.exceptions.InvalidFormatError(u"{:s}.details() : Unable to find a valid delimiter ({!s}) in the selected segment {!s} ({!r}) of the tokenized string \"{:s}\".".format('.'.join([__name__, cls.__name__]), ', '.join(map("\"{:s}\"".format, ['::', ''])), "{:d}..{:d}".format(left, right), self.string[left : right], utils.string.escape(self.string, '"')))

            object = declaration_with_qualifiers(self.__tree__, self.string, (start, left), newsegments)
            return object, selected_operator

        # If there's no segments or operator name, then this is just a regular object.
        if not segments and not operator_name:
            object = declaration_with_qualifiers(self.__tree__, self.string, *prototype_name)
            return object,

        # If we're a backticked operator with a brace, then our operator is a
        # vcall or similar. So, we need the last 2 segments of the name...
        elif operator_name[:1] + operator_name[-1:] == '`}':
            [operator_name, braces] = segments[-2:]

            # The braces segment can simply be treated as ','-delimited parameters.
            iterable = extract.parameters(self.__tree__, self.string, braces)
            parameters = [self.string[left : right] for (left, right), _ in iterable]

            # We know the last 2 components are backticked and braced, so we
            # can simply skip back from it in order to extract the owning object.
            object, selected = guess_declaration(segments, 2)

            # Now we can just return a tuple prefixed with the operator.
            left, right = operator_name
            string = self.string[left : right]
            transformed = self._declaration_backticks[string] if string in self._declaration_backticks else ''
            operator_result = (string, transformed) if segments else (string, string)
            return operator_result, object, parameters

        # If it's a known operator, then this is likely parameterized with angles.
        elif operator_name in self._declaration_operators:
            [(left, right)] = segments[-1:] if segments else [(start, start)]
            object, selected = guess_declaration(segments, 0)

            transformed = self._declaration_operators[operator_name]
            operator_result = operator_name, "operator_{:s}".format(transformed)

            contents, ignored = self.string[left : right], {' ', ''}
            if contents[:1] + contents[-1:] == '<>':
                return operator_result, object, angle_parameters(self.__tree__, self.string, (left, right), self.__tree__.get(left, []))
            return operator_result, object, angle_parameters(self.__tree__, self.string, (right, right), [])

        # FIXME: This is a hack and should've been caught by the previous condition. The
        #        operator_name attribute used to return the known operator as listed in
        #        _declaration_operators instead of returning the entire operator string.
        elif any(operator_name[:hack] in self._declaration_operators for hack in map(functools.partial(operator.add, len('operator')), [1,2,3])):
            [(left, right)] = segments[-1:] if len(segments) else [(start, start)]
            object, selected = guess_declaration(segments, 1)

            iterable = (operator_name[:hack] for hack in map(functools.partial(operator.add, len('operator')), [3,2,1]) if operator_name[:hack] in self._declaration_operators)
            transformed = self._declaration_operators[next(iterable)]
            operator_result = operator_name, "operator_{:s}".format(transformed)

            contents, ignored = self.string[left : right], {' ', ''}
            if contents[:1] + contents[-1:] == '<>':
                return operator_result, object, angle_parameters(self.__tree__, self.string, (left, right), self.__tree__.get(left, []))
            return operator_result, object, angle_parameters(self.__tree__, self.string, (right, right), [])

        # FIXME: These operators_with_spaces are essentially a hack, since you can
        #        technically include any kind of complex type after the operator.
        elif operator_name in self._declaration_operators_with_spaces or operator_name in self._declaration_operators_with_errors:
            object, selected = guess_declaration(segments, 0)

            transformed = next(lookup[operator_name] for lookup in [self._declaration_operators_with_spaces, self._declaration_operators_with_errors] if operator_name in lookup)
            operator_result = (operator_name, "operator_{:s}".format(transformed)) if segments else (operator_name, operator_name)

            # FIXME: We really should be extracting the target type from these operators.
            if operator_name in self._declaration_operators_with_spaces:
                return operator_result, object, self._declaration_operators_with_spaces[operator_name], operator_name.split(' ', 1)[-1]

            elif operator_name in self._declaration_operators_with_errors:
                return operator_result, object, self._declaration_operators_with_errors[operator_name]

            elif ' ' in operator_name:
                return operator_result, object, operator_name.split(' ', 1)[-1]
            return operator_result, object, ''

        # Otherwise, it should be a transformed operator and we can extract details from the braces.
        elif self.__operator:
            [(_, stop), (point, right)] = segments[-2:] if len(segments) > 1 else [(start, start)] + segments[-1:]
            contents, ignored = self.string[point : right], {' ', ''}
            if not(contents[:1] + contents[-1:] == '{}'):
                cls = self.__class__
                raise internal.exceptions.InvalidFormatError(u"{:s}.details() : Error while trying to extract the details out of the selected braces {!s} ({!r}) of the tokenized string \"{:s}\".".format('.'.join([__name__, cls.__name__]), "{:d}..{:d}".format(point, right), contents, utils.string.escape(self.string, '"')))
            target = declaration_with_qualifiers(self.__tree__, self.string, (point + 1, right - 1), self.__tree__.get(point, []))
            object, selected = guess_declaration(segments, 1)
            return operator_name, object, target

        # Now we should probably handle the special-case for constructors and destructors.
        elif operator_name in {'constructor', 'destructor'}:
            object, selected = guess_declaration(segments, 0)
            return operator_name, object

        # If we have an operator, but it's only non-nested tokens, then there's no details.
        # FIXME: we're explicitly testing for "` (" operators here, which have details.
        elif operator_name:
            if not(operator_name[:1] + operator_name[-1:] in {"`'", "` "}):
                cls = self.__class__
                raise internal.exceptions.InvalidFormatError(u"{:s}.details() : Unable to verify the backticked operator name \"{:s}\" due to it not being surrounded with a valid pair ({!s}) from the tokenized string \"{:s}\".".format('.'.join([__name__, cls.__name__]), operator_name, ', '.join(map("\"{:s}\"".format, ["`'", "` "])), utils.string.escape(self.string, '"')))
            ignored, (start, stop) = {' '}, segments[-1] if segments else (stop, stop)
            nested = self.__tree__.get(start, [])

            (left, right), segments = prototype_name
            newsegments = [range for range in segments[:-1]]
            peek = operator.getitem(self.string, slice(*newsegments[-1])) if newsegments else ''
            point, _ = newsegments.pop() if peek == '::' else [newsegments.pop(), newsegments.pop()][-1] if peek == '()' else segments[-1]

            if all(self.string[left : right] in ignored for left, right in nested):
                candidate = self.string[start : stop]
                transformed = self._declaration_backticks[candidate] if candidate in self._declaration_backticks else ''
                operator_result = (operator_name, transformed) if transformed else (operator_name, operator_name)
                return operator_result, declaration_with_qualifiers(self.__tree__, self.string, (left, point), newsegments)

            # But if there are nested tokens, then we're likely braced and containing a type.
            (left, right) = nested[-1]
            brace = self.string[left : right]
            if not(brace[:1] + brace[-1:] in {'()', '{}', "`'", '[]'}):
                cls = self.__class__
                raise internal.exceptions.InvalidFormatError(u"{:s}.details() : Unable to verify the braced token \"{:s}\" due to it not being surrounded with a valid pair ({!s}) `from the tokenized string \"{:s}\".".format('.'.join([__name__, cls.__name__]), operator_name, ', '.join(map("\"{:s}\"".format, ["()", "{}", "`'", "[]"])), utils.string.escape(self.string, '"')))

            # FIXME: These are some terrible hacks that are probably incredibly unnecessary as
            #        I'm pretty certain that the `extract` namespace has a way to do this properly.

            (left, right), segments = prototype_name
            if newsegments and operator.getitem(self.string, slice(*newsegments[-1])) == '::':
                point, begin = newsegments.pop()
                end = begin
            elif 1 < len(newsegments) and operator.getitem(self.string, slice(*newsegments[-2])) == '::':
                _, end = newsegments.pop()
                point, begin = newsegments.pop()
            else:
                point, begin = segments[-1] if segments else (right, right)
                end = begin
            object = declaration_with_qualifiers(self.__tree__, self.string, (left, point), newsegments)

            candidate = self.string[begin : end]
            transformed = self._declaration_backticks[candidate] if candidate in self._declaration_backticks else ''
            operator_result = (operator_name, transformed) if transformed else (operator_name, operator_name)

            return operator_result, object, brace[1 : -1]

        # If there's no operator, then we need to check our name for what the user wants.
        [(point, right)] = segments[-1:]
        string = self.string[point : right]

        # If it's backticked, then the braces are within the backtick.
        if string[:1] + string[-1:] == "`'":
            ticked = self.__tree__.get(point, [])
            left, right = ticked[-1] if ticked else (right, right)
            iterable = extract.parameters(self.__tree__, self.string, (left, right)) if left != right else []
            object, selected = guess_declaration(segments, 1)
            method_range, method_segments = selected
            method_name = operator.getitem(self.string, slice(*method_range))
            [method_short_range] = method_segments[:1] if method_segments else [(left, left)]
            method_short = operator.getitem(self.string, slice(*method_short_range))
            transformed = self._declaration_backticks[method_short] if method_short in self._declaration_backticks else ''
            method_result = (method_name, transformed) if transformed else (method_name, method_name)
            return method_result, object, self.string[point : left] + "'", [self.string[left : right] for (left, right), _ in iterable]

        # If we got here, then there just aren't any details for us to extract.
        return ()

    def __repr__(self):
        '''Return the internal representation of the string that contains the function name.'''
        cls = self.__class__
        return "{!s} ({:s}) {!r}".format(cls, self.operator, self.string)

    @property
    def parameters(self):
        '''Yield each parameter of the decoded string as a list of name components and qualifiers.'''
        _, _, parameters, _ = self.__prototype_components
        start, _ = parameters
        return group_parameters(self.__tree__, self.string, parameters, self.__tree__.get(start, []))

class symbol(mangled):
    """
    This class processes a mangled symbol name for the
    data within a database. It provides functionality
    similar to the `function` class, but for data name
    rather than a function name.
    """
    tokens = ['()', '<>', '[]', '{}', "`'", ' ', ',', '*', '&', ['::']]

    # Default flags that we'll use for demangling a non-function name.
    flags = [
        getattr(idaapi, 'MNG_NOPTRTYP', 0x00000007),    # fear, near, __ptr64 : no way to keep ptr64

        getattr(idaapi, 'MNG_ZPT_SPACE', 0x00400000),
        getattr(idaapi, 'MNG_SHORT_S', 0x00100000),     # signed int -> sint
        getattr(idaapi, 'MNG_SHORT_U', 0x00200000),     # unsigned int -> uint

        #getattr(idaapi, 'MNG_NOECSU', 0x00002000),     # class/struct/union/enum : decided to keep this.
        #getattr(idaapi, 'MNG_NOSTVIR', 0x00001000),    # static/virtual : decided to keep this.
        getattr(idaapi, 'MNG_NOTHROW', 0x00000800),
        getattr(idaapi, 'MNG_NOPOSTFC', 0x00000200),    # const suffix

        getattr(idaapi, 'MNG_NOCLOSUR', 0x00008000),    # __closure
        getattr(idaapi, 'MNG_NOUNALG', 0x00010000),     # __unaligned
        getattr(idaapi, 'MNG_NOMANAGE', 0x00020000),    # managed underscores
    ]

    # random keywords that aren't worth anything other than unnecessary whitespace (really).
    _declaration_specifiers = {'enum ', 'struct ', 'union ', 'class ', 'const ', 'volatile ', 'static '}

    # Miscellaneous tuples for caching symbol segments.
    __cache_declaration = ()
    __flags = functools.reduce(operator.or_, flags, getattr(idaapi, 'MNG_NOPTRTYP', 7))

    def __init__(self, mangled):
        if self.type(mangled) != self.MANGLED_DATA:
            cls = self.__class__
            raise internal.exceptions.InvalidTypeOrValueError(u"{:s}(\"{:s}\") : Unable to demangle the given string as a symbol due to it being a non-data type ({:d}).".format('.'.join([__name__, cls.__name__]), utils.string.escape(mangled, '"'), self.type(mangled)))

        # Figure out the default flags that are needed to demangle just the name. Some
        # compilers chosen by the disassembler will return None wihout the correct flags.
        MNG_IGN_JMP, MNG_NODEFINIT, MNG_NOECSU = (getattr(idaapi, attribute, default) for attribute, default in [('MNG_IGN_JMP', 0x04000000), ('MNG_NODEFINIT', 0x00000008), ('MNG_NOECSU', 0x00002000)])
        name_flags = functools.reduce(operator.or_, [MNG_IGN_JMP, MNG_NODEFINIT], self.__flags & 0x00F00000)

        # First we need to do a "test" demangle to determine if the "'" token has two
        # meanings. This only happens with the "`'" segments and always ends in "''".
        just_name = self.decode(mangled, name_flags)
        if not just_name:
            raise internal.exceptions.InvalidFormatError(u"{:s}(\"{:s}\") : Unable to parse out the name from the demangled symbol returned by {:s}(\"{:s}\", {:#0{:d}x}).".format('.'.join([__name__, self.__class__.__name__]), utils.string.escape(mangled, '"'), '.'.join(item.__name__ for item in [idaapi, idaapi.demangle_name] if hasattr(item, '__name__')), utils.string.escape(mangled, '"'), self.__flags, 2 + 8))

        order, tree, errors = token.parse(just_name, self.tokens)

        # First check if the symbol includes a braced specifier at its ending.
        lastsegment = tree[None][-1] if tree.get(None) else (len(just_name), len(just_name))
        last = operator.getitem(just_name, slice(*lastsegment))
        if last[:1] + last[-1:] == '{}':
            declaration_and_name, brace_suffix = extract.braces(just_name, None, tree[None])

        else:
            declaration_and_name  = (0, len(just_name)), tree[None]
            brace_suffix = (len(just_name), len(just_name))

        # Transform the brace suffix length so that can be used to slice off the
        # braced elements from the decoded string.
        brace_length = len(just_name) - brace_suffix[0]
        Fbraced_transform = functools.partial(self.__transform_brace, brace_length)

        # Now we extract the last name component if it has one. This way if it
        # is backticked, we could transform it.
        _, lastsegment = extract.ending(just_name, *declaration_and_name, delimiters={'::'})
        last = just_name[slice(*lastsegment[0])]
        transformed = self._declaration_backticks.get(last, last)
        Fbackticked_transform = functools.partial(self.__transform_backtick, brace_length, last, transformed)

        # If our unmangled symbol has a braced specifier at its end and it
        # contains a backticked string that can be transformed, then we need to
        # apply both transformations starting with the backticked one first, and
        # then finishing with the braced name for the suffix.
        if brace_length and last != transformed:
            Ftransform = utils.fcompose(Fbackticked_transform, Fbraced_transform)
        elif last != transformed:
            Ftransform = Fbackticked_transform
        elif brace_length:
            Ftransform = Fbraced_transform
        else:
            Ftransform = utils.fidentity

        # That should be all of the special cases, so now we just
        # need to decode the mangled symbol and parse it.
        decoded, order, tree, errors = self.__init_mangled__(mangled, self.__flags, Ftransform=Ftransform)
        if errors:
            cls = self.__class__
            logging.warning(u"{:s}(\"{:s}\") : Unable to parse the mangled string \"{:s}\" after it was decoded to \"{:s}\".".format('.'.join([__name__, cls.__name__]), utils.string.escape(mangled, '"'), utils.string.escape(mangled, '"'), utils.string.escape(decoded, '"')))

        # Check if the unmangled string is braced, and cache its range so that
        # it can be explored by the instantiator.
        self.__declaration_and_name, self.__brace_suffix = extract.braces(decoded, None, tree[None])

    def __transform_backtick(self, bracelength, keyword, replacement, string):
        '''Replace the trailing keyword with the given `replacement` string.'''
        remaining, ignored = (string[:-bracelength], string[-bracelength:]) if bracelength else (string, '')
        point = remaining.rindex(keyword)
        return remaining[:point] + replacement + remaining[point + len(keyword):] + ignored

    def __transform_brace(self, bracelength, string):
        '''Transform a braced suffix to a string for a symbol name.'''
        remaining, braced = string[:-bracelength], string[-bracelength:]

        # FIXME: using the dollar-sign suffix for the specified implementation
        #        should be done exclusively by the unmangled.parsable function.
        if braced.startswith('{for `'):
            start, stop = len('{for `'), -len("'}")
            return remaining + '$' + braced[start : stop]

        # FIXME: if there are other brace types, then we need to handle them.
        elif braced.startswith('{'):
            return string

        return string

    @property
    def __declaration_components(self):
        '''Return a cached tuple containing the extracted components of a symbol declaration.'''
        if self.__cache_declaration:
            return self.__cache_declaration

        declaration, name = extract.declaration_and_name(self.string, *self.__declaration_and_name)

        # the name is a requirement... so if the range for the name is not
        # empty, then we have everything we need to return.
        if operator.ne(*name):
            result = self.__cache_declaration = declaration, name
            return result

        # otherwise, our name was in the declaration.
        (_, stop) = self.__brace_suffix
        (start, _), _ = declaration
        newdeclaration = (start, start), []
        result = self.__cache_declaration = newdeclaration, (start, stop)
        return result

    def __extract_specifiers__(self, string, breaking_characters={string[-1:] for string in _declaration_specifiers if string[-1:] not in _string.ascii_letters}, specifier_tokens={string for string in _declaration_specifiers if string[-1:] in _string.ascii_letters}):
        '''Remove a declaration specifier "__declspec" from the beginning of the unmangled `string` if it exists.'''
        return super(symbol, self).__extract_specifiers__(string, breaking_characters, specifier_tokens)

    @property
    def result(self):
        '''Return the declaration for the type of the symbol.'''
        declaration, name = self.__declaration_components
        return qualified_declaration_or_function_pointer(self.__tree__, self.string, *declaration)

    @property
    def name(self):
        '''Return a list for each name component from the decoding string containing both the name and segment for the component's template parameters.'''
        declaration, name = self.__declaration_components
        return fullname(self.__tree__, self.string, name, self.__tree__[None])

    def __repr__(self):
        '''Return the internal representation of the string that contains the function name.'''
        cls = self.__class__
        return "{!s} ({:s}) {!r}".format(cls, self.specifier.strip(), self.string)

class selection(object):
    """
    This class is a base class that stores a string, a tree, and a token
    selection. Implementors of this class can add methods to extract specific
    attributes from the token and return them to the user. It also implements
    the necessary abstractions so that it can be treated like a regular string.
    """
    def __init__(self, tree, string, range, segments):
        self.__tree__, self.__string__ = tree, string
        self.__selection__ = range, segments

    def select(self, type, selection):
        return type(self.__tree__, self.__string__, *selection)

    def descend(self, type, segment):
        (start, stop) = segment
        return type(self.__tree__, self.__string__, segment, self.__tree__.get(start, []))

    @property
    def tree(self):
        return self.__tree__

    @property
    def range(self):
        range, _ = self.__selection__
        return range

    @property
    def tokens(self):
        _, tokens = self.__selection__
        return tokens

    @property
    def segments(self):
        string, iterable = self.__string__, token.segments(*self.__selection__)
        return [string[left : right] for left, right in iterable]

    @property
    def string(self):
        (left, right), _ = self.__selection__
        return self.__string__[left : right]

    def __bool__(self):
        range, _ = self.__selection__
        return operator.ne(*range)

    def __str__(self):
        (left, right), _ = self.__selection__
        return self.__string__[left : right]

    def __repr__(self):
        cls = self.__class__
        return "{!s} {:s} : {!r}".format(cls, "{:d}..{:d}".format(*self.range), self.segments)

class name_component(selection):
    '''
    This class represents the individual component of a name. A
    name component contains a string that may be potentially
    followed by template parameters.
    '''
    @property
    def __correct_selection(self):
        (start, stop), segments = self.__selection__
        candidate = (left, right) = segments[-1] if len(segments) else (stop, stop)
        string = self.__string__[left : right]
        if not(operator.eq(*candidate) or string[:1] + string[-1:] in {'<>', "`'", "{}"}):
            cls, sortable = self.__class__, sorted({'<>', "`'", "{}"})
            raise internal.exceptions.InvalidFormatError(u"{:s}.__correct_selection() : Error trying to correct the selection {!s} due to it not surrounded by group{:s} {!s}.".format('.'.join([__name__, cls.__name__]), "{:d}..{:d}".format(*candidate) if left != right else "{:d}".format(left), '' if len(sortable) == 1 else 's', ', '.join(itertools.chain(map("\"{:s}\"".format, sortable[:-1]), ["or \"{:s}\"".format(*sortable[-1:])])) if len(sortable) > 1 else "\"{:s}\"".format(*sortable)))
        if len(segments) > 1:
            cls = self.__class__
            (left, right), parameters = extract.trimmed(self.__string__, (start, left), segments[-1:])
            logging.debug(u"{:s}: Trimmed the name ({:d}..{:d}) which resulted in it residing at {:d}..{:d} and followed by its parameters ({:s}).".format('.'.join([__name__, cls.__name__]), start, stop, left, right, ', '.join("{:d}..{:d}".format(*segment) for segment in parameters)))
            return (left, right), parameters
        return (start, stop), segments

    @property
    def name(self):
        (start, stop), segments = self.__selection__
        if len(segments) > 1:
            (start, stop), segments = self.__correct_selection

        # if everything was filtered out, then return the entire string.
        filtered = [(left, right) for left, right in segments if self.__string__[left : right] not in {' '}]
        if not filtered:
            return self.__string__[start : stop]

        # otherwise go ahead and use the filter if it contains anything.
        (point, _) = filtered[-1]
        if start < point:
            return self.__string__[start : point]
        return self.__string__[start : stop]

    @property
    def specifier(self):
        (start, stop), segments = self.__selection__
        if len(segments) <= 1:
            left, right = segments[-1] if segments else (stop, stop)
        else:
            _, segments = self.__correct_selection
            left, right = segments[-1] if segments else (stop, stop)

        # FIXME: if there's no name and the whole thing is a parameter, then this is not a specifier.
        string = self.__string__[left : right]
        return '' if (start, stop) == (left, right) and string[:1] + string[-1:] in {'<>'} else string

    @property
    def parameters(self):
        (start, stop), segments = self.__selection__
        string = self.__string__[start : stop]
        if not(segments or string):
            return self.descend(parameters, (stop, stop))
        elif string[-1] == '>':
            return self.descend(angle_parameters, segments[-1])
        elif string[-1] == '}':
            return self.descend(brace_parameters, segments[-1])

        # otherwise we passthrough here in order to return an empty paramters.
        # FIXME: this could probably be removed and still be safe (relatively).
        elif True:
            pass

        # none of the following parameter types are real.. they're only here as
        # a sorta placeholder for "potentially" supported parameter types.
        elif string[-1] == ']':
            return self.descend(bracket_parameters, segments[-1])
        elif string[-1] == ')':
            return self.descend(group_parameters, segments[-1])
        elif string[-1] == '\'' or string[-2:].strip() in '\'':
            return self.descend(quoted_parameters, segments[-1])
        return self.descend(parameters, (stop, stop))

class parameters(selection):
    __pairs__ = {}
    def __init__(self, tree, string, range, segments):
        super(parameters, self).__init__(tree, string, range, segments)
        self.__cache = [extract.trimmed(string, *selection) for selection in extract.parameters(tree, string, range, assertion=self.__pairs__)] if operator.ne(*range) else []

    @property
    def count(self):
        cache = self.cache

        # if there's a single element in the cache, with a 0-length range,
        # and no segments, then there are no parameters in our list.
        iterable = ((operator.eq(*range) and not(segments)) for range, segments in cache)
        if len(cache) in {0, 1} and all(iterable):
            return 0
        return len(self.cache)

    def __len__(self):
        return self.count

    @property
    def cache(self):
        return self.__cache

    def item(self, index):
        string, selection = self.__string__, self.cache[index]
        return self.select(qualified_declaration_or_function_pointer, selection)
    __getitem__ = item

    def __repr__(self):
        cls, string, iterable = self.__class__, self.__string__, (range for range, _ in self.cache)
        return "{!s} {:s} : ({:d}) {!r}".format(cls, "{:d}..{:d}".format(*self.range), self.count, [string[left : right] for (left, right) in iterable])

class angle_parameters(parameters): __pairs__ = {'<>'}
class group_parameters(parameters): __pairs__ = {'()'}
class bracket_parameters(parameters): __pairs__ = {'[]'}
class brace_parameters(parameters): __pairs__ = {'{}'}
class quoted_parameters(parameters): __pairs__ = {'`\''}

def qualified_declaration_or_function_pointer(tree, string, range, segments):
    (start, stop) = range
    selected = string[start : stop]
    constructor = function_pointer_with_qualifiers if selected and selected[-1:] == ')' else declaration_with_qualifiers
    return constructor(tree, string, range, segments)

class function_pointer_with_qualifiers(selection):
    ignored = {' '}
    def __init__(self, tree, string, range, segments):
        super(function_pointer_with_qualifiers, self).__init__(tree, string, range, segments)
        result, convention, parameters = extract.function_pointer(string, range, segments)
        self.__cache = result, convention, parameters
        start, _ = convention
        self.__cache_convention = convention, tree.get(start, [])

    @property
    def declaration(self):
        decl, _ = extract.qualifiers(self.__string__, *self.__selection__)
        (start, stop), _ = decl
        return self.__string__[start : stop]

    @property
    def result(self):
        (left, right), iterable = self.__cache_convention
        result, _, _ = self.__cache
        if left < right:
            return self.select(qualified_declaration_or_function_pointer, result)

        (left, right), segments = self.__selection__
        point, _ = segments[-1]
        if self.__string__[:point].endswith(' '):
            result, _ = extract.ending(self.__string__, (left, point), segments[:-1])
            return self.select(qualified_declaration_or_function_pointer, extract.trimmed(self.__string__, *result))

        result_untrimmed, _ = extract.ending(self.__string__, *result)
        (left, right), _ = result_untrimmed
        result = extract.trimmed(self.__string__, *result if left == right else result_untrimmed)
        return self.select(qualified_declaration_or_function_pointer, result)

    @property
    def parameters(self):
        _, _, parameters = self.__cache
        return self.descend(group_parameters, parameters)

    @property
    def convention(self):
        (left, right), _ = self.__cache_convention
        if left < right:
            convention, _, _ = extract.function_pointer_convention(self.__string__, *self.__cache_convention)
            return [self.__string__[left : right] for left, right in convention]
        return []

    @property
    def qualifiers(self):
        (left, right), iterable = self.__cache_convention
        if left < right:
            _, symbols, _ = extract.function_pointer_convention(self.__string__, *self.__cache_convention)
        else:
            symbols = []
        iterable = (self.__string__[left : right] for left, right in symbols)
        return [string for string in iterable if string not in self.ignored]

    @property
    def name(self):
        (left, right), iterable = self.__cache_convention
        if left < right:
            _, _, name = extract.function_pointer_convention(self.__string__, *self.__cache_convention)
        else:
            (left, right), segments = self.__selection__
            point, _ = segments[-1]
            _, name = extract.ending(self.__string__, (left, point), segments[:-1])
        return self.select(fullname, name)

class declaration_with_qualifiers(selection):
    ignored = {' '}
    __modifiers__ = {'class', 'struct', 'union', 'enum', 'signed', 'unsigned'}

    def __init__(self, tree, string, range, segments):
        super(declaration_with_qualifiers, self).__init__(tree, string, range, segments)
        start, stop = range

        # Use the string we selected to extract any trailing array elements.
        candidates = [(left, right) for left, right in extract.elements(string, range, segments)]
        (point, _) = candidates[0] if candidates else (stop, stop)
        self.__with_index = (point, stop), candidates

    @property
    def declaration(self):
        (start, stop), _ = self.__selection__
        return self.__string__[start : stop]

    @property
    def name(self):
        _, without_keyword = extract.keyword(self.__string__, *self.__correct_selection_for_array, keywords=self.__modifiers__)
        declaration_untrimmed, _ = extract.qualifiers(self.__string__, *without_keyword, qualifiers=self.__qualifiers__)
        declaration_trimmed = extract.trimmed(self.__string__, *declaration_untrimmed)
        return self.select(fullname, declaration_trimmed)

    @property
    def modifier(self):
        keyword, _ = extract.keyword(self.__string__, *self.__selection__, keywords=self.__modifiers__)
        return keyword

    @property
    def array(self):
        iterable = ((left, right) for left, right in token.segments(*self.__with_index))
        elements = (self.__string__[left : right] for left, right in iterable)
        return [string[+1 : -1] for string in elements]

    @property
    def __correct_selection_for_array(self):
        (left, right), elements = self.__with_index
        (start, stop), segments = self.__selection__
        return ((start, left), segments[:-len(elements)] if elements else segments)

    __qualifiers__ = {'const', 'volatile', 'throw()', 'throw(void)', 'noexcept', '(&)', '(*)', '(* const)'}
    @property
    def qualifiers(self):
        _, quals = extract.qualifiers(self.__string__, *self.__correct_selection_for_array, qualifiers=self.__qualifiers__)
        iterable = (self.__string__[left : right] for left, right in token.segments(*quals))
        return [string for string in iterable if string not in self.ignored]

class fullname(selection):
    delimiter = {'::'}
    def __init__(self, tree, string, range, segments):
        super(fullname, self).__init__(tree, string, range, segments)
        iterable = token.split(string, range, segments, self.delimiter)
        #self.__cache = [extract.trimmed(string, *selection) for selection in iterable]
        self.__cache = [selection for selection in iterable]

    @property
    def cache(self):
        return self.__cache

    @property
    def count(self):
        string, iterable = self.__string__, extract.name_and_template(self.__string__, *self.__selection__)
        return sum(1 for item in iterable)

    def item(self, index):
        cache = self.__cache[index]
        return self.select(name_component, cache)
    __getitem__ = item

    def name(self, index):
        (start, stop), _ = self.__cache[index]
        return self.__string__[start : stop]

class parseable(object):
    """
    This class is a base class that takes an unmangled string or instance of
    the `mangled` class and then pre-transforms all of its unique segments
    so that it can be rendered in a format that can be parsed by the disassembler
    if used as a name.

    Implementors of this class can then customize how to re-mangle an unmangled
    string so that it can be easier for a user to interpret or apply a regular
    expression to a mangled symbol name. The unique segments are cached with
    the intention that a transformation will only need to be calculated once.
    """

    # take the pair of tokens from the `function.tokens` set and turn it into
    # a O(1) lookup table that we can use to check if a string is cuddled.
    #pairs = {start : stop for start, stop in {'<>', '()', '[]', '{}', "`'"}}
    pairs = {token[:1] : token[-1:] for token in function.tokens if len(token) == 2}

    def __init__(self, string, mappings={}):
        copied = {original : transformed for original, transformed in mappings.items()}
        self.__cache__ = copied     # map of substrings to transformed substring
        self.__index__ = {}         # map of string indices to transformed substring

        # we're good friends with instances of the mangled class, because we
        # rely on it to ensure the nested parts are balanced and parseable.
        if isinstance(string, mangled):
            rendered, tree, duplicates = string.string, string.__tree__, string.__duplicates__
            self.__string__, self.__tree__, self.__duplicates__ = rendered, tree, duplicates

        # otherwise we just assume it's a string for the purposes of testing.
        else:
            order, tree, errors = token.parse(string, function.tokens)
            if errors:
                cls = self.__class__
                raise internal.exceptions.InvalidFormatError(u"{:s}({!r}, {!r}) : An error occurred while trying to process the duplicates from parsing the specified string.".format('.'.join([__name__, cls.__name__]), string, mappings))
            duplicates = token.duplicates(string, order)
            self.__string__, self.__tree__, self.__duplicates__ = string, tree, duplicates

        # now we can identify the unique segments from our duplicates. this should
        # greatly reduce the amount of processing work we'll have to do on the string.
        iterable = token.unique(duplicates)
        self.__unique__ = [segment for segment in iterable]

        # FIXME: the __cache_unique__ method should probably be exposed to the user
        #        in some way, and this class needs to be refactored so that an
        #        implementor of it can influence the way the string gets rendered.

    def __cache_unique__(self):
        '''Process all of the unique segments within the unmangled string and cache all transformed results.'''
        result = []
        for left, right in self.__unique__:
            substring = self.__string__[left : right]
            parsed = self.send(left, substring)
            result.append(parsed)
        return result

    def render(self):
        '''Render the current string in its parseable form using any cached segments.'''
        offset, result, string = 0, [], self.__string__
        for left, key, right in token.augment(None, self.__tree__.get(None, [])):
            offset += left

            # select the current segments and append them to our result.
            lstring, rstring = string[offset - left : offset], string[offset : offset + right]
            result.append(lstring)

            # use the current key to figure out the transformed substring via one of the caches.
            transformed = self.send(key, rstring)
            result.append(transformed)
            offset += right
        return ''.join(result)

    def send(self, index, substring):
        '''Return the prior transformed string for the `substring` at the specified `index`.'''
        table, cache = self.__index__, self.__cache__

        # if index is already in our table, then we can just use it. (fast-path)
        if index in table:
            return table[index]

        # if the substring already exists in our cache, then update all its
        # indices for the fastpath, and return the transformed substring.
        elif substring in cache:
            transformed = cache[substring]
            iterable = (segment for depth, segment in self.__duplicates__.get(index, []))
            [table.setdefault(left, transformed) for left, right in iterable]
            return cache[substring]

        # otherwise we check if we have an index for the string inside
        # the tree and figure out how we'll need to process/transform it.
        elif index in self.__tree__:
            cache[substring] = transformed = self.process_branch(index, substring)
            return transformed

        # there's nothing we can do with this string, so return it untransformed.
        return substring

    def __process_augmented(self, augmented, substring, separators={','}):
        '''Process the given `substring` using the `augmented` segments to split each of its tokens by `separators` and yield them.'''
        offset, result = 0, []
        for left, key, right in augmented:
            offset += left
            lstring, rstring = substring[offset - left : offset], substring[offset : offset + right]

            # if the key is in our tree, then it's worth checking the cache
            lstring and result.append(lstring)
            if key in self.__tree__:
                cached = self.__index__[key] if key in self.__index__ else self.__cache__[rstring] if rstring in self.__cache__ else rstring
                result.append(cached)

            # if we hit a separator, then check it against the cache and yield it.
            elif rstring in separators:
                yield ''.join(result)
                result = []

            # otherwise, there's nothing to do.
            elif rstring:
                result.append(rstring)
            offset += right

        # if there's anything left, then return it.
        offset < len(substring) and result.append(substring[offset:])
        if result:
            yield ''.join(result)
        return

    def process_nopair(self, index, substring, separators={','}):
        '''Process the uncuddled `substring` at the specified `index` split by the tokens in `separators`.'''
        if not(index in self.__tree__):
            cls = self.__class__
            raise internal.exceptions.InvalidParameterError(u"{:s}.process_nopair({:d}, {!r}, separators={!r}) : The specified index ({:d}) was not found in the tree for the currently parsed string.".format('.'.join([__name__, cls.__name__]), index, substring, separators, index))
        augmented = token.augment(index, self.__tree__[index])

        joined = self.__cache__[substring] if substring in self.__cache__ else ','.join(self.__cache__.get(item, item) for item in self.__process_augmented(augmented, substring, separators=separators))
        return self.__cache__.setdefault(substring, joined)

    def process_pair(self, index, substring, separators):
        '''Process the cuddled `substring` at the specified `index` split by the tokens in `separators`.'''
        if not(index in self.__tree__):
            cls = self.__class__
            raise internal.exceptions.InvalidParameterError(u"{:s}.process_pair({:d}, {!r}, separators={!r}) : The specified index ({:d}) was not found in the tree for the currently parsed string.".format('.'.join([__name__, cls.__name__]), index, substring, separators, index))
        augmented = token.augment(index, self.__tree__[index])
        pairs, stripped, uncuddled = self.__uncuddle_augmented_string(substring, augmented)

        # Once the characters cuddling the substring have been removed, update the
        # cache with the transformed string so we can avoid processing it again.
        transformed = self.__cache__[stripped] if stripped in self.__cache__ else ','.join(self.__cache__.get(item, item) for item in self.__process_augmented(uncuddled, stripped, separators=separators))
        self.__cache__[substring] = transformed = pairs[0] + transformed + pairs[-1]
        return transformed

    def process_branch(self, index, substring, separators={','}):
        '''Process the given `substring` at the specified `index` split by the tokens in `separators`.'''
        if self.pairs.get(substring[:1]) != substring[-1:]:
            transformed = self.process_nopair(index, substring, separators=separators)
        else:
            transformed = self.process_pair(index, substring, separators=separators)

        # After processing a branch, update all references to it in the index.
        iterable = (segment for depth, segment in self.__duplicates__.get(index, []))
        [self.__index__.setdefault(left, transformed) for left, right in iterable]
        return transformed

    def __uncuddle_augmented_string(self, string, augmented):
        '''Return a tuple composed of the grouping characters, the ungrouped `string`, and an iterable containing each `augmented` segment.'''
        begin, end = string[:+1], string[-1:]
        if end != self.pairs.get(begin):
            return '', string, (item for item in augmented)

        # otherwise we're safe to shave off the first and last characters.
        elif len(augmented) > 1:
            [(left, index, right)] = augmented[:+1]
            first = max(0, left - 1), index, right
            [(left, index, right)] = augmented[-1:]
            last = left, index, right - 1
            return begin + end, string[+1 : -1], itertools.chain([first], augmented[+1 : -1], [last])

        # if it's a single element, then tweak it a bit.
        elif augmented:
            [(left, index, right)] = augmented
            first, last = max(0, left - 1), max(0, right - 1)
            return begin + end, string[+1 : -1], (item for item in [(first, index, last)])

        # if there's nothing in our augmented list, then just trim the string.
        return begin + end, string[+1 : -1], (item for item in augmented)

    def __repr__(self):
        '''Return a multiple-line description of the attributes belonging to the object.'''
        res, cls, string = [], super(parseable, self).__repr__(), self.__string__

        res.append("length: {:d}".format(len(string)))
        res.append("nested: {:d}".format(len(self.__tree__)))
        res.append('')

        res.append("<unique segments> {:d}".format(len(self.__unique__)))
        token_table = {}
        for index, (left, right) in enumerate(self.__unique__):
            res.append("[{:d}] {:d} reference{:s} : {:d}..{:d} {!r}".format(index, len(self.__duplicates__[left]), '' if len(self.__duplicates__[left]) == 1 else 's', left, right, string[left : right]))
            token_table[string[left : right]] = left
        res.append('')

        res.append("<cached tokens> {:d}/{:d}".format(sum(1 for string, transformed in self.__cache__.items() if string != transformed), len(self.__cache__)))
        for index, string in enumerate(self.__cache__):
            transformed = self.__cache__[string]
            if string == transformed:
                pass

            elif string in token_table and any(left in self.__tree__ for left, right in self.__tree__[token_table[string]]):
                res.append("[{:d}] {!r}".format(index, string))
                res.append("[{:d}] -> {!r}".format(index, transformed))

            else:
                res.append("[{:d}] {!r} -> {!r}".format(index, string, transformed))
            continue
        return '\n'.join(itertools.chain([cls], res, ['']))

class name(object):
    """
    This namespace is responsible for performing different string operations on
    a mangled/demangled symbol name. This includes parsing of the name, or the
    stripping of any extraneous prefixes or suffixes. There are also some tools
    for returning the type of mangling (scheme) for the symbol, as the identity
    of the operator, or the classifical of the symbol at a specified address.

    When using the `name.demangle` function, its parameter specifies whether to
    demangle the full declaration of the symbol or just its name. If an integer
    or an iterable of integers is specified, these integers will be combined and
    passed directly along to the disassembler API.

    This namespace was mostly written by Claude with a few tweaks and renames
    from me.
    """

    __flags_declaration = [
        getattr(idaapi, 'MNG_ZPT_SPACE', 0x00400000),
        getattr(idaapi, 'MNG_NOCLOSUR',  0x00008000),
        getattr(idaapi, 'MNG_NOUNALG',   0x00010000),
        getattr(idaapi, 'MNG_NOMANAGE',  0x00020000),
        getattr(idaapi, 'MNG_NOPTRTYP', 0x00000007),
    ]

    __flags_name = [
        getattr(idaapi, 'MNG_IGN_JMP',   0x04000000),
        getattr(idaapi, 'MNG_NODEFINIT', 0x00000008),
        getattr(idaapi, 'MNG_ZPT_SPACE', 0x00400000),
        getattr(idaapi, 'MNG_SHORT_S',   0x00100000),
        getattr(idaapi, 'MNG_SHORT_U',   0x00200000),
    ]

    # tokens that we can use to parse an unmangled string.
    __unmangled_tokens__ = ['()', '<>', '[]', '{}', "`'", ' ', ',', '*', '&', ['::']]

    # prefixes to strip in order to get at the mangled name.
    __prefixes__ = [
        '__imp_load_',
        '__imp_stub_',
        '__imp__',
        '__imp_',
        '_imp_',
        '__delayLoadHelper2@',
        'j_'
    ]

    # regular expressions for different parts of the name.
    __regex_bare_function__ = re.compile(r'^(?:_|@)?[^@]+@@?\d+$')

    # Itanium operator table.
    __operator_itanium__ = {
        'nw': 'operator new',
        'na': 'operator new[]',
        'dl': 'operator delete',
        'da': 'operator delete[]',
        'ps': 'operator+',
        'ng': 'operator-',
        'ad': 'operator&',
        'de': 'operator*',
        'co': 'operator~',
        'pl': 'operator+',
        'mi': 'operator-',
        'ml': 'operator*',
        'dv': 'operator/',
        'rm': 'operator%',
        'an': 'operator&',
        'or': 'operator|',
        'eo': 'operator^',
        'aS': 'operator=',
        'pL': 'operator+=',
        'mI': 'operator-=',
        'mL': 'operator*=',
        'dV': 'operator/=',
        'rM': 'operator%=',
        'aN': 'operator&=',
        'oR': 'operator|=',
        'eO': 'operator^=',
        'ls': 'operator<<',
        'rs': 'operator>>',
        'lS': 'operator<<=',
        'rS': 'operator>>=',
        'eq': 'operator==',
        'ne': 'operator!=',
        'lt': 'operator<',
        'gt': 'operator>',
        'le': 'operator<=',
        'ge': 'operator>=',
        'ss': 'operator<=>',
        'nt': 'operator!',
        'aa': 'operator&&',
        'oo': 'operator||',
        'pp': 'operator++',
        'mm': 'operator--',
        'cm': 'operator,',
        'pm': 'operator->*',
        'pt': 'operator->',
        'cl': 'operator()',
        'ix': 'operator[]',
        'qu': 'operator?',
        'cv': 'operator<cast>',
        'li': 'operator""',
        'aw': 'co_await',
    }

    # Microsoft operator tables.
    __operator_microsoft_single__ = {
        '0': 'constructor',
        '1': 'destructor',
        '2': 'operator new',
        '3': 'operator delete',
        '4': 'operator=',
        '5': 'operator>>',
        '6': 'operator<<',
        '7': 'operator!',
        '8': 'operator==',
        '9': 'operator!=',
        'A': 'operator[]',
        'B': 'operator<cast>',
        'C': 'operator->',
        'D': 'operator*',
        'E': 'operator++',
        'F': 'operator--',
        'G': 'operator-',
        'H': 'operator+',
        'I': 'operator&',
        'J': 'operator->*',
        'K': 'operator/',
        'L': 'operator%',
        'M': 'operator<',
        'N': 'operator<=',
        'O': 'operator>',
        'P': 'operator>=',
        'Q': 'operator,',
        'R': 'operator()',
        'S': 'operator~',
        'T': 'operator^',
        'U': 'operator|',
        'V': 'operator&&',
        'W': 'operator||',
        'X': 'operator*=',
        'Y': 'operator+=',
        'Z': 'operator-=',
    }

    __operator_microsoft_underscored__ = {
        '0': 'operator/=',
        '1': 'operator%=',
        '2': 'operator>>=',
        '3': 'operator<<=',
        '4': 'operator&=',
        '5': 'operator|=',
        '6': 'operator^=',
        '7': 'vftable',
        '8': 'vbtable',
        '9': 'vcall',
        'A': 'typeof',
        'B': 'local static guard',
        'C': 'string',
        'D': 'vbase destructor',
        'E': 'vector deleting destructor',
        'F': 'default constructor closure',
        'G': 'scalar deleting destructor',
        'H': 'vector constructor iterator',
        'I': 'vector destructor iterator',
        'J': 'vector vbase constructor iterator',
        'K': 'virtual displacement map',
        'L': 'eh vector constructor iterator',
        'M': 'eh vector destructor iterator',
        'N': 'eh vector vbase constructor iterator',
        'O': 'copy constructor closure',
        'P': 'udt returning',
        'R': 'RTTI',
        'S': 'local vftable',
        'T': 'local vftable constructor closure',
        'U': 'operator new[]',
        'V': 'operator delete[]',
        'X': 'placement delete closure',
        'Y': 'placement delete[] closure',
    }

    __operator_microsoft_dunderscored__ = {
        'A': 'managed vector constructor iterator',
        'B': 'managed vector destructor iterator',
        'C': 'eh vector copy constructor iterator',
        'D': 'eh vector vbase copy constructor iterator',
        'E': 'dynamic initializer for',
        'F': 'dynamic atexit destructor for',
        'G': 'vector copy constructor iterator',
        'H': 'vector vbase copy constructor iterator',
        'I': 'managed vector copy constructor iterator',
        'J': 'local static thread guard',
        'K': 'operator ""',
        'L': 'co_await',
        'M': 'operator<=>',
    }

    # mangled kinds for code and data types.
    __itanium_code_kinds__ = frozenset()

    __itanium_data_kinds__ = {
        'V': (idaapi.FF_DATA, 'vtable'),
        'T': (idaapi.FF_DATA, 'vtt'),
        'I': (idaapi.FF_DATA, 'typeinfo for'),
        'S': (idaapi.FF_DATA, 'typeinfo name for'),
        'C': (idaapi.FF_DATA, 'construction vtable for'),
        'A': (idaapi.FF_DATA, 'template parameter object for'),
        'W': (idaapi.FF_CODE, 'thread-local wrapper routine for'),
        'H': (idaapi.FF_CODE, 'thread-local initialization routine for'),
        'h': (idaapi.FF_CODE, 'non-virtual thunk to'),
        'v': (idaapi.FF_CODE, 'virtual thunk to'),
    }

    __microsoft_code_kinds__ = frozenset({
        'vcall',
    })

    __microsoft_data_kinds__ = frozenset({
        'vftable',
        'vbtable',
        'local vftable',
        'string',
        'RTTI',
        'udt returning',
    })

    # labels for different itanium constructors/destructors
    __itanium_structor_labels__ = {
        'C1': 'complete',
        'C2': 'base',
        'C3': 'complete-allocating',
        'C4': 'complete',
        'C5': 'base',
        'CI1': 'complete-inheriting',
        'CI2': 'base-inheriting',
        'CI3': 'complete-inheriting',
        'D0': 'deleting',
        'D1': 'complete',
        'D2': 'base',
        'D4': 'complete',
        'D5': 'base',
    }

    # character sets for lexing.
    __numeric_characters__ = frozenset('0123456789')
    __hexadecimal_characters__ = frozenset('0123456789abcdefABCDEF')
    __alphaupper_characters__ = frozenset('ABCDEFGHIJKLMNOPQRSTUVWXYZ')
    __alphalower_characters__ = frozenset('abcdefghijklmnopqrstuvwxyz')

    # composite character sets.
    __microsoft_characters__ = frozenset(itertools.chain(__alphaupper_characters__, __alphalower_characters__))
    __itanium_characters__ = frozenset(itertools.chain(__numeric_characters__, __alphaupper_characters__))

    # the codes that follow a "T" in the declaration of a template parameter.
    __template_parameter_declarations__ = frozenset('ynktp')

    # the number of operands of each operator in an Itanium expression that
    # takes a fixed number of them, keyed by the code of that operator.
    __itanium_expression_arity__ = {code : arity for arity, codes in [
        (1, ['ps', 'ng', 'de', 'nt', 'co', 'ad', 'pp', 'mm', 'sz', 'az', 'tw', 'dl', 'da', 'te', 'nx', 'sp', 'sZ', 'gs', 'aw']),
        (2, ['pl', 'mi', 'ml', 'dv', 'rm', 'an', 'or', 'eo', 'ls', 'rs', 'eq', 'ne', 'aS', 'lt', 'gt', 'le', 'ge', 'ss', 'aa', 'oo', 'cm', 'pL', 'mI', 'mL', 'dV', 'rM', 'aN', 'oR', 'eO', 'lS', 'rS', 'ix', 'dx', 'ds', 'pm']),
        (3, ['qu', 'dX']),
    ] for code in codes}

    # the atbash body encodes a digit as "Z" for zero down to "Q" for nine.
    __precompiled_digits = {character : str(digit) for digit, character in enumerate('ZYXWVUTSRQ')}

    # These are our operator tables that are used for mapping unparsable
    # operators into parsable ones (slugs). We aim for semantics preservation.
    __operators__ = {
        'constructor':                                      'constructor',
        'destructor':                                       'destructor',

        'string':                                           'string',
        'typeof':                                           'typeof',
        'vftable':                                          'vftable',
        'vbtable':                                          'vbtable',
        'vtable':                                           'vftable',
        'vtt':                                              'vtt',
        'vcall':                                            'vcall',
        'co_await':                                         'co_await',

        'operator new':                                     'operator_new',
        'operator new[]':                                   'operator_new_array',
        'operator delete':                                  'operator_delete',
        'operator delete[]':                                'operator_delete_array',
        'placement delete closure':                         'placement_delete_closure',
        'placement delete[] closure':                       'placement_delete_array_closure',

        'udt returning':                                    'udt_returning',
        'virtual displacement map':                         'vdispmap',
        'copy constructor closure':                         'copy_constructor_closure',
        'default constructor closure':                      'default_constructor_closure',
        'dynamic atexit destructor for':                    'dynamic_atexit_',
        'dynamic initializer for':                          'initializer_',
        'scalar deleting destructor':                       'scalar_deleting_destructor',
        'vbase destructor':                                 'vbase_destructor',
        'vector constructor iterator':                      '__vec_ctor_iter',
        'vector copy constructor iterator':                 '__vec_copy_ctor_iter',
        'vector deleting destructor':                       '__vec_deleting_dtor',
        'vector destructor iterator':                       '__vec_dtor_iter',
        'vector vbase constructor iterator':                '__vec_vbase_ctor_iter',
        'vector vbase copy constructor iterator':           '__vec_vbase_copy_ctor_iter',

        'operator+':                                        'operator_add',
        'operator+=':                                       'operator_add_assign',
        'operator&&':                                       'operator_and',
        'operator=':                                        'operator_assign',
        'operator&':                                        'operator_band',
        'operator&=':                                       'operator_band_assign',
        'operator~':                                        'operator_bnot',
        'operator|':                                        'operator_bor',
        'operator|=':                                       'operator_bor_assign',
        'operator^':                                        'operator_bxor',
        'operator^=':                                       'operator_bxor_assign',
        'operator()':                                       'operator_call',
        'operator<cast>':                                   'operator_cast',
        'operator,':                                        'operator_comma',
        'operator--':                                       'operator_decrement',
        'operator/':                                        'operator_divide',
        'operator/=':                                       'operator_divide_assign',
        'operator==':                                       'operator_equal',
        'operator>':                                        'operator_greater',
        'operator>=':                                       'operator_greaterequal',
        'operator++':                                       'operator_increment',
        'operator<':                                        'operator_less',
        'operator<=':                                       'operator_lessequal',
        'operator ""':                                      'operator_literal',
        'operator""':                                       'operator_literal',
        'operator*':                                        'operator_multiply',
        'operator*=':                                       'operator_multiply_assign',
        'operator!':                                        'operator_not',
        'operator!=':                                       'operator_notequal',
        'operator||':                                       'operator_or',
        'operator->':                                       'operator_pointer',
        'operator->*':                                      'operator_pointer_member',
        'operator%':                                        'operator_remainder',
        'operator%=':                                       'operator_remainder_assign',
        'operator<<':                                       'operator_shiftleft',
        'operator<<=':                                      'operator_shiftleft_assign',
        'operator>>':                                       'operator_shiftright',
        'operator>>=':                                      'operator_shiftright_assign',
        'operator<=>':                                      'operator_spaceship',
        'operator[]':                                       'operator_subscript',
        'operator-':                                        'operator_subtract',
        'operator-=':                                       'operator_subtract_assign',
        'operator?':                                        'operator_ternary',

        'eh vector constructor iterator':                   'eh::__vec_ctor_iter',
        'eh vector copy constructor iterator':              'eh::__vec_copy_ctor_iter',
        'eh vector destructor iterator':                    'eh::__vec_dtor_iter',
        'eh vector vbase constructor iterator':             'eh::__vec_vbase_ctor_iter',
        'eh vector vbase copy constructor iterator':        'eh::__vec_vbase_copy_ctor_iter',

        'local static guard':                               'local::static_guard',
        'local static thread guard':                        'local::static_thread_guard',
        'local vftable':                                    'local::vftable',
        'local vftable constructor closure':                'local::vftable_constructor_closure',

        'managed vector constructor iterator':              'managed::__vec_ctor_iter',
        'managed vector copy constructor iterator':         'managed::__vec_copy_ctor_iter',
        'managed vector destructor iterator':               'managed::__vec_dtor_iter',

        'typeinfo for':                                     'typeinfo',
        'typeinfo name for':                                'typeinfo_name',
        'guard variable for':                               'guard_variable',
        'reference temporary for':                          'reference_temporary',
        'construction vtable for':                          'construction_vtable',
        'template parameter object for':                    'template_parameter_object',
        'transaction clone for':                            'transaction_clone',
        'thread-local initialization routine for':          'tls_init',
        'thread-local wrapper routine for':                 'tls_wrapper',

        # Now we can define all the mappings for the different thunk types.
        'non-virtual thunk to':                             'static_thunk',
        'virtual thunk to':                                 'thunk',
        'covariant return thunk to':                        'covariant_return',

        # All of the RTTI types supported by the Microsoft-mangling scheme.
        'RTTI':                                             'rtti',
        'RTTI Type Descriptor':                             'rtti_type_descriptor',
        'RTTI Base Class Array':                            'rtti_base_array',
        'RTTI Base Class Descriptor':                       'rtti_base_descriptor',
        'RTTI Class Hierarchy Descriptor':                  'rtti_hierarchy_descriptor',
        'RTTI Complete Object Locator':                     'rtti_locator',
    }

    __backticks__ = {
        "`anonymous namespace'":                            'anonymous',
        "`base-instance'":                                  'base_instance',
        "`class constructor`":                              'class_constructor',
        "`class destructor`":                               'class_destructor',
        "`construction vtable for'":                        'construction_vtable',
        "`copy constructor closure'":                       'copy_constructor_closure',
        "`copy-region-'":                                   'copy_region_',
        "`covariant return thunk to'":                      'covariant_return',
        "`default constructor closure'":                    'default_constructor_closure',
        "`dynamic atexit destructor for '":                 'dynamic_atexit_',
        "`dynamic initializer for '":                       'initializer_',
        "`eh vector constructor iterator'":                 'eh::__vec_ctor_iter',
        "`eh vector copy constructor iterator'":            'eh::__vec_copy_ctor_iter',
        "`eh vector destructor iterator'":                  'eh::__vec_dtor_iter',
        "`eh vector vbase constructor iterator'":           'eh::__vec_vbase_ctor_iter',
        "`eh vector vbase copy constructor iterator'":      'eh::__vec_vbase_copy_ctor_iter',
        "`global constructor keyed to'":                    'global_constructor_',
        "`global destructor keyed to'":                     'global_destructor_',
        "`guard variable for'":                             'guard_variable',
        "`local static destructor helper'":                 'local::static_destructor_helper',
        "`local static guard'":                             'local::static_guard',
        "`local static thread guard'":                      'local::static_thread_guard',
        "`local vftable constructor closure'":              'local::vftable_constructor_closure',
        "`local vftable'":                                  'local::vftable',
        "`managed vector constructor iterator'":            'managed::__vec_ctor_iter',
        "`managed vector copy constructor iterator'":       'managed::__vec_copy_ctor_iter',
        "`managed vector destructor iterator'":             'managed::__vec_dtor_iter',
        "`non-virtual thunk to'":                           'static_thunk',
        "`omni callsig'":                                   'omni_callsig',
        "`placement delete[] closure'":                     'placement_delete_array_closure',
        "`placement delete closure'":                       'placement_delete_closure',
        "`scalar deleting destructor'":                     'scalar_deleting_destructor',
        "`static-initialization-fun'":                      'static_initialization',
        "`static-termination-fun'":                         'static_termination',
        "`string literal'":                                 'string_literal',
        "`string'":                                         'string',
        "`template-parameter'":                             'template_parameter',
        "`template static data member constructor helper'": 'static_template_helper_constructor',
        "`template static data member destructor helper'":  'static_template_helper_destructor',
        "`temp-'":                                          'temp_',
        "`transaction clone for'":                          'transaction_clone',
        "`reference temporary for'":                        'reference_temporary',
        "`template parameter object for'":                  'template_parameter_object',
        "`thread-local initialization routine for'":        'tls_init',
        "`thread-local wrapper routine for'":               'tls_wrapper',
        "`typeinfo for'":                                   'typeinfo',
        "`typeinfo name for'":                              'typeinfo_name',
        "`typeof'":                                         'typeof',
        "`udt returning'":                                  'udt_returning',
        "`vbase destructor'":                               'vbase_destructor',
        "`vbtable'":                                        'vbtable',
        "`vcall'":                                          'vcall',
        "`vector constructor iterator'":                    '__vec_ctor_iter',
        "`vector copy constructor iterator'":               '__vec_copy_ctor_iter',
        "`vector deleting destructor'":                     '__vec_deleting_dtor',
        "`vector destructor iterator'":                     '__vec_dtor_iter',
        "`vector vbase constructor iterator'":              '__vec_vbase_ctor_iter',
        "`vector vbase copy constructor iterator'":         '__vec_vbase_copy_ctor_iter',
        "`vftable'":                                        'vftable',
        "`virtual-base-instance'":                          'vbaseinstance',
        "`virtual-base-ptr'":                               'vbaseptr',
        "`virtual displacement map'":                       'vdispmap',
        "`virtual-fn-table-ptr-table'":                     'vfunctable_ptrt',
        "`virtual-fn-table-ptr'":                           'vfunctable_ptr',
        "`virtual thunk to'":                               'thunk',
        "`vtable for'":                                     'vftable',
        "`vtbl'":                                           'vtable',
        "`VTT for'":                                        'vtt',

        # runtime-type information
        "`RTTI Type Descriptor'":                           'rtti_type_descriptor',
        "`RTTI Base Class Descriptor'":                     'rtti_base_descriptor',
        "`RTTI ":                                           'rtti_',
        "`RTTI Base Class Descriptor at ()'":               'rtti_base_descriptor_',
        "`RTTI Base Class Array'":                          'rtti_base_array',
        "`RTTI Class Hierarchy Descriptor'":                'rtti_hierarchy_descriptor',
        "`RTTI Complete Object Locator'":                   'rtti_locator',

        # unknown
        "`__vdthk__'": '__vdthk__',
        "`adjustor{}'": 'adjustor',
        "`vtordisp{}'": 'vtordisp',
    }

    __backtick_prefixes__ = [
        "`dynamic atexit destructor for '",
        "`RTTI Base Class Descriptor at ",
        "`dynamic initializer for '",
        "`RTTI ",
    ]

    # Store the glyphs that interfere with parsing an unmangled operator.
    __operator_glyphs__ = ['<=>', '<<=', '>>=', '->*', '<<', '>>', '<=', '>=', '->', '<', '>']

    @classmethod
    def demangle(cls, string, flags=False):
        """Demangle the specified `string` using the given `flags`.

        If the parameter `flags` is set to true, then it will return the full declaration.
        If the parameter `flags` is set to false, then it will return the demangled name.
        Otherwise, the `flags` will be reduced to an integer (if it isn't already) and used to demangle `string`.
        """
        undecorated = cls.stripped(string)
        if not undecorated:
            return ''

        # a precompiled-header symbol is not demangle-able by the disassembler, so
        # render it as its decoded build path.
        elif undecorated.startswith('__@@_PchSym_@') and cls.precompiled(string):
            path, tag, version = cls.precompiled(string)
            return path

        # The Microsoft throwinfo data symbols are not demangled by the regular
        # API, so we synthesize their rendering from embedded type.
        elif undecorated.startswith(('__TI', '__CT')) and mangled.microsoft.throwable(string):
            return mangled.microsoft.throwable_declaration(string, flags)

        # Figure out whether we're using one of the default flags.
        elif isinstance(flags, types.bool):
            flag = functools.reduce(operator.or_, cls.__flags_declaration if flags else cls.__flags_name, 0)

        # Or if we were given explicit flags that we need to use.
        else:
            flag = flags if isinstance(flags, types.integer) else functools.reduce(operator.or_, flags, 0)

        # Now we can actually demangle the undecorated string.
        Fdemangle_name = idaapi.demangle_name2 if hasattr(idaapi, 'demangle_name2') else idaapi.demangle_name
        if string.startswith(('__imp_', '_imp_')):
            res = Fdemangle_name(utils.string.to(string), flag)
        else:
            res = ''

        # If we have a demangled name, then go and return the undecorated one.
        if res:
            return utils.string.of(res) or ''
        return Fdemangle_name(utils.string.to(undecorated), flag) or ''

    # now we need to define the mappings and related things that we will use to
    # neutralize the glyphs that make unmangled strings hard to parse. we also
    # need to clearly define what is considered an unmangled operator.
    __regex_operator_keyword = re.compile(r'\boperator\s*')
    __regex_operator_spaces = re.compile(r'\boperator\s*""\s+(?=[A-Za-z_])')
    __neutralize_angles__ = {ord('<'): 0x01, ord('>'): 0x02}
    __neutralize_spaces__ = {ord(' '): 0x03, ord('\t'): 0x03, ord('\n'): 0x03}

    @classmethod
    def __operator_balanced(cls, string, range, depth):
        '''Return whether the text within `range` of the specified `string` closes at most `depth` angle brackets outside of its parentheses.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        level, nesting = 0, 0
        for character in string[start : stop]:

            # Skip the brackets in parentheses, such as those of a parameter
            # list, or a declarator like "(*)(char)" in a template argument.
            if character in '()':
                nesting += 1 if character == '(' else -1
            elif nesting > 0:
                continue
            elif character == '<':
                level += 1
            elif character == '>' and level <= -depth:
                return False
            elif character == '>':
                level -= 1
            continue
        return True

    @classmethod
    def __operator_glyph(cls, string, index, depth):
        '''Return the longest glyph of the operator at the given `index` of the specified `string` whose following text closes at most `depth` angle brackets.'''
        for glyph in cls.__operator_glyphs__:
            following = cls.__regex_operator_keyword.search(string, index + len(glyph))
            stop, _ = following.span() if following else (len(string), len(string))
            if string[index : index + len(glyph)] == glyph and cls.__operator_balanced(string, (index + len(glyph), stop), depth):
                return glyph
            continue
        return ''

    @classmethod
    def __unglyphed(cls, string):
        '''Return the specified `string` with the angle brackets of each operator glyph replaced so that only those of a template are paired.'''
        result, cursor, depth = [], 0, 0
        for match in cls.__regex_operator_keyword.finditer(string):
            start, stop = match.span()
            text = string[cursor : start]
            depth = max(0, depth + text.count('<') - text.count('>'))
            glyph = cls.__operator_glyph(string, stop, depth)
            result.append(string[cursor : stop])
            result.append(glyph.translate(cls.__neutralize_angles__))
            cursor = stop + len(glyph)
        result.append(string[cursor:])
        return ''.join(result)

    @classmethod
    def parse(cls, unmangled, tokens=__unmangled_tokens__):
        '''Return a tuple containing the specified `unmangled` string and the token tree parsed from it with the given `tokens`.'''
        string = unmangled

        # First we define a function for matching the whitespace that follows
        # an "operator" so that we can replace it with something to ignore.
        Funspace = lambda match: match.group().translate(cls.__neutralize_spaces__)

        # Start by unglyphing the unmangled string and then we can unspace it.
        unglyphed = cls.__unglyphed(string)
        unspaced = cls.__regex_operator_spaces.sub(Funspace, unglyphed)

        # Now that we've disposed of the hard characters, we can just parse it.
        if unspaced:
            order, tree, errors = token.parse(unglyphed, tokens)
        else:
            order, tree, errors = [], {}, []
        return string, tree

    @classmethod
    def stripped(cls, string):
        '''Strip all prefixes and suffixes that are unrelated to the unmangled `string`.'''
        string, changed = string or '', True
        while changed:
            changed = False
            while string[:1] == '.':
                string, changed = string[1:], True

            # go through all the prefixes until we actually find one.
            for prefix in cls.__prefixes__:
                if string.startswith(prefix):
                    string, changed = string[len(prefix):], True
                    break
                continue
            continue

        # strip the numeric suffix added by the disassembler to make it unique.
        trimmed = string.rstrip('0123456789')
        if trimmed == string:
            return string
        elif trimmed[-1:] == '_':
            return trimmed[:-1]
        return string

    @classmethod
    def __is_bare_function(cls, string):
        '''Return whether the name specified by `string` is a bare calling-convention decoration.'''
        if string and cls.__regex_bare_function__.match(string):
            res = cls.compiler(string)
        else:
            res = 0
        return True if res else False

    @classmethod
    def compiler(cls, string):
        '''Return the `idaapi.MT_` compiler constant for the mangling of the specified `string`.'''
        stripped = cls.stripped(string)
        if stripped and hasattr(ida, 'demangle_name'):
            signed = ida.demangle_name(None, stripped.encode('utf-8'), 0, idaapi.DQT_NAME_TYPE)
        else:
            signed = idaapi.ME_NOCOMP
        result = idaapi.as_uint32(signed)
        return 0 if result & 0x80000000 else result & idaapi.M_COMPILER

    @classmethod
    def scheme(cls, string):
        '''Return the type of mangling for the specified `string`.'''
        undecorated = cls.stripped(string)
        if not undecorated:
            return 'unknown'
        elif undecorated.startswith('__@@_PchSym_@'):
            return 'precompiled'
        elif undecorated.startswith(('__TI', '__CT')) and mangled.microsoft.throwable(string):
            return 'microsoft'
        elif undecorated.startswith('_R'):
            return 'rust'
        elif undecorated.startswith('_$s') or undecorated.startswith('$s') or undecorated.startswith('$S'):
            return 'swift'
        elif undecorated.startswith('?'):
            return 'microsoft'
        elif cls.__is_bare_function(undecorated):
            return 'bare'
        else:
            compiler = cls.compiler(undecorated)

        # Otherwise we fall back to the compiler detection from the demangler.
        if compiler in {idaapi.MT_MSCOMP, idaapi.MT_BORLAN, idaapi.MT_WATCOM}:
            return 'microsoft'
        elif compiler in {idaapi.MT_GNU, idaapi.MT_GCC3, idaapi.MT_VISAGE}:
            return 'itanium'
        elif undecorated.startswith('_Z') or undecorated.startswith('__Z'):
            return 'itanium'
        return 'unknown'

    @classmethod
    def precompiled(cls, string):
        '''Decode the precompiled-header build path, component tag, and version from the specified `string`.'''
        undecorated, prefix = cls.stripped(string), '__@@_PchSym_@'
        if not undecorated.startswith(prefix):
            return ()

        # the symbol is <prefix>@<version>@<body>@<tag>; peel the version, the
        # encoded body, and the plaintext tag out of the remainder.
        version, separator, rest = undecorated[len(prefix):].partition('@')
        body, separator, tag = rest.partition('@')
        if not separator:
            return ()

        # the body is an atbash cipher of the build path where an uppercase letter
        # marks a separator (the "Pcf" trigraph, "K", and "F" a backslash, "L" a
        # dot) or a digit ("Q" through "Z" as nine minus the letter), and a
        # lowercase letter is a literal path character.
        internal, decoded, index, length = cls.__precompiled_atbash(body), [], 0, len(body)
        while index < length:
            if internal[index : index + 3] == 'Pcf':
                decoded.append('\\')
                index += 3
            elif internal[index] in {'K', 'F'}:
                decoded.append('\\')
                index += 1
            elif internal[index] == 'L':
                decoded.append('.')
                index += 1
            elif internal[index] in cls.__precompiled_digits:
                decoded.append(cls.__precompiled_digits[internal[index]])
                index += 1
            else:
                decoded.append(internal[index])
                index += 1
            continue
        return ''.join(decoded), tag, version

    @classmethod
    def __precompiled_atbash(cls, string):
        '''Return the given `string` with each letter mapped to its reverse-alphabet position.'''
        result = []
        for character in string:
            if character in cls.__alphalower_characters__:
                result.append(chr(ord('z') - (ord(character) - ord('a'))))
            elif character in cls.__alphaupper_characters__:
                result.append(chr(ord('Z') - (ord(character) - ord('A'))))
            else:
                result.append(character)
            continue
        return ''.join(result)

    @classmethod
    def operator(cls, string):
        '''Decode the operator identity from the specified mangled `string`.'''
        undecorated = cls.stripped(string)
        if undecorated.startswith(('_Z', '__Z')):
            return cls.__itanium_operator(undecorated)
        if undecorated.startswith('?'):
            return cls.__microsoft_operator(undecorated)

        # the string is already demangled, so classify its leaf from the text.
        parsed, tree = cls.parse(string)
        verdict = unmangled.classify(parsed, tree)
        if not verdict:
            return 'plain', None

        # unpack the classification and return the classification and segment.
        kind, (left, right) = verdict
        if kind == 'cast':
            return 'cast', None
        elif kind == 'operator':
            return 'operator', parsed[left : right]
        return kind, kind

    @classmethod
    def structor(cls, string):
        '''Decode the constructor/destructor identity from the specified mangled `string`.'''
        undecorated = cls.stripped(string)
        if undecorated.startswith(('_Z', '__Z')):
            return cls.__itanium_structor_identity(undecorated)
        elif undecorated.startswith('?'):
            return cls.__microsoft_structor_identity(undecorated)

        # the string is already demangled, so classify its leaf from the text.
        parsed, tree = cls.parse(string)
        verdict = unmangled.classify(parsed, tree)
        if verdict and verdict[0] in {'constructor', 'destructor'}:
            return verdict[0], None
        return ()
    constructor = destructor = structor

    @classmethod
    def thunk(cls, string):
        '''Decode the thunk identity from the specified mangled `string`.'''
        undecorated = cls.stripped(string)
        if undecorated.startswith(('_Z', '__Z')):
            return cls.__itanium_thunk(undecorated)
        elif undecorated.startswith('?'):
            return cls.__microsoft_thunk(undecorated)
        return ()

    @classmethod
    def is_template(cls, string):
        '''Return whether the specified mangled `string` is a template specialization.'''
        undecorated = cls.stripped(string)
        if not undecorated:
            return False
        elif undecorated.startswith(('_Z', '__Z')):
            return cls.__itanium_is_template(undecorated)
        elif undecorated.startswith('?'):
            return cls.__microsoft_is_template(undecorated)
        return False

    @classmethod
    def classify(cls, string):
        '''Classify the mangled `string` and return it as a tuple.'''
        if not string:
            return 'unknown', idaapi.FF_UNK, 'unknown'

        # strip all of the symbol's decorations and hand it to the classifier
        # corresponding to its mangling scheme.
        undecorated = name.stripped(string)
        if not undecorated:
            return 'unknown', idaapi.FF_UNK, 'unknown'
        elif undecorated[0] == '?':
            return cls.__classify_microsoft(idaapi.BADADDR, string)
        elif undecorated.startswith(('__TI', '__CT')) and mangled.microsoft.throwable(string):
            subkind, number, typed = mangled.microsoft.throwable(string)
            return 'microsoft', idaapi.FF_DATA, subkind
        elif undecorated.startswith('_Z') or undecorated.startswith('__Z'):
            return cls.__classify_itanium(idaapi.BADADDR, string)
        elif undecorated.startswith('_R'):
            return 'rust', idaapi.FF_CODE, 'rust-symbol'
        elif undecorated.startswith('_$s') or undecorated.startswith('$s') or undecorated.startswith('$S'):
            return 'swift', idaapi.FF_CODE, 'swift-symbol'
        elif undecorated.startswith('__@@_PchSym_@'):
            return 'precompiled', idaapi.FF_DATA, 'precompiled'
        elif cls.__is_bare_function(undecorated):
            return 'bare', idaapi.FF_CODE, 'function'
        return 'unknown', idaapi.FF_UNK, 'unknown'

    @classmethod
    def __classify_itanium(cls, ea, string):
        '''Classify the given Itanium-mangled `string` at the address specified by `ea`.'''
        undecorated = cls.stripped(string)
        remaining = undecorated[3:] if undecorated.startswith('__Z') else undecorated[2:]
        if remaining.startswith('GV'):
            flag, label = idaapi.FF_DATA, 'guard variable for'
        elif remaining.startswith('GR'):
            flag, label = idaapi.FF_DATA, 'reference temporary for'
        elif remaining.startswith('GTt'):
            flag, label = idaapi.FF_CODE, 'transaction clone for'
        elif remaining.startswith('T') and len(remaining) > 1 and remaining[1] in cls.__itanium_data_kinds__:
            flag, label = cls.__itanium_data_kinds__[remaining[1]]
        elif remaining.startswith('T') and remaining[1 : 2] == 'c':
            flag, label = idaapi.FF_CODE, 'covariant return thunk to'
        else:
            flag = label = None

        # a recognized data or thunk prefix maps its decoding to the fine slug.
        if label is not None:
            return 'itanium', flag, cls.__operators__.get(label, label)

        # an operator or structor leaf identifies a code symbol regardless of
        # the address, so decode it and map its decoding to the fine slug.
        kind, operator = cls.__itanium_operator(string)
        if kind == 'cast':
            operator = 'operator<cast>'
        if kind in {'cast', 'operator', 'constructor', 'destructor', 'special', 'template-operator'}:
            slug = cls.__operators__.get(operator, 'function')
            return 'itanium', idaapi.FF_CODE, slug

        # if we were given a bunk address, then we have no way to figure out its
        # data type. But, we know how it's encoded and for what, so return that.
        if ea == idaapi.BADADDR:
            return 'itanium', idaapi.FF_UNK, 'encoded'

        # we don't have any lexing capabilities, so we can just go ahead and
        # check the flags at the given address to figure out what to return.
        itemflags = internal.interface.address.flags(ea, idaapi.MS_CLS)
        if itemflags == idaapi.FF_CODE:
            return 'itanium', idaapi.FF_CODE, 'function'
        elif itemflags == idaapi.FF_DATA:
            return 'itanium', idaapi.FF_DATA, 'data'
        elif itemflags == idaapi.FF_UNK:
            pass
        return 'itanium', idaapi.FF_UNK, 'encoded'

    @classmethod
    def __classify_microsoft(cls, ea, string):
        '''Classify the Microsoft-mangled `string` from its mangled operator encoding.'''
        undecorated = cls.stripped(string)
        prototype = undecorated.endswith('Z') or mangled.microsoft._function_class_(undecorated)[0] == 'ok'
        if undecorated.startswith('??'):
            kind, operator = cls.__microsoft_operator(string)

            # map an operator, conversion, or special-name decoding to its slug,
            # keeping the hyphenated spelling when missing from the table.
            key = 'operator<cast>' if kind == 'cast' else operator
            if key is None:
                slug = None
            else:
                hyphenated = operator.replace(' ', '-') if operator else 'cast'
                slug = cls.__operators__.get(key, hyphenated)

            # an RTTI structure refines its coarse slug using the
            # subtype that the mangled encoding already decodes.
            if operator == 'RTTI':
                decoded = mangled.microsoft.rtti(string)
                subtype = decoded[0] if decoded else None
                slug = cls.__operators__.get(subtype, slug)

            if kind == 'special' and operator in cls.__microsoft_data_kinds__:
                return 'microsoft', idaapi.FF_DATA, slug or 'special'
            elif kind == 'special' and operator in cls.__microsoft_code_kinds__:
                return 'microsoft', idaapi.FF_CODE, slug or 'special'
            elif not prototype:
                if kind == 'template-function':
                    label = 'data'
                else:
                    label = slug or 'data'
                return 'microsoft', idaapi.FF_DATA, label
            elif kind == 'template-function':
                return 'microsoft', idaapi.FF_CODE, 'function'
            elif kind == 'special':
                return 'microsoft', idaapi.FF_CODE, slug or 'special'
            elif kind == 'cast':
                return 'microsoft', idaapi.FF_CODE, slug
            elif kind == 'template-operator':
                return 'microsoft', idaapi.FF_CODE, slug
            return 'microsoft', idaapi.FF_CODE, slug or kind
        elif prototype:
            return 'microsoft', idaapi.FF_CODE, 'function'
        return 'microsoft', idaapi.FF_DATA, 'data'

    @classmethod
    def __itanium_operator(cls, string):
        '''Decode the operator identity from the itanium encoding in the specified mangled `string`.'''
        kind, label, body, index = cls.__itanium_unqualified_name(name.stripped(string))
        return kind, label

    @classmethod
    def __itanium_structor_identity(cls, string):
        '''Decode the constructor/destructor identity from the specified Itanium-mangled `string`.'''
        kind, label, body, index = cls.__itanium_unqualified_name(name.stripped(string))
        if kind in {'constructor', 'destructor'}:
            token = body[index : index + 3] if body[index + 1 : index + 2] == 'I' else body[index : index + 2]
            return kind, cls.__itanium_structor_labels__.get(token)
        return ()

    @classmethod
    def __thunk_number(cls, body, index, length):
        '''Return the number in the thunk specified by `body` from the given `index` up to `length`.'''
        negative = body[index : index + 1] == 'n'
        start = scan = index + 1 if negative else index
        while scan < length and body[scan] in cls.__numeric_characters__:
            scan += 1

        # if we scanned back to the beginning, then there isn't anything here.
        if scan == start:
            return None, index

        # use the string to decode the slice into an integer and return it.
        value = int(body[start : scan])
        if negative:
            return -value, scan
        return +value, scan

    @classmethod
    def __thunk_call_offset(cls, body, index, length):
        '''Return the call offset of the thunk specified by `body` from the given `index` up to `length`.'''
        character = body[index : index + 1]
        if character == 'h':
            value, index = cls.__thunk_number(body, index + 1, length)
            if value is None or body[index : index + 1] != '_':
                return [], index
            return [value], index + 1
        elif character != 'v':
            return [], index

        # decode the first thunk number.
        first, index = cls.__thunk_number(body, index + 1, length)
        if first is None or body[index : index + 1] != '_':
            return [], index

        # decode the second thunk number.
        second, index = cls.__thunk_number(body, index + 1, length)
        if second is None or body[index : index + 1] != '_':
            return [], index

        # return both of them and the index following them.
        return [first, second], index + 1

    @classmethod
    def __itanium_thunk(cls, string):
        '''Decode the thunk identity from the specified Itanium-mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated.startswith(('_Z', '__Z')):
            return ()

        # if it's not a thunk, then return a failure.
        body = undecorated[3:] if undecorated.startswith('__Z') else undecorated[2:]
        if body[:1] != 'T':
            return ()

        # figure out whether it's a virtual or non-virtual thunk.
        introducer, length = body[1 : 2], len(body)
        if introducer in {'h', 'v'}:
            offsets, index = cls.__thunk_call_offset(body, 1, length)
            if offsets and introducer == 'h':
                return 'non-virtual', tuple(offsets)
            elif offsets:
                return 'virtual', tuple(offsets)
            return ()

        # if it's a covariant thunk, get both the offsets and combine them.
        elif introducer == 'c':
            first, index = cls.__thunk_call_offset(body, 2, length)
            second, index = cls.__thunk_call_offset(body, index, length)
            if first and second:
                return 'covariant', tuple(first + second)
            return ()
        return ()

    @classmethod
    def __itanium_is_template(cls, string):
        '''Return whether the specified Itanium-mangled `string` is a template specialization.'''
        body = cls.__itanium_name_body(name.stripped(string))
        if body:
            return True if cls.__itanium_template_extent(body) else False
        return False

    @classmethod
    def __itanium_name_body(cls, string):
        '''Return the body of the name from the specified Itanium-mangled `string`.'''
        body = string[3:] if string.startswith('__Z') else string[2:]
        if body[:2] in {'GV', 'GR'}:
            return ''

        # if this name is data-special, then there is no body.
        elif body[:1] == 'T' and body[1 : 2] in cls.__itanium_data_kinds__:
            flag, kind = cls.__itanium_data_kinds__[body[1 : 2]]

            # a data-special name has no body when its data-kind is a plain data
            # flag, so blank the body for those kinds and keep it otherwise.
            body = '' if flag == idaapi.FF_DATA else body

        # if there is a thunk offset, then go ahead and skip past it.
        if body[:1] == 'T' and body[1 : 2] in {'h', 'v', 'c'}:
            index, length = 2, len(body)
            while index < length:
                position = scan = index + 1 if body[index : index + 1] == 'n' else index
                while scan < length and body[scan] in cls.__numeric_characters__:
                    scan += 1

                # if we got an underscore, then we can skip it and continue.
                if scan > position and body[scan : scan + 1] == '_':
                    index = scan + 1
                else:
                    break
                continue
            body = body[index:]

        # if there is a local-name (entity), then we can skip past it.
        if body[:1] == 'Z':
            body = cls.__skip_local_entity(body)

        # strip out the first character if this is an internal-linkage name.
        if body[:1] == 'L':
            body = body[1:]
        return body

    @classmethod
    def __itanium_template_extent(cls, body):
        '''Return a 2-tuple containing the segment for the template-arguments from the specified Itanium-mangled name body.'''

        # A nested name skips the qualifiers of its member function (and the
        # "H" of an explicit object parameter) before its first component.
        index, terminal_only = (1, False) if body.startswith('N') else (0, True)
        while body[index : index + 1] in {'r', 'V', 'K', 'R', 'O', 'H'}:
            index += 1
        index += 2 if body[index : index + 2] == 'St' else 0
        length, extent = len(body), ()
        while index < length and body[index] != 'E':
            character = body[index]
            if character in cls.__numeric_characters__:
                following = cls.__skip_source_name(body, index)
            elif character == 'S':
                following = cls.__skip_substitution(body, index)
            elif character == 'T':
                following = cls.__skip_template_parameter(body, index)
            elif character == 'W' and body[index + 1 : index + 2] and (body[index + 1] == 'P' or body[index + 1] in cls.__numeric_characters__):
                index, extent = cls.__skip_source_name(body, index + 2 if body[index + 1] == 'P' else index + 1), ()
                continue
            elif character == 'U' and body[index + 1 : index + 2] == 'l':
                index, extent = cls.__skip_closure(body, index), ()
                if terminal_only:
                    break
                continue
            elif character == 'U' and body[index + 1 : index + 2] == 't':
                following = cls.__skip_unnamed_type(body, index)
            elif body[index : index + 2] == 'cv':
                following = cls.__skip_conversion(body, index)
            elif cls.__skip_operator_name(body, index) > index:
                following = cls.__skip_itanium_abi_tags(body, cls.__skip_operator_name(body, index))
            elif character == 'C' and body[index + 1 : index + 2] == 'I':
                following = cls.__skip_encoding_name(body, index + 3)
            elif character in {'C', 'D'} and body[index + 1 : index + 2] and (body[index + 1] in cls.__numeric_characters__ or character == 'D' and body[index + 1] == 'I'):
                following = index + 2
            elif character == 'I':
                index, extent = cls.__skip_template_group(body, index), ()
                continue
            else:
                index, extent = index + 1, ()
                if terminal_only:
                    break
                continue

            # now we can skip the template group if at all necessary.
            stop = cls.__skip_template_group(body, following) if body[following : following + 1] == 'I' else following
            index, extent = stop, () if stop == following else (following, stop)

            # if we're returning only the termina, then exit the loop now.
            if terminal_only:
                break
            continue
        return extent

    @classmethod
    def __itanium_unqualified_name(cls, string):
        '''Return the location of the unqualified-name from the specified Itanium-mangled `string`.'''
        default, body = (~idaapi.FF_DATA, 0), string[3:] if string.startswith('__Z') else string[2:]

        # figure out which "special" type it is and return its location.
        if body.startswith('GV'):
            return 'special', 'guard variable for', body, 0
        elif body.startswith('GR'):
            return 'special', 'reference temporary for', body, 0
        elif body[:1] != 'T':
            pass
        elif cls.__itanium_data_kinds__.get(body[1 : 2], default)[0] == idaapi.FF_DATA:
            flag, kind = cls.__itanium_data_kinds__[body[1]]
            return 'special', kind, body, 0

        # it there is a thuk offset, then we just need to skip past it.
        if body[:1] == 'T' and body[1 : 2] in {'h', 'v', 'c'}:
            index, length = 2, len(body)
            while index < length:
                position = scan = index + 1 if body[index : index + 1] == 'n' else index
                while scan < length and body[scan] in cls.__numeric_characters__:
                    scan += 1

                # if we got an underscore, then we can skip it and continue.
                if scan > position and body[scan : scan + 1] == '_':
                    index = scan + 1
                else:
                    break
                continue
            body = body[index:]

        # if we hit a local-name (entity), then move on past it.
        if body[:1] == 'Z':
            body = cls.__skip_local_entity(body)

        # if the name is nested, then skip any qualifiers it may have.
        is_nested = True if body.startswith('N') else False
        nested = body[1:] if is_nested else ''
        while nested[:1] in {'r', 'V', 'K', 'R', 'O', 'H'}:
            nested = nested[1:]
        body = nested if is_nested else body

        # now we enter a loop to walk past all the path components.
        index, length = 0, len(body)
        while index < length:
            character = body[index]
            if character == 'E':
                break
            elif character in cls.__numeric_characters__:
                index = cls.__skip_template_group(body, cls.__skip_source_name(body, index))
                if is_nested:
                    continue
                break
            elif character == 'S':
                scoped = is_nested or body[index : index + 2] == 'St'
                index = cls.__skip_template_group(body, cls.__skip_substitution(body, index))
                if scoped:
                    continue
                break
            elif character == 'T':
                index = cls.__skip_template_group(body, cls.__skip_template_parameter(body, index))
                if is_nested:
                    continue
                break
            elif character == 'W' and body[index + 1 : index + 2] and (body[index + 1] == 'P' or body[index + 1] in cls.__numeric_characters__):
                index = cls.__skip_source_name(body, index + 2 if body[index + 1] == 'P' else index + 1)
                continue
            elif character == 'I':
                index = cls.__skip_template_group(body, index)
                if is_nested:
                    continue
                break
            elif character == 'U' and body[index + 1 : index + 2] == 'l':
                index = cls.__skip_closure(body, index)
                if is_nested:
                    continue
                break
            elif character == 'U' and body[index + 1 : index + 2] == 't':
                index = cls.__skip_unnamed_type(body, index)
                if is_nested:
                    continue
                break
            elif character == 'C' and index + 1 < length and body[index + 1] in cls.__numeric_characters__:
                return 'constructor', 'constructor', body, index
            elif character == 'C' and index + 1 < length and body[index + 1] == 'I':
                return 'constructor', 'constructor', body, index
            elif character == 'D' and index + 1 < length and body[index + 1] in cls.__numeric_characters__:
                return 'destructor', 'destructor', body, index
            elif body[index : index + 2] in cls.__operator_itanium__:
                key = body[index : index + 2]
                operator = cls.__operator_itanium__[key]
                if operator == 'operator<cast>':
                    return 'cast', None, body, index
                following = cls.__skip_itanium_abi_tags(body, cls.__skip_operator_name(body, index))
                if body[following : following + 1] == 'I':
                    return 'template-operator', operator, body, index
                return 'operator', operator, body, index
            break
        return 'plain', None, body, index

    @classmethod
    def __skip_itanium_abi_tags(cls, body, index):
        '''Skip the Itanium ABI-tags in the specified `body` from the given `index`.'''
        length = len(body)
        while body[index : index + 1] == 'B':
            scan = index + 1
            while scan < length and body[scan] in cls.__numeric_characters__:
                scan += 1

            # if we didn't find any integers, then we can abort the loop.
            if scan == index + 1:
                break

            # otherwise, we can decode the integer and try the next iteration.
            index = scan + int(body[index + 1 : scan])
        return index

    @classmethod
    def __skip_source_name(cls, body, index):
        '''Skip the template name in the specified `body` from the given `index`.'''
        length, start = len(body), index
        while index < length and body[index] in cls.__numeric_characters__:
            index += 1

        # if we didn't find any integers to decode, then abort.
        if index == start:
            return start

        # decode the length from the body, and then scan for numbers.
        index += int(body[start : index])
        while index < length and body[index] == 'B':
            next = index + 1
            while next < length and body[next] in cls.__numeric_characters__:
                next += 1

            # if we didn't find any, then we can abort.
            if next == index + 1:
                break

            # otherwise, we can decode the integer and try the next iteration.
            index = next + int(body[index + 1 : next])
        return index

    @classmethod
    def __skip_template_parameter(cls, body, index):
        '''Skip the template-parameter in the specified `body` from the given `index`.'''
        length, index = len(body), index + 1
        if body[index : index + 1] in {'s', 't', 'T', 'p', 'l'}:
            index += 1

        # scan past any itanium-characters from the specified index.
        while index < length and body[index] in cls.__itanium_characters__:
            index += 1

        # if we hit an underscore, then we can skip past it.
        if body[index : index + 1] == '_':
            return index + 1
        return index

    @classmethod
    def __skip_substitution(cls, body, index):
        '''Skip the substitution-token in the specified `body` from the given `index`.'''
        character, length = body[index + 1 : index + 2], len(body)
        if character == '_':
            return index + 2

        # if we found any itanium characters, then we can skip past them.
        elif character in cls.__itanium_characters__:
            index += 1
            while index < length and body[index] in cls.__itanium_characters__:
                index += 1
            return index + 1
        return index + 2

    @classmethod
    def __skip_template_group(cls, body, index):
        '''Skip the template argument group in the specified `body` from the given `index`.'''
        length = len(body)
        if index >= length or body[index] != 'I':
            return index

        # now we skip each parameter from the template argument group.
        index += 1
        while index < length and body[index] != 'E':

            # A requires-clause is an expression that the group's "E" closes.
            if body[index] == 'Q':
                return cls.__skip_enclosed_expression(body, index + 1)

            # Otherwise each argument of the group is skipped in turn.
            skip = cls.__skip_argument(body, index)
            index = index + 1 if skip <= index else skip
            continue
        return index + 1 if index < length else index

    @classmethod
    def __skip_to_expression_sentinel(cls, body, index):
        '''Skip to the expression sentinel in the specified `body` from the given `index`.'''
        length = len(body)
        while index < length and body[index] != 'E':
            skip = cls.__skip_argument(body, index)
            index = index + 1 if skip <= index else skip
        return index + 1 if index < length else index

    @classmethod
    def __skip_enclosed_expression(cls, body, index):
        '''Skip the expression in the specified `body` from the given `index` up to and including the "E" that closes it.'''
        point = cls.__skip_expression(body, index)

        # An expression of a known form is followed by its terminator.
        if point > index and body[point : point + 1] == 'E':
            return point + 1

        # An expression of an unknown form is skipped up to the next "E".
        return cls.__skip_to_expression_sentinel(body, index)

    @classmethod
    def __skip_expression(cls, body, index):
        '''Skip the expression in the specified `body` from the given `index`, or return -1 when its form is not one that is known.'''
        character, code = body[index : index + 1], body[index : index + 2]

        # A literal is skipped like an argument, and a template parameter or a
        # parameter of the function is a reference which an "_" closes.
        if character == 'L':
            return cls.__skip_argument(body, index)
        elif character == 'T':
            return cls.__skip_template_parameter(body, index)
        elif code == 'fp' and body[index + 2 : index + 3] == 'T':
            return index + 3
        elif code == 'fp' or code == 'fL' and body[index + 2 : index + 3] in cls.__numeric_characters__:
            point = body.find('_', index + 2)
            return point + 1 if point > index else -1
        elif code in {'fl', 'fr'}:
            return cls.__skip_expressions(body, index + 4, 1)
        elif code in {'fL', 'fR'}:
            return cls.__skip_expressions(body, index + 4, 2)
        elif code in {'pp', 'mm'} and body[index + 2 : index + 3] == '_':
            return cls.__skip_expressions(body, index + 3, 1)
        elif code in cls.__itanium_expression_arity__:
            return cls.__skip_expressions(body, index + 2, cls.__itanium_expression_arity__[code])
        elif code in {'st', 'at', 'ti'}:
            return cls.__skip_argument(body, index + 2)
        elif code in {'cv', 'sc', 'dc', 'cc', 'rc'}:
            point = cls.__skip_argument(body, index + 2)
            if code == 'cv' and body[point : point + 1] == '_':
                return cls.__skip_expression_list(body, point + 1)
            return cls.__skip_expressions(body, point, 1)
        elif code in {'cl', 'il'}:
            return cls.__skip_expression_list(body, index + 2)
        elif code == 'tl':
            return cls.__skip_expression_list(body, cls.__skip_argument(body, index + 2))
        elif code in {'nw', 'na'}:
            return cls.__skip_new_expression(body, index + 2)
        elif code == 'so':
            return cls.__skip_subobject(body, index + 2)
        elif code == 'sP':
            point = cls.__skip_to_expression_sentinel(body, index + 2)
            return point if body[point - 1 : point] == 'E' else -1
        elif code == 'cp':
            return cls.__skip_expression_list(body, index + 2)
        elif code == 'di':
            return cls.__skip_expressions(body, cls.__skip_source_name(body, index + 2), 1)
        elif code == 'mc':
            point = cls.__skip_expression(body, cls.__skip_argument(body, index + 2))
            point += 1 if point >= 0 and body[point : point + 1] == 'n' else 0

            # The offset is a number that we skip up to its terminator.
            while 0 <= point < len(body) and body[point] in cls.__numeric_characters__:
                point += 1
            return point + 1 if point >= 0 and body[point : point + 1] == 'E' else -1
        elif code == 'rq':
            return cls.__skip_requirements(body, index + 2)
        elif code == 'rQ':
            point = index + 2
            while 0 <= point < len(body) and body[point] != '_':
                skip = cls.__skip_argument(body, point)
                point = skip if skip > point else -1
            return cls.__skip_requirements(body, point + 1) if point >= 0 else -1
        elif character == 'u':
            point = cls.__skip_to_expression_sentinel(body, cls.__skip_source_name(body, index + 1))
            return point if body[point - 1 : point] == 'E' else -1
        elif code in {'dt', 'pt'}:
            point = cls.__skip_expression(body, index + 2)
            return cls.__skip_unresolved_name(body, point) if point > index else -1
        elif code == 'tr':
            return index + 2
        elif code == 'sr':
            return cls.__skip_unresolved_scope(body, index + 2)
        elif character in cls.__numeric_characters__ or code in {'on', 'dn'}:
            return cls.__skip_unresolved_name(body, index)
        return -1

    @classmethod
    def __skip_requirements(cls, body, index):
        '''Skip the requirements of a "requires" expression in the specified `body` from the given `index` up to and including the "E" that closes them, or return -1 when one of them cannot be skipped.'''
        length = len(body)

        # Each requirement is skipped until the "E" or until an unknown one.
        while 0 <= index < length and body[index] != 'E':
            character = body[index]

            # An expression may have "N" and then "R" with a concept name. If
            # "T" or "Q" is specified, then it's a type or a nested expression.
            if character == 'X':
                index = cls.__skip_expression(body, index + 1)
                index += 1 if index >= 0 and body[index : index + 1] == 'N' else 0
                index = cls.__skip_encoding_name(body, index + 1) if index >= 0 and body[index : index + 1] == 'R' else index
            elif character == 'T':
                index = cls.__skip_argument(body, index + 1)
            elif character == 'Q':
                index = cls.__skip_expression(body, index + 1)
            else:
                return -1
            continue
        return index + 1 if 0 <= index < length else -1

    @classmethod
    def __skip_expressions(cls, body, index, count):
        '''Skip the given `count` of expressions in the specified `body` from the given `index`, or return -1 when one of them cannot be skipped.'''
        for _ in range(count):
            index = cls.__skip_expression(body, index) if index >= 0 else -1
        return index

    @classmethod
    def __skip_expression_list(cls, body, index):
        '''Skip the expressions in the specified `body` from the given `index` up to and including the "E" that closes them, or return -1 when one of them cannot be skipped.'''
        length = len(body)

        # Each expression is skipped until the "E", or until one isn't known.
        while 0 <= index < length and body[index] != 'E':
            index = cls.__skip_expression(body, index)
        return index + 1 if 0 <= index < length else -1

    @classmethod
    def __skip_new_expression(cls, body, index):
        '''Skip the placements, the type, and the initializer of a "new" expression in the specified `body` from the given `index`, or return -1 when they cannot be skipped.'''
        length = len(body)

        # The placements are expressions that are listed up to the "_".
        while 0 <= index < length and body[index] != '_':
            index = cls.__skip_expression(body, index)

        # A missing "_" means that one of the placements was not skipped.
        if not 0 <= index < length:
            return -1

        # The type follows the "_", and is followed by its initializer.
        point = cls.__skip_argument(body, index + 1)

        # An initializer that "pi" begins lists its operands up to an "E".
        if body[point : point + 2] == 'pi':
            return cls.__skip_expression_list(body, point + 2)
        return point + 1 if body[point : point + 1] == 'E' else -1

    @classmethod
    def __skip_subobject(cls, body, index):
        '''Skip the type, the operand, the offset, and the selectors of a subobject expression in the specified `body` from the given `index`, or return -1 when they cannot be skipped.'''
        length = len(body)
        point = cls.__skip_expressions(body, cls.__skip_argument(body, index), 1)

        # A subobject without its operand cannot be skipped any further.
        if point < 0:
            return -1

        # The offset may be negative, and each selector follows an "_".
        while point < length and (body[point] in cls.__numeric_characters__ or body[point] in {'n', '_'}):
            point += 1

        # A subobject that is one past the end is marked before the "E".
        point = point + 1 if body[point : point + 1] == 'p' else point
        return point + 1 if body[point : point + 1] == 'E' else -1

    @classmethod
    def __skip_unresolved_name(cls, body, index):
        '''Skip the unresolved name and its template arguments in the specified `body` from the given `index`, or return -1 when it is not a name.'''
        character, code = body[index : index + 1], body[index : index + 2]

        # A simple name is a source name with its optional arguments.
        if character in cls.__numeric_characters__:
            point = cls.__skip_source_name(body, index)

        # A destructor names a source name or a type after its "dn".
        elif code == 'dn':
            return cls.__skip_argument(body, index + 2)

        # An operator name is introduced by "on" and is a code, a conversion to
        # some type, or a literal operator that is named by its suffix.
        elif code == 'on' and body[index + 2 : index + 4] == 'cv':
            point = cls.__skip_argument(body, index + 4)
        elif code == 'on' and body[index + 2 : index + 4] == 'li':
            point = cls.__skip_source_name(body, index + 4)
        elif code == 'on':
            point = cls.__skip_itanium_abi_tags(body, index + 4)
        else:
            return -1
        return cls.__skip_template_group(body, point)

    @classmethod
    def __skip_unresolved_scope(cls, body, index):
        '''Skip the scope of an unresolved name and then the name in the specified `body` from the given `index`, or return -1 when it cannot be skipped.'''
        length, character = len(body), body[index : index + 1]

        # An "N" or anything that is not a name begins with a type.
        if character == 'N':
            point = cls.__skip_argument(body, index + 1)
        elif character not in cls.__numeric_characters__:
            point = cls.__skip_argument(body, index)
        else:
            point = index

        # An "N" or a name begins the list of names that "E" closes.
        qualified, names = character == 'N' or character in cls.__numeric_characters__, []

        # The start of each name is kept for the forms that lack the "E".
        while qualified and index <= point < length and body[point] != 'E':
            names.append(point)
            point = cls.__skip_unresolved_name(body, point)

        # The list is closed when its names are followed by an "E".
        closed = qualified and index < point < length and body[point] == 'E'

        # GCC writes a type and then the name without an "E", so the list is
        # left unclosed, or it is closed after the second name if plain.
        if character in cls.__numeric_characters__ and len(names) > 1 and not closed:
            return cls.__skip_unresolved_name(body, names[1])
        elif character in cls.__numeric_characters__ and len(names) == 2 and cls.__skip_source_name(body, names[1]) == point:
            return point

        # Otherwise the qualified name follows the "E" that closes its scope.
        elif closed:
            return cls.__skip_unresolved_name(body, point + 1)
        elif qualified:
            return -1
        return cls.__skip_unresolved_name(body, point)

    @classmethod
    def __skip_nested(cls, body, index):
        '''Skip the nested name in the specified `body` from the given `index`.'''
        length, index = len(body), index + 1

        # the qualifiers of a member function and the "H" of an explicit
        # object parameter come before the first component of the name.
        while index < length and body[index] in {'r', 'V', 'K', 'R', 'O', 'H'}:
            index += 1

        # next we skip past the types that can be found in a nested name.
        while index < length and body[index] != 'E':
            character = body[index]
            if character in cls.__numeric_characters__:
                index = cls.__skip_template_group(body, cls.__skip_source_name(body, index))
            elif character == 'S':
                index = cls.__skip_template_group(body, cls.__skip_substitution(body, index))
            elif character == 'T':
                index = cls.__skip_template_group(body, cls.__skip_template_parameter(body, index))
            elif character == 'I':
                index = cls.__skip_template_group(body, index)
            elif character == 'U' and body[index + 1 : index + 2] == 'l':
                index = cls.__skip_closure(body, index)
            elif character == 'U' and body[index + 1 : index + 2] == 't':
                index = cls.__skip_unnamed_type(body, index)
            elif character == 'C' and body[index + 1 : index + 2] == 'I':
                index = cls.__skip_encoding_name(body, index + 3)
            elif character == 'C' and body[index + 1 : index + 2] and body[index + 1] in cls.__numeric_characters__:
                index += 2
            elif character == 'D' and body[index + 1 : index + 2] in cls.__numeric_characters__:
                index += 2
            elif body[index : index + 2] == 'cv':
                index = cls.__skip_conversion(body, index)
            elif cls.__skip_operator_name(body, index) > index:
                index = cls.__skip_operator_name(body, index)
            else:
                index += 1
            continue
        return index + 1 if index < length else index

    @classmethod
    def __skip_closure(cls, body, index):
        '''Skip the closure-type in the specified `body` from the given `index`.'''
        length, index = len(body), cls.__skip_to_expression_sentinel(body, index + 2)
        while index < length and body[index] in cls.__numeric_characters__:
            index += 1
        return index + 1 if body[index : index + 1] == '_' else index

    @classmethod
    def __skip_local_scope(cls, body, index):
        '''Skip the local-scope entity in the specified `body` from the given `index`.'''
        length, index = len(body), index + 1
        character = body[index : index + 1]
        if character == 'N':
            index = cls.__skip_nested(body, index)
        elif character in cls.__numeric_characters__:
            index = cls.__skip_template_group(body, cls.__skip_source_name(body, index))
        elif character == 'S':
            index = cls.__skip_template_group(body, cls.__skip_substitution(body, index))
        elif character == 'L':
            index = cls.__skip_encoding_name(body, index + 1)

        # finally we can skip past all the arguments afterwards.
        while index < length and body[index] != 'E':
            next = cls.__skip_argument(body, index)
            index = index + 1 if next <= index else next
        return index + 1 if index < length else index

    @classmethod
    def __skip_local_entity(cls, body):
        '''Skip the local entity in the specified `body`.'''
        while body[:1] == 'Z':
            body = body[cls.__skip_local_scope(body, 0):]
        return body

    @classmethod
    def __skip_local_name(cls, body, index):
        '''Skip the local name in the specified `body` from the given `index`.'''
        length, index = len(body), cls.__skip_local_scope(body, index)
        if body[index : index + 1] == 's':
            index = index + 1

        # A default argument ("d", its number, and "_") holds the entity that
        # is declared within it, which is never followed by a discriminator.
        elif body[index : index + 1] == 'd' and body[index + 1 : index + 2] in cls.__numeric_characters__ | {'_'}:
            index += 1
            while index < length and body[index] in cls.__numeric_characters__:
                index += 1
            return cls.__skip_argument(body, index + 1) if body[index : index + 1] == '_' else index
        else:
            index = cls.__skip_argument(body, index)

        # a discriminator below 10 is a single digit following an underscore.
        if body[index : index + 1] == '_' and body[index + 1 : index + 2] in cls.__numeric_characters__:
            return index + 2

        # any other discriminator is a number between "__" and "_", and a local
        # name without one ends where its discriminator would have started.
        elif body[index : index + 2] != '__':
            return index

        # a discriminator of 10 or more must be terminated by an underscore.
        scan = index + 2
        while scan < length and body[scan] in cls.__numeric_characters__:
            scan += 1
        return scan + 1 if scan > index + 2 and body[scan : scan + 1] == '_' else index

    @classmethod
    def __skip_argument(cls, body, index):
        '''Skip the template-argument in the specified `body` from the given `index`.'''
        length, character = len(body), body[index : index + 1]

        # An exhausted or terminated body has no argument, and neither has the
        # vendor suffix that follows a "." after the encoding of the name.
        if character == '' or character == 'E':
            return index
        elif character == '.':
            return index
        elif character in {'P', 'R', 'O', 'K', 'V', 'r', 'C', 'G'}:
            return cls.__skip_argument(body, index + 1)
        elif character in cls.__numeric_characters__:
            return cls.__skip_template_group(body, cls.__skip_source_name(body, index))
        elif character == 'N':
            return cls.__skip_nested(body, index)
        elif body[index : index + 2] == 'St':
            return cls.__skip_encoding_name(body, index)
        elif character == 'S' and body[index + 1 : index + 2] in {'a', 'b', 's', 'i', 'o', 'd'}:
            return cls.__skip_template_group(body, cls.__skip_itanium_abi_tags(body, cls.__skip_substitution(body, index)))
        elif character == 'S':
            return cls.__skip_template_group(body, cls.__skip_substitution(body, index))
        elif character == 'I':
            return cls.__skip_template_group(body, index)
        elif character == 'Z':
            return cls.__skip_local_name(body, index)
        elif character == 'U' and body[index + 1 : index + 2] == 'l':
            return cls.__skip_closure(body, index)
        elif character == 'U' and body[index + 1 : index + 2] == 't':
            return cls.__skip_unnamed_type(body, index)
        elif character == 'T' and body[index + 1 : index + 2] in cls.__template_parameter_declarations__:
            return cls.__skip_argument(body, cls.__skip_parameter_declaration(body, index))
        elif character == 'T':
            return cls.__skip_template_group(body, cls.__skip_template_parameter(body, index))
        elif character == 'L':
            index += 1
            if body[index : index + 2] == '_Z' or body[index : index + 3] == '__Z':
                index += 3 if body[index : index + 3] == '__Z' else 2
                index += 1 if body[index : index + 1] == 'L' else 0
                index = cls.__skip_encoding_name(body, index)
                while index < length and body[index] != 'E':
                    skip = cls.__skip_argument(body, index)
                    index = index + 1 if skip <= index else skip
                return index + 1 if index < length else index

            # continue skipping past the rest of the argument.
            index = cls.__skip_argument(body, index)
            while index < length and body[index] != 'E':
                index += 1
            return index + 1 if index < length else index
        elif character == 'X':
            return cls.__skip_enclosed_expression(body, index + 1)
        elif character == 'J':
            return cls.__skip_to_expression_sentinel(body, index + 1)
        elif character == 'F':
            index += 1
            if body[index : index + 1] == 'Y':
                index += 1
            return cls.__skip_to_expression_sentinel(body, index)
        elif character == 'A':
            index += 1
            if body[index : index + 1] not in cls.__numeric_characters__ and body[index : index + 1] != '_':
                point = cls.__skip_expression(body, index)
                index = point if point > index else cls.__skip_argument(body, index)

            # Otherwise the number is scanned up to its separator.
            while index < length and body[index] != '_':
                index += 1
            return cls.__skip_argument(body, index + 1)
        elif character == 'M':
            return cls.__skip_argument(body, cls.__skip_argument(body, index + 1))
        elif character == 'U':
            return cls.__skip_argument(body, cls.__skip_template_group(body, cls.__skip_source_name(body, index + 1)))
        elif character == 'u':
            return cls.__skip_template_group(body, cls.__skip_source_name(body, index + 1))
        elif character == 'D' and body[index + 1 : index + 2] == 'p':
            return cls.__skip_argument(body, index + 2)
        elif character == 'D' and body[index + 1 : index + 2] in 'tT':
            return cls.__skip_enclosed_expression(body, index + 2)
        elif character == 'D' and body[index + 1 : index + 2] == 'v':
            index += 2
            if body[index : index + 1] == '_':
                index = cls.__skip_argument(body, index + 1)
                index += 1 if body[index : index + 1] == '_' else 0
                return cls.__skip_argument(body, index)
            elif body[index : index + 1] not in cls.__numeric_characters__:
                point = cls.__skip_expression(body, index)
                index = point if point > index else cls.__skip_argument(body, index)
                index += 1 if body[index : index + 1] == '_' else 0
                return cls.__skip_argument(body, index)

            # scan past things until we get to a potential argument.
            while index < length and body[index] != '_':
                index += 1
            return cls.__skip_argument(body, index + 1)
        elif character == 'D' and body[index + 1 : index + 2] == 'F':
            index += 2
            while index < length and body[index] in cls.__numeric_characters__:
                index += 1
            return index + 1 if body[index : index + 1] in {'_', 'x', 'b'} else index
        elif character == 'D' and body[index + 1 : index + 2] in {'B', 'U'}:
            scan = index + 2
            while scan < length and body[scan] in cls.__numeric_characters__:
                scan += 1

            # a width without any digits is an expression before the "_".
            point = cls.__skip_expression(body, scan) if scan == index + 2 else scan
            scan = point if point > index + 2 else cls.__skip_argument(body, scan)
            return scan + 1 if body[scan : scan + 1] == '_' else scan
        elif character == 'D' and body[index + 1 : index + 2] in {'o', 'x'}:
            return cls.__skip_argument(body, index + 2)
        elif character == 'D' and body[index + 1 : index + 2] == 'O':
            return cls.__skip_argument(body, cls.__skip_enclosed_expression(body, index + 2))
        elif character == 'D' and body[index + 1 : index + 2] == 'w':
            return cls.__skip_argument(body, cls.__skip_to_expression_sentinel(body, index + 2))
        elif character == 'D' and body[index + 1 : index + 2] in {'k', 'K'}:
            return cls.__skip_encoding_name(body, index + 2)
        elif character == 'D':
            return index + 2
        return index + 1

    @classmethod
    def __skip_parameter_declaration(cls, body, index):
        '''Skip the declaration of a template parameter in the specified `body` from the given `index`.'''
        code, length = body[index + 1 : index + 2], len(body)

        # A type parameter is declared by its code alone.
        if code == 'y':
            return index + 2
        elif code == 'n':
            return cls.__skip_argument(body, index + 2)
        elif code == 'k':
            return cls.__skip_encoding_name(body, index + 2)
        elif code == 'p':
            return cls.__skip_parameter_declaration(body, index + 2)
        elif code != 't':
            return index

        # A template template parameter declares its parameters after the code.
        index += 2

        # Each declaration is skipped up to the terminator, unless it is a
        # requires-clause that then ends the list before the terminator.
        while index < length and body[index] != 'E':
            if body[index] == 'Q':
                return cls.__skip_to_expression_sentinel(body, index + 1)

            # Otherwise we skip each of the declarations that are in the list.
            skip = cls.__skip_parameter_declaration(body, index)
            index = index + 1 if skip <= index else skip
            continue
        return index + 1 if index < length else index

    @classmethod
    def __skip_encoding_name(cls, body, index):
        '''Skip the Itanium-encoded name in the specified `body` from the given `index`.'''
        character = body[index : index + 1]
        if character == 'N':
            return cls.__skip_nested(body, index)
        elif character == 'Z':
            return cls.__skip_local_name(body, index)
        else:
            index += 2 if body[index : index + 2] == 'St' else 0

        # now we use the character to figure out the next thing to skip.
        character = body[index : index + 1]
        if character == 'S':
            index = cls.__skip_substitution(body, index)
        elif character == 'T':
            index = cls.__skip_template_parameter(body, index)
        elif character in cls.__numeric_characters__:
            index = cls.__skip_source_name(body, index)
        elif character == 'C' and body[index + 1 : index + 2] and body[index + 1] in cls.__numeric_characters__:
            index += 2
        elif character == 'C' and body[index + 1 : index + 2] and body[index + 1] == 'I':
            index = cls.__skip_encoding_name(body, index + 3)
        elif character == 'D' and body[index + 1 : index + 2] in cls.__numeric_characters__:
            index += 2
        elif character == 'U' and body[index + 1 : index + 2] == 't':
            index = cls.__skip_unnamed_type(body, index)
        elif body[index : index + 2] == 'cv':
            index = cls.__skip_conversion(body, index)
        elif cls.__skip_operator_name(body, index) > index:
            index = cls.__skip_operator_name(body, index)
        else:
            return index
        return cls.__skip_template_group(body, index)

    @classmethod
    def __skip_unnamed_type(cls, body, index):
        '''Skip the unnamed type ("Ut", its number, and "_") in the specified `body` from the given `index`.'''
        length, index = len(body), index + 2
        while index < length and body[index] in cls.__numeric_characters__:
            index += 1
        return index + 1 if body[index : index + 1] == '_' else index

    @classmethod
    def __skip_operator_name(cls, body, index):
        '''Skip the operator name in the specified `body` from the given `index`.'''
        code = body[index : index + 2]
        if code == 'li':
            return cls.__skip_source_name(body, index + 2)
        elif code[:1] == 'v' and code[1:] in cls.__numeric_characters__:
            return cls.__skip_source_name(body, index + 2)
        elif code in cls.__operator_itanium__:
            return index + 2
        return index

    @classmethod
    def __skip_conversion(cls, body, index):
        '''Skip the conversion operator and the type that it converts to in the specified `body` from the given `index`.'''
        point = index + 2

        # The qualifiers of the type that the operator converts to come
        # first, since a template parameter can be found underneath them.
        while body[point : point + 1] in {'P', 'R', 'O', 'K', 'V', 'r', 'C', 'G'}:
            point += 1

        # A template parameter under any qualifiers is skipped without the
        # arguments after it, because those belong to the conversion operator.
        if body[point : point + 1] == 'T':
            return cls.__skip_template_parameter(body, point)
        return cls.__skip_argument(body, index + 2)

    @classmethod
    def __skip_itanium_mangled(cls, string, stop):
        '''Skip the Itanium-mangled `string` from its prefix until reaching the given `stop` and return the index where the skip ended.'''
        index, length = 3 if string.startswith('__Z') else 2, len(string)
        special = string[index : index + 2]

        # a thunk is followed by its call offsets and then the encoding of its
        # target, and a transactional clone by the encoding after its prefix.
        if special in {'Th', 'Tv'}:
            _, index = cls.__thunk_call_offset(string, index + 1, length)
        elif special == 'Tc':
            _, offset = cls.__thunk_call_offset(string, index + 2, length)
            _, index = cls.__thunk_call_offset(string, offset, length)
        elif special == 'GT':
            index += 3

        # a vtable, a VTT, or typeinfo is followed by its type, and a template
        # parameter object is followed by the template argument that it is for.
        if special in {'TV', 'TT', 'TI', 'TS', 'TA'}:
            index = cls.__skip_argument(string, index + 2)

        # a construction vtable is the type of the vtable, the offset of the
        # subobject, and the type of the subobject that it is constructed for.
        elif special == 'TC':
            vtable = cls.__skip_argument(string, index + 2)
            _, offset = cls.__thunk_number(string, vtable, length)
            index = cls.__skip_argument(string, offset + 1)

        # a guard variable, a reference temporary, or a thread-local routine is
        # followed only by the name of the variable that it was created for.
        elif special in {'GV', 'GR', 'TW', 'TH'}:
            index = cls.__skip_encoding_name(string, index + 2)

        # any other name is an encoding whose name may have internal linkage.
        else:
            index = cls.__skip_encoding_name(string, index + 1 if string[index : index + 1] == 'L' else index)

        # the parameter types of a function follow its name until the given
        # stop, unless the suffix of a compiler ends the mangling before then.
        while index < stop and string[index : index + 1] != '.':
            skip = cls.__skip_argument(string, index)
            index = index + 1 if skip <= index else skip
        return index

    @classmethod
    def __microsoft_operator(cls, string):
        '''Decode the operator identity from the microsoft encoding in the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated.startswith('??'):
            return 'plain', None

        # figure out which operator type we will need to decode.
        remaining = undecorated[2:]
        if remaining.startswith('$?'):
            body = remaining[2:]
            if body.startswith('_'):
                label = cls.__operator_microsoft_underscored__.get(body[1 : 2])
            else:
                label = cls.__operator_microsoft_single__.get(body[:1])
            return cls.__operator_information('template-operator', label)
        elif remaining.startswith('$'):
            return 'template-function', None
        elif remaining.startswith('__'):
            label = cls.__operator_microsoft_dunderscored__.get(remaining[2 : 3])
            return cls.__operator_information('special', label)
        elif remaining.startswith('_'):
            label = cls.__operator_microsoft_underscored__.get(remaining[1 : 2])
            return cls.__operator_information('special', label)

        # otherwise it's just a regular-old operator.
        label = cls.__operator_microsoft_single__.get(remaining[:1])
        return cls.__operator_information('operator', label)

    @classmethod
    def __microsoft_structor_identity(cls, string):
        '''Decode the constructor/destructor identity from the specified Microsoft-mangled `string`.'''
        kind, label = cls.__microsoft_operator(string)
        return (kind, None) if kind in {'constructor', 'destructor'} else ()

    @classmethod
    def __microsoft_thunk(cls, string):
        '''Decode the thunk identity from the specified Microsoft-mangled `string`.'''
        return ()

    @classmethod
    def __microsoft_is_template(cls, string):
        '''Return whether the specified Microsoft-mangled `string` is a template specialization.'''
        undecorated = name.stripped(string)
        return True if undecorated and undecorated.startswith('??$') else False

    @classmethod
    def __operator_information(cls, kind, label):
        '''Distinguish the operator type from the specified `kind` and `label`.'''
        if label == 'constructor':
            return 'constructor', label
        elif label == 'destructor':
            return 'destructor', label
        elif label == 'operator<cast>':
            return 'cast', None
        elif kind == 'template-operator':
            return 'template-operator', label
        elif label is None:
            return 'special', label
        elif label.startswith('operator'):
            return 'operator', label
        return 'special', label

class mangled(object):
    """
    This namespace interacts with a mangled string in various ways. Its primary
    purpose, however, is to support encoding and decoding an unmangled symbol so
    that the semantics of the demangled name is preserved for the reader, but
    still remains a valid and unique identifier. The issue that this is aiming
    to solve is that when a symbol name is demangled, and its name is used to
    define a type, that type will become unparsable because of the invalid
    character in the demangled name.

    Normally we would just strip the identifiers of invalid characters, but at
    that point things such as the operator or things named with backticks will
    have to be replaced somehow. So, one of the features of this namespace is
    that we normalize the operator to use valid character for an identifier,
    and then we perform the encoding. This results in a much cleaner appearance
    since we can exclude any special information such as template parameters or
    similar. We also avoid the issue of there being duplicate names since a
    template specification actually changes the type entirely.

    There are three main entrypoints to the functionality provided by this
    namespace. They are the `mangled.encode` and `mangled.decode` pair of
    functions, and then the `mangled.parsable` function. The `mangled.parsable`
    function is responsible for taking a mangled symbol, determining its
    mangling scheme, demangling just its name, and then demangling its full
    declaration (cleaning up any qualifiers that were encountered). Once the
    full declaration is found, then the operator is extracted from it so that
    it may be normalized prior to being encoded.

    Most of this class was written with the help of Claude.
    """

    class branch(internal.interface.namedtypedtuple):
        '''A node exposing the encoded-string extent (`range`) and nesting (`children`) that produced a decoded `value`.'''
        _fields = ('range', 'kind', 'value', 'children')
        _types  = (types.tuple, types.string, types.object, types.tuple)

    class reference(internal.interface.namedtypedtuple):
        '''A resolvable reference containing all the information that is required for identifying the target.'''
        _fields = ('kind', 'locator', 'args', 'path')
        _types  = (types.string, types.tuple, types.tuple, types.tuple)

    class position(internal.interface.namedtypedtuple):
        '''A declarator position of a type: its neutral `kind`, the `branch` that was viewed, its own `qualifiers` and `convention`, the position of the `target` that it refers to or holds, of the `host` class of a member, of the `result` and `parameters` of a function, and of the template `arguments` of a named type, and the `dimensions` of an array.'''
        _fields = ('kind', 'branch', 'qualifiers', 'convention', 'target', 'host', 'result', 'parameters', 'arguments', 'dimensions')
        _types  = (types.string, types.tuple, types.tuple, types.string, types.tuple, types.tuple, types.tuple, types.tuple, types.tuple, types.tuple)

    @classmethod
    def classify(cls, ea, string):
        '''Classify the mangled `string` at `ea` by lexing it, honoring the lexer's verdict and warning when the item flags at `ea` disagree.'''
        if not string:
            return 'unknown', idaapi.FF_UNK, 'unknown'

        # strip the decorations and hand the symbol to its scheme's classifier.
        undecorated = name.stripped(string)
        if not undecorated:
            return 'unknown', idaapi.FF_UNK, 'unknown'
        elif undecorated[0] == '?':
            scheme, flags, label = cls.microsoft.classify(string, undecorated)
        elif undecorated.startswith(('__TI', '__CT')) and cls.microsoft.throwable(string):
            subkind, number, typed = cls.microsoft.throwable(string)
            scheme, flags, label = 'microsoft', idaapi.FF_DATA, subkind
        elif undecorated.startswith('_Z') or undecorated.startswith('__Z'):
            scheme, flags, label = cls.itanium.classify(string, undecorated)
        elif undecorated.startswith('_R'):
            scheme, flags, label = 'rust', idaapi.FF_CODE, 'rust-symbol'
        elif undecorated.startswith('_$s') or undecorated.startswith('$s') or undecorated.startswith('$S'):
            scheme, flags, label = 'swift', idaapi.FF_CODE, 'swift-symbol'
        elif undecorated.startswith('__@@_PchSym_@'):
            scheme, flags, label = 'precompiled', idaapi.FF_DATA, 'precompiled'
        elif name.scheme(string) == 'bare':
            scheme, res = 'bare', idaapi.FF_CODE if ea == idaapi.BADADDR else internal.interface.address.flags(ea, idaapi.MS_CLS)
            flags, label = (idaapi.FF_DATA, 'data') if res == idaapi.FF_DATA else (idaapi.FF_CODE, 'function')
        else:
            return 'unknown', idaapi.FF_UNK, 'unknown'

        # if we were given a bunk address, then return exactly what we know.
        if ea == idaapi.BADADDR:
            return scheme, flags, label

        # otherwise, we need to check that the curtains match the drapes.
        res = internal.interface.address.flags(ea, idaapi.MS_CLS)
        if res in {idaapi.FF_CODE, idaapi.FF_DATA} and res != flags:
            logging.warning(u"{:s}.classify({:#x}, \"{:s}\") : The flags for the mangled symbol ({:s}) does not agree with the flags ({:s}) at the specified address ({:#x}).".format('.'.join([__name__, cls.__name__]), ea, utils.string.escape(string, '"'), 'code' if flags == idaapi.FF_CODE else 'data', 'code' if res == idaapi.FF_CODE else 'data', ea))
        return scheme, flags, label

    @classmethod
    def qualifiers(cls, string):
        '''Decode the cv-qualifier and ref-qualifier tuple from the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return ()
        elif undecorated.startswith(('_Z', '__Z')):
            return cls.itanium.qualifiers(undecorated)
        elif undecorated.startswith('?'):
            return cls.microsoft.qualifiers(undecorated)
        return ()

    @classmethod
    def local(cls, string):
        '''Decode the outermost local-scope from the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return ()
        elif undecorated.startswith(('_Z', '__Z')):
            return cls.itanium.local(undecorated)
        elif undecorated.startswith('?'):
            return cls.microsoft.local(undecorated)
        return ()

    @classmethod
    def locals(cls, string):
        '''Return a list of all the local-scope references within the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return []
        elif undecorated.startswith(('_Z', '__Z')):
            references = cls.itanium.locals(undecorated)
        elif undecorated.startswith('?'):
            references = cls.microsoft.locals(undecorated)
        else:
            return []
        return [cls.reference(kind, locator, arguments, path) for kind, locator, arguments, path in references]

    @classmethod
    def signature_references(cls, string):
        '''Return a list of the local-scope references within the signature of the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return []
        elif undecorated.startswith(('_Z', '__Z')):
            references = cls.itanium.signature_references(undecorated)
        elif undecorated.startswith('?'):
            references = cls.microsoft.signature_references(undecorated)
        else:
            return []
        return [cls.reference(kind, locator, arguments, path) for kind, locator, arguments, path in references]

    @classmethod
    def template_references(cls, string):
        '''Return a list of the type and integer references within the template arguments in the name of the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if undecorated.startswith(('_Z', '__Z')):
            references = cls.itanium.template_references(undecorated)
        elif undecorated.startswith('?'):
            references = cls.microsoft.template_references(undecorated)
        else:
            return []
        return [cls.reference(kind, locator, arguments, path) for kind, locator, arguments, path in references]

    @classmethod
    def displacements(cls, string):
        '''Return the integer displacements from the specified mangled RTTI or bare `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return ()
        elif undecorated.startswith(('_Z', '__Z')):
            return cls.itanium.displacements(undecorated)
        elif undecorated.startswith('?'):
            return cls.microsoft.displacements(undecorated)
        elif name.scheme(string) == 'bare':
            _, _, digits = undecorated.rpartition('@')
            return tuple([int(digits)] if digits.isdigit() else ())
        return ()

    @classmethod
    def template(cls, string):
        '''Decode the template-argument list from the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return ''
        elif undecorated.startswith(('_Z', '__Z')):
            return cls.itanium.template(undecorated)
        elif undecorated.startswith('?'):
            return cls.microsoft.template(undecorated)
        return ''

    @classmethod
    def thunk_adjustment(cls, string):
        '''Decode the thunk adjustment identity from the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return ()
        elif undecorated.startswith(('_Z', '__Z')):
            return cls.itanium.thunk_adjustment(undecorated)
        elif undecorated.startswith('?'):
            return cls.microsoft.thunk_adjustment(undecorated)
        return ()

    @classmethod
    def rtti(cls, string):
        '''Decode the RTTI subtype and described-type reference from the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return ()
        elif undecorated.startswith(('_Z', '__Z')):
            verdict = cls.itanium.rtti(undecorated)
        elif undecorated.startswith('?'):
            verdict = cls.microsoft.rtti(undecorated)
        else:
            return ()

        # unpack the RTTI verdict and return the reference from it.
        if verdict:
            kind, locator, arguments = verdict
            return cls.reference(kind, locator, arguments, ())
        return ()

    @classmethod
    def throwable(cls, string):
        '''Decode the exception-handling subkind and described-type reference from the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return ()
        elif not undecorated.startswith(('__TI', '__CT')):
            return ()

        # decode the throwable string and return the reference from it.
        decoded = cls.microsoft.throwable(string)
        if decoded:
            subkind, number, typed = decoded
            arguments = [number] if number else []
            return cls.reference(subkind, ('type', typed), tuple(arguments), ())
        return ()

    @classmethod
    def guard(cls, string):
        '''Decode the guard initializer-kind and guarded-entity reference from the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return ()
        elif undecorated.startswith(('_Z', '__Z')):
            verdict = cls.itanium.guard(undecorated)
        elif undecorated.startswith('?'):
            verdict = cls.microsoft.guard(undecorated)
        else:
            return ()

        # unpack the guard verdict and return a reference from it.
        if verdict:
            kind, locator, arguments = verdict
            return cls.reference(kind, locator, arguments, ())
        return ()

    @classmethod
    def thunk_target(cls, string):
        '''Decode the adjusted-target reference of the thunk from the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return ()
        elif undecorated.startswith(('_Z', '__Z')):
            verdict = cls.itanium.thunk_target(undecorated)
        elif undecorated.startswith('?'):
            verdict = cls.microsoft.thunk_target(undecorated)
        else:
            return ()

        # unpack the thunk target and return a reference to it.
        if verdict:
            kind, locator, arguments = verdict
            return cls.reference(kind, locator, arguments, ())
        return ()

    @classmethod
    def cast(cls, string):
        '''Decode the target-type for a cast operator from the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return ()
        elif undecorated.startswith(('_Z', '__Z')):
            verdict = cls.itanium.cast(undecorated)
        elif undecorated.startswith('?'):
            verdict = cls.microsoft.cast(undecorated)
        else:
            return ()

        # unpack the cast type so we can return a reference to it.
        if verdict:
            kind, locator, arguments = verdict
            return cls.reference(kind, locator, arguments, ())
        return ()

    @classmethod
    def host(cls, string):
        '''Decode the special-name kind and owning-type reference from the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return ()
        elif undecorated.startswith(('_Z', '__Z')):
            verdict = cls.itanium.host(undecorated)
        elif undecorated.startswith('?'):
            verdict = cls.microsoft.host(undecorated)
        else:
            return ()

        # If a verdict was returned, then unpack it and return a reference.
        if verdict:
            kind, locator, arguments = verdict
            return cls.reference(kind, locator, arguments, ())
        return ()

    @classmethod
    def declarator(cls, string, branch):
        '''Return the declarator position of the type `branch` that was decoded from the mangled `string`, so that the structure of the type is read without the codes of its scheme.'''
        undecorated, empty = name.stripped(string), cls.position('', branch or (), (), '', (), (), (), (), (), ())
        if not undecorated:
            return empty
        elif not branch:
            return empty
        elif undecorated.startswith('?'):
            position = cls.microsoft.declarator(branch)
            data = cls.microsoft.is_data(undecorated) and cls.microsoft.type(undecorated) == branch
            pointer = position.kind in {'pointer', 'reference', 'rvalue-reference', 'member-pointer', 'function-pointer'}
            qualifiers = [qualifier for qualifier in (cls.microsoft.qualifiers(undecorated) if data else ()) if not pointer or qualifier == 'restrict']
            return cls._declarator_qualified(position, qualifiers) if qualifiers else position
        elif undecorated.startswith(('_Z', '__Z')):
            return cls.itanium.declarator(branch)
        return empty

    @classmethod
    def components(cls, string, *branch):
        '''Return the position of each component from the name at `branch` of the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if undecorated.startswith('?'):
            groups = cls.microsoft.components(*branch) if branch else cls.microsoft.name_components(undecorated)
        elif undecorated.startswith(('_Z', '__Z')):
            groups = cls.itanium.components(*branch) if branch else cls.itanium.name_components(undecorated)
        else:
            groups = []

        # a component is only described by its encoding and what it is given.
        empty, positions = cls.position('component', (), (), '', (), (), (), (), (), ()), []
        for component, arguments, parameters in groups:
            arguments, parameters = ([cls.declarator(undecorated, item) for item in items] for items in [arguments, parameters])
            positions.append(empty._replace(branch=component, arguments=tuple(arguments), parameters=tuple(parameters)))
        return positions

    @classmethod
    def _branch_moved(cls, branch, offset):
        '''Move the range of the specified `branch` and everything beneath it forward by the given `offset`.'''
        start, stop = branch.range
        children = (cls._branch_moved(child, offset) for child in branch.children)
        return branch._replace(range=(start + offset, stop + offset), children=tuple(children))

    @classmethod
    def _declarator_qualified(cls, position, qualifiers):
        '''Return the declarator `position` with each of the `qualifiers` that it lacks added to its own, where those of an array are given to its element.'''
        kind = position.kind

        # an array has no qualifiers of its own, so they go to its element.
        if kind == 'array' and position.target:
            target = cls._declarator_qualified(position.target, qualifiers)
            return position._replace(target=target)

        # a reference is never qualified, so the ones for the type that is
        # decoded by a substitution are dropped when it is a reference.
        elif kind in {'reference', 'rvalue-reference'}:
            return position

        # every qualifier is added once, after the ones that it already has.
        iterable = (qualifier for qualifier in qualifiers if qualifier not in position.qualifiers)
        return position._replace(qualifiers=tuple(itertools.chain(position.qualifiers, iterable)))

    @classmethod
    def access(cls, string):
        '''Decode the member access-scope of a method or static data member from the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return ''
        elif undecorated.startswith(('_Z', '__Z')):
            return cls.itanium.access(undecorated)
        elif undecorated.startswith('?'):
            return cls.microsoft.access(undecorated)
        return ''

    @classmethod
    def storage(cls, string):
        '''Decode the member storage-class of a method or static data member from the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return ''
        elif undecorated.startswith(('_Z', '__Z')):
            return cls.itanium.storage(undecorated)
        elif undecorated.startswith('?'):
            return cls.microsoft.storage(undecorated)
        return ''

    @classmethod
    def convention(cls, string):
        '''Decode the calling-convention from the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return ''
        elif undecorated.startswith(('_Z', '__Z')):
            return cls.itanium.convention(undecorated)
        elif undecorated.startswith('?'):
            return cls.microsoft.convention(undecorated)
        elif name.scheme(string) == 'bare':
            decorated = string.lstrip('.')
            for prefix in ['__imp_load_', '__imp_stub_', '__imp_', '_imp_']:
                if decorated.startswith(prefix):
                    return cls.__bare_convention(decorated[len(prefix):])
                continue
            return cls.__bare_convention(decorated)
        return ''

    @classmethod
    def result(cls, string):
        '''Decode the result type from the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return ()
        elif undecorated.startswith(('_Z', '__Z')):
            return cls.itanium.result(undecorated)
        elif undecorated.startswith('?'):
            return cls.microsoft.result(undecorated)
        return ()

    @classmethod
    def type(cls, string):
        '''Decode the structure of a data symbol type from the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return ()
        elif undecorated.startswith(('_Z', '__Z')):
            return cls.itanium.type(undecorated)
        elif undecorated.startswith('?'):
            return cls.microsoft.type(undecorated)
        return ()

    @classmethod
    def parameters(cls, string):
        '''Decode the list of parameter-type branches from the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return []
        elif undecorated.startswith(('_Z', '__Z')):
            return cls.itanium.parameters(undecorated)
        elif undecorated.startswith('?'):
            return cls.microsoft.parameters(undecorated)
        return []

    @classmethod
    def __bare_convention(cls, string):
        '''Return the calling-convention from the specified bare-function `string`.'''
        if string[:1] == '_':
            return '__stdcall'
        elif string[:1] == '@':
            return '__fastcall'
        elif '@@' in string:
            return '__vectorcall'
        return ''

    @classmethod
    def literal(cls, string):
        '''Decode the string-literal content from the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return ()
        elif undecorated.startswith(('_Z', '__Z')):
            verdict = cls.itanium.literal(undecorated)
        elif undecorated.startswith('?'):
            verdict = cls.microsoft.literal(undecorated)
        else:
            return ()
        if not verdict:
            return ()
        kind, locator, arguments = verdict
        return cls.reference(kind, locator, arguments, ())

    @classmethod
    def anonymous(cls, string):
        '''Decode the anonymous-namespace scope from the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return ()
        elif undecorated.startswith(('_Z', '__Z')):
            verdict = cls.itanium.anonymous(undecorated)
        elif undecorated.startswith('?'):
            verdict = cls.microsoft.anonymous(undecorated)
        else:
            return ()

        # unpack the anonymous scope and return a reference to it.
        if verdict:
            kind, locator, arguments = verdict
            return cls.reference(kind, locator, arguments, ())
        return ()

    @classmethod
    def abi_tags(cls, string):
        '''Return the ABI-tags that were applied to the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return ()
        elif undecorated.startswith(('_Z', '__Z')):
            return cls.itanium.abi_tags(undecorated)
        return ()

    @classmethod
    def tag(cls, string):
        '''Return the elaborated-type-specifier of the entire declaration in the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return ''
        elif undecorated.startswith(('_Z', '__Z')):
            return ''   # nope
        elif undecorated.startswith('?'):
            return cls.microsoft.tag(undecorated)
        return ''

    @classmethod
    def _collect_leaves(cls, node, kinds, offset=0):
        '''Return the interval, kind, and value for each node from the given `node` that is one of the specified `kinds`, shifting each interval by `offset`.'''
        result, queue = [], [node] if node else []
        while queue:
            item = queue.pop()
            if not item:
                continue
            elif item.kind in kinds:
                start, stop = item.range
                result.append(((start + offset, stop + offset), item.kind, item.value))
            queue.extend(item.children[::-1] or ())
        return result

    @classmethod
    def _rtti_(cls, string):
        '''Decompose the RTTI record and its branch from the specified mangled `string`.'''
        undecorated, nullbranch = name.stripped(string), ()
        if not undecorated:
            return (), nullbranch
        elif undecorated.startswith(('_Z', '__Z')):
            return cls.itanium._rtti_(undecorated)
        elif undecorated.startswith('?'):
            return cls.microsoft._rtti_(undecorated)
        return (), nullbranch

    @classmethod
    def _host_(cls, string):
        '''Decompose the owning-type and its branch from the specified mangled `string`.'''
        undecorated, nullbranch = name.stripped(string), ()
        if not undecorated:
            return (), nullbranch
        elif undecorated.startswith(('_Z', '__Z')):
            return cls.itanium._host_(undecorated)
        elif undecorated.startswith('?'):
            return cls.microsoft._host_(undecorated)
        return (), nullbranch

    @classmethod
    def _guard_(cls, string):
        '''Decompose the guard entity and its branch from the specified mangled `string`.'''
        undecorated, nullbranch = name.stripped(string), ()
        if not undecorated:
            return (), nullbranch
        elif undecorated.startswith(('_Z', '__Z')):
            return cls.itanium._guard_(undecorated)
        elif undecorated.startswith('?'):
            return cls.microsoft._guard_(undecorated)
        return (), nullbranch

    @classmethod
    def _template_(cls, string):
        '''Decompose the template-argument list and its branch from the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return '', ()
        elif undecorated.startswith(('_Z', '__Z')):
            return cls.itanium._template_(undecorated)
        elif undecorated.startswith('?'):
            return cls.microsoft._template_(undecorated)
        return '', ()

    @classmethod
    def _cast_(cls, string):
        '''Decompose the cast target-type and its branch from the specified mangled `string`.'''
        undecorated, nullbranch = name.stripped(string), ()
        if not undecorated:
            return (), nullbranch
        elif undecorated.startswith(('_Z', '__Z')):
            return cls.itanium._cast_(undecorated)
        elif undecorated.startswith('?'):
            return cls.microsoft._cast_(undecorated)
        return (), nullbranch

    @classmethod
    def _local_(cls, string):
        '''Decompose the local-scope and its branch from the specified mangled `string`.'''
        undecorated, nullbranch = name.stripped(string), ()
        if not undecorated:
            return (), nullbranch
        elif undecorated.startswith(('_Z', '__Z')):
            return cls.itanium._local_(undecorated)
        elif undecorated.startswith('?'):
            return cls.microsoft._local_(undecorated)
        return (), nullbranch

    @classmethod
    def _anonymous_(cls, string):
        '''Decompose the anonymous-namespace tag and its branch from the specified mangled `string`.'''
        undecorated, nullbranch = name.stripped(string), ()
        if undecorated.startswith('?'):
            return cls.microsoft._anonymous_(undecorated)
        return (), nullbranch

    @classmethod
    def _qualifiers_(cls, string):
        '''Decompose the cv-and-ref qualifiers and their branch from the specified mangled `string`.'''
        undecorated, nullbranch = name.stripped(string), ()
        if not undecorated:
            return (), nullbranch
        elif undecorated.startswith(('_Z', '__Z')):
            return cls.itanium._qualifiers_(undecorated)
        elif undecorated.startswith('?'):
            return cls.microsoft._qualifiers_(undecorated)
        return (), nullbranch

    @classmethod
    def _access_(cls, string):
        '''Decompose the member access-scope of a method or static data member and its branch from the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return '', ()
        elif undecorated.startswith(('_Z', '__Z')):
            return cls.itanium._access_(undecorated)
        elif undecorated.startswith('?'):
            return cls.microsoft._access_(undecorated)
        return '', ()

    @classmethod
    def _storage_(cls, string):
        '''Decompose the member storage-class of a method or static data member and its branch from the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return '', ()
        elif undecorated.startswith(('_Z', '__Z')):
            return cls.itanium._storage_(undecorated)
        elif undecorated.startswith('?'):
            return cls.microsoft._storage_(undecorated)
        return '', ()

    @classmethod
    def _convention_(cls, string):
        '''Decompose the calling-convention and its branch from the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return '', ()
        elif undecorated.startswith(('_Z', '__Z')):
            return cls.itanium._convention_(undecorated)
        elif undecorated.startswith('?'):
            return cls.microsoft._convention_(undecorated)
        return '', ()

    class itanium(object):
        """
        This namespace is responsible for navigating an Itanium-mangled name
        structurally and returning different components without any hackery. It
        is intended to distinguish the extents for the different parts of the
        mangled name. It is not a complete demangler and will never try to be.

        This was mostly written by Claude with a number of tweaks.
        """

        # Itanium operator table.
        __operator_itanium = name.__operator_itanium__

        # universal operator and backtick slug tables.
        __operators__ = name.__operators__
        __backticks__ = name.__backticks__

        # mangled kinds for code, data, and host types.
        __itanium_code_kinds = name.__itanium_code_kinds__
        __itanium_data_kinds = name.__itanium_data_kinds__
        __itanium_host_kinds = {
            'V': 'vtable',
            'T': 'VTT',
            'I': 'typeinfo for',
            'S': 'typeinfo name for',
            'C': 'construction vtable for',
            'A': 'template parameter object for',
        }

        # labels for different itanium constructors/destructors/qualifiers.
        __itanium_structor_labels = name.__itanium_structor_labels__
        __itanium_qualifier_labels = {'r': 'restrict', 'V': 'volatile', 'K': 'const', 'R': '&', 'O': '&&'}

        # character sets for itanium lexing.
        __numeric_characters = name.__numeric_characters__
        __hexadecimal_characters = name.__hexadecimal_characters__
        __itanium_characters = {character : int(character, 36) for character in name.__itanium_characters__}

        # Itanium typecodes mapped to their corresponding demangled text.
        __builtin_types = {
            'v': 'void',
            'w': 'wchar_t',
            'b': 'bool',
            'c': 'char',
            'a': 'signed char',
            'h': 'unsigned char',
            's': 'short',
            't': 'unsigned short',
            'i': 'int',
            'j': 'unsigned int',
            'l': 'long',
            'm': 'unsigned long',
            'x': 'long long',
            'y': 'unsigned long long',
            'n': '__int128',
            'o': 'unsigned __int128',
            'f': 'float',
            'd': 'double',
            'e': 'long double',
            'g': '__float128',
            'z': '...',
        }
        # the two-character "D"-prefixed builtin types.
        __extended_builtin_types = {
            'Di': 'char32_t',
            'Ds': 'char16_t',
            'Du': 'char8_t',
            'Dn': 'std::nullptr_t',
            'Da': 'auto',
            'Dc': 'decltype(auto)',
            'Dh': 'half',
            'Dd': 'decimal64',
            'De': 'decimal128',
            'Df': 'decimal32',
        }

        # standard abbreviations for Itanium-mangling.
        __std_abbreviations = {
            't': 'std',
            'a': 'std::allocator',
            'b': 'std::basic_string',
            's': 'std::string',
            'i': 'std::istream',
            'o': 'std::ostream',
            'd': 'std::iostream',
        }

        __cv_qualifier_characters = frozenset('rVK')
        __ref_qualifiers = {'R': '&', 'O': '&&'}
        __cvref_qualifiers = frozenset(itertools.chain(__cv_qualifier_characters, __ref_qualifiers))
        __nested_name_qualifiers = frozenset(itertools.chain(__cvref_qualifiers, ['H']))

        __declarator_specifications = {'noexcept': 'noexcept', 'computed-noexcept': 'noexcept', 'exception-spec': 'throw', 'transaction-safe': 'transaction_safe'}
        __declarator_cv_qualifiers = {'K': 'const', 'V': 'volatile', 'r': 'restrict'}

        __itanium_thunk_introducers = frozenset('hv')
        __rtti_typeinfo_kinds = frozenset('IS')
        __tls_wrapper_kinds = frozenset('HW')
        __local_entity_kinds = frozenset('NS')
        __argument_qualifier_prefixes = frozenset('PROKVrCG')
        __template_parameter_declarations = frozenset('ynktp')
        __template_parameter_introducers = frozenset({'Ty', 'Tn', 'Tk', 'Tt', 'Tp'})
        __resolve_sequence_digits = frozenset(itertools.chain(name.__numeric_characters__, name.__alphaupper_characters__))
        __resolve_standard_abbreviations = frozenset('tabsiod')

        # the builtin literal types that render without a cast, the
        # floating-point types that render their encoded bits in brackets, and
        # the named kinds for the literal integer types.
        __builtin_kinds = frozenset(__builtin_types.values())
        __floating_kinds = frozenset({'float', 'double', 'long double', '__float128'})

        __integral_kinds = frozenset({
            'named-type',
            'nested-name',
            'std-type',
            'substitution-type',
            'template-parameter-type',
            'vendor-type',
            'decltype',
        })
        __integer_kind_suffixes = {
            'int': '',
            'unsigned int': 'u',
            'unsigned long': 'ul',
            'long': 'l',
            'long long': 'll',
            'unsigned long long': 'ull',
        }

        # Itanium integer typecodes.
        __integral_typecodes = frozenset('bcahwstijlmxyno')
        __integral_extended_typecodes = frozenset({'Ds', 'Di', 'Du', 'DB', 'DU'})

        # Itanium expression operators.
        __expression_unary = {
            'ps': '+', 'ng': '-', 'de': '*',
            'nt': '!', 'co': '~', 'ad': '&',
            'pp': '++', 'mm': '--',
        }

        __expression_binary = {
            'pl': '+', 'mi': '-', 'ml': '*', 'dv': '/',
            'rm': '%', 'an': '&', 'or': '|', 'eo': '^',
            'ls': '<<', 'rs': '>>',
            'eq': '==', 'ne': '!=', 'aS': '=',
            'lt': '<', 'gt': '>', 'le': '<=', 'ge': '>=', 'ss': '<=>',
            'aa': '&&', 'oo': '||', 'cm': ',',
            'pL': '+=', 'mI': '-=', 'mL': '*=', 'dV': '/=', 'rM': '%=',
            'aN': '&=', 'oR': '|=', 'eO': '^=',
            'lS': '<<=', 'rS': '>>=',
        }

        # the number of operands of each operator that has a fixed arity.
        __expression_arity = name.__itanium_expression_arity__

        # cast operators that name a target type before the expression.
        __expression_casts = {
            'cv': '({:s})({:s})',
            'sc': 'static_cast<{:s}>({:s})',
            'dc': 'dynamic_cast<{:s}>({:s})',
            'cc': 'const_cast<{:s}>({:s})',
            'rc': 'reinterpret_cast<{:s}>({:s})',
        }

        @classmethod
        def _operator_(cls, string):
            '''Decode the operator identity and its op-code branch from the encoding in the specified Itanium-mangled `string`.'''
            undecorated = name.stripped(string)
            kind, label, encoding, index = cls.__itanium_unqualified_name(undecorated)

            # the encoding is a suffix of the undecorated name, so the index of
            # its token maps back onto the name by adding the prefix offset.
            token = encoding[index : index + 2]

            # emit the operator-code branch when the token is a known operator
            # and the encoding is a genuine suffix of the undecorated name.
            if token in cls.__operator_itanium and undecorated.endswith(encoding):
                offset = len(undecorated) - len(encoding)
                left, right = offset + index, offset + index + 2
                return (kind, label), mangled.branch((left, right), 'operator-code', undecorated[left : right], ())

            # otherwise this name carries no operator code, so report an empty
            # operator-code leaf anchored at the end of the undecorated name.
            return (kind, label), mangled.branch((len(undecorated), len(undecorated)), 'operator-code', '', ())

        @classmethod
        def operator(cls, string):
            '''Decode the operator identity from the encoding in the specified Itanium-mangled `string`.'''
            kind, label, encoding, index = cls.__itanium_unqualified_name(name.stripped(string))
            return kind, label

        @classmethod
        def structor(cls, string):
            '''Decode the constructor/destructor identity from the specified Itanium-mangled `string`.'''
            kind, label, encoding, index = cls.__itanium_unqualified_name(name.stripped(string))
            if kind not in {'constructor', 'destructor'}:
                return ()

            # read the constructor/destructor variant to map it to a label.
            if encoding[index + 1 : index + 2] == 'I':
                token = encoding[index : index + 3]
            else:
                token = encoding[index : index + 2]
            return kind, cls.__itanium_structor_labels.get(token, '')

        @classmethod
        def __thunk_number(cls, encoding, index, length):
            '''Return the number in the thunk specified by `encoding` from the given `index` up to `length`.'''
            negative = encoding[index : index + 1] == 'n'
            start = scan = index + 1 if negative else index
            while scan < length and encoding[scan] in cls.__numeric_characters:
                scan += 1

            # fail when no digits were found at this position.
            if scan == start:
                return None, index

            # convert the scanned digits into a signed integer.
            value = int(encoding[start : scan])
            if negative:
                return -value, scan
            return +value, scan

        @classmethod
        def __thunk_call_offset(cls, encoding, index, length):
            '''Return the call offset of the thunk specified by `encoding` from the given `index` up to `length`.'''
            character = encoding[index : index + 1]
            if character == 'h':
                value, index = cls.__thunk_number(encoding, index + 1, length)
                if value is None:
                    return [], index
                elif encoding[index : index + 1] == '_':
                    return [value], index + 1
                return [], index

            # give up unless this is a virtual-thunk call-offset.
            elif character != 'v':
                return [], index

            # read the virtual-call offset from the thunk.
            first, index = cls.__thunk_number(encoding, index + 1, length)
            if first is None or encoding[index : index + 1] != '_':
                return [], index

            # read the virtual-base offset that follows it.
            second, index = cls.__thunk_number(encoding, index + 1, length)
            if second is None:
                return [], index
            elif encoding[index : index + 1] == '_':
                return [first, second], index + 1
            return [], index

        @classmethod
        def __skip_thunk_offsets(cls, encoding):
            '''Return the index after the call offsets of the thunk that starts the specified Itanium-mangled `encoding`, of which a covariant thunk has two.'''
            length = len(encoding)
            if encoding[1 : 2] in cls.__itanium_thunk_introducers:
                _, index = cls.__thunk_call_offset(encoding, 1, length)
                return index

            # a covariant thunk adjusts both the "this" pointer and the result.
            _, after = cls.__thunk_call_offset(encoding, 2, length)
            _, index = cls.__thunk_call_offset(encoding, after, length)
            return index

        @classmethod
        def _thunk_(cls, string):
            '''Decode a thunk and its branch from the specified Itanium-mangled `string`.'''
            undecorated, nullbranch = name.stripped(string), ()
            if not undecorated.startswith(('_Z', '__Z')):
                return (), nullbranch

            # strip the mangling prefix and require a thunk introducer.
            base = 3 if undecorated.startswith('__Z') else 2
            encoding = undecorated[base:]
            if encoding[:1] != 'T':
                return (), nullbranch

            # read the call offsets that make up the adjustment.
            introducer, length, after = encoding[1 : 2], len(encoding), nullbranch

            # a non-virtual or virtual thunk yields exactly one call offset.
            if introducer in cls.__itanium_thunk_introducers:
                offsets, index = cls.__thunk_call_offset(encoding, 1, length)
                if not offsets:
                    return (), nullbranch

                # a single call offset carries a non-virtual or a virtual
                # adjustment, which depends on the character of the introducer.
                kind = 'non-virtual' if introducer == 'h' else 'virtual'
                adjustment_offsets = tuple(offsets)

            # a covariant thunk carries two consecutive call offsets.
            elif introducer == 'c':
                first, after = cls.__thunk_call_offset(encoding, 2, length)
                second, index = cls.__thunk_call_offset(encoding, after, length)
                if not first:
                    return (), nullbranch
                elif not second:
                    return (), nullbranch

                # concatenate both offsets into the whole covariant adjustment.
                kind = 'covariant'
                adjustment_offsets = tuple(itertools.chain(first, second))

            # any other is not a thunk that we are able to recognize.
            else:
                return (), nullbranch

            # everything after the adjustment is the target function.
            target_encoding = encoding[index:]
            if not target_encoding:
                return (), nullbranch

            # the adjustment slice covers the marker, introducer, and call
            # offsets, and the target slice holds the whole target function.
            stop = len(undecorated)
            adjustment_slice = undecorated[base : base + index]
            target_slice = undecorated[base + index:]

            def displacement_leaves(range=()):
                '''Emit a displacement branch for each underscore-terminated number in the encoding at the given `range`.'''
                start, stop = range if isinstance(range, tuple) and range else (0, len(encoding))
                leaves, cursor = [], start

                # split the span at each underscore into one displacement leaf.
                while cursor < stop:
                    separator = encoding.find('_', cursor, stop)

                    # with no further underscore, emit the trailing
                    # displacement leaf and then stop walking the span.
                    if separator < 0:
                        tail = mangled.branch((base + cursor, base + stop), 'displacement', encoding[cursor : stop], ())
                        leaves.append(tail)
                        break

                    # a terminated number includes its trailing underscore.
                    extent = base + cursor, base + separator + 1
                    node = mangled.branch(extent, 'displacement', encoding[cursor : separator + 1], ())
                    leaves.append(node)
                    cursor = separator + 1
                return leaves

            # decompose the adjustment into an adjustor key and displacements.
            if introducer in cls.__itanium_thunk_introducers:
                adjustor_key = mangled.branch((base, base + 2), 'adjustor-key', encoding[:2], ())
                adjustment_leaves = [adjustor_key]
                adjustment_leaves.extend(displacement_leaves((2, index)))

            # a covariant thunk decomposes into two keyed call-offset nodes.
            else:
                adjustor_key = mangled.branch((base, base + 2), 'adjustor-key', encoding[:2], ())
                adjustment_leaves = [adjustor_key]

            # build a keyed call-offset node for each of the two spans.
            spans = [] if introducer in cls.__itanium_thunk_introducers else [(2, after), (after, index)]
            for left, right in spans:
                key = mangled.branch((base + left, base + left + 1), 'adjustor-key', encoding[left : left + 1], ())
                leaves = [key]
                leaves.extend(displacement_leaves((left + 1, right)))
                extent = base + left, base + right
                branch = mangled.branch(extent, 'call-offset', encoding[left : right], tuple(leaves))
                adjustment_leaves.append(branch)

            # assemble the canonical value and its decoded branch tree.
            value = kind, adjustment_offsets, '', ('symbol', target_slice)
            children = [
                mangled.branch((0, base), 'mangled-prefix', undecorated[:base], ()),
                mangled.branch((base, base + index), 'thunk-adjustment', adjustment_slice, tuple(adjustment_leaves)),
                mangled.branch((base + index, stop), 'target-encoding', target_slice, ()),
            ]
            return value, mangled.branch((0, stop), 'thunk', value, tuple(children))

        @classmethod
        def thunk_adjustment(cls, string):
            '''Decode the thunk adjustment identity from the specified Itanium-mangled `string`.'''
            value, branch = cls._thunk_(string)
            if value:
                kind, offsets, convention, target = value
                return kind, offsets, convention
            return ()

        @classmethod
        def _rtti_(cls, string):
            '''Decode the RTTI subtype and its described-type branch from the specified Itanium-mangled `string`.'''
            undecorated, nullbranch = name.stripped(string), ()
            if not undecorated.startswith(('_Z', '__Z')):
                return (), nullbranch

            # strip the mangled prefix and require an RTTI typeinfo introducer.
            base = 3 if undecorated.startswith('__Z') else 2
            encoding = undecorated[base:]
            if encoding[:1] != 'T':
                return (), nullbranch
            elif encoding[1 : 2] not in cls.__rtti_typeinfo_kinds:
                return (), nullbranch

            # label the typeinfo subtype and slice off the described type.
            subtype = 'typeinfo for' if encoding[1] == 'I' else 'typeinfo name for'
            described = encoding[2:]
            stop, described_start = len(undecorated), base + 2
            prefix = mangled.branch((0, described_start), 'mangled-prefix', undecorated[:described_start], ())

            # a type nests its decomposition when the record names one.
            if described:
                value = subtype, ('type', described), ()

                # nest the type walker only when it spans the whole type.
                type_end, type_branch = cls._skip_argument_(undecorated, described_start)

                # both the prefix and described type nest under the RTTI node.
                iterable = [type_branch] if type_branch and type_end == stop else []
                branch = mangled.branch((described_start, stop), 'described-type', described, tuple(iterable))
                children = [prefix, branch]

            # a bare typeinfo name describes no type, so only the prefix nests.
            else:
                value = subtype, (), ()
                children = [prefix]

            # wrap the prefix and any described type under a single RTTI node.
            return value, mangled.branch((0, stop), 'rtti', value, tuple(children))

        @classmethod
        def rtti(cls, string):
            '''Decode the RTTI subtype and described-type reference from the specified Itanium-mangled `string`.'''
            value, branch = cls._rtti_(string)
            return value

        @classmethod
        def _guard_(cls, string):
            '''Decode a guard, reference-temporary, or thread-local entity and its branch from the specified Itanium-mangled `string`.'''
            undecorated, nullbranch = name.stripped(string), ()
            if not undecorated.startswith(('_Z', '__Z')):
                return (), nullbranch

            # strip the prefix and anchor the entity past the introducer.
            base = 3 if undecorated.startswith('__Z') else 2
            encoding = undecorated[base:]
            stop, entity_start = len(undecorated), base + 2
            discriminator_span = ()

            # a guard variable protects a static one-time initialization.
            if encoding[:2] == 'GV':
                kind, entity = 'guard variable for', encoding[2:]

            # a reference temporary backs a reference-bound temporary, and the
            # name of its object is followed by a sequence id and an underscore.
            elif encoding[:2] == 'GR':
                entity = encoding[2 : 2 + cls.__itanium_name_extent(encoding[2:])]
                kind = 'reference temporary for'
                discriminator_span = (entity_start + len(entity), stop) if entity_start + len(entity) < stop else ()

            # a thread-local is reached through an initializer or wrapper.
            elif encoding[:1] == 'T' and encoding[1 : 2] in cls.__tls_wrapper_kinds:
                kind = 'thread-local initialization routine for' if encoding[1] == 'H' else 'thread-local wrapper routine for'
                entity = encoding[2:]

            # anything else is not a guard-family special name.
            else:
                return (), nullbranch

            # build the value and seed the leaf list with the mangling prefix.
            entity_end = entity_start + len(entity)
            value = (kind, ('name', entity), ()) if entity else (kind, (), ())
            children = [
                mangled.branch((0, entity_start), 'mangled-prefix', undecorated[:entity_start], ()),
            ]

            # append the guarded-entity leaf when the guard names one.
            if entity:
                node = mangled.branch((entity_start, entity_end), 'guarded-entity', entity, ())
                children.append(node)

            # a reference temporary may trail a discriminator leaf.
            if discriminator_span:
                discriminator_start, discriminator_end = discriminator_span
                node = mangled.branch((discriminator_start, discriminator_end), 'discriminator', undecorated[discriminator_start : discriminator_end], ())
                children.append(node)

            # wrap the prefix and leaves under a single guard node.
            return value, mangled.branch((0, stop), 'guard', value, tuple(children))

        @classmethod
        def guard(cls, string):
            '''Decode the guard initializer-kind and guarded-entity reference from the specified Itanium-mangled `string`.'''
            value, branch = cls._guard_(string)
            return value

        @classmethod
        def _host_(cls, string):
            '''Decode the owning-type identity and its branch from the encoding in the specified Itanium-mangled `string`.'''
            undecorated, nullbranch = name.stripped(string), ()
            if not undecorated.startswith(('_Z', '__Z')):
                return (), nullbranch

            # when decoding a thunk-family name, the host kind follows.
            prefix = 3 if undecorated.startswith('__Z') else 2
            encoding = undecorated[prefix:]

            # a "T" followed by a recognized host-kind character introduces a
            # thunk-family special name that precedes the type which it owns.
            if encoding[:1] == 'T' and encoding[1 : 2] in cls.__itanium_host_kinds:
                kind, base = cls.__itanium_host_kinds[encoding[1]], prefix + 2
                described = cls.__host_type(encoding)

                # a host nests its owning type when the walker recognizes it.
                if described:
                    value = kind, ('type', described), ()
                    type_branch = cls._skip_encoding_name_(described, 0)
                    left, right = type_branch.range if type_branch else (len(string), len(string))
                    branch = mangled.branch((base, base + right), 'type', described[:right], ())
                    if type_branch:
                        return value, mangled.branch((prefix, len(undecorated)), 'host', value, tuple([branch]))
                    return value, mangled.branch((prefix, len(undecorated)), 'host', value, ())

                # otherwise the host applies to no type.
                value = kind, (), ()
                return value, mangled.branch((prefix, prefix + 2), 'host', value, ())

            # the name is not a recognized host-family special name.
            return (), nullbranch

        @classmethod
        def __host_type(cls, encoding):
            '''Return the encoding of the type that owns the special name in the specified Itanium-mangled `encoding`.'''
            kind = encoding[1 : 2]
            if kind == 'C':
                point, _ = cls._skip_argument_(encoding, 2)
                return encoding[2 : point]
            elif kind == 'A' and encoding[2 : 5] == 'Xtl':
                point, _ = cls._skip_argument_(encoding, 5)
                return encoding[5 : point]
            elif kind == 'A':
                return ''
            return encoding[2:]

        @classmethod
        def host(cls, string):
            '''Decode the special-name kind and owning-type reference from the specified Itanium-mangled `string`.'''
            value, branch = cls._host_(string)
            return value

        @classmethod
        def thunk_target(cls, string):
            '''Decode the adjusted-target reference of the thunk from the specified Itanium-mangled `string`.'''
            value, branch = cls._thunk_(string)
            if value:
                kind, offsets, convention, target = value
                return ('{:s} thunk to'.format(kind), target, ()) if target else ()
            return ()

        @classmethod
        def literal(cls, string):
            '''Decode the string-literal content of a typeinfo name from the specified Itanium-mangled `string`.'''
            undecorated = name.stripped(string)
            encoding = undecorated[3:] if undecorated.startswith('__Z') else undecorated[2:]
            if not undecorated.startswith(('_Z', '__Z')):
                return ()
            elif encoding[:2] == 'TS' and encoding[2:]:
                return 'literal', ('literal', encoding[2:]), ()
            return ()

        @classmethod
        def _cast_(cls, string):
            '''Decode the cast target-type and its branch from the specified Itanium-mangled `string`.'''
            undecorated, nullbranch = name.stripped(string), ()
            kind, _, encoding, index = cls.__itanium_unqualified_name(undecorated)

            # only a conversion operator has a type that it converts to.
            if kind != 'cast':
                return (), nullbranch

            # the target follows the operator code and is a suffix of the name.
            start = len(undecorated) - len(encoding) + index + 2
            stop, branch = cls._skip_argument_(undecorated, start)
            if branch and start < stop:
                value = 'cast', ('type', undecorated[start : stop]), ()
                return value, mangled.branch((start, stop), 'cast-type', value, tuple([branch]))
            return (), nullbranch

        @classmethod
        def cast(cls, string):
            '''Decode the target-type for a cast operator from the specified Itanium-mangled `string`.'''
            value, branch = cls._cast_(string)
            return value

        @classmethod
        def _qualifiers_(cls, string):
            '''Decode the cv-and-reference qualifier run and its branch, empty when there is none, from the encoding in the specified Itanium-mangled `string`.'''
            undecorated = name.stripped(string)
            encoding = cls.__itanium_name_body(undecorated)
            value = () if not encoding else cls.__itanium_qualifiers(encoding)

            # the cv and ref qualifier run follows the nested-name introducer.
            if not encoding:
                return value, mangled.branch((len(undecorated), len(undecorated)), 'cv-ref', '', ())
            elif not encoding.startswith('N'):
                return value, mangled.branch((len(undecorated), len(undecorated)), 'cv-ref', '', ())
            elif not value:
                return value, mangled.branch((len(undecorated), len(undecorated)), 'cv-ref', '', ())

            # scan the cv and ref qualifiers after the nested-name introducer.
            index, body = 1, len(undecorated) - len(encoding)
            while encoding[index : index + 1] in cls.__itanium_qualifier_labels:
                index += 1

            # translate the scanned qualifier run back onto the name.
            left, right = body + 1, body + index
            return value, mangled.branch((left, right), 'cv-ref', undecorated[left : right], ())

        @classmethod
        def qualifiers(cls, string):
            '''Return the cv-qualifier and ref-qualifier tuple from the specified Itanium-mangled `string`.'''
            encoding = cls.__itanium_name_body(name.stripped(string))
            if encoding:
                return cls.__itanium_qualifiers(encoding)
            return ()

        @classmethod
        def displacements(cls, string):
            '''Return the displacements from the specified Itanium-mangled `string`.'''
            undecorated = name.stripped(string)
            encoding = undecorated[3:] if undecorated.startswith('__Z') else undecorated[2:]

            # construction vtables are the only itanium symbols that carry
            # displacements, so give up unless the name is one of them.
            if not undecorated.startswith(('_Z', '__Z')):
                return ()
            elif encoding[:2] != 'TC':
                return ()

            # find the displacement that follows the construction-vtable type.
            length = len(encoding)
            index = cls.__skip_argument(encoding, 2)

            # decode the numeric displacement that follows the type and return
            # it only when an underscore terminates the number as expected.
            value, index = cls.__thunk_number(encoding, index, length)
            if value is None:
                result = ()
            elif encoding[index : index + 1] == '_':
                result = [value]
            else:
                result = ()
            return result

        @classmethod
        def anonymous(cls, string):
            '''Return the outermost anonymous-namespace scope from the specified Itanium-mangled `string`.'''
            undecorated = name.stripped(string)
            if undecorated.startswith(('_Z', '__Z')):
                encoding = cls.__itanium_entity_encoding(undecorated)
                anonymous = cls.__collect_anonymous(encoding, (0, cls.__itanium_name_extent(encoding)))
            else:
                anonymous = []

            # if we found an anonymous-namespace then go ahead and return it.
            if anonymous:
                return ('anonymous namespace', ('name', anonymous.pop(0)), ())
            return ()

        __regex_module_text = re.compile(r'[A-Za-z0-9_$]*$')
        @classmethod
        def __module_attached(cls, string):
            '''Return whether the specified Itanium-mangled `string` holds the name of a module, which is refused rather than read.'''
            encoding = string[3:] if string.startswith('__Z') else string[2:]
            encoding, _, _ = encoding.partition('.')
            index, length = 2 if encoding[:1] == 'T' and encoding[1 : 2] in {'W', 'H'} else 0, len(encoding)

            # the initializer of a module is named by the module alone.
            if encoding[:2] == 'GI':
                return True

            # a "W" is only part of a source name, of the number of a template
            # parameter or a substitution, or else the start of a module name.
            while index < length:
                character, scan = encoding[index], index + 1

                # a number and that many characters of a name are skipped.
                if character in cls.__numeric_characters:
                    scan = index
                    while scan < length and encoding[scan] in cls.__numeric_characters:
                        scan += 1
                    count = int(encoding[index : scan])
                    text = encoding[scan : scan + count]
                    scan = scan + count if 0 < count == len(text) and cls.__regex_module_text.match(text) else scan

                # a template parameter or a substitution is closed by its "_".
                elif character in {'S', 'T'}:
                    while scan < length and encoding[scan] in cls.__itanium_characters:
                        scan += 1
                    scan = scan + 1 if encoding[scan : scan + 1] == '_' else index + 1

                # a module name follows its "W" with a source name or a "P".
                elif character == 'W' and (encoding[index + 1 : index + 2] in cls.__numeric_characters or encoding[index + 1 : index + 2] == 'P'):
                    return True
                index = scan
            return False

        @classmethod
        def __itanium_entity_encoding(cls, string):
            '''Return the described-entity encoding from the specified Itanium-mangled `string`.'''
            encoding = string[3:] if string.startswith('__Z') else string[2:]

            # a name that is attached to a module is refused, so it has none.
            if cls.__module_attached(string):
                return ''
            elif encoding[:1] == 'T' and encoding[1 : 2] in {'V', 'T', 'I', 'S', 'C'}:
                return encoding[2:]
            elif encoding[:2] in {'GV', 'GR'}:
                return encoding[2:]
            elif encoding[:1] == 'T' and encoding[1 : 2] in {'h', 'v', 'c'}:
                return encoding[cls.__skip_thunk_offsets(encoding):]
            elif encoding[:3] in {'GTt', 'GTn'}:
                return encoding[3:]
            return encoding

        @classmethod
        def __itanium_name_extent(cls, encoding):
            '''Return the index where the name ends within the specified Itanium-mangled `encoding`.'''
            index = 1 if encoding[:1] == 'L' else 0
            character = encoding[index : index + 1]
            if character == 'N':
                return cls.__skip_nested(encoding, index)
            elif character == 'Z':
                return cls.__skip_local_name(encoding, index)
            elif character == 'U' and encoding[index + 1 : index + 2] == 'l':
                return cls.__skip_template_group(encoding, cls.__skip_closure(encoding, index))

            # an unscoped name, possibly in "std", is an operator or a source
            # name, and it is skipped along with all of its template arguments.
            elif character == 'S' or character in cls.__numeric_characters or cls.__skip_operator_name(encoding, index) > index:
                return cls.__skip_encoding_name(encoding, index)

            # an unnamed type is an unscoped name that is never a template.
            elif encoding[index : index + 2] == 'Ut':
                return cls.__skip_unnamed_type(encoding, index)
            return len(encoding)

        @classmethod
        def __collect_anonymous(cls, encoding, range=()):
            '''Collect the reserved anonymous source-name components of the given `encoding` at the given `range`.'''
            start, stop = range if isinstance(range, tuple) and range else (0, len(encoding))
            result, index, stop = [], start, min(stop, len(encoding))
            while index < stop:
                character = encoding[index]
                if character in cls.__numeric_characters:
                    start = index
                    while start < stop and encoding[start] in cls.__numeric_characters:
                        start += 1

                    # read the length-prefixed source-name, keeping only the
                    # anonymous-namespace marker that the name might carry.
                    count = int(encoding[index : start])
                    component = encoding[start : start + count]
                    if component.startswith('_GLOBAL__N_'):
                        result.append(component)

                    # skip abi tags, then recurse into any template group to
                    # collect anonymous namespaces nested in its arguments.
                    following = cls.__skip_abi_tags(encoding, start + count)
                    after = cls.__skip_template_group(encoding, following)
                    if following < after:
                        result.extend(cls.__collect_anonymous(encoding, (following + 1, after - 1)))
                    index = after
                elif character == 'N':
                    skip = cls.__skip_nested(encoding, index)
                    result.extend(cls.__collect_anonymous(encoding, (index + 1, skip - 1)))
                    index = skip
                elif character == 'I':
                    skip = cls.__skip_template_group(encoding, index)
                    result.extend(cls.__collect_anonymous(encoding, (index + 1, skip - 1)))
                    index = skip
                elif character == 'S':
                    index = cls.__skip_substitution(encoding, index)
                elif character == 'T':
                    index = cls.__skip_template_parameter(encoding, index)
                elif character == 'U' and encoding[index + 1 : index + 2] == 'l':
                    skip = cls.__skip_closure(encoding, index)
                    result.extend(cls.__collect_anonymous(encoding, (index + 2, skip)))
                    index = skip
                elif character == 'Z':
                    skip = cls.__skip_local_name(encoding, index)
                    result.extend(cls.__collect_anonymous(encoding, (index + 1, skip)))
                    index = skip
                else:
                    index += 1
                continue
            return result

        @classmethod
        def abi_tags(cls, string):
            '''Return the ABI-tags that were applied to the specified Itanium-mangled `string`.'''
            undecorated = name.stripped(string)
            if undecorated.startswith(('_Z', '__Z')):
                encoding = cls.__itanium_entity_encoding(undecorated)
                extent = cls.__itanium_name_extent(encoding)
                iterable = cls.__collect_abi_tags(encoding, (0, extent))
                return tuple(iterable)
            return ()

        @classmethod
        def __collect_abi_tags(cls, encoding, range=()):
            '''Collect the ABI-tags of the given `encoding` at the given `range`.'''
            start, stop = range if isinstance(range, tuple) and range else (0, len(encoding))
            result, index, stop = [], start, min(stop, len(encoding))
            while index < stop:
                character = encoding[index]
                if character == 'B':
                    scan = index + 1
                    while scan < stop and encoding[scan] in cls.__numeric_characters:
                        scan += 1

                    # an abi-tag opens with a marker and an integer. so, if it
                    # isn't followed by any digits then it isn't a tag.
                    if scan == index + 1:
                        index += 1
                        continue

                    # read the length after the marker, then record that many
                    # characters as the abi-tag and then step past all of them.
                    count = int(encoding[index + 1 : scan])
                    result.append(encoding[scan : scan + count])
                    index = scan + count
                elif character in cls.__numeric_characters:
                    start = index
                    while start < stop and encoding[start] in cls.__numeric_characters:
                        start += 1
                    index = start + int(encoding[index : start])
                elif character == 'N':
                    skip = cls.__skip_nested(encoding, index)
                    result.extend(cls.__collect_abi_tags(encoding, (index + 1, skip - 1)))
                    index = skip
                elif character == 'I':
                    skip = cls.__skip_template_group(encoding, index)
                    result.extend(cls.__collect_abi_tags(encoding, (index + 1, skip - 1)))
                    index = skip
                elif character == 'S':
                    index = cls.__skip_substitution(encoding, index)
                elif character == 'T':
                    index = cls.__skip_template_parameter(encoding, index)
                elif character == 'U' and encoding[index + 1 : index + 2] == 'l':
                    skip = cls.__skip_closure(encoding, index)
                    result.extend(cls.__collect_abi_tags(encoding, (index + 2, skip)))
                    index = skip
                elif character == 'Z':
                    skip = cls.__skip_local_name(encoding, index)
                    result.extend(cls.__collect_abi_tags(encoding, (index + 1, skip)))
                    index = skip
                elif character in {'C', 'D'} and encoding[index + 1 : index + 2] in cls.__numeric_characters:
                    index += 2
                elif character in {'C', 'D'} and encoding[index + 1 : index + 2] == 'I':
                    index += 2
                elif cls.__skip_operator_name(encoding, index) > index:
                    index = cls.__skip_operator_name(encoding, index)
                else:
                    index += 1
                continue
            return result

        @classmethod
        def __function_type(cls, branch):
            '''Return the function type that the Itanium `branch` holds under any cv-qualifiers or vendor qualifiers, or an empty tuple when it holds none.'''
            kind, children = (branch.kind, branch.children) if branch else ('', ())
            if kind == 'function-type':
                return branch
            elif kind == 'qualified-argument' and len(children) == 2:
                qualifier, target = children
                return cls.__function_type(target) if qualifier.value in cls.__declarator_cv_qualifiers else ()

            # a vendor qualifier, such as a calling convention, keeps its type.
            elif kind == 'vendor-type' and len(children) > 2:
                return cls.__function_type(children[-1])
            return ()

        @classmethod
        def __group_arguments(cls, group):
            '''Return the branch of each argument in the template-arguments `group`, with an argument pack replaced by its members.'''
            pending = [child for child in group.children if child.kind == 'template-argument'][::-1] if group else []
            result = []

            # an argument and the member of a pack each hold a single branch.
            while pending:
                node = pending.pop()
                if node.kind in {'template-argument', 'argument-pack', 'pack-member'}:
                    pending.extend(node.children[::-1])
                else:
                    result.append(node)
                continue
            return result

        @classmethod
        def __local_components(cls, branch):
            '''Return the branch, the template arguments, and the parameters for each component of the scope or the entity of a local name at the specified `branch`.'''
            components = [component for child in branch.children[:1] for component in cls.components(child)]
            value = branch.value

            # a string literal is an entity that does not have any name.
            if branch.kind == 'entity' and (value == 's' or value.startswith('s_')):
                return [(branch, [], [])]
            elif branch.kind != 'enclosing' or not components:
                return components

            # the signature of the function follows its name, and it begins
            # with the type of its result when that function is a template.
            count = 2 if cls.__has_result_type(''.join(['_Z', value])) else 1
            parameters = [child for child in branch.children[count:]]
            if [(parameter.kind, parameter.value) for parameter in parameters] == [('builtin', 'v')]:
                parameters = []

            # the function that has the parameters is the last component.
            component, arguments, _ = components.pop()
            return components + [(component, arguments, parameters)]

        @classmethod
        def components(cls, branch):
            '''Return the branch, the template arguments, and the parameters for each component of the name at the specified `branch`.'''
            kind, children = (branch.kind, branch.children) if branch else ('', ())
            groups = [child for child in children if child.kind == 'template-arguments']

            # a local name begins with the function that is the scope of it.
            if kind == 'local-name':
                return [component for child in children for component in cls.__local_components(child)]
            elif kind == 'std-type' and len(children) == 2:
                scope, inner = children
                return [(scope, [], [])] + cls.components(inner)
            elif kind == 'encoding-name' and branch.value.startswith('St'):
                (start, stop), value = branch.range, branch.value
                scope = mangled.branch((start, start + 2), 'substitution', value[:2], ())
                leaf = mangled.branch((start + 2, stop), kind, value[2:], children)
                return [(scope, [], [])] + cls.components(leaf)
            elif kind in {'encoding-name', 'described-type', 'qualified-argument'} and children and not groups:
                return cls.components(children[-1])
            elif kind != 'nested-name':
                wrapped = [child for child in children if child.kind in {'name', 'named-type'}]
                nested = cls.components(wrapped[-1]) if wrapped and not groups else []
                [group] = groups[-1:] if groups else [()]
                return nested if nested else [(branch, cls.__group_arguments(group), [])]

            # the template of a constructor is a component without a name, so
            # its arguments belong to the component that comes before it.
            result, previous = [], ''
            for child in children:
                unnamed = [inner.kind for inner in child.children] == ['template-arguments']
                tag, previous = previous == 'B', child.value
                if child.kind != 'component' or child.value in {'L', 'B'} or tag:
                    continue
                elif unnamed and result:
                    component, _, _ = result.pop()
                else:
                    component = child
                [(_, arguments, parameters)] = cls.components(child)[-1:]
                result.append((component, arguments, parameters))
            return result

        @classmethod
        def name_components(cls, string):
            '''Return the branch, the template arguments, and the parameters for each component of the name declared by the specified Itanium-mangled `string`.'''
            encoding = cls.__itanium_entity_encoding(string)
            branch = cls._skip_encoding_name_(string, len(string) - len(encoding)) if encoding else ()
            return cls.components(branch) if branch else []

        @classmethod
        def declarator(cls, branch):
            '''Return the declarator position of the Itanium type `branch` with the position of what it refers to or holds, of the class hosting a member, of the result and parameters of a function, and of the template arguments of a named type.'''
            empty = mangled.position('', branch or (), (), '', (), (), (), (), (), ())
            kind, children = (branch.kind, branch.children) if branch else ('', ())
            if not kind:
                return empty

            # a cv or ref qualifier applies to the type that follows its code.
            elif kind == 'qualified-argument' and len(children) == 2:
                qualifier, target = children
                code = qualifier.value
                if code == 'P' and cls.__function_type(target):
                    function = cls.declarator(target)
                    return empty._replace(kind='function-pointer', convention=function.convention, target=function, result=function.result, parameters=function.parameters)
                elif code == 'P':
                    return empty._replace(kind='pointer', target=cls.declarator(target))
                elif code in cls.__ref_qualifiers:
                    return empty._replace(kind='reference' if code == 'R' else 'rvalue-reference', target=cls.declarator(target))
                elif code in cls.__declarator_cv_qualifiers:
                    position = mangled._declarator_qualified(cls.declarator(target), [cls.__declarator_cv_qualifiers[code]])
                    return position._replace(branch=branch)
                return empty._replace(kind='named')
            elif kind == 'pointer-to-member' and len(children) == 3:
                _, host, member = children
                target, host = map(cls.declarator, [member, host])
                if cls.__function_type(member):
                    return empty._replace(kind='function-pointer', convention=target.convention, target=target, host=host, result=target.result, parameters=target.parameters)
                return empty._replace(kind='member-pointer', target=target, host=host)
            elif kind == 'array-type' and len(children) == 2:
                dimensions, node = [], branch
                while node and node.kind == 'array-type' and len(node.children) == 2:
                    prefix, element = node.children
                    bound = prefix.value[1 : -1]

                    # a bound that is an argument is an integer literal, which
                    # has the code of its type between the "L" and its digits.
                    digits = bound[2 : -1] if bound[:1] + bound[-1:] == 'LE' else bound
                    dimensions.append(int(digits) if digits.isdigit() else Ellipsis)
                    node = element
                return empty._replace(kind='array', target=cls.declarator(node), dimensions=tuple(dimensions))
            elif kind == 'function-type' and any(child.kind in cls.__declarator_specifications for child in children):
                specifications = [cls.__declarator_specifications[child.kind] for child in children if child.kind in cls.__declarator_specifications]
                functions = [child for child in children if child.kind == 'function-type']
                [function] = functions if functions else [()]
                position = cls.declarator(function) if function else empty._replace(kind='function')
                return position._replace(branch=branch, qualifiers=tuple(itertools.chain(position.qualifiers, specifications)))
            elif kind == 'function-type':
                results = [inner for child in children if child.kind == 'result' for inner in child.children]
                parameters = [inner for child in children if child.kind == 'parameter' for inner in child.children]
                [result] = results if results else [()]
                void = [(parameter.kind, parameter.value) for parameter in parameters] == [('builtin', 'v')]
                qualifiers = tuple(cls.__ref_qualifiers[child.value] for child in children if child.kind == 'ref-qualifier')
                iterable = () if void else map(cls.declarator, parameters)
                return empty._replace(kind='function', qualifiers=qualifiers, result=cls.declarator(result) if result else (), parameters=tuple(iterable))
            elif kind == 'substitution-type' and len(children) < 2 and branch.value.endswith('_'):
                return empty._replace(kind='back-reference')
            elif kind == 'template-parameter-type' and len(children) < 2:
                return empty._replace(kind='back-reference')
            elif kind == 'builtin' and branch.value == 'z':
                return empty._replace(kind='ellipsis')
            elif kind == 'pack-expansion' and len(children) == 2:
                _, pattern = children
                return cls.declarator(pattern)._replace(branch=branch)
            elif kind == 'declared-argument' and len(children) == 2:
                _, argument = children
                return cls.declarator(argument)._replace(branch=branch)
            elif kind == 'std-type' and len(children) == 2:
                _, inner = children
                return cls.declarator(inner)._replace(branch=branch)
            elif kind == 'described-type' and len(children) == 1:
                [inner] = children
                return cls.declarator(inner)._replace(branch=branch)
            elif kind == 'vendor-type' and len(children) > 2 and children[-1].kind != 'template-arguments':
                source, inner = children[1], children[-1]
                position = mangled._declarator_qualified(cls.declarator(inner), [source.value.lstrip(_string.digits)])
                return position._replace(branch=branch)

            # a named type has the template arguments of its leaf, which is the
            # last component of a nested name or else the type's own group.
            components = [child for child in children if child.kind == 'component'] if kind == 'nested-name' else [branch]
            [leaf] = components[-1:] if components else [()]
            groups = [child for child in leaf.children if child.kind == 'template-arguments'] if leaf else []
            [group] = groups[-1:] if groups else [()]
            return empty._replace(kind='named', arguments=tuple(map(cls.declarator, cls.__group_arguments(group))))

        @classmethod
        def _local_(cls, string):
            '''Decode the outermost local-scope and its branch from the encoding in the specified Itanium-mangled `string`.'''
            undecorated, nullbranch = name.stripped(string), ()
            if not undecorated:
                return (), nullbranch

            # strip the mangling prefix and require a local-scope name.
            encoding = undecorated[3:] if undecorated.startswith('__Z') else undecorated[2:]
            prefix = len(undecorated) - len(encoding)
            if encoding[:1] != 'Z':
                return (), nullbranch

            # find the end of the enclosing scope and require its termination.
            boundary = cls.__skip_local_scope(encoding, 0)
            if boundary <= 2:
                return (), nullbranch
            elif encoding[boundary - 1 : boundary] != 'E':
                return (), nullbranch

            # recover the enclosing scope and find the local entity within it.
            enclosing = '_Z' + encoding[1 : boundary - 1]
            character = encoding[boundary : boundary + 1]
            entity = boundary + 1 if character == 's' else cls.__skip_argument(encoding, boundary)

            # decode the name of the local entity according to its encoding.
            if character in cls.__numeric_characters:
                scan = boundary
                while scan < len(encoding) and encoding[scan] in cls.__numeric_characters:
                    scan += 1
                leaf = encoding[scan : scan + int(encoding[boundary : scan])] if scan > boundary else ''
            elif character in cls.__local_entity_kinds:
                leaf = name.demangle('_Z' + encoding[boundary : entity], False) or ''
            elif character == 'U' and encoding[boundary + 1 : boundary + 2] == 'l':
                leaf = name.demangle('_Z' + encoding[boundary : entity], False) or ''
            else:
                leaf = ''

            # a discriminator that is multiple digits and more than a single one
            # begins with a "__", follows with some digits, and ends with "_".
            scan = entity + 2 if encoding[entity : entity + 2] == '__' else len(encoding)

            # scan through the all the numbers that are encoded.
            while scan < len(encoding) and encoding[scan] in cls.__numeric_characters:
                scan += 1

            # now if we hit an underscore, then that's the discriminator.
            if entity + 2 < scan < len(encoding) and encoding[scan] == '_':
                value = 1 + int(encoding[entity + 2 : scan]), enclosing, leaf
                return value, mangled.branch((prefix, prefix + scan + 1), 'local', value, ())

            # a discriminator below 10 is a single digit following an "_".
            elif encoding[entity : entity + 1] == '_' and encoding[entity + 1 : entity + 2] in cls.__numeric_characters:
                value = 1 + int(encoding[entity + 1]), enclosing, leaf
                return value, mangled.branch((prefix, prefix + entity + 2), 'local', value, ())

            # when there is no discriminator, report the entity with no index.
            value = 0, enclosing, leaf
            return value, mangled.branch((prefix, prefix + entity), 'local', value, ())

        @classmethod
        def local(cls, string):
            '''Return the outermost local-scope from the specified Itanium-mangled `string`.'''
            value, branch = cls._local_(string)
            return value

        @classmethod
        def locals(cls, string):
            '''Return a list of all the local-scope references within the specified Itanium-mangled `string`.'''
            value = cls.local(string)
            if value:
                stored, enclosing, entity = value
                args = [stored - 1] if stored >= 1 else []
                return [('scope', ('symbol', enclosing), tuple(args), tuple([0]))]
            return []

        @classmethod
        def signature_references(cls, string):
            '''Return the local-scope references within the signature of the specified Itanium-mangled `string`.'''
            return []

        @classmethod
        def __has_result_type(cls, string):
            '''Return whether a return type is encoded for the specified Itanium-mangled `string`.'''
            body = cls.__itanium_name_body(name.stripped(string))
            if not body or not cls.__itanium_template_extent(body):
                return False

            # check if it's a constructor type, which has no result.
            kind, label = name.structor(string) or ('', '')
            if kind in {'constructor', 'destructor'}:
                return False

            # check if it's a casting operator, which has no result.
            kind, label = name.operator(string) or ('', '')
            if kind in {'cast'}:
                return False
            return True

        @classmethod
        def __signature_arguments(cls, string):
            '''Return the argument-type branches decoded from the signature of the specified Itanium-mangled `string`.'''
            stripped = name.stripped(string)
            special = stripped[3:5] if stripped.startswith('__Z') else stripped[2:4]

            # the entity encoding is the name followed by its argument types.
            encoding = cls.__itanium_entity_encoding(stripped)
            if not encoding:
                return []

            # a reference temporary is followed by its sequence id, and a
            # construction vtable by an offset and a base, which are not types.
            elif special in {'GR', 'TC'}:
                return []

            # the name extent ends where the signature argument types begin.
            boundary = cls.__itanium_name_extent(encoding)
            if boundary < 0:
                return []

            # the argument types index the stripped name, so we translate the
            # name-body boundary onto it and crawl to a requires-clause.
            index, length, arguments, guard = (len(stripped) - len(encoding)) + boundary, len(stripped), [], 0
            while index < length and stripped[index] != 'Q' and guard < 0x100:     # FIXME: guard
                guard += 1
                skip, branch = cls._skip_argument_(stripped, index)
                if branch and index < skip:
                    _, index = arguments.append(branch), skip
                    continue
                break
            return arguments

        @classmethod
        def result(cls, string):
            '''Decode the result-type branch from the specified Itanium-mangled `string`.'''
            arguments = cls.__signature_arguments(string)
            if cls.__has_result_type(string) and arguments:
                return arguments.pop(0)
            return ()

        @classmethod
        def parameters(cls, string):
            '''Decode the list of parameter-type branches from the specified Itanium-mangled `string`.'''
            arguments = cls.__signature_arguments(string)
            if cls.__has_result_type(string) and arguments:
                return arguments[1:]
            return arguments

        @classmethod
        def type(cls, string):
            '''Decode the structure of a data symbol type from the specified Itanium-mangled `string`.'''
            return ()

        @classmethod
        def __integral_type(cls, branch):
            '''Return whether the type in the specified `branch` is one that an integer literal can be cast to.'''
            kind, value = branch.kind, branch.value
            if kind == 'builtin':
                return value in cls.__integral_typecodes
            elif kind == 'builtin2':
                return value[:2] in cls.__integral_extended_typecodes
            return kind in cls.__integral_kinds

        @classmethod
        def __integer_reference(cls, string, branch, path):
            '''Return the reference to the integer literal from the given `branch` of the Itanium-mangled `string` at the specified `path`.'''
            children = branch.children if branch and branch.kind == 'literal' else ()

            # an integer literal holds exactly a type followed by its value.
            if len(children) != 2:
                return ()

            # a negative value is prefixed with an "n" before its digits.
            typed, digits = children
            text = digits.value if digits.kind == 'literal-value' else ''
            negative = text[:1] == 'n'
            number = text[1:] if negative else text

            # the value must be decimal digits, and the type must be integral.
            if not number:
                return ()
            elif any(character not in cls.__numeric_characters for character in number):
                return ()
            elif not cls.__integral_type(typed):
                return ()

            # the type is referenced as encoded, and the value is kept signed.
            value = -int(number) if negative else +int(number)
            left, right = typed.range
            return 'literal', ('type', string[left : right]), tuple([value]), path

        @classmethod
        def template_references(cls, string):
            '''Return the type and integer references within the top-level template arguments in the name of the specified Itanium-mangled `string`.'''
            stripped = name.stripped(string)
            value, branch = cls._template_(stripped)
            references, children = [], branch.children if branch else []
            for argument, child in enumerate(children or []):
                inner = child.children[0] if getattr(child, 'children', []) else child

                # the declaration of a template parameter is not referenced, so
                # only the argument that follows the declaration is referenced.
                if inner.kind == 'declared-argument' and len(inner.children) == 2:
                    _, inner = inner.children
                record = cls.__integer_reference(stripped, inner, tuple([argument]))

                # an integer literal is referenced with its value, while any
                # other literal only references the type that it is decoded by.
                if record:
                    references.append(record)
                elif inner.kind == 'literal':
                    typed = inner.children[0] if getattr(inner, 'children', []) else None
                    if typed and typed.kind not in {'literal-value', 'mangled-name'}:
                        left, right = typed.range
                        references.append(('type', ('type', stripped[left : right]), (), (argument, 0)))
                    continue
                elif inner.kind == 'expression':
                    continue
                elif inner.kind == 'argument-pack':
                    for index, member in enumerate(inner.children or ()):
                        element = member.children[0] if getattr(member, 'children', []) else member
                        record = cls.__integer_reference(stripped, element, (argument, index))

                        # if we couldn't get an integer reference then just add
                        # a reference to it as a type sliced from the encoding.
                        if not record:
                            left, right = member.range
                            record = ('type', ('type', stripped[left : right]), (), (argument, index))
                        references.append(record)
                    continue
                else:
                    left, right = child.range
                    references.append(('type', ('type', stripped[left : right]), (), tuple([argument])))
                continue
            return references

        @classmethod
        def is_template(cls, string):
            '''Return whether the specified Itanium-mangled `string` is a template specialization.'''
            encoding = cls.__itanium_name_body(name.stripped(string))
            if encoding:
                return True if cls.__itanium_template_extent(encoding) else False
            return False

        @classmethod
        def _template_(cls, string):
            '''Decode the template arguments and their branch from the encoding in the specified Itanium-mangled `string`.'''
            undecorated = name.stripped(string)
            encoding = cls.__itanium_name_body(undecorated)
            if not encoding:
                return '', ()

            # locate the template-argument substring, if any.
            extent = cls.__itanium_template_extent(encoding)
            if not extent:
                return '', ()

            # translate the extent from the name body back onto the undecorated
            # name so the branch intervals index the whole mangled string.
            offset = len(undecorated) - len(encoding)
            start, stop = extent
            left, right = offset + start, offset + stop

            # if we have a group and it is the same interval, then use it.
            value, group = undecorated[left : right], cls._skip_template_group_(undecorated, left)
            if group and group.range == (left, right):
                branch = group
            else:
                branch = mangled.branch((left, right), 'template-arguments', value, ())
            return value, branch

        @classmethod
        def template(cls, string):
            '''Return the template-argument list from the specified Itanium-mangled `string`.'''
            value, branch = cls._template_(string)
            return value

        @classmethod
        def classify(cls, original, string):
            '''Classify the specified Itanium-mangled `string` using the given `original` string.'''
            remaining = string[3:] if string.startswith('__Z') else string[2:]
            if remaining.startswith('GV'):
                flag, label = idaapi.FF_DATA, 'guard variable for'
            elif remaining.startswith('GR'):
                flag, label = idaapi.FF_DATA, 'reference temporary for'
            elif remaining.startswith('GTt'):
                flag, label = idaapi.FF_CODE, 'transaction clone for'
            elif remaining.startswith('T') and len(remaining) > 1 and remaining[1] in cls.__itanium_data_kinds:
                flag, label = cls.__itanium_data_kinds[remaining[1]]
            elif remaining.startswith('T') and remaining[1 : 2] == 'c':
                flag, label = idaapi.FF_CODE, 'covariant return thunk to'
            else:
                flag, label = idaapi.FF_UNK, ''

            # a recognized data or thunk prefix maps its label to the slug.
            if label:
                return 'itanium', flag, cls.__operators__.get(label, label)

            # decode the operator and figure out what slug it should be.
            kind, operator = cls.operator(original)
            if kind == 'cast':
                slug = cls.__operators__.get('operator<cast>', 'function')
                return 'itanium', idaapi.FF_CODE, slug

            # decode the structor and map its variant to the correct slug.
            elif kind in {'operator', 'constructor', 'destructor', 'template-operator'}:
                slug = cls.__operators__.get(operator, 'function')
                return 'itanium', idaapi.FF_CODE, slug

            # otherwise fall back to a plain function or data item.
            else:
                encoding = remaining[1:] if remaining[:1] == 'L' else remaining

            # anything after the name, but before a suffix, marks a function.
            index = cls.__skip_encoding_name(encoding, 0)
            rest, _, _ = encoding[index:].partition('.')
            if rest.strip('E'):
                return 'itanium', idaapi.FF_CODE, 'function'
            return 'itanium', idaapi.FF_DATA, 'data'

        @classmethod
        def __itanium_name_body(cls, string):
            '''Return the encoding of the specified Itanium-mangled `string`.'''
            encoding = cls.__itanium_result_body(string)
            if encoding[:1] == 'Z':
                encoding = cls.__skip_local_entity(encoding)
                return encoding[1:] if encoding[:1] == 'L' else encoding
            return encoding

        @classmethod
        def __itanium_result_body(cls, string):
            '''Return the encoding of the specified Itanium-mangled `string` with its local-name scope intact.'''
            encoding = string[3:] if string.startswith('__Z') else string[2:]
            if encoding[:2] in {'GV', 'GR'}:
                return ''
            elif cls.__module_attached(string):
                return ''
            elif encoding[:3] in {'GTt', 'GTn'}:
                encoding = encoding[3:]

            # a special name has no encoding when its flag marks it as data.
            kind = encoding[1 : 2] if encoding[:1] == 'T' else ''
            flag, _ = cls.__itanium_data_kinds.get(kind, (idaapi.FF_UNK, ''))

            # if this name is data-special, then there is no encoding.
            if flag == idaapi.FF_DATA:
                return ''

            # if there is a thunk offset, then go ahead and skip past it.
            if encoding[:1] == 'T' and encoding[1 : 2] in {'h', 'v', 'c'}:
                encoding = encoding[cls.__skip_thunk_offsets(encoding):]

            # strip the first character if this is an internal-linkage name.
            if encoding[:1] == 'L':
                encoding = encoding[1:]
            return encoding

        @classmethod
        def __itanium_qualifiers(cls, encoding):
            '''Return the cv-qualifier and ref-qualifier tuple from the nested-name in the specified Itanium-mangled `encoding`.'''
            if not encoding.startswith('N'):
                return ()

            # collect the cv-ref qualifiers that follow the nested-name.
            index, present = 1, {item for item in []}
            while encoding[index : index + 1] in cls.__itanium_qualifier_labels:
                character = encoding[index]
                present.add(cls.__itanium_qualifier_labels[character])
                index += 1
            return tuple(qualifier for qualifier in ('const', 'volatile', 'restrict', '&', '&&') if qualifier in present)

        @classmethod
        def __itanium_template_extent(cls, encoding):
            '''Return a 2-tuple containing the segment for the template-arguments from the specified Itanium-mangled name `encoding`.'''
            index, terminal_only = (1, False) if encoding.startswith('N') else (0, True)

            # a nested name skips the member qualifiers before its components.
            while encoding[index : index + 1] in cls.__nested_name_qualifiers:
                index += 1

            # skip the "std" abbreviation that leads a nested or unscoped name.
            index += 2 if encoding[index : index + 2] == 'St' else 0
            length, extent = len(encoding), ()
            while index < length and encoding[index] != 'E':
                character = encoding[index]
                if character in cls.__numeric_characters:
                    following = cls.__skip_source_name(encoding, index)
                elif character == 'S':
                    following = cls.__skip_substitution(encoding, index)
                elif character == 'T':
                    following = cls.__skip_template_parameter(encoding, index)
                elif character == 'U' and encoding[index + 1 : index + 2] == 'l':
                    index, extent = cls.__skip_closure(encoding, index), ()
                    if terminal_only:
                        break
                    continue
                elif character == 'U' and encoding[index + 1 : index + 2] == 't':
                    following = cls.__skip_unnamed_type(encoding, index)
                elif encoding[index : index + 2] == 'cv':
                    following = cls.__skip_conversion(encoding, index)
                elif cls.__skip_operator_name(encoding, index) > index:
                    following = cls.__skip_abi_tags(encoding, cls.__skip_operator_name(encoding, index))
                elif character in {'C', 'D'} and encoding[index + 1 : index + 2] in cls.__numeric_characters:
                    following = index + 2
                elif character == 'C' and encoding[index + 1 : index + 2] == 'I':
                    following = cls.__skip_encoding_name(encoding, index + 3)
                elif character == 'D' and encoding[index + 1 : index + 2] == 'I':
                    following = index + 2
                elif character == 'I':
                    index, extent = cls.__skip_template_group(encoding, index), ()
                    continue
                else:
                    index, extent = index + 1, ()
                    if terminal_only:
                        break
                    continue

                # now we can skip the template group if at all necessary.
                if encoding[following : following + 1] == 'I':
                    stop = cls.__skip_template_group(encoding, following)
                else:
                    stop = following
                index, extent = stop, () if stop == following else (following, stop)

                # if we're returning only the terminal, then exit the loop now.
                if terminal_only:
                    break
                continue
            return extent

        @classmethod
        def __itanium_unqualified_name(cls, string):
            '''Return the location of the unqualified-name from the specified Itanium-mangled `string`.'''
            default, encoding = (~idaapi.FF_DATA, 0), string[3:] if string.startswith('__Z') else string[2:]

            # figure out which "special" type it is and return its location.
            if encoding.startswith('GV'):
                return 'special', 'guard variable for', encoding, 0
            elif encoding.startswith('GR'):
                return 'special', 'reference temporary for', encoding, 0
            elif encoding[:1] == 'T' and encoding[1 : 2] in cls.__itanium_data_kinds:
                flag, kind = cls.__itanium_data_kinds[encoding[1 : 2]]
            else:
                flag, kind = default

            # if the flag says it's data, then this is a special data kind.
            if flag == idaapi.FF_DATA:
                return 'special', kind, encoding, 0

            # if there is a thunk offset, then we just need to skip past it.
            if encoding[:1] == 'T' and encoding[1 : 2] in {'h', 'v', 'c'}:
                encoding = encoding[cls.__skip_thunk_offsets(encoding):]

            # a transactional clone is followed by the encoding that it clones.
            elif encoding[:3] in {'GTt', 'GTn'}:
                encoding = encoding[3:]

            # if we hit a local-name (entity), then move on past it.
            if encoding[:1] == 'Z':
                encoding = cls.__skip_local_entity(encoding)

            # if the name is nested, then skip any qualifiers it may have.
            is_nested = True if encoding.startswith('N') else False
            nested = encoding[1:] if is_nested else ''
            while nested[:1] in cls.__nested_name_qualifiers:
                nested = nested[1:]
            encoding = nested if is_nested else encoding

            # now we enter a loop to walk past all the path components.
            index, length = 0, len(encoding)
            while index < length:
                character = encoding[index]
                if character == 'E':
                    break
                elif character in cls.__numeric_characters:
                    index = cls.__skip_template_group(encoding, cls.__skip_source_name(encoding, index))
                    if is_nested:
                        continue
                    break
                elif character == 'S':
                    scoped = is_nested or encoding[index : index + 2] == 'St'
                    index = cls.__skip_template_group(encoding, cls.__skip_substitution(encoding, index))
                    if scoped:
                        continue
                    break
                elif character == 'T':
                    index = cls.__skip_template_group(encoding, cls.__skip_template_parameter(encoding, index))
                    if is_nested:
                        continue
                    break
                elif character == 'I':
                    index = cls.__skip_template_group(encoding, index)
                    if is_nested:
                        continue
                    break
                elif character == 'U' and encoding[index + 1 : index + 2] == 'l':
                    index = cls.__skip_closure(encoding, index)
                    if is_nested:
                        continue
                    break
                elif character == 'U' and encoding[index + 1 : index + 2] == 't':
                    index = cls.__skip_unnamed_type(encoding, index)
                    if is_nested:
                        continue
                    break
                elif character == 'C' and index + 1 < length and encoding[index + 1] in cls.__numeric_characters:
                    return 'constructor', 'constructor', encoding, index
                elif character == 'C' and index + 1 < length and encoding[index + 1] == 'I':
                    return 'constructor', 'constructor', encoding, index
                elif character == 'D' and index + 1 < length and encoding[index + 1] in cls.__numeric_characters:
                    return 'destructor', 'destructor', encoding, index
                elif encoding[index : index + 2] in cls.__operator_itanium:
                    key = encoding[index : index + 2]
                    operator = cls.__operator_itanium[key]
                    if operator == 'operator<cast>':
                        return 'cast', '', encoding, index

                    # skip the abi-tags after the operator, since a template
                    # introducer that follows them makes a template-operator.
                    following = cls.__skip_abi_tags(encoding, cls.__skip_operator_name(encoding, index))
                    if encoding[following : following + 1] == 'I':
                        return 'template-operator', operator, encoding, index
                    return 'operator', operator, encoding, index
                break
            return 'plain', '', encoding, index

        @classmethod
        def __skip_abi_tags(cls, encoding, index):
            '''Skip the Itanium ABI-tags in the specified `encoding` from the given `index`.'''
            length = len(encoding)
            while encoding[index : index + 1] == 'B':
                scan = index + 1
                while scan < length and encoding[scan] in cls.__numeric_characters:
                    scan += 1

                # stop when the abi-tag carries no length digits.
                if scan == index + 1:
                    break
                index = scan + int(encoding[index + 1 : scan])
            return index

        @classmethod
        def __skip_source_name(cls, encoding, index):
            '''Skip the source-name with any trailing ABI-tags in the specified `encoding` from the given `index`.'''
            length, start = len(encoding), index
            while index < length and encoding[index] in cls.__numeric_characters:
                index += 1

            # when there is no length prefix, there is nothing to skip.
            if index == start:
                return start

            # advance past the source-name and any ABI-tags trailing it.
            index = min(length, index + int(encoding[start : index]))
            while index < length and encoding[index] == 'B':
                next = index + 1
                while next < length and encoding[next] in cls.__numeric_characters:
                    next += 1

                # stop when the abi-tag carries no length digits.
                if next == index + 1:
                    break
                index = next + int(encoding[index + 1 : next])
            return index

        @classmethod
        def __skip_template_parameter(cls, encoding, index):
            '''Skip the template-parameter in the specified `encoding` from the given `index`.'''
            length, index = len(encoding), index + 1
            if encoding[index : index + 1] in {'s', 't', 'T', 'p', 'l'}:
                index += 1

            # walk past the index characters of the template-parameter.
            while index < length and encoding[index] in cls.__itanium_characters:
                index += 1

            # consume the terminating underscore when one is present.
            if encoding[index : index + 1] == '_':
                index += 1
            return index

        @classmethod
        def __skip_substitution(cls, encoding, index):
            '''Skip the substitution-token in the specified `encoding` from the given `index`.'''
            character, length = encoding[index + 1 : index + 2], len(encoding)
            if character == '_':
                return index + 2

            # skip a sequence-id substitution and its terminating underscore.
            elif character in cls.__itanium_characters:
                index += 1
                while index < length and encoding[index] in cls.__itanium_characters:
                    index += 1
                return index + 1
            return index + 2

        @classmethod
        def __skip_template_group(cls, encoding, index):
            '''Skip the template argument group in the specified `encoding` from the given `index`.'''
            length = len(encoding)
            if index >= length or encoding[index] != 'I':
                return index

            # walk past each argument until the group terminator.
            index += 1
            while index < length and encoding[index] != 'E':

                # a requires-clause is an expression that the "E" also closes.
                if encoding[index] == 'Q':
                    return cls.__skip_enclosed_expression(encoding, index + 1)

                # otherwise each argument of the group is skipped in turn.
                skip = cls.__skip_argument(encoding, index)
                index = index + 1 if skip <= index else skip
                continue
            return index + 1 if index < length else index

        @classmethod
        def __skip_to_expression_sentinel(cls, encoding, index):
            '''Skip to the expression sentinel in the specified `encoding` from the given `index`.'''
            length = len(encoding)
            while index < length and encoding[index] != 'E':
                skip = cls.__skip_argument(encoding, index)
                index = index + 1 if skip <= index else skip
            return index + 1 if index < length else index

        @classmethod
        def __skip_enclosed_expression(cls, encoding, index):
            '''Skip the expression in the specified `encoding` from the given `index` up to and including the "E" that closes it.'''
            point = cls.__skip_expression(encoding, index)

            # an expression of a known form is followed by its terminator.
            if point > index and encoding[point : point + 1] == 'E':
                return point + 1

            # an expression of an unknown form is skipped up to the next "E".
            return cls.__skip_to_expression_sentinel(encoding, index)

        @classmethod
        def __skip_expression(cls, encoding, index):
            '''Skip the expression in the specified `encoding` from the given `index`, or return -1 when its form is not one that is known.'''
            character, code = encoding[index : index + 1], encoding[index : index + 2]

            # a literal is skipped like an argument, and a template parameter
            # or a parameter of the function is a reference closed by an "_".
            if character == 'L':
                return cls.__skip_argument(encoding, index)
            elif character == 'T':
                return cls.__skip_template_parameter(encoding, index)
            elif code == 'fp' and encoding[index + 2 : index + 3] == 'T':
                return index + 3
            elif code == 'fp' or code == 'fL' and encoding[index + 2 : index + 3] in cls.__numeric_characters:
                point = encoding.find('_', index + 2)
                return point + 1 if point > index else -1
            elif code in {'fl', 'fr'}:
                return cls.__skip_expressions(encoding, index + 4, 1)
            elif code in {'fL', 'fR'}:
                return cls.__skip_expressions(encoding, index + 4, 2)
            elif code in {'pp', 'mm'} and encoding[index + 2 : index + 3] == '_':
                return cls.__skip_expressions(encoding, index + 3, 1)
            elif code in cls.__expression_arity:
                return cls.__skip_expressions(encoding, index + 2, cls.__expression_arity[code])
            elif code in {'st', 'at', 'ti'}:
                return cls.__skip_argument(encoding, index + 2)
            elif code in cls.__expression_casts:
                point = cls.__skip_argument(encoding, index + 2)
                if code == 'cv' and encoding[point : point + 1] == '_':
                    return cls.__skip_expression_list(encoding, point + 1)
                return cls.__skip_expressions(encoding, point, 1)
            elif code in {'cl', 'il'}:
                return cls.__skip_expression_list(encoding, index + 2)
            elif code == 'tl':
                return cls.__skip_expression_list(encoding, cls.__skip_argument(encoding, index + 2))
            elif code in {'nw', 'na'}:
                return cls.__skip_new_expression(encoding, index + 2)
            elif code == 'so':
                return cls.__skip_subobject(encoding, index + 2)
            elif code == 'sP':
                point = cls.__skip_to_expression_sentinel(encoding, index + 2)
                return point if encoding[point - 1 : point] == 'E' else -1
            elif code == 'cp':
                return cls.__skip_expression_list(encoding, index + 2)
            elif code == 'di':
                return cls.__skip_expressions(encoding, cls.__skip_source_name(encoding, index + 2), 1)
            elif code == 'mc':
                point = cls.__skip_expression(encoding, cls.__skip_argument(encoding, index + 2))
                point += 1 if point >= 0 and encoding[point : point + 1] == 'n' else 0
                while 0 <= point < len(encoding) and encoding[point] in cls.__numeric_characters:
                    point += 1
                return point + 1 if point >= 0 and encoding[point : point + 1] == 'E' else -1
            elif code == 'rq':
                return cls.__skip_requirements(encoding, index + 2)
            elif code == 'rQ':
                point = index + 2
                while 0 <= point < len(encoding) and encoding[point] != '_':
                    skip = cls.__skip_argument(encoding, point)
                    point = skip if skip > point else -1
                return cls.__skip_requirements(encoding, point + 1) if point >= 0 else -1
            elif character == 'u':
                point = cls.__skip_to_expression_sentinel(encoding, cls.__skip_source_name(encoding, index + 1))
                return point if encoding[point - 1 : point] == 'E' else -1
            elif code in {'dt', 'pt'}:
                point = cls.__skip_expression(encoding, index + 2)
                return cls.__skip_unresolved_name(encoding, point) if point > index else -1
            elif code == 'tr':
                return index + 2
            elif code == 'sr':
                return cls.__skip_unresolved_scope(encoding, index + 2)
            elif character in cls.__numeric_characters or code in {'on', 'dn'}:
                return cls.__skip_unresolved_name(encoding, index)
            return -1

        @classmethod
        def __skip_requirements(cls, encoding, index):
            '''Skip the requirements of a "requires" expression in the specified `encoding` from the given `index` up to and including the "E" that closes them, or return -1 when one of them cannot be skipped.'''
            length = len(encoding)

            # each requirement is skipped until the "E" or an unknown one.
            while 0 <= index < length and encoding[index] != 'E':
                character = encoding[index]

                # an expression may have "N" and then "R" with a concept name.
                if character == 'X':
                    index = cls.__skip_expression(encoding, index + 1)
                    index += 1 if index >= 0 and encoding[index : index + 1] == 'N' else 0
                    index = cls.__skip_encoding_name(encoding, index + 1) if index >= 0 and encoding[index : index + 1] == 'R' else index

                # a type requirement is a type; a nested one is an expression.
                elif character == 'T':
                    index = cls.__skip_argument(encoding, index + 1)
                elif character == 'Q':
                    index = cls.__skip_expression(encoding, index + 1)

                # anything else is not a requirement.
                else:
                    return -1
                continue
            return index + 1 if 0 <= index < length else -1

        @classmethod
        def __skip_expressions(cls, encoding, index, count):
            '''Skip the given `count` of expressions in the specified `encoding` from the given `index`, or return -1 when one of them cannot be skipped.'''
            for _ in range(count):
                index = cls.__skip_expression(encoding, index) if index >= 0 else -1
            return index

        @classmethod
        def __skip_expression_list(cls, encoding, index):
            '''Skip the expressions in the specified `encoding` from the given `index` up to and including the "E" that closes them, or return -1 when one of them cannot be skipped.'''
            length = len(encoding)
            while 0 <= index < length and encoding[index] != 'E':
                index = cls.__skip_expression(encoding, index)
            return index + 1 if 0 <= index < length else -1

        @classmethod
        def __skip_new_expression(cls, encoding, index):
            '''Skip the placements, the type, and the initializer of a "new" expression in the specified `encoding` from the given `index`, or return -1 when they cannot be skipped.'''
            length = len(encoding)

            # the placements are expressions that are listed up to the "_".
            while 0 <= index < length and encoding[index] != '_':
                index = cls.__skip_expression(encoding, index)

            # a missing "_" means that one of the placements was not skipped.
            if not 0 <= index < length:
                return -1

            # the type follows the "_", and is followed by its initializer.
            point = cls.__skip_argument(encoding, index + 1)

            # an initializer that "pi" begins lists its operands up to an "E".
            if encoding[point : point + 2] == 'pi':
                return cls.__skip_expression_list(encoding, point + 2)
            return point + 1 if encoding[point : point + 1] == 'E' else -1

        @classmethod
        def __skip_subobject(cls, encoding, index):
            '''Skip the type, the operand, the offset, and the selectors of a subobject expression in the specified `encoding` from the given `index`, or return -1 when they cannot be skipped.'''
            length = len(encoding)
            point = cls.__skip_expressions(encoding, cls.__skip_argument(encoding, index), 1)

            # a subobject without its operand cannot be skipped any further.
            if point < 0:
                return -1

            # the offset may be negative, and each selector follows an "_".
            while point < length and (encoding[point] in cls.__numeric_characters or encoding[point] in {'n', '_'}):
                point += 1

            # a subobject that is one past the end is marked before the "E".
            point = point + 1 if encoding[point : point + 1] == 'p' else point
            return point + 1 if encoding[point : point + 1] == 'E' else -1

        @classmethod
        def __skip_unresolved_name(cls, encoding, index):
            '''Skip the unresolved name and its template arguments in the specified `encoding` from the given `index`, or return -1 when it is not a name.'''
            character, code = encoding[index : index + 1], encoding[index : index + 2]

            # a simple name is a source name with its optional arguments.
            if character in cls.__numeric_characters:
                point = cls.__skip_source_name(encoding, index)

            # a destructor names a source name or a type after its "dn".
            elif code == 'dn':
                return cls.__skip_argument(encoding, index + 2)

            # an operator name is introduced by "on" and is a code, a
            # conversion to a type, or a literal operator named by its suffix.
            elif code == 'on' and encoding[index + 2 : index + 4] == 'cv':
                point = cls.__skip_argument(encoding, index + 4)
            elif code == 'on' and encoding[index + 2 : index + 4] == 'li':
                point = cls.__skip_source_name(encoding, index + 4)
            elif code == 'on':
                point = cls.__skip_abi_tags(encoding, index + 4)
            else:
                return -1
            return cls.__skip_template_group(encoding, point)

        @classmethod
        def __skip_unresolved_scope(cls, encoding, index):
            '''Skip the scope of an unresolved name and then the name in the specified `encoding` from the given `index`, or return -1 when it cannot be skipped.'''
            length, character = len(encoding), encoding[index : index + 1]

            # an "N" or anything that is not a name begins with a type.
            if character == 'N':
                point = cls.__skip_argument(encoding, index + 1)
            elif character not in cls.__numeric_characters:
                point = cls.__skip_argument(encoding, index)
            else:
                point = index

            # an "N" or a name begins the list of names that "E" closes.
            qualified, names = character == 'N' or character in cls.__numeric_characters, []

            # the start of each name is kept for the forms that lack the "E".
            while qualified and index <= point < length and encoding[point] != 'E':
                names.append(point)
                point = cls.__skip_unresolved_name(encoding, point)

            # the list is closed when its names are followed by an "E".
            closed = qualified and index < point < length and encoding[point] == 'E'

            # gcc writes a type and then the name without an "E", so the list
            # is left unclosed, or it is closed after a plain second name.
            if character in cls.__numeric_characters and len(names) > 1 and not closed:
                return cls.__skip_unresolved_name(encoding, names[1])
            elif character in cls.__numeric_characters and len(names) == 2 and cls.__skip_source_name(encoding, names[1]) == point:
                return point

            # otherwise the qualified name follows the "E" of its scope.
            elif closed:
                return cls.__skip_unresolved_name(encoding, point + 1)
            elif qualified:
                return -1
            return cls.__skip_unresolved_name(encoding, point)

        @classmethod
        def __skip_nested(cls, encoding, index):
            '''Skip the nested name in the specified `encoding` from the given `index`.'''

            # the qualifiers of a member function (and the "H" of an explicit
            # object parameter) come before the first component of the name.
            length, index = len(encoding), index + 1
            while index < length and encoding[index] in cls.__nested_name_qualifiers:
                index += 1

            # walk past each component of the nested-name until its terminator.
            while index < length and encoding[index] != 'E':
                character = encoding[index]
                if character in cls.__numeric_characters:
                    index = cls.__skip_template_group(encoding, cls.__skip_source_name(encoding, index))
                elif character == 'S':
                    index = cls.__skip_template_group(encoding, cls.__skip_substitution(encoding, index))
                elif character == 'T':
                    index = cls.__skip_template_group(encoding, cls.__skip_template_parameter(encoding, index))
                elif character == 'I':
                    index = cls.__skip_template_group(encoding, index)
                elif character == 'U' and encoding[index + 1 : index + 2] == 'l':
                    index = cls.__skip_closure(encoding, index)
                elif character == 'U' and encoding[index + 1 : index + 2] == 't':
                    index = cls.__skip_unnamed_type(encoding, index)
                elif character == 'C' and encoding[index + 1 : index + 2] == 'I':
                    index = cls.__skip_encoding_name(encoding, index + 3)
                elif character == 'C' and encoding[index + 1 : index + 2] and encoding[index + 1] in cls.__numeric_characters:
                    index += 2
                elif character == 'D' and encoding[index + 1 : index + 2] in cls.__numeric_characters:
                    index += 2
                elif encoding[index : index + 2] == 'cv':
                    index = cls.__skip_conversion(encoding, index)
                elif cls.__skip_operator_name(encoding, index) > index:
                    index = cls.__skip_operator_name(encoding, index)
                else:
                    index += 1
                continue
            return index + 1 if index < length else index

        @classmethod
        def __closure_branch(cls, encoding, range=()):
            '''Decode the specified Itanium-mangled `encoding` at the given `range` as a closure-type composed of its lambda marker and parameter types.'''
            start, stop = range if isinstance(range, tuple) and range else (0, len(encoding))
            children = [
                mangled.branch((start, start + 2), 'lambda', encoding[start : start + 2], ()),
            ]

            # the declarations of the template parameters of a generic lambda
            # come first, and they are not the types of any of its parameters.
            cursor = start + 2
            while cursor < stop and encoding[cursor] == 'T' and encoding[cursor + 1 : cursor + 2] in cls.__template_parameter_declarations:
                following = cls.__skip_parameter_declaration(encoding, cursor)
                children.append(cls.__parameter_declaration_branch(encoding, (cursor, following)))
                cursor = following if following > cursor else stop

            # then each parameter type up to the closure terminator.
            while cursor < stop:
                following, parameter = cls._skip_argument_(encoding, cursor)
                if parameter and cursor < following:
                    children.append(parameter)
                else:
                    break
                cursor = following

            # now return the branch for the closure-type.
            value, nodes = encoding[start : stop], tuple(children)
            return mangled.branch((start, stop), 'closure-type', value, nodes)

        @classmethod
        def __skip_unnamed_type(cls, encoding, index):
            '''Skip the unnamed type ("Ut", its number, and "_") in the specified `encoding` from the given `index`.'''
            length, index = len(encoding), index + 2
            while index < length and encoding[index] in cls.__numeric_characters:
                index += 1
            return index + 1 if encoding[index : index + 1] == '_' else index

        @classmethod
        def __skip_operator_name(cls, encoding, index):
            '''Skip the operator name in the specified `encoding` from the given `index`.'''
            code = encoding[index : index + 2]

            # a literal operator, or the operator of a vendor that is numbered
            # by its arity, is followed by the name that it is demangled with.
            if code == 'li':
                return cls.__skip_source_name(encoding, index + 2)
            elif code[:1] == 'v' and code[1:] in cls.__numeric_characters:
                return cls.__skip_source_name(encoding, index + 2)
            elif code in cls.__operator_itanium:
                return index + 2
            return index

        @classmethod
        def __skip_closure(cls, encoding, index):
            '''Skip the closure-type in the specified `encoding` from the given `index`.'''
            index = cls.__skip_to_expression_sentinel(encoding, index + 2)
            while index < len(encoding) and encoding[index] in cls.__numeric_characters:
                index += 1
            return index + 1 if encoding[index : index + 1] == '_' else index

        @classmethod
        def __skip_local_scope(cls, encoding, index):
            '''Skip the local-scope entity in the specified `encoding` from the given `index`.'''
            length, index = len(encoding), index + 1
            character = encoding[index : index + 1]
            if character == 'N':
                index = cls.__skip_nested(encoding, index)
            elif character in cls.__numeric_characters:
                index = cls.__skip_template_group(encoding, cls.__skip_source_name(encoding, index))
            elif character == 'S':
                index = cls.__skip_template_group(encoding, cls.__skip_substitution(encoding, index))
            elif character == 'L':
                index = cls.__skip_encoding_name(encoding, index + 1)

            # skip any trailing arguments up to the scope terminator.
            while index < length and encoding[index] != 'E':
                next = cls.__skip_argument(encoding, index)
                index = index + 1 if next <= index else next
            return index + 1 if index < length else index

        @classmethod
        def __skip_local_entity(cls, encoding):
            '''Skip the local entity in the specified `encoding`.'''
            while encoding[:1] == 'Z':
                encoding = encoding[cls.__skip_local_function(encoding):]
            return encoding

        @classmethod
        def __skip_local_function(cls, encoding):
            '''Skip the function that encloses the local name at the start of the specified `encoding`.'''
            try:
                _, index, _, _, _ = cls.__render_function_encoding(encoding, (), (), (), 0, 1)

            # skip a function that cannot be parsed with the heuristic skipper.
            except (internal.exceptions.InvalidFormatError, internal.exceptions.UnsupportedCapability):
                return cls.__skip_local_scope(encoding, 0)

            # the parsed function is completed by the "E" of its local scope.
            if encoding[index : index + 1] == 'E':
                return index + 1
            return cls.__skip_local_scope(encoding, 0)

        @classmethod
        def __local_name_branch(cls, encoding, range=()):
            '''Decompose the local-name of the specified Itanium-mangled `encoding` at the given `range` into its enclosing scope and its local entity.'''
            start, stop = range if isinstance(range, tuple) and range else (0, len(encoding))
            boundary = cls.__skip_local_scope(encoding, start)

            # a well-formed local scope ends at "E".
            terminated = encoding[boundary - 1 : boundary] == 'E'
            if not (0 < boundary <= stop and terminated):
                value = encoding[start : stop]
                return mangled.branch((start, stop), 'local-name', value, ())

            # the enclosing scope sits between the "Z" and its "E", and it is
            # an encoding whose name may follow an "L" and precede a signature.
            left, right = start + 1, boundary - 1
            point = left + 1 if encoding[left : left + 1] == 'L' else left
            name = cls._skip_encoding_name_(encoding, point)
            _, cursor = name.range if name else (right, right)
            scope = [name] if name else []

            # each type of the signature is decomposed up to the scope's "E".
            while left < cursor < right:
                following, argument = cls._skip_argument_(encoding, cursor)
                scope.append(argument)
                cursor = following if argument and following > cursor else right + 1
            scope = scope if cursor == right else []

            # the entity is a string literal, or a name that may follow the "d"
            # of a default argument and that may precede its own discriminator.
            point = boundary
            if encoding[point : point + 1] == 'd' and encoding[point + 1 : point + 2] in cls.__numeric_characters | {'_'}:
                point = encoding.find('_', point) + 1
            entity = cls._skip_encoding_name_(encoding, point) if encoding[point : point + 1] != 's' else ()
            _, last = entity.range if entity else (stop, stop)
            discriminator = encoding[last : stop]
            valid = discriminator == '' or discriminator[:1] == '_' and discriminator[1:2] in cls.__numeric_characters or discriminator[:2] == '__'

            children = [
                mangled.branch((left, right), 'enclosing', encoding[left : right], tuple(scope)),
                mangled.branch((boundary, stop), 'entity', encoding[boundary : stop], tuple([entity] if entity and valid else [])),
            ]
            value = encoding[start : stop]
            return mangled.branch((start, stop), 'local-name', value, tuple(children))

        @classmethod
        def __function_type_branch(cls, encoding, range=()):
            '''Decompose the function-type of the specified Itanium-mangled `encoding` at the given `range` into its result, its parameter types, and its ref-qualifier.'''
            start, stop = range if isinstance(range, tuple) and range else (0, len(encoding))
            value = encoding[start : stop]

            # an extern "C" function type is marked by a "Y" after its "F".
            cursor = start + 2 if encoding[start + 1 : start + 2] == 'Y' else start + 1
            if cursor > start + 1:
                children = [mangled.branch((start + 1, cursor), 'extern-c', encoding[start + 1 : cursor], ())]
            else:
                children = []

            # walk the result and each parameter type up to the terminator,
            # keeping the function as a leaf if any of the types won't decode.
            types, terminators = [], {'E', 'RE', 'OE'}
            while cursor < stop and not {encoding[cursor], encoding[cursor : cursor + 2]} & terminators:
                following, argument = cls._skip_argument_(encoding, cursor)
                if not argument or following <= cursor:
                    return mangled.branch((start, stop), 'function-type', value, ())
                types.append(argument)
                cursor = following

            # the first type is the result and every later type is a parameter,
            # so each type gets wrapped in a branch for the role that it plays.
            roles = itertools.chain(['result'], itertools.repeat('parameter'))
            iterable = (mangled.branch(argument.range, role, argument.value, tuple([argument])) for role, argument in zip(roles, types))
            children.extend(iterable)

            # a ref-qualifier for a member function precedes the terminator.
            qualifier = encoding[cursor : cursor + 1]
            if qualifier in cls.__ref_qualifiers:
                children.append(mangled.branch((cursor, cursor + 1), 'ref-qualifier', qualifier, ()))

            # keep the decomposition only if it ends right at the terminator,
            # as the extent of the leaf is what the argument walker agreed to.
            point = cursor + 1 if qualifier in cls.__ref_qualifiers else cursor
            if types and encoding[point : stop] == 'E':
                return mangled.branch((start, stop), 'function-type', value, tuple(children))
            return mangled.branch((start, stop), 'function-type', value, ())

        @classmethod
        def __skip_local_name(cls, encoding, index):
            '''Skip the local name in the specified `encoding` from the given `index`.'''
            length, index = len(encoding), cls.__skip_local_scope(encoding, index)
            if encoding[index : index + 1] == 's':
                index = index + 1

            # a default argument ("d", its number, and "_") holds the entity
            # declared within it, which is never followed by a discriminator.
            elif encoding[index : index + 1] == 'd' and encoding[index + 1 : index + 2] in cls.__numeric_characters | {'_'}:
                index += 1
                while index < length and encoding[index] in cls.__numeric_characters:
                    index += 1
                return cls.__skip_argument(encoding, index + 1) if encoding[index : index + 1] == '_' else index
            else:
                index = cls.__skip_argument(encoding, index)

            # a discriminator below 10 is a single digit following an "_".
            if encoding[index : index + 1] == '_' and encoding[index + 1 : index + 2] in cls.__numeric_characters:
                return index + 2

            # any other discriminator is a number between "__" and "_", and a
            # local name without one ends where its discriminator would start.
            elif encoding[index : index + 2] != '__':
                return index

            # a discriminator of 10 or more must be terminated by an "_".
            scan = index + 2
            while scan < length and encoding[scan] in cls.__numeric_characters:
                scan += 1
            return scan + 1 if scan > index + 2 and encoding[scan : scan + 1] == '_' else index

        @classmethod
        def __skip_array_dimension(cls, encoding, index):
            '''Skip the dimension of an array type in the specified `encoding` from the given `index`, and return the index of the separator that ends it.'''
            length = len(encoding)
            if encoding[index : index + 1] not in cls.__numeric_characters and encoding[index : index + 1] != '_':
                point = cls.__skip_expression(encoding, index)
                index = point if point > index else cls.__skip_argument(encoding, index)
            while index < length and encoding[index] != '_':
                index += 1
            return index

        @classmethod
        def __skip_argument(cls, encoding, index):
            '''Skip the template-argument in the specified `encoding` from the given `index`.'''
            length, character = len(encoding), encoding[index : index + 1]

            # an exhausted or terminated encoding has no argument to skip, and
            # neither has a vendor suffix, which follows a "." after the name.
            if character == '':
                return index
            elif character == 'E':
                return index
            elif character == '.':
                return index
            elif character in {'P', 'R', 'O', 'K', 'V', 'r', 'C', 'G'}:
                return cls.__skip_argument(encoding, index + 1)
            elif character in cls.__numeric_characters:
                return cls.__skip_template_group(encoding, cls.__skip_source_name(encoding, index))
            elif character == 'N':
                return cls.__skip_nested(encoding, index)

            # a "std" abbreviation is only the prefix of the name after it.
            elif encoding[index : index + 2] == 'St':
                return cls.__skip_encoding_name(encoding, index)
            elif character == 'S' and encoding[index + 1 : index + 2] in cls.__resolve_standard_abbreviations:
                return cls.__skip_template_group(encoding, cls.__skip_abi_tags(encoding, cls.__skip_substitution(encoding, index)))
            elif character == 'S':
                return cls.__skip_template_group(encoding, cls.__skip_substitution(encoding, index))
            elif character == 'I':
                return cls.__skip_template_group(encoding, index)
            elif character == 'Z':
                return cls.__skip_local_name(encoding, index)
            elif character == 'U' and encoding[index + 1 : index + 2] == 'l':
                return cls.__skip_closure(encoding, index)
            elif character == 'U' and encoding[index + 1 : index + 2] == 't':
                return cls.__skip_unnamed_type(encoding, index)
            elif character == 'T' and encoding[index + 1 : index + 2] in cls.__template_parameter_declarations:
                return cls.__skip_argument(encoding, cls.__skip_parameter_declaration(encoding, index))
            elif character == 'T':
                return cls.__skip_template_group(encoding, cls.__skip_template_parameter(encoding, index))
            elif character == 'L':
                index += 1
                if encoding[index : index + 2] == '_Z' or encoding[index : index + 3] == '__Z':
                    index += 3 if encoding[index : index + 3] == '__Z' else 2
                    index += 1 if encoding[index : index + 1] == 'L' else 0
                    index = cls.__skip_encoding_name(encoding, index)
                    while index < length and encoding[index] != 'E':
                        skip = cls.__skip_argument(encoding, index)
                        index = index + 1 if skip <= index else skip
                    return index + 1 if index < length else index

                # otherwise, skip both its type and value up to its terminator.
                index = cls.__skip_argument(encoding, index)
                while index < length and encoding[index] != 'E':
                    index += 1
                return index + 1 if index < length else index
            elif character == 'X':
                return cls.__skip_enclosed_expression(encoding, index + 1)
            elif character == 'J':
                return cls.__skip_to_expression_sentinel(encoding, index + 1)
            elif character == 'F':
                index += 1
                if encoding[index : index + 1] == 'Y':
                    index += 1
                return cls.__skip_to_expression_sentinel(encoding, index)
            elif character == 'A':
                return cls.__skip_argument(encoding, cls.__skip_array_dimension(encoding, index + 1) + 1)
            elif character == 'M':
                return cls.__skip_argument(encoding, cls.__skip_argument(encoding, index + 1))
            elif character == 'U':
                return cls.__skip_argument(encoding, cls.__skip_template_group(encoding, cls.__skip_source_name(encoding, index + 1)))
            elif character == 'u':
                return cls.__skip_template_group(encoding, cls.__skip_source_name(encoding, index + 1))
            elif character == 'D' and encoding[index + 1 : index + 2] == 'p':
                return cls.__skip_argument(encoding, index + 2)
            elif character == 'D' and encoding[index + 1 : index + 2] in 'tT':
                return cls.__skip_enclosed_expression(encoding, index + 2)
            elif character == 'D' and encoding[index + 1 : index + 2] == 'v':
                index += 2
                if encoding[index : index + 1] == '_':
                    index = cls.__skip_argument(encoding, index + 1)
                    index += 1 if encoding[index : index + 1] == '_' else 0
                    return cls.__skip_argument(encoding, index)

                # a dimension that isn't a number is an expression before "_".
                elif encoding[index : index + 1] not in cls.__numeric_characters:
                    point = cls.__skip_expression(encoding, index)
                    index = point if point > index else cls.__skip_argument(encoding, index)
                    index += 1 if encoding[index : index + 1] == '_' else 0
                    return cls.__skip_argument(encoding, index)

                # skip the element count for the vector up to its separator.
                while index < length and encoding[index] != '_':
                    index += 1
                return cls.__skip_argument(encoding, index + 1)

            # an extended floating-point type is a number and "_", "x", or "b",
            # and a bit-precise integer is closed by an "_" after its width.
            elif character == 'D' and encoding[index + 1 : index + 2] == 'F':
                scan = index + 2

                # the bits of a floating-point type are digits before a suffix.
                while scan < length and encoding[scan] in cls.__numeric_characters:
                    scan += 1
                return scan + 1 if encoding[scan : scan + 1] in {'_', 'x', 'b'} else scan
            elif character == 'D' and encoding[index + 1 : index + 2] in {'B', 'U'}:
                scan = index + 2

                # the width is a number, or else an expression that we skip.
                while scan < length and encoding[scan] in cls.__numeric_characters:
                    scan += 1

                # a width without any digits is an expression before the "_".
                point = cls.__skip_expression(encoding, scan) if scan == index + 2 else scan
                scan = point if point > index + 2 else cls.__skip_argument(encoding, scan)
                return scan + 1 if encoding[scan : scan + 1] == '_' else scan
            elif character == 'D' and encoding[index + 1 : index + 2] in {'o', 'x'}:
                return cls.__skip_argument(encoding, index + 2)
            elif character == 'D' and encoding[index + 1 : index + 2] == 'O':
                return cls.__skip_argument(encoding, cls.__skip_enclosed_expression(encoding, index + 2))
            elif character == 'D' and encoding[index + 1 : index + 2] == 'w':
                return cls.__skip_argument(encoding, cls.__skip_to_expression_sentinel(encoding, index + 2))
            elif character == 'D' and encoding[index + 1 : index + 2] in {'k', 'K'}:
                return cls.__skip_encoding_name(encoding, index + 2)
            elif character == 'D':
                return index + 2
            return index + 1

        @classmethod
        def __skip_parameter_declaration(cls, encoding, index):
            '''Skip the declaration of a template parameter in the specified `encoding` from the given `index`.'''
            code, length = encoding[index + 1 : index + 2], len(encoding)

            # a type parameter is declared by its code alone.
            if code == 'y':
                return index + 2

            # a non-type parameter has a type, a constrained one names a
            # concept, and a pack wraps the declaration of a parameter.
            elif code == 'n':
                return cls.__skip_argument(encoding, index + 2)
            elif code == 'k':
                return cls.__skip_encoding_name(encoding, index + 2)
            elif code == 'p':
                return cls.__skip_parameter_declaration(encoding, index + 2)

            # anything other than a template template parameter isn't skipped.
            elif code != 't':
                return index

            # a template template parameter declares parameters after its code.
            index += 2

            # each declaration is skipped up to the terminator, unless it is a
            # requires-clause that ends the list before that terminator.
            while index < length and encoding[index] != 'E':

                # a requires-clause is an expression closed by the terminator.
                if encoding[index] == 'Q':
                    return cls.__skip_to_expression_sentinel(encoding, index + 1)

                # otherwise we skip each declaration that is in the list.
                skip = cls.__skip_parameter_declaration(encoding, index)
                index = index + 1 if skip <= index else skip
                continue
            return index + 1 if index < length else index

        @classmethod
        def __parameter_declaration_branch(cls, encoding, range=()):
            '''Decompose the declaration of a template parameter at the given `range` of the specified Itanium-mangled `encoding` into what it declares.'''
            start, stop = range if isinstance(range, tuple) and range else (0, len(encoding))
            code, children = encoding[start + 1 : start + 2], []

            # a non-type parameter declares its type, and a constrained type
            # parameter names the concept that is constraining the parameter.
            if code == 'n':
                _, inner = cls._skip_argument_(encoding, start + 2)
                children.extend(filter(None, [inner]))
            elif code == 'k':
                children.extend(filter(None, [cls._skip_encoding_name_(encoding, start + 2)]))

            # a pack wraps the declaration of the parameter that it expands.
            elif code == 'p':
                point = cls.__skip_parameter_declaration(encoding, start + 2)
                children.append(cls.__parameter_declaration_branch(encoding, (start + 2, point)))

            # a template template parameter declares its own parameters, which
            # may be followed by a requires-clause that ends the declaration.
            elif code == 't':
                cursor = start + 2

                # its declarations come before a requires-clause or the end.
                while cursor < stop and encoding[cursor] == 'T' and encoding[cursor + 1 : cursor + 2] in cls.__template_parameter_declarations:
                    point = cls.__skip_parameter_declaration(encoding, cursor)
                    children.append(cls.__parameter_declaration_branch(encoding, (cursor, point)))
                    cursor = point

                # the requires-clause is kept whole with its own terminator.
                if encoding[cursor : cursor + 1] == 'Q':
                    children.append(mangled.branch((cursor, stop), 'requires-clause', encoding[cursor : stop], ()))
            return mangled.branch((start, stop), 'template-parameter-declaration', encoding[start : stop], tuple(children))

        @classmethod
        def __skip_encoding_name(cls, encoding, index):
            '''Skip the name in the specified Itanium-mangled `encoding` from the given `index`.'''
            character = encoding[index : index + 1]
            if character == 'N':
                return cls.__skip_nested(encoding, index)
            elif character == 'Z':
                return cls.__skip_local_name(encoding, index)

            # skip a top-level unqualified-name after any "std" abbreviation.
            index += 2 if encoding[index : index + 2] == 'St' else 0
            index += 1 if encoding[index : index + 1] == 'L' else 0
            character = encoding[index : index + 1]
            if character == 'S':
                index = cls.__skip_substitution(encoding, index)
            elif character == 'T':
                index = cls.__skip_template_parameter(encoding, index)
            elif character in cls.__numeric_characters:
                index = cls.__skip_source_name(encoding, index)
            elif character == 'C' and encoding[index + 1 : index + 2] and encoding[index + 1] in cls.__numeric_characters:
                index += 2
            elif character == 'C' and encoding[index + 1 : index + 2] and encoding[index + 1] == 'I':
                index = cls.__skip_encoding_name(encoding, index + 3)
            elif character == 'D' and encoding[index + 1 : index + 2] in cls.__numeric_characters:
                index += 2
            elif character == 'U' and encoding[index + 1 : index + 2] == 't':
                index = cls.__skip_unnamed_type(encoding, index)

            # a conversion is followed by the type that it converts to.
            elif encoding[index : index + 2] == 'cv':
                index = cls.__skip_conversion(encoding, index)
            elif cls.__skip_operator_name(encoding, index) > index:
                index = cls.__skip_abi_tags(encoding, cls.__skip_operator_name(encoding, index))
            else:
                return index
            return cls.__skip_template_group(encoding, index)

        @classmethod
        def __skip_conversion(cls, encoding, index):
            '''Skip the conversion operator and the type that it converts to in the specified `encoding` from the given `index`.'''

            # the qualifiers of the type that the operator converts to come
            # first, since a template parameter can be found underneath them.
            point = index + 2
            while encoding[point : point + 1] in cls.__argument_qualifier_prefixes:
                point += 1

            # a template parameter under any qualifiers is skipped without the
            # arguments after it, since those are the conversion operator's.
            if encoding[point : point + 1] == 'T':
                return cls.__skip_template_parameter(encoding, point)
            return cls.__skip_argument(encoding, index + 2)

        @classmethod
        def _skip_argument_(cls, encoding, index):
            '''Skip an argument in the specified Itanium-mangled `encoding` at the given `index`.'''
            start, length, nullbranch = index, len(encoding), ()
            character = encoding[index : index + 1]
            if not character:
                return index, ()
            elif character == 'E':
                return index, ()

            # a vendor suffix follows a "." after the encoding, so it is not a
            # part of the encoding and has no argument for us to decompose.
            elif character == '.':
                return index, ()

            # a cv or ref qualifier prefixes the argument it nests under.
            elif character in cls.__argument_qualifier_prefixes:
                stop, inner = cls._skip_argument_(encoding, index + 1)
                branch = mangled.branch((start, start + 1), 'cvref-qualifier', encoding[start : start + 1], ())
                children = [branch, inner] if inner else [branch]
                return stop, mangled.branch((start, stop), 'qualified-argument', encoding[start : stop], tuple(children))

            # a source name may be followed by a template-argument group.
            elif character in cls.__numeric_characters:
                source = cls.__skip_source_name(encoding, index)
                stop = cls.__skip_template_group(encoding, source)
                children = [
                    mangled.branch((start, source), 'source-name', encoding[start : source], ()),
                ]

                # nest the group when it spans the arg list or keep a leaf.
                if stop > source:
                    group = cls._skip_template_group_(encoding, source)

                    # add the walker group if it spans the argument list,
                    # otherwise keep the template-arguments as a verbatim leaf.
                    if group and group.range == (source, stop):
                        node = group
                    else:
                        node = mangled.branch((source, stop), 'template-arguments', encoding[source : stop], ())

                    # now we can add the node containing the walked group.
                    children.append(node)

                # wrap the source name and arguments under a named-type node.
                return stop, mangled.branch((start, stop), 'named-type', encoding[start : stop], tuple(children))

            # a nested-name decomposes into its own branch when recognized.
            elif character == 'N':
                inner = cls._skip_nested_(encoding, index)

                # the nested-name walker gave up a branch, so we can return it.
                if inner:
                    _, stop = inner.range
                    return stop, inner

                # a nested name the walker cannot split falls back to a leaf.
                stop = cls.__skip_nested(encoding, index)
                return stop, mangled.branch((start, stop), 'nested-name', encoding[start : stop], ())

            # a substitution can be followed by a template-argument group.
            elif character == 'S':
                if encoding[index : index + 2] == 'St':
                    name = cls.__skip_encoding_name(encoding, index)
                else:
                    name = index

                # a bare "St" precedes its name, so fold the two together.
                if name > index + 2:
                    point = index + 2
                    prefix = mangled.branch((start, point), 'substitution', encoding[start : point], ())
                    stop, inner = cls._skip_argument_(encoding, point)

                    # reuse the decomposed name when it spans exactly the
                    # folded name. otherwise keep the name as a verbatim leaf.
                    if inner and stop == name:
                        branch = inner
                    else:
                        extent = point, name
                        branch = mangled.branch(extent, 'source-name', encoding[point : name], ())

                    # wrap the std prefix and its qualified name under a node.
                    children = prefix, branch
                    return name, mangled.branch((start, name), 'std-type', encoding[start : name], children)

                point = cls.__skip_substitution(encoding, index)

                # an abbreviation of "std" may carry abi tags, which make the
                # tagged abbreviation a candidate of its own, unlike the rest.
                left = cls.__skip_abi_tags(encoding, point) if encoding[index + 1 : index + 2] in cls.__resolve_standard_abbreviations else point
                right = cls.__skip_template_group(encoding, left)
                children = [
                    mangled.branch((start, point), 'substitution', encoding[start : point], ()),
                ]
                children.extend([mangled.branch((point, left), 'abi-tags', encoding[point : left], ())] if left > point else [])

                # nest the group when it spans the argument list exactly. if it
                # doesn't or is missing, then keep the arguments verbatim.
                if right > left:
                    group = cls._skip_template_group_(encoding, left)
                    if group and group.range == (left, right):
                        node = group
                    else:
                        extent = left, right
                        node = mangled.branch(extent, 'template-arguments', encoding[left : right], ())
                    children.append(node)

                # wrap the substitution and any arguments under a node.
                return right, mangled.branch((start, right), 'substitution-type', encoding[start : right], tuple(children))

            # a bare template-argument group decomposes into its own branch.
            elif character == 'I':
                group = cls._skip_template_group_(encoding, index)

                # the template-group walker produced a decomposed branch.
                if group:
                    left, right = group.range
                    return right, group

                # arguments that the walker cannot split use the group skip.
                stop = cls.__skip_template_group(encoding, index)
                return stop, mangled.branch((start, stop), 'template-arguments', encoding[start : stop], ())

            # a local name decomposes into its enclosing scope and entity.
            elif character == 'Z':
                stop = cls.__skip_local_name(encoding, index)
                node = cls.__local_name_branch(encoding, (start, stop))
                return stop, node

            # a lambda closure type decomposes into its parameter types.
            elif character == 'U' and encoding[index + 1 : index + 2] == 'l':
                stop = cls.__skip_closure(encoding, index)
                node = cls.__closure_branch(encoding, (start, stop))
                return stop, node

            # an unnamed type is only its number, which has nothing inside.
            elif character == 'U' and encoding[index + 1 : index + 2] == 't':
                stop = cls.__skip_unnamed_type(encoding, index)
                return stop, mangled.branch((start, stop), 'unnamed-type', encoding[start : stop], ())

            # the declaration of a template parameter precedes the argument it
            # is given, and the two of them are decomposed as one argument.
            elif character == 'T' and encoding[index + 1 : index + 2] in cls.__template_parameter_declarations:
                point = cls.__skip_parameter_declaration(encoding, index)
                declaration = cls.__parameter_declaration_branch(encoding, (start, point))
                stop, argument = cls._skip_argument_(encoding, point)
                children = [declaration, argument] if argument else [declaration]
                return stop, mangled.branch((start, stop), 'declared-argument', encoding[start : stop], tuple(children))

            # a template parameter can precede a template-argument group.
            elif character == 'T':
                point = cls.__skip_template_parameter(encoding, index)
                stop = cls.__skip_template_group(encoding, point)
                extent = start, point
                parameter = mangled.branch(extent, 'template-parameter', encoding[start : point], ())
                children = [parameter]

                # nest the group when it spans the parameter list exactly. if
                # it does not or is missing, then keep the parameters verbatim.
                if stop > point:
                    group = cls._skip_template_group_(encoding, point)
                    if group and group.range == (point, stop):
                        node = group
                    else:
                        extent = point, stop
                        node = mangled.branch(extent, 'template-arguments', encoding[point : stop], ())
                    children.append(node)

                # wrap the template parameter and any arguments under a node.
                node = mangled.branch((start, stop), 'template-parameter-type', encoding[start : stop], tuple(children))
                return stop, node

            # an array type is an element-count prefix plus its element type.
            elif character == 'A':
                scan = cls.__skip_array_dimension(encoding, index + 1)
                stop, element = cls._skip_argument_(encoding, scan + 1)
                point = min(scan + 1, length)

                # a dimension that is not a number is decomposed as an operand.
                character = encoding[index + 1 : index + 2]
                _, dimension = cls.__expression_branch(encoding, index + 1) if character not in cls.__numeric_characters and character != '_' else (index, ())
                prefix = mangled.branch((start, point), 'array-prefix', encoding[start : point], tuple([dimension] if dimension else []))
                children = [prefix, element] if element else [prefix]
                return stop, mangled.branch((start, stop), 'array-type', encoding[start : stop], tuple(children))

            # a pointer-to-member is a class type followed by a member type.
            elif character == 'M':
                point, class_branch = cls._skip_argument_(encoding, index + 1)
                stop, member_branch = cls._skip_argument_(encoding, point)
                key = mangled.branch((start, start + 1), 'member-key', encoding[start : start + 1], ())
                branches = [class_branch, member_branch]
                children = itertools.chain([key], filter(None, branches))
                return stop, mangled.branch((start, stop), 'pointer-to-member', encoding[start : stop], tuple(children))

            # a vendor builtin type is a source name with its optional
            # arguments, which are decomposed like those of any named type.
            elif character == 'u':
                source = cls.__skip_source_name(encoding, index + 1)
                stop = cls.__skip_template_group(encoding, source)
                group = cls._skip_template_group_(encoding, source) if stop > source else ()
                children = [mangled.branch((start + 1, source), 'source-name', encoding[start + 1 : source], ())]
                children.extend(filter(None, [group]))
                return stop, mangled.branch((start, stop), 'vendor-builtin', encoding[start : stop], tuple(children))

            # a vendor extended type is a vendor name with optional arguments,
            # which are decomposed, and then the type that it qualifies.
            elif character == 'U':
                source = cls.__skip_source_name(encoding, index + 1)
                point = cls.__skip_template_group(encoding, source)
                group = cls._skip_template_group_(encoding, source) if point > source else ()
                stop, type_branch = cls._skip_argument_(encoding, point)
                key = mangled.branch((start, start + 1), 'vendor-key', encoding[start : start + 1], ())
                extent = start + 1, source
                source_name = mangled.branch(extent, 'source-name', encoding[start + 1 : source], ())
                children = [key, source_name]
                children.extend(filter(None, [group, type_branch]))
                return stop, mangled.branch((start, stop), 'vendor-type', encoding[start : stop], tuple(children))

            # a pack expansion prefixes the argument that it expands.
            elif character == 'D' and encoding[index + 1 : index + 2] == 'p':
                stop, inner = cls._skip_argument_(encoding, index + 2)
                prefix = mangled.branch((start, start + 2), 'pack-prefix', encoding[start : start + 2], ())
                children = [prefix, inner] if inner else [prefix]
                return stop, mangled.branch((start, stop), 'pack-expansion', encoding[start : stop], tuple(children))

            # a vector type is its dimension and then the type of its element,
            # and the dimension is a number or an expression closed by "_".
            elif character == 'D' and encoding[index + 1 : index + 2] == 'v':
                if encoding[index + 2 : index + 3] == '_':
                    point, dimension = cls._skip_argument_(encoding, index + 3)
                    children = [dimension] if dimension else []
                elif encoding[index + 2 : index + 3] not in cls.__numeric_characters:
                    point, dimension = cls.__expression_branch(encoding, index + 2)
                    children = [dimension] if dimension else []
                else:
                    point, children = index + 2, []

                # the dimension is closed by an "_" before the element type.
                while point < length and encoding[point] != '_':
                    point += 1
                point = min(point + 1, length)
                prefix = mangled.branch((start, point), 'vector-prefix', encoding[start : point], tuple(children))
                stop, element = cls._skip_argument_(encoding, point)
                children = [prefix, element] if element else [prefix]
                return stop, mangled.branch((start, stop), 'vector-type', encoding[start : stop], tuple(children))

            # an exception specification, or the "Dx" of a transaction-safe
            # type, is a prefix of the function type that it applies to.
            elif character == 'D' and encoding[index + 1 : index + 2] in {'o', 'O', 'w', 'x'}:
                marker, thrown, cursor = encoding[index + 1], [], index + 2

                # a computed noexcept encloses an expression, which is its
                # operand only when that is a literal or a template parameter.
                if marker == 'O':
                    cursor = cls.__skip_enclosed_expression(encoding, index + 2)
                    point, child = cls.__expression_branch(encoding, index + 2)
                    expression = mangled.branch((index + 2, cursor - 1), 'expression', encoding[index + 2 : cursor - 1], ())
                    thrown.append(child if child and point + 1 == cursor else expression)

                # a dynamic exception specification encloses a list of types.
                elif marker == 'w':
                    while cursor < length and encoding[cursor] != 'E':
                        point, child = cls._skip_argument_(encoding, cursor)
                        cursor = cursor + 1 if point <= cursor else point
                        if child:
                            thrown.append(child)
                        continue
                    cursor = cursor + 1 if cursor < length else cursor

                # label the specification, then decode the function type that
                # follows it as the sibling the specification applies to.
                if marker == 'o':
                    kind = 'noexcept'
                elif marker == 'O':
                    kind = 'computed-noexcept'
                elif marker == 'x':
                    kind = 'transaction-safe'
                else:
                    kind = 'exception-spec'

                specification = mangled.branch((start, cursor), kind, encoding[start : cursor], tuple(thrown))
                stop, function = cls._skip_argument_(encoding, cursor)
                children = [specification, function] if function else [specification]
                return stop, mangled.branch((start, stop), 'function-type', encoding[start : stop], tuple(children))

            # an argument pack decomposes into one child per member.
            elif character == 'J':
                cursor, children = index + 1, []

                # walk each pack member up to the "E" through the argument
                # walker, so that the interior of each member also decomposes.
                while cursor < length and encoding[cursor] != 'E':
                    stop, branch = cls._skip_argument_(encoding, cursor)
                    index = cursor + 1 if stop <= cursor else stop
                    iterable = [branch] if branch else []
                    extent = cursor, index
                    node = mangled.branch(extent, 'pack-member', encoding[cursor : index], tuple(iterable))
                    children.append(node)
                    cursor = index

                # the terminator or end of the encoding closes the pack span.
                stop = cursor + 1 if cursor < length else cursor
                return stop, mangled.branch((start, stop), 'argument-pack', encoding[start : stop], tuple(children))

            # if we were given a literal expression, then we need to decompose
            # it into its type and the literal value to keep it structured.
            elif character == 'L':
                stop = cls.__skip_argument(encoding, index)
                close = stop - 1 if stop > index and encoding[stop - 1 : stop] == 'E' else stop

                # an external name holds a mangled name when it is not empty.
                if encoding[index + 1 : index + 2] == '_' and index + 1 < close:
                    extent = index + 1, close
                    leaf = mangled.branch(extent, 'mangled-name', encoding[index + 1 : close], ())
                    return stop, mangled.branch((start, stop), 'literal', encoding[start : stop], tuple([leaf]))

                # an external name without a mangled name holds nothing else.
                elif encoding[index + 1 : index + 2] == '_':
                    return stop, mangled.branch((start, stop), 'literal', encoding[start : stop], ())

                # now we skip the argument and try to distinguish the children.
                point, type_branch = cls._skip_argument_(encoding, index + 1)
                children = [type_branch] if type_branch and index + 1 < point <= close else []
                if children and point < close:
                    children.append(mangled.branch((point, close), 'literal-value', encoding[point : close], ()))
                return stop, mangled.branch((start, stop), 'literal', encoding[start : stop], tuple(children))

            # a function type keeps the extent that the argument walker gives,
            # but is decomposed into its result, parameters, and ref-qualifier.
            elif character == 'F':
                stop = cls.__skip_argument(encoding, index)
                return stop, cls.__function_type_branch(encoding, (start, stop))

            # a bit-precise integer whose width is not a number has an
            # expression for its width, which is decomposed as an operand.
            elif character == 'D' and encoding[index + 1 : index + 2] in {'B', 'U'} and encoding[index + 2 : index + 3] not in cls.__numeric_characters:
                stop = cls.__skip_argument(encoding, index)
                _, width = cls.__expression_branch(encoding, index + 2)
                children = [width] if width else []
                return stop, mangled.branch((start, stop), 'builtin2', encoding[start : stop], tuple(children))

            # a constrained placeholder holds the name of its concept, which is
            # decomposed as a name and not as the type that a name could be.
            elif character == 'D' and encoding[index + 1 : index + 2] in {'k', 'K'}:
                name = cls._skip_encoding_name_(encoding, index + 2)
                _, stop = name.range if name else (index, index + 2)
                children = [name] if name else []
                return stop, mangled.branch((start, stop), 'constrained-placeholder', encoding[start : stop], tuple(children))

            # an expression keeps the pieces that it is rebuilt from, and so
            # does a "decltype", which is a type that holds an expression.
            elif character == 'X' or character == 'D' and encoding[index + 1 : index + 2] in {'t', 'T'}:
                pieces, offset = [], 1 if character == 'X' else 2
                point = cls.__expression_pieces(encoding, index + offset, pieces)
                stop = cls.__skip_argument(encoding, index)
                kind = 'expression' if character == 'X' else 'decltype'

                # an expression of an unknown form is kept as a leaf instead.
                if index + offset < point and point + 1 == stop and encoding[point : point + 1] == 'E':
                    expression = mangled.branch((index + offset, point), 'expression', encoding[index + offset : point], tuple(pieces))
                    children = pieces if character == 'X' else [expression]
                    return stop, mangled.branch((start, stop), kind, encoding[start : stop], tuple(children))
                return stop, mangled.branch((start, stop), kind, encoding[start : stop], ()) if stop > index else nullbranch

            # the remaining forms are faithful leaves from the argument walker.
            stop = cls.__skip_argument(encoding, index)
            if stop <= index:
                return stop, nullbranch

            # label the leaf by the form its introducer selects.
            elif character == 'X':
                kind = 'expression'
            elif character == 'D' and encoding[index + 1 : index + 2] in 'tT':
                kind = 'decltype'
            elif character == 'D':
                kind = 'builtin2'

            # anything else is a plain builtin type.
            else:
                kind = 'builtin'

            # report the labeled leaf spanning the whole argument.
            return stop, mangled.branch((start, stop), kind, encoding[start : stop], ())

        @classmethod
        def __expression_branch(cls, encoding, index):
            '''Decompose the expression in the specified Itanium-mangled `encoding` at the given `index` into an operand, or into the pieces that it is rebuilt from when it is not a literal or a template parameter.'''
            point, operand = cls._skip_argument_(encoding, index)
            pieces = []
            stop = cls.__expression_pieces(encoding, index, pieces)

            # a literal or a template parameter is decomposed as an operand,
            # and any other expression of a known form keeps all its pieces.
            if operand and stop == point and encoding[index : index + 1] in {'L', 'T'}:
                return point, operand
            elif stop > index:
                return stop, mangled.branch((index, stop), 'expression', encoding[index : stop], tuple(pieces))
            return point, operand

        @classmethod
        def __expression_pieces(cls, encoding, index, pieces):
            '''Skip the expression in the specified Itanium-mangled `encoding` at the given `index`, appending to `pieces` the branch of each type, operand, and name that it is rebuilt from, and return where it stops or -1 when its form is not one that is known.'''
            character, code, length = encoding[index : index + 1], encoding[index : index + 2], len(encoding)

            # a literal is decomposed like an argument, and so is the name of
            # an external entity or the closure type of a lambda inside it.
            if character == 'L':
                return cls.__expression_type(encoding, index, pieces)
            elif character == 'T':
                stop = cls.__skip_template_parameter(encoding, index)
                pieces.append(mangled.branch((index, stop), 'template-parameter', encoding[index : stop], ()))
                return stop
            elif code == 'fp' or code == 'fL' and encoding[index + 2 : index + 3] in cls.__numeric_characters:
                stop = cls.__skip_expression(encoding, index)
                pieces.extend([mangled.branch((index, stop), 'function-parameter', encoding[index : stop], ())] if stop > index else [])
                return stop
            elif code in {'fl', 'fr'}:
                return cls.__expression_sequence(encoding, index + 4, 1, pieces)
            elif code in {'fL', 'fR'}:
                return cls.__expression_sequence(encoding, index + 4, 2, pieces)
            elif code in {'pp', 'mm'} and encoding[index + 2 : index + 3] == '_':
                return cls.__expression_sequence(encoding, index + 3, 1, pieces)
            elif code in cls.__expression_arity:
                return cls.__expression_sequence(encoding, index + 2, cls.__expression_arity[code], pieces)
            elif code in {'st', 'at', 'ti'}:
                return cls.__expression_type(encoding, index + 2, pieces)
            elif code in cls.__expression_casts:
                point = cls.__expression_type(encoding, index + 2, pieces)

                # a conversion with a list of operands starts it with an "_".
                if code == 'cv' and point >= 0 and encoding[point : point + 1] == '_':
                    return cls.__expression_list(encoding, point + 1, pieces)
                return cls.__expression_sequence(encoding, point, 1, pieces)

            # a call and a braced initializer list their operands up to "E",
            # and a typed initializer has the type before its operands.
            elif code in {'cl', 'cp', 'il'}:
                return cls.__expression_list(encoding, index + 2, pieces)
            elif code == 'tl':
                return cls.__expression_list(encoding, cls.__expression_type(encoding, index + 2, pieces), pieces)
            elif code == 'di':
                return cls.__expression_sequence(encoding, cls.__skip_source_name(encoding, index + 2), 1, pieces)

            # a "new" has its placements up to an "_", its type, and then an
            # initializer that lists its operands after "pi" or is an "E".
            elif code in {'nw', 'na'}:
                point = index + 2

                # the placements are expressions that are listed up to the "_".
                while 0 <= point < length and encoding[point] != '_':
                    point = cls.__expression_pieces(encoding, point, pieces)
                point = cls.__expression_type(encoding, point + 1, pieces) if 0 <= point < length else -1

                # an initializer that "pi" begins lists its operands up to "E".
                if point >= 0 and encoding[point : point + 2] == 'pi':
                    return cls.__expression_list(encoding, point + 2, pieces)
                return point + 1 if point >= 0 and encoding[point : point + 1] == 'E' else -1

            # a subobject has its type, operand, offset, and its selectors, and
            # a member pointer conversion has its type, operand, and an offset.
            elif code in {'so', 'mc'}:
                point = cls.__expression_sequence(encoding, cls.__expression_type(encoding, index + 2, pieces), 1, pieces)
                allowed = {'n', '_'} if code == 'so' else {'n'}

                # the offset may be negative, and each selector follows an "_".
                while 0 <= point < length and (encoding[point] in cls.__numeric_characters or encoding[point] in allowed):
                    point += 1

                # a subobject that is one past the end is marked before "E".
                point = point + 1 if code == 'so' and point >= 0 and encoding[point : point + 1] == 'p' else point
                return point + 1 if point >= 0 and encoding[point : point + 1] == 'E' else -1

            # a requires expression lists its requirements up to an "E", but
            # one with parameters lists their types first, up to an "_" after.
            elif code == 'rq':
                return cls.__requirement_pieces(encoding, index + 2, pieces)
            elif code == 'rQ':
                point = index + 2

                # each parameter is a type that is decomposed like an argument.
                while 0 <= point < length and encoding[point] != '_':
                    point = cls.__expression_type(encoding, point, pieces)
                return cls.__requirement_pieces(encoding, point + 1, pieces) if 0 <= point < length else -1

            # a "sizeof" of a captured pack lists its arguments up to an "E",
            # and a vendor expression is a source name before its arguments.
            elif code == 'sP' or character == 'u':
                point = index + 2 if code == 'sP' else cls.__skip_source_name(encoding, index + 1)

                # each of the arguments is decomposed like a template argument.
                while 0 <= point < length and encoding[point] != 'E':
                    point = cls.__expression_type(encoding, point, pieces)
                return point + 1 if 0 <= point < length else -1

            # a member access is an operand and then the name of the member.
            elif code in {'dt', 'pt'}:
                point = cls.__expression_pieces(encoding, index + 2, pieces)
                return cls.__unresolved_base_pieces(encoding, point, pieces) if point > index else -1

            # a rethrow has no operand, and an unresolved name is decomposed
            # with its scope, or as a name that may be followed by arguments.
            elif code == 'tr':
                return index + 2
            elif code == 'sr':
                return cls.__unresolved_name_pieces(encoding, index, pieces)
            elif character in cls.__numeric_characters or code in {'on', 'dn'}:
                return cls.__unresolved_base_pieces(encoding, index, pieces)
            return -1

        @classmethod
        def __expression_type(cls, encoding, index, pieces):
            '''Append to `pieces` the branch of the type or the template argument in the specified Itanium-mangled `encoding` at the given `index`, and return where it stops or -1 when it cannot be decomposed.'''
            stop, branch = cls._skip_argument_(encoding, index) if index >= 0 else (-1, ())
            if branch and stop > index:
                pieces.append(branch)
                return stop
            return -1

        @classmethod
        def __expression_sequence(cls, encoding, index, count, pieces):
            '''Decompose the given `count` of expressions in the specified Itanium-mangled `encoding` from the given `index` into `pieces`, and return where they stop or -1 when one of them is not known.'''
            for _ in range(count):
                index = cls.__expression_pieces(encoding, index, pieces) if index >= 0 else -1
            return index

        @classmethod
        def __expression_list(cls, encoding, index, pieces):
            '''Decompose the expressions in the specified Itanium-mangled `encoding` from the given `index` up to the "E" that closes them into `pieces`, and return where they stop or -1 when one of them is not known.'''
            length = len(encoding)
            while 0 <= index < length and encoding[index] != 'E':
                index = cls.__expression_pieces(encoding, index, pieces)
            return index + 1 if 0 <= index < length else -1

        @classmethod
        def __requirement_pieces(cls, encoding, index, pieces):
            '''Decompose the requirements of a "requires" expression in the specified Itanium-mangled `encoding` from the given `index` up to the "E" that closes them into `pieces`, and return where they stop or -1 when one of them is not known.'''
            length = len(encoding)
            while 0 <= index < length and encoding[index] != 'E':
                character = encoding[index]

                # an expression may have "N" and then "R" with a concept name.
                if character == 'X':
                    index = cls.__expression_pieces(encoding, index + 1, pieces)
                    index += 1 if index >= 0 and encoding[index : index + 1] == 'N' else 0
                    constraint = cls._skip_encoding_name_(encoding, index + 1) if index >= 0 and encoding[index : index + 1] == 'R' else ()
                    pieces.extend([constraint] if constraint else [])
                    _, index = constraint.range if constraint else (index, index)
                elif character == 'T':
                    index = cls.__expression_type(encoding, index + 1, pieces)
                elif character == 'Q':
                    index = cls.__expression_pieces(encoding, index + 1, pieces)
                else:
                    return -1
                continue
            return index + 1 if 0 <= index < length else -1

        @classmethod
        def __unresolved_type_pieces(cls, encoding, index, pieces):
            '''Append to `pieces` the branch of the unresolved type in the specified Itanium-mangled `encoding` at the given `index` with its template arguments, and return where they stop or -1 when it cannot be decomposed.'''
            character = encoding[index : index + 1]

            # a template parameter and a substitution are leaves of their own,
            # but a "decltype", or the type that gcc writes, is a type.
            if character == 'T':
                stop = cls.__skip_template_parameter(encoding, index)
                pieces.append(mangled.branch((index, stop), 'unresolved-parameter', encoding[index : stop], ()))
            elif character == 'S' and encoding[index + 1 : index + 2] != 't':
                stop = cls.__skip_substitution(encoding, index)
                pieces.append(mangled.branch((index, stop), 'substitution', encoding[index : stop], ()))
            else:
                return cls.__expression_type(encoding, index, pieces)

            # any template arguments that follow are a group of their own.
            group = cls._skip_template_group_(encoding, stop)
            pieces.extend([group] if group else [])
            _, stop = group.range if group else (stop, stop)
            return stop

        @classmethod
        def __unresolved_base_pieces(cls, encoding, index, pieces):
            '''Append to `pieces` the branches of the unresolved name and its template arguments in the specified Itanium-mangled `encoding` at the given `index`, and return where they stop or -1 when it is not a name.'''
            character, code = encoding[index : index + 1], encoding[index : index + 2]

            # a simple name is a source name with its optional arguments.
            if character in cls.__numeric_characters:
                point = cls.__skip_source_name(encoding, index)
            elif code == 'dn' and encoding[index + 2 : index + 3] in cls.__numeric_characters:
                point = cls.__skip_source_name(encoding, index + 2)
            elif code == 'dn':
                children = []
                stop = cls.__unresolved_type_pieces(encoding, index + 2, children)
                pieces.extend([mangled.branch((index, stop), 'unresolved-destructor', encoding[index : stop], tuple(children))] if stop > index else [])
                return stop
            elif code == 'on' and encoding[index + 2 : index + 4] == 'cv':
                point = cls.__expression_type(encoding, index + 4, pieces)
            elif code == 'on' and encoding[index + 2 : index + 4] == 'li':
                point = cls.__skip_source_name(encoding, index + 4)
            elif code == 'on':
                point = cls.__skip_abi_tags(encoding, index + 4)
            else:
                return -1

            # any template arguments that follow are a group of their own.
            group = cls._skip_template_group_(encoding, point) if point >= 0 else ()
            pieces.extend([group] if group else [])
            _, point = group.range if group else (point, point)
            return point

        @classmethod
        def __unresolved_name_pieces(cls, encoding, index, pieces):
            '''Append to `pieces` the branch of the qualified unresolved name that "sr" begins in the specified Itanium-mangled `encoding` at the given `index`, and return where it stops or -1 when it cannot be decomposed.'''
            length, start, index = len(encoding), index, index + 2
            character, children = encoding[index : index + 1], []

            # an "N" or anything that is not a name begins with a type.
            if character == 'N':
                point = cls.__unresolved_type_pieces(encoding, index + 1, children)
            elif character not in cls.__numeric_characters:
                point = cls.__unresolved_type_pieces(encoding, index, children)
            else:
                point = index

            # an "N" or a name begins the list of names that "E" closes, and
            # the pieces before each name are counted for the gcc forms.
            qualified, names, marks = character == 'N' or character in cls.__numeric_characters, [], []

            # each name of the list is decomposed up to the "E" after them.
            while qualified and index <= point < length and encoding[point] != 'E':
                names.append(point)
                marks.append(len(children))
                point = cls.__unresolved_base_pieces(encoding, point, children)

            # the list is closed when its names are followed by an "E".
            closed = qualified and index < point < length and encoding[point] == 'E'

            # gcc writes a type and then the name without an "E", so the list
            # is left unclosed, or it is closed after a plain second name.
            if character in cls.__numeric_characters and len(names) > 1 and not closed:
                del children[marks[1]:]
                stop = cls.__unresolved_base_pieces(encoding, names[1], children)
            elif character in cls.__numeric_characters and len(names) == 2 and cls.__skip_source_name(encoding, names[1]) == point:
                stop = point

            # otherwise the qualified name follows the "E" of its scope.
            elif closed:
                stop = cls.__unresolved_base_pieces(encoding, point + 1, children)
            elif qualified:
                stop = -1
            else:
                stop = cls.__unresolved_base_pieces(encoding, point, children) if point >= 0 else -1

            # the name is kept with its pieces when it could be decomposed.
            pieces.extend([mangled.branch((start, stop), 'unresolved-name', encoding[start : stop], tuple(children))] if stop > start else [])
            return stop

        @classmethod
        def _skip_template_group_(cls, encoding, index):
            '''Skip a template-argument group in the specified Itanium-mangled `encoding` at the given `index`.'''
            length = len(encoding)
            if encoding[index : index + 1] != 'I':
                return ()

            # seed the cursor past "I" and start a list for the template
            # arguments so that each one is consumed until the terminator.
            start, cursor, children = index, index + 1, []
            while cursor < length and encoding[cursor] != 'E':

                # a requires-clause is an expression after the arguments, and
                # the "E" that closes it is the one that closes the group.
                if encoding[cursor] == 'Q':
                    cursor = cls.__skip_enclosed_expression(encoding, cursor + 1) - 1
                    break

                # otherwise each argument is consumed as a child of the group.
                stop, branch = cls._skip_argument_(encoding, cursor)
                index = cursor + 1 if stop <= cursor else stop
                iterable = [branch] if branch else []
                extent = cursor, index
                node = mangled.branch(extent, 'template-argument', encoding[cursor : index], tuple(iterable))
                children.append(node)
                cursor = index
                continue

            # the terminator or the end of the encoding closes the span.
            stop = cursor + 1 if cursor < length else cursor
            return mangled.branch((start, stop), 'template-arguments', encoding[start : stop], tuple(children))

        @classmethod
        def __conversion_branch(cls, encoding, range):
            '''Decompose the type that the conversion operator within `range` of the specified Itanium-mangled `encoding` converts to.'''
            start, stop = range

            # a template parameter is a type without the arguments after it,
            # since those are the arguments of the conversion operator.
            if encoding[start + 2 : start + 3] == 'T':
                return mangled.branch((start + 2, stop), 'template-parameter-type', encoding[start + 2 : stop], ())

            # any other type is decomposed only up to where it was skipped to,
            # so its template parameter leaves the arguments to the operator.
            _, target = cls._skip_argument_(encoding[:stop], start + 2)
            return target

        @classmethod
        def _skip_nested_(cls, encoding, index):
            '''Skip a nested-name in the specified Itanium-mangled `encoding` at the given `index`.'''
            length, nullbranch = len(encoding), ()
            if encoding[index : index + 1] != 'N':
                return nullbranch

            # set the cursor past "N" and start a child list for the
            # nested-name components, then skip any leading cv-ref qualifiers.
            start, cursor, children = index, index + 1, []
            while cursor < length and encoding[cursor] in cls.__nested_name_qualifiers:
                cursor += 1

            # walk each nested-name component until the terminator.
            while cursor < length and encoding[cursor] != 'E':
                character, component_start = encoding[cursor], cursor

                # classify the introducer to find where the name part ends.
                if character in cls.__numeric_characters:
                    following, branch = cls.__skip_source_name(encoding, cursor), ()
                elif character == 'S':
                    following, branch = cls.__skip_substitution(encoding, cursor), ()
                elif character == 'T':
                    following, branch = cls.__skip_template_parameter(encoding, cursor), ()
                elif character == 'I':
                    group = cls._skip_template_group_(encoding, cursor)
                    if group:
                        left, right = _, cursor = group.range
                        cursor, node = right, [group]
                    else:
                        cursor, node = cls.__skip_template_group(encoding, cursor), []
                    branch = mangled.branch((component_start, cursor), 'component', encoding[component_start : cursor], tuple(node))
                elif character == 'U' and encoding[cursor + 1 : cursor + 2] == 'l':
                    cursor = cls.__skip_closure(encoding, cursor)
                    branch = mangled.branch((component_start, cursor), 'component', encoding[component_start : cursor], ())
                elif character == 'U' and encoding[cursor + 1 : cursor + 2] == 't':
                    cursor = cls.__skip_unnamed_type(encoding, cursor)
                    branch = mangled.branch((component_start, cursor), 'component', encoding[component_start : cursor], ())
                elif character == 'C' and encoding[cursor + 1 : cursor + 2] and encoding[cursor + 1] in cls.__numeric_characters:
                    cursor += 2
                    branch = mangled.branch((component_start, cursor), 'component', encoding[component_start : cursor], ())

                # an inheriting constructor holds the name of the class that it
                # inherits from, which is decomposed like the name of a symbol.
                elif character == 'C' and encoding[cursor + 1 : cursor + 2] == 'I':
                    inherited = cls._skip_encoding_name_(encoding, cursor + 3)
                    _, cursor = inherited.range if inherited else (cursor, cursor + 3)
                    branch = mangled.branch((component_start, cursor), 'component', encoding[component_start : cursor], tuple(filter(None, [inherited])))
                elif character == 'D' and encoding[cursor + 1 : cursor + 2] in cls.__numeric_characters:
                    cursor += 2
                    branch = mangled.branch((component_start, cursor), 'component', encoding[component_start : cursor], ())

                # a conversion is followed by the type that it converts to.
                elif encoding[cursor : cursor + 2] == 'cv':
                    following, branch = cls.__skip_conversion(encoding, cursor), ()
                elif cls.__skip_operator_name(encoding, cursor) > cursor:
                    cursor = cls.__skip_operator_name(encoding, cursor)
                    branch = mangled.branch((component_start, cursor), 'component', encoding[component_start : cursor], ())
                else:
                    cursor += 1
                    branch = mangled.branch((component_start, cursor), 'component', encoding[component_start : cursor], ())

                # if we found a branch, then add it to our children and resume.
                if branch:
                    children.append(branch)
                    continue

                # a name part is optionally followed by its own template group.
                group = cls._skip_template_group_(encoding, following)
                left, right = _, cursor = group.range if group else (0, following)

                # the name of a conversion holds the type that it converts to,
                # and every name ends where the group of its arguments begins.
                conversion = encoding[component_start : component_start + 2] == 'cv'
                target = cls.__conversion_branch(encoding, (component_start, following)) if conversion else ()
                name = mangled.branch((component_start, following), 'name', encoding[component_start : following], tuple(filter(None, [target])))
                component = [name, group] if group else [name] if target else []
                node = mangled.branch((component_start, cursor), 'component', encoding[component_start : cursor], tuple(component))
                children.append(node)
                continue

            # the terminator or end of encoding closes the nested-name span.
            stop = cursor + 1 if cursor < length else cursor
            return mangled.branch((start, stop), 'nested-name', encoding[start : stop], tuple(children))

        @classmethod
        def _skip_encoding_name_(cls, encoding, index):
            '''Skip an encoding-name in the Itanium-mangled string specified by `encoding` at the given `index`.'''
            length, character = len(encoding), encoding[index : index + 1]

            # a leading "N" introduces a nested name that gets its own branch.
            if character == 'N':
                inner = cls._skip_nested_(encoding, index)
                if inner:
                    left, right = inner.range
                    return mangled.branch(inner.range, 'encoding-name', encoding[index : right], tuple([inner]))
                return ()

            # a local name is decomposed into its scope and its entity.
            elif character == 'Z':
                stop = cls.__skip_local_name(encoding, index)
                local = cls.__local_name_branch(encoding, (index, stop))
                return mangled.branch((index, stop), 'encoding-name', encoding[index : stop], tuple([local]))

            # a closure, which is the entity of a lambda's local name, is
            # decomposed into its parameter types, and is never a template.
            elif character == 'U' and encoding[index + 1 : index + 2] == 'l':
                stop = cls.__skip_closure(encoding, index)
                closure = cls.__closure_branch(encoding, (index, stop))
                return mangled.branch((index, stop), 'encoding-name', encoding[index : stop], tuple([closure]))

            # a top unqualified name follows, maybe with a template group.
            start, index = index, index + 2 if encoding[index : index + 2] == 'St' else index
            character = encoding[index : index + 1]

            # classify the introducer for the unqualified name to find its end.
            if character == 'S':
                following = cls.__skip_substitution(encoding, index)
            elif character == 'T':
                following = cls.__skip_template_parameter(encoding, index)
            elif character in cls.__numeric_characters:
                following = cls.__skip_source_name(encoding, index)
            elif character == 'C' and encoding[index + 1 : index + 2] in cls.__numeric_characters:
                following = index + 2
            elif character == 'C' and encoding[index + 1 : index + 2] == 'I':
                following = cls.__skip_encoding_name(encoding, index + 3)
            elif character == 'D' and encoding[index + 1 : index + 2] in cls.__numeric_characters:
                following = index + 2
            elif character == 'U' and encoding[index + 1 : index + 2] == 't':
                following = cls.__skip_unnamed_type(encoding, index)
            elif encoding[index : index + 2] == 'cv':
                following = cls.__skip_conversion(encoding, index)
            elif cls.__skip_operator_name(encoding, index) > index:
                following = cls.__skip_operator_name(encoding, index)
            else:
                return mangled.branch((start, index), 'encoding-name', encoding[start : index], ())

            # the name part may be followed by its own template group.
            group = cls._skip_template_group_(encoding, following)
            if group:
                left, right = group.range
                name = mangled.branch((start, following), 'name', encoding[start : following], ())
                return mangled.branch((start, right), 'encoding-name', encoding[start : right], (name, group))
            return mangled.branch((start, following), 'encoding-name', encoding[start : following], ())

        @classmethod
        def __parse_function_type(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Parse the declarator of a function type from the Itanium-mangled `encoding` at the given `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far.'''
            length, cursor = len(encoding), index + 1

            # skip the optional extern-linkage marker that renders as nothing.
            if encoding[cursor : cursor + 1] == 'Y':
                cursor += 1

            # decode the return type followed by the parameter types, which may
            # end with the ref-qualifier of the function before its terminator.
            parsed = cls.__parse_type_declarator(encoding, arguments, substitutions, declarators, steps, cursor)
            outer, inner, _, cursor, substitutions, declarators, steps = parsed
            parameters, qualifier = [], ''
            while cursor < length and encoding[cursor] != 'E':
                steps = cls.__guard_step(encoding, steps)

                # a reference marker right before the terminator qualifies the
                # function rather than introducing yet another parameter.
                if encoding[cursor : cursor + 1] in cls.__ref_qualifiers and encoding[cursor + 1 : cursor + 2] == 'E':
                    qualifier, cursor = ' {:s}'.format(cls.__ref_qualifiers[encoding[cursor]]), cursor + 1
                    break

                # any other type is a parameter of the function.
                parsed = cls.__parse_type(encoding, arguments, substitutions, declarators, steps, cursor)
                parameter, cursor, substitutions, declarators, steps = parsed
                parameters.append(parameter)

            # require the terminator that ends the function type.
            if encoding[cursor : cursor + 1] != 'E':
                raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_function_type({!r}, {:d}) : The function type is not terminated by the expected \"E\".".format('.'.join([__name__, cls.__name__]), encoding, index))

            # the return type is a declarator, parameters, and a ref-qualifier,
            # nested inside the declarator of a result that points elsewhere.
            signature = '({:s}){:s}'.format(cls.__join_list(parameters), qualifier)
            if inner:
                left, right = outer, ''.join([signature, inner])
            else:
                separator = '' if outer.endswith(' ') else ' '
                left, right = ''.join([outer, separator]), signature
            declarator = left, right, 2
            finalized = cls.__finalize_declarator(*declarator)
            substitutions, declarators = cls.__register_substitution(substitutions, declarators, finalized, declarator)
            return left, right, 2, cursor + 1, substitutions, declarators, steps

        @classmethod
        def __parse_array_type(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Parse the declarator of an array type from the Itanium-mangled `encoding` at the given `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far.'''
            length, scan = len(encoding), index + 1

            # scan to the underscore that ends the dimension.
            while scan < length and encoding[scan] != '_':
                scan += 1
            dimension = encoding[index + 1 : scan]

            # a dimension that is neither a number nor empty is an expression.
            character = encoding[index + 1 : index + 2]
            expression = character not in cls.__numeric_characters and character != '_'
            if expression:
                parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index + 1)
                dimension, scan, substitutions, declarators, steps = parsed

            # an expression requires the underscore that terminates it.
            if expression and encoding[scan : scan + 1] != '_':
                raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_array_type({!r}, {:d}) : The array dimension expression is not terminated by the expected \"_\".".format('.'.join([__name__, cls.__name__]), encoding, index))

            # read the element type that follows the dimension.
            parsed = cls.__parse_type_declarator(encoding, arguments, substitutions, declarators, steps, scan + 1)
            left, right, group, cursor, substitutions, declarators, steps = parsed

            # the renderer spaces the brackets after a bare element, but packs
            # them after a pointer, a reference, or a trailing cv qualifier.
            qualified = left.endswith((' const', ' volatile', ' restrict'))
            separator = ' ' if left and left[-1] not in '*& ' and not qualified else ''
            left, right = ''.join([left, separator]), ''.join(['[{:s}]'.format(dimension), right])
            declarator = left, right, 1
            finalized = cls.__finalize_declarator(*declarator)
            substitutions, declarators = cls.__register_substitution(substitutions, declarators, finalized, declarator)
            return left, right, 1, cursor, substitutions, declarators, steps

        @classmethod
        def __parse_pointer_to_member(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Parse the declarator of a pointer-to-member type from the Itanium-mangled `encoding` at the given `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far.'''
            parsed = cls.__parse_type(encoding, arguments, substitutions, declarators, steps, index + 1)
            owner, cursor, substitutions, declarators, steps = parsed

            # decode the pointee declarator that the member points to.
            parsed = cls.__parse_type_declarator(encoding, arguments, substitutions, declarators, steps, cursor)
            left, right, group, cursor, substitutions, declarators, steps = parsed

            # a plain pointee takes the member marker inline, while a function
            # or an array pointee wraps the member marker in parentheses.
            if group == 0:
                separator = '' if left and left[-1] in '(*&' else ' '
                left, right = ''.join([left, separator, owner, '::*']), right
            else:
                left, right = ''.join([left, '(', owner, '::*']), ''.join([')', right])

            # register the pointer-to-member as a substitution.
            declarator = left, right, 0
            finalized = cls.__finalize_declarator(*declarator)
            substitutions, declarators = cls.__register_substitution(substitutions, declarators, finalized, declarator)
            return left, right, 0, cursor, substitutions, declarators, steps

        @classmethod
        def __parse_vendor_type(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Parse a vendor extended type from the Itanium-mangled `encoding` at the given `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far.'''
            # the unnamed and closure types share this introducer and are each
            # dispatched to the decoders that are dedicated to each of them.
            if encoding[index + 1 : index + 2] == 't':
                return cls.__parse_unnamed_type(encoding, arguments, substitutions, declarators, steps, index)
            elif encoding[index + 1 : index + 2] == 'l':
                return cls.__parse_closure_type(encoding, arguments, substitutions, declarators, steps, index)

            # a vendor extended type names a vendor and its optional arguments.
            name, cursor = cls.__parse_source_name(encoding, index + 1)
            if encoding[cursor : cursor + 1] == 'I':
                parsed = cls.__parse_template_args(encoding, arguments, substitutions, declarators, steps, cursor)
                specialization, cursor, substitutions, declarators, steps = parsed
                name = '{:s}<{:s}>'.format(name, cls.__join_list(specialization))

            # the qualified type follows, and the qualifiers after the vendor
            # or a function type are a candidate only together with the vendor.
            following = encoding[cursor : cursor + 2]
            qualified = following[:1] in {'r', 'V', 'K', 'U'} and following not in {'Ut', 'Ul'}
            partial = qualified or following[:1] == 'F' or following in {'Do', 'DO', 'Dw', 'Dx'}
            parsed = cls.__parse_type(encoding, arguments, substitutions, declarators, steps, cursor)
            inner, cursor, substitutions, declarators, steps = parsed

            # so the candidate that the type registered is dropped for the set.
            if partial:
                substitutions, declarators = substitutions[:-1], declarators[:-1]
            text = '{:s} {{{:s}}}'.format(inner, name)
            substitutions, declarators = cls.__register_substitution(substitutions, declarators, text)
            return text, cursor, substitutions, declarators, steps

        @classmethod
        def __parse_declaration_type(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Parse a declaration type from the Itanium-mangled `encoding` at the given `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far.'''
            length = len(encoding)
            code = encoding[index + 1 : index + 2]

            # a vendor floating-point type carries a width and an optional
            # marker that selects the extended variant of the type it names.
            if code == 'F':
                scan = index + 2
                while scan < length and encoding[scan] not in '_x':
                    scan += 1
                width = encoding[index + 2 : scan]
                extended = encoding[scan : scan + 1] == 'x'

                # render the plain or extended "_Float" type.
                text = '_Float{:s}{:s}'.format(width, 'x' if extended else '')
                cursor = scan + 2 if extended else scan + 1
                substitutions, declarators = cls.__register_substitution(substitutions, declarators, text)
                return text, cursor, substitutions, declarators, steps

            # a bit-precise integer carries a width, and its code selects the
            # signed or the unsigned variant of the bit-precise integer type.
            elif code in 'BU':
                scan = index + 2
                while scan < length and encoding[scan] != '_':
                    scan += 1
                width = encoding[index + 2 : scan]

                # a width that is not a number is an expression before the "_".
                if encoding[index + 2 : index + 3] not in cls.__numeric_characters:
                    parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index + 2)
                    width, scan, substitutions, declarators, steps = parsed

                # render the signed or unsigned "_BitInt" type.
                keyword = 'unsigned _BitInt' if code == 'U' else '_BitInt'
                text = '{:s}({:s})'.format(keyword, width)
                substitutions, declarators = cls.__register_substitution(substitutions, declarators, text)
                return text, scan + 1, substitutions, declarators, steps

            # a "decltype" wraps the expression that follows up to the end.
            elif code in 'tT':
                parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index + 2)
                operand, cursor, substitutions, declarators, steps = parsed

                # the expression is closed by the "E" that ends the type.
                if encoding[cursor : cursor + 1] == 'E':
                    text = 'decltype({:s})'.format(operand)
                    substitutions, declarators = cls.__register_substitution(substitutions, declarators, text)
                    return text, cursor + 1, substitutions, declarators, steps
                raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_declaration_type({!r}, {:d}) : The declaration type expression (decltype) is not terminated by the expected \"E\".".format('.'.join([__name__, cls.__name__]), encoding, index))

            # a vector type carries a count or an expression that an underscore
            # terminates, which is then followed by the type of its elements.
            elif code == 'v':
                scan = index + 2
                while scan < length and encoding[scan] != '_':
                    scan += 1
                count = encoding[index + 2 : scan]

                # a dimension that is not a number or empty is an expression.
                character = encoding[index + 2 : index + 3]
                expression = character not in cls.__numeric_characters and character != '_'
                if expression:
                    parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index + 2)
                    count, scan, substitutions, declarators, steps = parsed

                # an expression requires the underscore that terminates it.
                if expression and encoding[scan : scan + 1] != '_':
                    raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_declaration_type({!r}, {:d}) : The vector dimension expression is not terminated by the expected \"_\".".format('.'.join([__name__, cls.__name__]), encoding, index))

                # read the element type that follows the dimension.
                parsed = cls.__parse_type(encoding, arguments, substitutions, declarators, steps, scan + 1)
                element, cursor, substitutions, declarators, steps = parsed

                # render the element type as a vendor vector.
                text = '{:s} __vector({:s})'.format(element, count)
                substitutions, declarators = cls.__register_substitution(substitutions, declarators, text)
                return text, cursor, substitutions, declarators, steps

            # a constrained placeholder is no candidate, and its concept is a
            # name, which registers one candidate less than the same type.
            elif code in 'kK':
                count = len(substitutions)
                parsed = cls.__parse_type(encoding, arguments, substitutions, declarators, steps, index + 2)
                constraint, cursor, substitutions, declarators, steps = parsed

                # the type that the concept was read as is no candidate.
                if len(substitutions) > count:
                    substitutions, declarators = substitutions[:-1], declarators[:-1]
                text = '{:s} {:s}'.format(constraint, 'auto' if code == 'k' else 'decltype(auto)')
                return text, cursor, substitutions, declarators, steps

            # a pack expansion is a substitution candidate that renders its
            # pattern for each element, or with an ellipsis without a pack.
            elif code == 'p':
                parsed = cls.__parse_pack_expansion(encoding, arguments, substitutions, declarators, steps, index)
                text, cursor, substitutions, declarators, steps = parsed
                substitutions, declarators = cls.__register_substitution(substitutions, declarators, text)
                return text, cursor, substitutions, declarators, steps

            # any other declaration type is completely unsupported.
            raise internal.exceptions.UnsupportedCapability(u"{:s}.__parse_declaration_type({!r}, {:d}) : The vendor declaration type ({:s}) could not be parsed due to it being unsupported.".format('.'.join([__name__, cls.__name__]), encoding, index, encoding[index : index + 2]))

        @classmethod
        def __render_function_encoding(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Render the function encoding in the specified Itanium-mangled `encoding` at the given `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far as its name and signature.'''
            length = len(encoding)

            # decode the nested, substituted, `std`, or unqualified name.
            character, specialization, structor = encoding[index : index + 1], (), False
            if character == 'N':
                parsed = cls.__parse_nested(encoding, arguments, substitutions, declarators, steps, index)
                name, cursor, specialization, structor, substitutions, declarators, steps = parsed
            elif character == 'S' and encoding[index + 1 : index + 2] == 't':
                parsed = cls.__parse_unqualified(encoding, arguments, substitutions, declarators, steps, index + 2, 'std')
                component, cursor, substitutions, declarators, steps = parsed
                name = '::'.join(['std', component])
            elif character == 'S':
                name, cursor = cls.__parse_substitution(encoding, substitutions, index)
            elif character in cls.__numeric_characters:
                name, cursor = cls.__parse_source_name(encoding, index)

            # a local name is named by its entity, whose template arguments are
            # the ones that the signature which follows the name refers to.
            elif character == 'Z':
                parsed = cls.__parse_local_name(encoding, arguments, substitutions, declarators, steps, index)
                name, cursor, specialization, structor, substitutions, declarators, steps = parsed
            else:
                parsed = cls.__parse_unqualified(encoding, arguments, substitutions, declarators, steps, index, '')
                name, cursor, substitutions, declarators, steps = parsed

            # a trailing argument list specializes the name.
            if character != 'N' and encoding[cursor : cursor + 1] == 'I':
                substitutions, declarators = cls.__register_substitution(substitutions, declarators, name)
                parsed = cls.__parse_template_args(encoding, arguments, substitutions, declarators, steps, cursor)
                specialization, cursor, substitutions, declarators, steps = parsed
                name = '{:s}<{:s}>'.format(name, cls.__join_list(specialization))

            # remember where the signature starts and how many substitutions
            # precede it, so that its own substitutions can be read again.
            start, count = cursor, len(declarators)

            # if it's a templated structor, then it has no return type.
            if specialization and structor:
                scope = tuple(specialization)
                result = ''

            # any templated function decodes its return type before parameters.
            elif specialization:
                scope = tuple(specialization)
                parsed = cls.__parse_type(encoding, scope, substitutions, declarators, steps, cursor)
                result, cursor, substitutions, declarators, steps = parsed

            # if it's not a template, then we use the enclosing arguments.
            else:
                scope = tuple(arguments)
                result = ''

            # decode the parameter types up to the terminator, or up to the
            # requires-clause that can constrain the function after them.
            parameters = []
            while cursor < length and encoding[cursor] not in 'EQ':
                steps = cls.__guard_step(encoding, steps)
                parsed = cls.__parse_type(encoding, scope, substitutions, declarators, steps, cursor)
                kind, cursor, substitutions, declarators, steps = parsed
                parameters.append(kind)

            # the substitutions of a templated signature refer to the template
            # parameters of whichever scope references them when they are used.
            if specialization:
                declarators = cls.__scope_declarators(declarators, count, (start, cursor), scope)

            # a requires-clause constrains the function.
            constraint = ''
            if encoding[cursor : cursor + 1] == 'Q':
                parsed = cls.__parse_expression_operand(encoding, scope, substitutions, declarators, steps, cursor + 1)
                clause, cursor, substitutions, declarators, steps = parsed
                constraint = ' requires {:s}'.format(clause)

            # a lone "void" parameter demangles as an empty parameter list.
            if parameters == ['void']:
                parameters = []

            # assemble the signature from the name and its parameters, followed
            # by the qualifiers of a member function and by its constraint.
            qualifiers = cls.__nested_qualifiers(encoding, index) if character == 'N' else ''
            signature = '{:s}({:s}){:s}{:s}'.format(name, cls.__join_list(parameters), qualifiers, constraint)

            # prepend the return type to the signature when there is one.
            if result:
                return '{:s} {:s}'.format(result, signature), cursor, substitutions, declarators, steps
            return signature, cursor, substitutions, declarators, steps

        @classmethod
        def __nested_qualifiers(cls, encoding, index):
            '''Return the qualifiers of the member function whose nested name starts at the given `index` of the Itanium-mangled `encoding` as they follow its parameters.'''
            labels, cursor = {label for label in []}, index + 1
            while encoding[cursor : cursor + 1] in cls.__cv_qualifier_characters:
                labels.add(cls.__itanium_qualifier_labels[encoding[cursor]])
                cursor += 1

            # the cv-qualifiers precede the ref-qualifier of the function.
            qualifiers = [label for label in ('const', 'volatile', 'restrict') if label in labels]
            reference = cls.__ref_qualifiers.get(encoding[cursor : cursor + 1], '')
            return ''.join(' {:s}'.format(label) for label in filter(None, qualifiers + [reference]))

        @classmethod
        def __parse_local_name(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Parse a local name from the Itanium-mangled `encoding` at the given `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far.'''
            length = len(encoding)

            # a name declared in a function reads as that function, then the
            # entity scoped within it, followed by an optional discriminator.
            parsed = cls.__render_function_encoding(encoding, arguments, substitutions, declarators, steps, index + 1)
            scope, cursor, substitutions, declarators, steps = parsed
            if encoding[cursor : cursor + 1] != 'E':
                raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_local_name({!r}, {:d}) : The local-name scope is not terminated by the expected \"E\".".format('.'.join([__name__, cls.__name__]), encoding, index))
            cursor, specialization, structor = cursor + 1, (), False

            # a string literal carries no name.
            if encoding[cursor : cursor + 1] == 's':
                entity, cursor = '{string literal}', cursor + 1

            # a default argument skips its number up to the underscore.
            elif encoding[cursor : cursor + 1] == 'd':
                cursor += 1
                while cursor < length and encoding[cursor] != '_':
                    cursor += 1
                cursor += 1
                parsed = cls.__parse_local_entity(encoding, arguments, substitutions, declarators, steps, cursor)
                entity, cursor, specialization, structor, substitutions, declarators, steps = parsed

            # anything else is the name of the local-entity.
            else:
                parsed = cls.__parse_local_entity(encoding, arguments, substitutions, declarators, steps, cursor)
                entity, cursor, specialization, structor, substitutions, declarators, steps = parsed

            # a trailing discriminator numbers a repeat and is not rendered.
            if encoding[cursor : cursor + 2] == '__':
                cursor += 2
                while cursor < length and encoding[cursor] != '_':
                    cursor += 1
                cursor = cursor + 1 if cursor < length else cursor

            # a short discriminator is an underscore and its digits, after
            # which the scope and its entity are joined into the local name.
            elif encoding[cursor : cursor + 1] == '_':
                cursor += 1
                while cursor < length and encoding[cursor] in cls.__numeric_characters:
                    cursor += 1
                text = '{:s}::{:s}'.format(scope, entity)
                return text, cursor, specialization, structor, substitutions, declarators, steps

            # join the scope and entity, leaving the registration to the type
            # that the local name is used as later, since it registers itself.
            text = '{:s}::{:s}'.format(scope, entity)
            return text, cursor, specialization, structor, substitutions, declarators, steps

        @classmethod
        def __parse_local_entity(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Parse the entity of a local name from the Itanium-mangled `encoding` at the given `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far.'''
            character = encoding[index : index + 1]

            # a nested entity registers its own prefixes, and any other entity
            # is a `std` name, a substitution, or an unqualified source name.
            if character == 'N':
                return cls.__parse_nested(encoding, arguments, substitutions, declarators, steps, index)
            elif character == 'S' and encoding[index + 1 : index + 2] == 't':
                parsed = cls.__parse_unqualified(encoding, arguments, substitutions, declarators, steps, index + 2, 'std')
                component, index, substitutions, declarators, steps = parsed
                text = '::'.join(['std', component])
            elif character == 'S':
                text, index = cls.__parse_substitution(encoding, substitutions, index)
            else:
                parsed = cls.__parse_unqualified(encoding, arguments, substitutions, declarators, steps, index, '')
                text, index, substitutions, declarators, steps = parsed

            # a template entity registers its name before its arguments, while
            # an entity without arguments is complete once its name is read.
            if encoding[index : index + 1] == 'I':
                substitutions, declarators = cls.__register_substitution(substitutions, declarators, text)
                parsed = cls.__parse_template_args(encoding, arguments, substitutions, declarators, steps, index)
                specialization, index, substitutions, declarators, steps = parsed
                text = '{:s}<{:s}>'.format(text, cls.__join_list(specialization))
                return text, index, specialization, False, substitutions, declarators, steps
            return text, index, (), False, substitutions, declarators, steps

        @classmethod
        def __parse_unnamed_type(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Parse an unnamed type from the Itanium-mangled `encoding` at the given `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far.'''
            length = len(encoding)

            # the closure form shares this introducer and is dispatched on,
            # leaving an anonymous type that carries the number of its scope.
            if encoding[index + 1 : index + 2] == 'l':
                return cls.__parse_closure_type(encoding, arguments, substitutions, declarators, steps, index)
            elif encoding[index + 1 : index + 2] != 't':
                raise internal.exceptions.UnsupportedCapability(u"{:s}.__parse_unnamed_type({!r}, {:d}) : The unnamed type form could not be parsed due to it being unsupported.".format('.'.join([__name__, cls.__name__]), encoding, index))

            # scan to the underscore that ends the number.
            scan = index + 2
            while scan < length and encoding[scan] != '_':
                scan += 1
            digits = encoding[index + 2 : scan]

            # render the anonymous type with its scope number, leaving the
            # substitution to the local or nested name that encloses it.
            text = '{{unnamed type#{:d}}}'.format(int(digits) + 2 if digits else 1)
            return text, scan + 1, substitutions, declarators, steps

        @classmethod
        def __parse_closure_type(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Parse a closure type from the Itanium-mangled `encoding` at the given `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far.'''
            length = len(encoding)

            # the parameters of a generic lambda refer to invented template
            # parameters that render as "auto" once the arguments run out.
            iterable = itertools.chain(arguments, itertools.repeat('auto', len(encoding)))
            scope = tuple(iterable)

            # a closure type may declare its own template parameters, and then
            # lists its parameter types and a number identifying its lambda.
            cursor, parameters = index + 2, []
            while encoding[cursor : cursor + 2] in cls.__template_parameter_introducers:
                parsed = cls.__skip_template_parameter_declaration(encoding, scope, substitutions, declarators, steps, cursor)
                cursor, substitutions, declarators, steps = parsed

            # collect the parameter types up to the terminator.
            while cursor < length and encoding[cursor] != 'E':
                steps = cls.__guard_step(encoding, steps)
                parsed = cls.__parse_type(encoding, scope, substitutions, declarators, steps, cursor)
                kind, cursor, substitutions, declarators, steps = parsed
                parameters.append(kind)

            # require the terminator that ends the parameter list.
            if encoding[cursor : cursor + 1] != 'E':
                raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_closure_type({!r}, {:d}) : The closure parameter list is not terminated by the expected \"E\".".format('.'.join([__name__, cls.__name__]), encoding, index))

            # a lone "void" parameter demangles as an empty list, and the
            # trailing digits select the ordinal within the scope of the lambda.
            cursor += 1
            scan = cursor
            while scan < length and encoding[scan] != '_':
                scan += 1
            digits = encoding[cursor : scan]
            signature = '' if parameters == ['void'] else cls.__join_list(parameters)

            # render the lambda with its signature and ordinal, leaving the
            # substitution to the local or nested name that encloses it.
            text = '{{lambda({:s})#{:d}}}'.format(signature, int(digits) + 2 if digits else 1)
            return text, scan + 1, substitutions, declarators, steps

        @classmethod
        def __parse_internal_linkage_name(cls, encoding, arguments, substitutions, declarators, steps, index, scope):
            '''Parse an internal-linkage name from the Itanium-mangled `encoding` at the given `index` within `scope` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far.'''
            return cls.__parse_unqualified(encoding, arguments, substitutions, declarators, steps, index + 1, scope)

        @classmethod
        def __parse_conversion_operator_name(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Parse a conversion-operator name from the Itanium-mangled `encoding` at the given `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far.'''
            parsed = cls.__parse_type(encoding, arguments, substitutions, declarators, steps, index + 2)
            kind, index, substitutions, declarators, steps = parsed
            return 'operator {:s}'.format(kind), index, substitutions, declarators, steps

        @classmethod
        def __parse_expression(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Parse an expression template-argument from the Itanium-mangled `encoding` at the given `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far and render it.'''
            if encoding[index : index + 1] != 'X':
                raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_expression({!r}, {:d}) : The expression does not begin with the expected \"X\".".format('.'.join([__name__, cls.__name__]), encoding, index))

            # parse the operand enclosed by the expression delimiters.
            parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index + 1)
            text, index, substitutions, declarators, steps = parsed

            # the expression is closed by its terminator.
            if encoding[index : index + 1] == 'E':
                return text, index + 1, substitutions, declarators, steps
            raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_expression({!r}, {:d}) : The expression is not terminated by the expected \"E\".".format('.'.join([__name__, cls.__name__]), encoding, index))

        @classmethod
        def __parse_expression_operand(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Parse a single expression from the Itanium-mangled `encoding` at the specified `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far and render it.'''
            steps = cls.__guard_step(encoding, steps)
            length = len(encoding)
            character, pair = encoding[index : index + 1], encoding[index : index + 2]

            # an expression-primary is a literal, including an external name.
            if character == 'L':
                return cls.__parse_expression_primary(encoding, arguments, substitutions, declarators, steps, index)

            # a template-parameter reference resolves against the arguments.
            elif character == 'T':
                text, index = cls.__parse_template_parameter(encoding, arguments, index)
                return text, index, substitutions, declarators, steps

            # a function-parameter reference to "this" names the object.
            elif pair == 'fp' and encoding[index + 2 : index + 3] == 'T':
                return 'this', index + 3, substitutions, declarators, steps

            # a function-parameter reference is numbered within its scope.
            elif pair == 'fp':
                start = index + 2

                # skip any top-level cv-qualifiers that precede the number.
                while encoding[start : start + 1] in cls.__cv_qualifier_characters:
                    start += 1

                # collect the parameter number up to its terminator.
                stop = start
                while encoding[stop : stop + 1] in cls.__numeric_characters:
                    stop += 1

                # require the terminator before rendering the parameter.
                if encoding[stop : stop + 1] == '_':
                    digits = encoding[start : stop]
                    text = '{{parm#{:d}}}'.format(int(digits) + 2 if digits else 1)
                    return text, stop + 1, substitutions, declarators, steps
                raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_expression_operand({!r}, {:d}) : The function-parameter reference is not terminated by the expected \"_\".".format('.'.join([__name__, cls.__name__]), encoding, index))

            # a unary operator wraps its single operand.
            elif pair in cls.__expression_unary:
                parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index + 2)
                operand, index, substitutions, declarators, steps = parsed
                text = '{:s}({:s})'.format(cls.__expression_unary[pair], operand)
                return text, index, substitutions, declarators, steps

            # a binary operator wraps each of its two operands.
            elif pair in cls.__expression_binary:
                parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index + 2)
                left, index, substitutions, declarators, steps = parsed
                parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index)
                right, index, substitutions, declarators, steps = parsed
                text = '({:s}){:s}({:s})'.format(left, cls.__expression_binary[pair], right)
                return text, index, substitutions, declarators, steps

            # "sizeof" and "alignof" of a type name the keyword and the type.
            elif pair in {'st', 'at'}:
                parsed = cls.__parse_type(encoding, arguments, substitutions, declarators, steps, index + 2)
                kind, index, substitutions, declarators, steps = parsed
                keyword = 'sizeof' if pair == 'st' else 'alignof'
                return '{:s}({:s})'.format(keyword, kind), index, substitutions, declarators, steps

            # "sizeof" and "alignof" of an expression wrap that expression.
            elif pair in {'sz', 'az'}:
                parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index + 2)
                operand, index, substitutions, declarators, steps = parsed
                keyword = 'sizeof' if pair == 'sz' else 'alignof'
                return '{:s}({:s})'.format(keyword, operand), index, substitutions, declarators, steps

            # a cast names its target type and the expression it converts,
            # while a conversion may instead take a list of expressions.
            elif pair in cls.__expression_casts:
                parsed = cls.__parse_type(encoding, arguments, substitutions, declarators, steps, index + 2)
                kind, index, substitutions, declarators, steps = parsed

                # an underscore begins the list of operands that "E" ends.
                if pair == 'cv' and encoding[index : index + 1] == '_':
                    operands, index = [], index + 1
                    while index < length and encoding[index] != 'E':
                        steps = cls.__guard_step(encoding, steps)
                        parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index)
                        operand, index, substitutions, declarators, steps = parsed
                        operands.append(operand)
                    index = index + 1 if index < length else index
                    text = '({:s})({:s})'.format(kind, cls.__join_list(operands))
                    return text, index, substitutions, declarators, steps

                # any other cast converts the single expression that follows.
                parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index)
                operand, index, substitutions, declarators, steps = parsed
                text = cls.__expression_casts[pair].format(kind, operand)
                return text, index, substitutions, declarators, steps

            # a conditional chooses between two expressions on a condition.
            elif pair == 'qu':
                parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index + 2)
                condition, index, substitutions, declarators, steps = parsed
                parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index)
                positive, index, substitutions, declarators, steps = parsed
                parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index)
                negative, index, substitutions, declarators, steps = parsed
                text = '({:s})?({:s}):({:s})'.format(condition, positive, negative)
                return text, index, substitutions, declarators, steps

            # a subscript applies an index to an array expression.
            elif pair == 'ix':
                parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index + 2)
                array, index, substitutions, declarators, steps = parsed
                parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index)
                subscript, index, substitutions, declarators, steps = parsed
                return '({:s})[({:s})]'.format(array, subscript), index, substitutions, declarators, steps

            # a member access joins an object expression to a member name.
            elif pair in {'dt', 'pt'}:
                parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index + 2)
                instance, index, substitutions, declarators, steps = parsed
                member, index = cls.__parse_source_name(encoding, index)
                access = '.' if pair == 'dt' else '->'
                return '({:s}){:s}{:s}'.format(instance, access, member), index, substitutions, declarators, steps

            # a call applies a target expression to its operand expressions.
            elif pair == 'cl':
                parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index + 2)
                target, index, substitutions, declarators, steps = parsed
                operands = []
                while index < length and encoding[index] != 'E':
                    steps = cls.__guard_step(encoding, steps)
                    parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index)
                    operand, index, substitutions, declarators, steps = parsed
                    operands.append(operand)
                index = index + 1 if index < length else index
                return '{:s}({:s})'.format(target, cls.__join_list(operands)), index, substitutions, declarators, steps

            # a global-scope prefix applies to "new", "delete", or a name.
            elif pair == 'gs':
                parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index + 2)
                inner, index, substitutions, declarators, steps = parsed
                return '::{:s}'.format(inner), index, substitutions, declarators, steps

            # a rethrow re-raises the current exception.
            elif pair == 'tr':
                return 'throw', index + 2, substitutions, declarators, steps

            # a "throw" carries the expression that it raises.
            elif pair == 'tw':
                parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index + 2)
                operand, index, substitutions, declarators, steps = parsed
                return 'throw ({:s})'.format(operand), index, substitutions, declarators, steps

            # a "delete" releases an object, or an array with the second form.
            elif pair in {'dl', 'da'}:
                parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index + 2)
                operand, index, substitutions, declarators, steps = parsed
                suffix = '[]' if pair == 'da' else ''
                return 'delete{:s} ({:s})'.format(suffix, operand), index, substitutions, declarators, steps

            # a "new" carries optional placement arguments, then the type that
            # it allocates, and then an optional initializer for the type.
            elif pair in {'nw', 'na'}:
                array = '[]' if pair == 'na' else ''
                index += 2
                placement = []
                while index < length and encoding[index] != '_':
                    steps = cls.__guard_step(encoding, steps)
                    parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index)
                    item, index, substitutions, declarators, steps = parsed
                    placement.append(item)

                # step past the separator, then read the allocated type.
                index = index + 1 if index < length else index
                parsed = cls.__parse_type(encoding, arguments, substitutions, declarators, steps, index)
                kind, index, substitutions, declarators, steps = parsed
                initializer = ''

                # an initializer list follows the type when present.
                if encoding[index : index + 2] == 'pi':
                    index, values = index + 2, []
                    while index < length and encoding[index] != 'E':
                        steps = cls.__guard_step(encoding, steps)
                        parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index)
                        item, index, substitutions, declarators, steps = parsed
                        values.append(item)
                    initializer = '({:s})'.format(cls.__join_list(values))

                # consume the terminator and assemble the new-expression.
                index = index + 1 if encoding[index : index + 1] == 'E' else index
                lead = '({:s}) '.format(cls.__join_list(placement)) if placement else ''
                text = 'new{:s} {:s}{:s}{:s}'.format(array, lead, kind, initializer)
                return text, index, substitutions, declarators, steps

            # a "typeid" of a type wraps that type.
            elif pair == 'ti':
                parsed = cls.__parse_type(encoding, arguments, substitutions, declarators, steps, index + 2)
                kind, index, substitutions, declarators, steps = parsed
                return 'typeid({:s})'.format(kind), index, substitutions, declarators, steps

            # a "typeid" of an expression wraps that expression.
            elif pair == 'te':
                parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index + 2)
                operand, index, substitutions, declarators, steps = parsed
                return 'typeid({:s})'.format(operand), index, substitutions, declarators, steps

            # a "noexcept" test wraps the expression it queries.
            elif pair == 'nx':
                parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index + 2)
                operand, index, substitutions, declarators, steps = parsed
                return 'noexcept({:s})'.format(operand), index, substitutions, declarators, steps

            # a pack expansion renders the pattern for each element of the pack
            # it expands, or the pattern with an ellipsis if it has none.
            elif pair == 'sp':
                return cls.__parse_pack_expansion(encoding, arguments, substitutions, declarators, steps, index)

            # a "sizeof" over a captured pack decodes each of its elements.
            elif pair == 'sP':
                elements, index = [], index + 2
                while index < length and encoding[index] != 'E':
                    steps = cls.__guard_step(encoding, steps)
                    parsed = cls.__parse_template_argument(encoding, arguments, substitutions, declarators, steps, index)
                    element, index, substitutions, declarators, steps = parsed
                    elements.append(element)
                index = index + 1 if index < length else index
                return 'sizeof...({:s})'.format(cls.__join_list(elements)), index, substitutions, declarators, steps

            # a braced initializer is optionally prefixed by its target type.
            elif pair in {'tl', 'il'}:
                prefix, index = '', index + 2

                # a typed initializer decodes its type before the braces.
                if pair == 'tl':
                    parsed = cls.__parse_type(encoding, arguments, substitutions, declarators, steps, index)
                    prefix, index, substitutions, declarators, steps = parsed

                # now we can go ahead and scan out the braced initializer.
                items = []
                while index < length and encoding[index] != 'E':
                    steps = cls.__guard_step(encoding, steps)
                    parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index)
                    item, index, substitutions, declarators, steps = parsed
                    items.append(item)
                index = index + 1 if index < length else index
                text = '{:s}{{{:s}}}'.format(prefix, cls.__join_list(items))
                return text, index, substitutions, declarators, steps

            # an unresolved operator name demangles the operator as an id.
            elif pair == 'on':
                code = encoding[index + 2 : index + 4]
                glyph = cls.__expression_binary.get(code) or cls.__expression_unary.get(code)
                if glyph:
                    return 'operator{:s}'.format(glyph), index + 4, substitutions, declarators, steps
                raise internal.exceptions.UnsupportedCapability(u"{:s}.__parse_expression_operand({!r}, {:d}) : The expression operator ({:s}) could not be parsed due to it being unsupported.".format('.'.join([__name__, cls.__name__]), encoding, index, pair))

            # a level-qualified function-parameter reference is numbered within
            # its own scope, but is otherwise rendered just like an "fp".
            elif pair == 'fL' and encoding[index + 2 : index + 3] in cls.__numeric_characters:
                start = index + 2
                while encoding[start : start + 1] in cls.__numeric_characters:
                    start += 1

                # require the "p" that separates the level from the parameter.
                if encoding[start : start + 1] != 'p':
                    raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_expression_operand({!r}, {:d}) : The function-parameter level is not followed by the expected \"p\".".format('.'.join([__name__, cls.__name__]), encoding, index))
                start += 1

                # skip any top-level cv-qualifiers that precede the number.
                while encoding[start : start + 1] in cls.__cv_qualifier_characters:
                    start += 1

                # collect the parameter number up to its terminator.
                stop = start
                while encoding[stop : stop + 1] in cls.__numeric_characters:
                    stop += 1

                # require the terminator before rendering the parameter.
                if encoding[stop : stop + 1] == '_':
                    digits = encoding[start : stop]
                    text = '{{parm#{:d}}}'.format(int(digits) + 2 if digits else 1)
                    return text, stop + 1, substitutions, declarators, steps
                raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_expression_operand({!r}, {:d}) : The function-parameter reference is not terminated by the expected \"_\".".format('.'.join([__name__, cls.__name__]), encoding, index))

            # an unresolved name is a source name with its optional arguments.
            elif character in cls.__numeric_characters:
                return cls.__parse_base_unresolved_name(encoding, arguments, substitutions, declarators, steps, index)

            # an unresolved scope qualifies the name that follows it with a
            # type, with a list of names, or with a type and then the names.
            elif pair == 'sr':
                cursor, qualifiers = index + 2, []
                introducer = encoding[cursor : cursor + 1]

                # an "N" or anything that is not a name begins with a type.
                if introducer == 'N':
                    parsed = cls.__parse_unresolved_type(encoding, arguments, substitutions, declarators, steps, cursor + 1)
                    qualifier, cursor, substitutions, declarators, steps = parsed
                    qualifiers.append(qualifier)
                elif introducer not in cls.__numeric_characters:
                    parsed = cls.__parse_unresolved_type(encoding, arguments, substitutions, declarators, steps, cursor)
                    qualifier, cursor, substitutions, declarators, steps = parsed
                    qualifiers.append(qualifier)

                # an "N" or a name begins the list of names that "E" ends.
                if introducer == 'N' or introducer in cls.__numeric_characters:
                    while cursor < length and encoding[cursor] != 'E':
                        steps = cls.__guard_step(encoding, steps)
                        parsed = cls.__parse_base_unresolved_name(encoding, arguments, substitutions, declarators, steps, cursor)
                        qualifier, cursor, substitutions, declarators, steps = parsed
                        qualifiers.append(qualifier)

                    # require the terminator of the qualifying names.
                    if encoding[cursor : cursor + 1] != 'E':
                        raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_expression_operand({!r}, {:d}) : The unresolved scope is not terminated by the expected \"E\".".format('.'.join([__name__, cls.__name__]), encoding, index))
                    cursor += 1

                # the qualified name follows its qualifiers.
                parsed = cls.__parse_base_unresolved_name(encoding, arguments, substitutions, declarators, steps, cursor)
                base, cursor, substitutions, declarators, steps = parsed
                text = '::'.join(itertools.chain(qualifiers, [base]))
                return text, cursor, substitutions, declarators, steps

            # a subobject names a type, holder, offset, selectors, and a flag.
            elif pair == 'so':
                parsed = cls.__parse_type(encoding, arguments, substitutions, declarators, steps, index + 2)
                kind, index, substitutions, declarators, steps = parsed
                parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index)
                operand, index, substitutions, declarators, steps = parsed
                negative = encoding[index : index + 1] == 'n'

                # read the offset digits after its optional negative sign.
                start = stop = index + 1 if negative else index
                while encoding[stop : stop + 1] in cls.__numeric_characters:
                    stop += 1
                digits, index = encoding[start : stop], stop
                offset = '-{:s}'.format(digits) if negative and digits else digits

                # skip each union selector and its number.
                while encoding[index : index + 1] == '_':
                    index += 1
                    while encoding[index : index + 1] in cls.__numeric_characters:
                        index += 1
                    continue

                # skip the past-the-end flag and require the terminator.
                index = index + 1 if encoding[index : index + 1] == 'p' else index
                if encoding[index : index + 1] != 'E':
                    raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_expression_operand({!r}, {:d}) : The subobject expression is not terminated by the expected \"E\".".format('.'.join([__name__, cls.__name__]), encoding, index))
                text = '{:s}.<{:s} at offset {:s}>'.format(operand, kind, offset or '0')
                return text, index + 1, substitutions, declarators, steps

            # a designated initializer names the field that it initializes.
            elif pair == 'di':
                field, index = cls.__parse_source_name(encoding, index + 2)
                parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index)
                value, index, substitutions, declarators, steps = parsed
                return '.{:s}={:s}'.format(field, value), index, substitutions, declarators, steps

            # an array designator names the element that it initializes.
            elif pair == 'dx':
                parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index + 2)
                element, index, substitutions, declarators, steps = parsed
                parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index)
                value, index, substitutions, declarators, steps = parsed
                return '[{:s}]={:s}'.format(element, value), index, substitutions, declarators, steps

            # a range designator names the elements that it initializes.
            elif pair == 'dX':
                parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index + 2)
                first, index, substitutions, declarators, steps = parsed
                parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index)
                last, index, substitutions, declarators, steps = parsed
                parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index)
                value, index, substitutions, declarators, steps = parsed
                return '[{:s} ... {:s}]={:s}'.format(first, last, value), index, substitutions, declarators, steps

            # any other expression operator is unsupported.
            raise internal.exceptions.UnsupportedCapability(u"{:s}.__parse_expression_operand({!r}, {:d}) : The expression operator ({:s}) could not be parsed due to it being unsupported.".format('.'.join([__name__, cls.__name__]), encoding, index, pair))

        @classmethod
        def __parse_base_unresolved_name(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Parse an unresolved name from the Itanium-mangled `encoding` at the given `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far.'''
            character, pair = encoding[index : index + 1], encoding[index : index + 2]

            # a destructor names a simple id or an unresolved type after "dn".
            if pair == 'dn' and encoding[index + 2 : index + 3] in cls.__numeric_characters:
                parsed = cls.__parse_base_unresolved_name(encoding, arguments, substitutions, declarators, steps, index + 2)
                inner, index, substitutions, declarators, steps = parsed
                return '~{:s}'.format(inner), index, substitutions, declarators, steps
            elif pair == 'dn':
                parsed = cls.__parse_unresolved_type(encoding, arguments, substitutions, declarators, steps, index + 2)
                inner, index, substitutions, declarators, steps = parsed
                return '~{:s}'.format(inner), index, substitutions, declarators, steps

            # a simple id is just a source name.
            elif character in cls.__numeric_characters:
                text, index = cls.__parse_source_name(encoding, index)

            # an operator name is introduced by "on", which is skipped.
            elif pair == 'on':
                parsed = cls.__parse_unqualified(encoding, arguments, substitutions, declarators, steps, index + 2, '')
                text, index, substitutions, declarators, steps = parsed

            # anything else is an operator name without its introducer.
            else:
                parsed = cls.__parse_unqualified(encoding, arguments, substitutions, declarators, steps, index, '')
                text, index, substitutions, declarators, steps = parsed

            # render any template arguments that follow either name.
            if encoding[index : index + 1] == 'I':
                parsed = cls.__parse_template_args(encoding, arguments, substitutions, declarators, steps, index)
                specialization, index, substitutions, declarators, steps = parsed
                text = '{:s}<{:s}>'.format(text, cls.__join_list(specialization))
                return text, index, substitutions, declarators, steps
            return text, index, substitutions, declarators, steps

        @classmethod
        def __parse_unresolved_type(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Parse an unresolved type from the Itanium-mangled `encoding` at the given `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far.'''
            character = encoding[index : index + 1]
            if character not in {'T', 'D', 'S'}:
                raise internal.exceptions.UnsupportedCapability(u"{:s}.__parse_unresolved_type({!r}, {:d}) : The unresolved type introducer ({:s}) could not be parsed due to it being unsupported.".format('.'.join([__name__, cls.__name__]), encoding, index, character))

            # a template parameter and a "decltype" are candidates for a
            # substitution, whereas a substitution refers to an earlier one.
            elif character == 'T':
                text, index = cls.__parse_template_parameter(encoding, arguments, index)
                substitutions, declarators = cls.__register_substitution(substitutions, declarators, text)
            elif character == 'D':
                parsed = cls.__parse_declaration_type(encoding, arguments, substitutions, declarators, steps, index)
                text, index, substitutions, declarators, steps = parsed

            # gcc qualifies a `std` class like a type, registering its template
            # as a candidate before the template arguments that follow it.
            elif encoding[index + 1 : index + 2] == 't':
                parsed = cls.__parse_unqualified(encoding, arguments, substitutions, declarators, steps, index + 2, 'std')
                component, index, substitutions, declarators, steps = parsed
                text = '::'.join(['std', component])
                substitutions, declarators = cls.__register_substitution(substitutions, declarators, text)
            else:
                text, index = cls.__parse_substitution(encoding, substitutions, index)

            # template arguments after the type make it a candidate of its own.
            if encoding[index : index + 1] == 'I':
                parsed = cls.__parse_template_args(encoding, arguments, substitutions, declarators, steps, index)
                specialization, index, substitutions, declarators, steps = parsed
                text = '{:s}<{:s}>'.format(text, cls.__join_list(specialization))
                substitutions, declarators = cls.__register_substitution(substitutions, declarators, text)
            return text, index, substitutions, declarators, steps

        @classmethod
        def __parse_expression_primary(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Parse an expression-primary from the Itanium-mangled `encoding` at the given `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far as an external name or a literal.'''
            if encoding[index + 1 : index + 3] == '_Z':
                return cls.__parse_external_name(encoding, arguments, substitutions, declarators, steps, index)

            # anything else is a literal that is rendered from its kind.
            parsed = cls.__parse_literal(encoding, arguments, substitutions, declarators, steps, index)
            kind, value, index, substitutions, declarators, steps = parsed
            return cls.__render_literal(kind, value), index, substitutions, declarators, steps

        @classmethod
        def __parse_external_name(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Parse an external-name from the Itanium-mangled `encoding` at the given `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far and render it.'''
            length = len(encoding)
            cursor = index + 3

            # a leading "L" represents internal or file-local linkage.
            if encoding[cursor : cursor + 1] == 'L':
                cursor += 1

            # decode the referenced symbol name and its template arguments.
            specialization = ()
            substituted = encoding[cursor : cursor + 1] == 'S' and encoding[cursor + 1 : cursor + 2] != 't'
            if encoding[cursor : cursor + 1] == 'N':
                parsed = cls.__parse_nested(encoding, arguments, substitutions, declarators, steps, cursor)
                name, cursor, specialization, _, substitutions, declarators, steps = parsed
            elif encoding[cursor : cursor + 2] == 'St':
                parsed = cls.__parse_unqualified(encoding, arguments, substitutions, declarators, steps, cursor + 2, 'std')
                component, cursor, substitutions, declarators, steps = parsed
                name = '::'.join(['std', component])
            elif substituted:
                name, cursor = cls.__parse_substitution(encoding, substitutions, cursor)
            else:
                parsed = cls.__parse_unqualified(encoding, arguments, substitutions, declarators, steps, cursor, '')
                name, cursor, substitutions, declarators, steps = parsed

            # substitutions are basically templates that must be specialized.
            if substituted and encoding[cursor : cursor + 1] != 'I':
                raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_external_name({!r}, {:d}) : The substitution of the external name is not followed by the expected \"I\".".format('.'.join([__name__, cls.__name__]), encoding, index))

            # a trailing argument list specializes a substituted name, whose
            # template is already registered as the substitution it refers to.
            elif encoding[cursor : cursor + 1] == 'I' and substituted:
                parsed = cls.__parse_template_args(encoding, arguments, substitutions, declarators, steps, cursor)
                specialization, cursor, substitutions, declarators, steps = parsed
                name = '{:s}<{:s}>'.format(name, cls.__join_list(specialization))

            # a trailing argument list specializes any other non-nested name,
            # whose template is registered before the arguments are read.
            elif encoding[cursor : cursor + 1] == 'I':
                substitutions, declarators = cls.__register_substitution(substitutions, declarators, name)
                parsed = cls.__parse_template_args(encoding, arguments, substitutions, declarators, steps, cursor)
                specialization, cursor, substitutions, declarators, steps = parsed
                name = '{:s}<{:s}>'.format(name, cls.__join_list(specialization))

            # a templated name encodes its return type before its parameter
            # types and exposes its arguments to references within them.
            scope, result, start, count = arguments, '', cursor, len(declarators)
            if specialization:
                scope = tuple(specialization)
                parsed = cls.__parse_type(encoding, scope, substitutions, declarators, steps, cursor)
                result, cursor, substitutions, declarators, steps = parsed

            # decode the trailing parameter types up to the terminator.
            parameters = []
            while cursor < length and encoding[cursor] != 'E':
                steps = cls.__guard_step(encoding, steps)
                parsed = cls.__parse_type(encoding, scope, substitutions, declarators, steps, cursor)
                kind, cursor, substitutions, declarators, steps = parsed
                parameters.append(kind)

            # the substitutions of a templated signature refer to the template
            # parameters of whichever scope references them when they are used.
            if encoding[cursor : cursor + 1] == 'E' and specialization:
                extent = start, cursor
                declarators = cls.__scope_declarators(declarators, count, extent, scope)

            # assemble the signature once the terminator is reached.
            if encoding[cursor : cursor + 1] == 'E':
                signature = '{:s}({:s})'.format(name, cls.__join_list(parameters)) if parameters else name
                demangled = '{:s} {:s}'.format(result, signature) if result else signature
                return demangled, cursor + 1, substitutions, declarators, steps
            raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_external_name({!r}, {:d}) : The external name is not terminated by the expected \"E\".".format('.'.join([__name__, cls.__name__]), encoding, index))

        @classmethod
        def __scope_declarators(cls, declarators, count, range, scope):
            '''Return the `declarators` with each one after the first `count` that has no origin marked with its position in the signature at the given `range` that was registered by the template arguments in `scope`.'''
            marked = []

            # an origin marks the signature, its count, and the position.
            for position, declarator in enumerate(declarators[count:], count):
                origin = range, count, scope, position
                if len(declarator) > 3:
                    marked.append(declarator)
                else:
                    iterable = itertools.chain(declarator, [origin])
                    marked.append(tuple(iterable))
                continue
            return tuple(itertools.chain(declarators[:count], marked))

        @classmethod
        def __rescope_declarator(cls, encoding, arguments, substitutions, declarators, steps, origin, declarator):
            '''Return the `declarator` registered at its `origin` from the Itanium-mangled `encoding` as read with the template `arguments` of the referencing scope using the `substitutions`, `declarators`, and `steps` parsed so far.'''
            range, count, scope, position = origin
            start, stop = range

            # the scope that registered the declarator reads it unchanged.
            if tuple(arguments) == scope:
                return declarator

            substitutions, declarators, index = substitutions[:count], declarators[:count], start

            # read each type of the registering signature again, where each
            # template parameter now refers to the scope that references it.
            try:
                while index < stop:
                    steps = cls.__guard_step(encoding, steps)
                    parsed = cls.__parse_type(encoding, arguments, substitutions, declarators, steps, index)
                    _, index, substitutions, declarators, steps = parsed

            # a parameter the referencing scope lacks keeps the old reading.
            except (internal.exceptions.InvalidFormatError, internal.exceptions.UnsupportedCapability):
                return declarator

            # a signature that is not read to its end, or that registers fewer
            # declarators than before, keeps the reading within its own scope.
            if index != stop:
                return declarator
            elif position >= len(declarators):
                return declarator

            # a declarator of a nested signature is read again within it.
            entry = declarators[position]
            if len(entry) > 3:
                left, right, group, nested = entry
                declarator = left, right, group
                return cls.__rescope_declarator(encoding, arguments, substitutions, declarators, steps, nested, declarator)
            return entry

        @classmethod
        def __decode_unsupported_literal(cls, encoding, index, character):
            '''Decode the literal of type `character` in the string specified by `encoding` at the given `index`.'''
            raise internal.exceptions.UnsupportedCapability(u"{:s}.__decode_unsupported_literal({!r}, {:d}) : A literal of type ({:s}) could not be parsed due to it being unsupported.".format('.'.join([__name__, cls.__name__]), encoding, index, character))

        @classmethod
        def _access_(cls, symbol):
            '''Decode the access of the constant in the specified mangled `symbol`, with an empty branch because the constant carries no encoded span.'''
            return 'global', mangled.branch((0, 0), 'access', 'global', ())

        @classmethod
        def _storage_(cls, symbol):
            '''Decode the storage-class of the constant in the specified mangled `symbol`, with an empty branch because the constant carries no encoded span.'''
            return 'normal', mangled.branch((0, 0), 'storage', 'normal', ())

        @classmethod
        def _convention_(cls, symbol):
            '''Decode the calling-convention of the constant in the specified mangled `symbol`, with an empty branch because the constant carries no encoded span.'''
            return '', mangled.branch((0, 0), 'convention', '', ())

        @classmethod
        def access(cls, symbol):
            '''Return the access-scope of the specified Itanium-mangled `symbol`.'''
            return 'global'

        @classmethod
        def storage(cls, symbol):
            '''Return the storage-class of the specified Itanium-mangled `symbol`.'''
            return 'normal'

        @classmethod
        def convention(cls, symbol):
            '''Return the calling-convention of the specified Itanium-mangled `symbol`.'''
            return ''

        @classmethod
        def result_type(cls, symbol):
            '''Return the result type for the specified Itanium-mangled `symbol`.'''
            return cls.__result_type_text(symbol)

        @classmethod
        def __result_type_text(cls, symbol):
            '''Return the result-type of the specified Itanium-mangled `symbol`.'''
            if not cls.is_template(symbol):
                return ''

            # extract the encoded text from the name, keeping a local name.
            encoding = cls.__itanium_result_body(name.stripped(symbol))
            if not encoding:
                return ''

            # walk the encoding name from an empty set of tables.
            try:
                parsed = cls.__walk_encoding_name(encoding, (), (), (), 0, 0)
                index, specialization, structor, substitutions, declarators, steps = parsed

                # a structor or a name without arguments has no result-type.
                if structor:
                    return ''
                elif not specialization:
                    return ''

                # a variable template has no type after its name.
                elif index == len(encoding):
                    return ''

                # expose the template-arguments so that the back-references in
                # the result-type can resolve, and then render the result-type.
                scope = tuple(specialization)
                parsed = cls.__parse_type(encoding, scope, substitutions, declarators, steps, index)
                result, _, _, _, _ = parsed

            # treat an undecodable result-type as absent.
            except (internal.exceptions.InvalidFormatError, internal.exceptions.UnsupportedCapability):
                result = ''
            return result

        @classmethod
        def __guard_step(cls, encoding, steps):
            '''Return the `steps` taken while parsing `encoding` advanced by one and fail when the parse runs away.'''
            if steps + 1 < pow(2, 17):
                return steps + 1
            raise internal.exceptions.InvalidFormatError(u"{:s}.__guard_step({!r}) : The encoding exceeded the recursion-step budget ({:d}) while being parsed.".format('.'.join([__name__, cls.__name__]), encoding, pow(2, 17)))

        @classmethod
        def __register_substitution(cls, substitutions, declarators, text, declarator=()):
            '''Return the `substitutions` and `declarators` extended by the substitution `text` along with its `declarator`.'''
            empty = (text, '', 0)
            substitutions_extended = itertools.chain(substitutions, [text])
            declarators_extended = itertools.chain(declarators, [declarator if declarator else empty])
            return tuple(substitutions_extended), tuple(declarators_extended)

        @classmethod
        def __read_decimal_length(cls, encoding, index):
            '''Read a decimal length from `encoding` at the specified `index`.'''
            length = len(encoding)
            start = stop = index
            while stop < length and encoding[stop] in cls.__numeric_characters:
                stop += 1

            # fail when no digits form the decimal length.
            if stop == start:
                raise internal.exceptions.InvalidFormatError(u"{:s}.__read_decimal_length({!r}, {:d}) : A decimal length was expected but no digits were found.".format('.'.join([__name__, cls.__name__]), encoding, index))

            # convert the collected digits to an integer.
            integer = encoding[start : stop]
            return int(integer), stop

        @classmethod
        def __read_sequence_id(cls, encoding, index):
            '''Read a sequence id from `encoding` at the specified `index`.'''
            value = 0

            # accumulate the base-36 sequence-id digits into a value.
            start = stop = index
            while stop < len(encoding) and encoding[stop] in cls.__itanium_characters:
                character = encoding[stop]
                value = value * 36 + cls.__itanium_characters[character]
                stop += 1

            # require the terminating underscore and map an empty id.
            if encoding[stop : stop + 1] != '_':
                raise internal.exceptions.InvalidFormatError(u"{:s}.__read_sequence_id({!r}, {:d}) : The sequence-id is not terminated by the expected \"_\".".format('.'.join([__name__, cls.__name__]), encoding, index))
            elif stop == start:
                return -1, stop + 1
            return value + 1, stop + 1

        @classmethod
        def __parse_source_name(cls, encoding, index):
            '''Parse a source name from the Itanium-mangled `encoding` at the given `index`.'''
            length, cursor = cls.__read_decimal_length(encoding, index)

            # read the name, using an anonymous namespace as the disassembler.
            text, cursor = encoding[cursor : cursor + length], cursor + length
            if text.startswith('_GLOBAL__N_'):
                text = "`{:s}'".format('anonymous namespace')

            # skip any ABI-tags that trail the source-name.
            while encoding[cursor : cursor + 1] == 'B':
                length, point = cls.__read_decimal_length(encoding, cursor + 1)
                cursor = point + length
            return text, cursor

        @classmethod
        def __parse_unqualified(cls, encoding, arguments, substitutions, declarators, steps, index, scope):
            '''Parse an unqualified name from the Itanium-mangled `encoding` at the given `index` within `scope` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far.'''
            character, pair = encoding[index : index + 1], encoding[index : index + 2]
            if character in cls.__numeric_characters:
                text, index = cls.__parse_source_name(encoding, index)
                return text, index, substitutions, declarators, steps
            elif pair in cls.__operator_itanium:
                operator_name = cls.__operator_itanium[pair]
                if operator_name == 'operator<cast>':
                    return cls.__parse_conversion_operator_name(encoding, arguments, substitutions, declarators, steps, index)
                elif pair == 'li':
                    suffix, index = cls.__parse_source_name(encoding, index + 2)
                    operator_name = '{:s} {:s}'.format(operator_name, suffix)
                else:
                    index = index + 2

                # skip any ABI tags that trail the operator name.
                while encoding[index : index + 1] == 'B':
                    position = cls.__read_decimal_length(encoding, index + 1)
                    index = sum(position)
                return operator_name, index, substitutions, declarators, steps
            elif character == 'C' and encoding[index + 1 : index + 2] == 'I':
                parsed = cls.__walk_encoding_name(encoding, arguments, substitutions, declarators, steps, index + 3)
                index, _, _, substitutions, declarators, steps = parsed
                return cls.__structor_base(scope), index, substitutions, declarators, steps
            elif character == 'C' and encoding[index + 1 : index + 2] in cls.__numeric_characters:
                return cls.__structor_base(scope), index + 2, substitutions, declarators, steps
            elif character == 'D' and encoding[index + 1 : index + 2] in cls.__numeric_characters:
                return "~{:s}".format(cls.__structor_base(scope)), index + 2, substitutions, declarators, steps
            elif character == 'U':
                return cls.__parse_unnamed_type(encoding, arguments, substitutions, declarators, steps, index)
            elif character == 'L':
                return cls.__parse_internal_linkage_name(encoding, arguments, substitutions, declarators, steps, index, scope)
            elif character == 'Z':
                parsed = cls.__parse_local_name(encoding, arguments, substitutions, declarators, steps, index)
                text, index, _, _, substitutions, declarators, steps = parsed
                return text, index, substitutions, declarators, steps
            raise internal.exceptions.UnsupportedCapability(u"{:s}.__parse_unqualified({!r}, {:d}) : The unqualified name introducer ({:s}) could not be parsed due to it being unsupported.".format('.'.join([__name__, cls.__name__]), encoding, index, character))

        @classmethod
        def __structor_base(cls, scope):
            '''Return the class name that names a constructor or destructor declared within the specified `scope`.'''
            index, depth = len(scope), 0

            # walk backwards to the separator of the last component of the
            # scope, skipping over each of the separators within its arguments.
            while index > 0:
                character = scope[index - 1]

                # track the nesting of the brackets and stop at a "::" that is
                # not nested within any of the brackets that were tracked.
                if character in '>)':
                    depth += 1
                elif character in '<(':
                    depth -= 1
                elif depth == 0 and scope[index - 2 : index] == '::':
                    break
                index -= 1
            component = scope[index:]

            # the template arguments of the class are not part of its name.
            opening = component.find('<')
            return component[:opening] if component.endswith('>') and opening > 0 else component

        @classmethod
        def __parse_template_args(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Parse a template-argument group from the Itanium-mangled `encoding` at the given `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far.'''
            length = len(encoding)
            if encoding[index] != 'I':
                raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_template_args({!r}, {:d}) : The template-argument group does not begin with the expected \"I\".".format('.'.join([__name__, cls.__name__]), encoding, index))

            # parse each template argument until the group terminator, or until
            # the requires-clause that may follow the very last argument.
            specialization, index = [], index + 1
            while index < length and encoding[index] not in 'EQ':
                steps = cls.__guard_step(encoding, steps) # FIXME: guard

                # skip the declarations of the template-parameters that precede
                # the argument, whose references are to the arguments so far.
                while encoding[index : index + 2] in cls.__template_parameter_introducers:
                    scope = tuple(specialization)
                    parsed = cls.__skip_template_parameter_declaration(encoding, scope, substitutions, declarators, steps, index)
                    index, substitutions, declarators, steps = parsed

                # parse the argument that follows any declarations.
                parsed = cls.__parse_template_argument(encoding, arguments, substitutions, declarators, steps, index)
                text, index, substitutions, declarators, steps = parsed
                specialization.append(text)
                if len(specialization) > 0x100:   # FIXME: guard
                    raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_template_args({!r}, {:d}) : The template-argument group exceeds the maximum supported size ({:d}).".format('.'.join([__name__, cls.__name__]), encoding, index, 0x100))
                continue

            # a requires-clause constrains the arguments and is not rendered.
            if encoding[index : index + 1] == 'Q':
                scope = tuple(specialization)
                parsed = cls.__parse_expression_operand(encoding, scope, substitutions, declarators, steps, index + 1)
                _, index, substitutions, declarators, steps = parsed

            # require the argument group to be terminated before returning it.
            if encoding[index : index + 1] == 'E':
                return specialization, index + 1, substitutions, declarators, steps
            raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_template_args({!r}, {:d}) : The template-argument group is not terminated by the expected \"E\".".format('.'.join([__name__, cls.__name__]), encoding, index))

        @classmethod
        def __skip_template_parameter_declaration(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Skip the template-parameter declaration in the Itanium-mangled `encoding` at the given `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far.'''
            steps = cls.__guard_step(encoding, steps)
            length, code = len(encoding), encoding[index + 1 : index + 2]
            if encoding[index : index + 1] != 'T':
                raise internal.exceptions.InvalidFormatError(u"{:s}.__skip_template_parameter_declaration({!r}, {:d}) : The template-parameter declaration does not begin with one of the expected introducers.".format('.'.join([__name__, cls.__name__]), encoding, index))
            elif code not in cls.__template_parameter_declarations:
                raise internal.exceptions.InvalidFormatError(u"{:s}.__skip_template_parameter_declaration({!r}, {:d}) : The template-parameter declaration does not begin with one of the expected introducers.".format('.'.join([__name__, cls.__name__]), encoding, index))

            # a type parameter is only its introducer, a non-type parameter is
            # followed by its type, and a pack wraps a single declaration.
            elif code == 'y':
                return index + 2, substitutions, declarators, steps
            elif code == 'n':
                parsed = cls.__parse_type(encoding, arguments, substitutions, declarators, steps, index + 2)
                _, index, substitutions, declarators, steps = parsed
                return index, substitutions, declarators, steps
            elif code == 'p':
                return cls.__skip_template_parameter_declaration(encoding, arguments, substitutions, declarators, steps, index + 2)

            # a constrained type parameter names its concept, which may take
            # its own template arguments that follow the concept's name.
            elif code == 'k':
                parsed = cls.__walk_encoding_name(encoding, arguments, substitutions, declarators, steps, index + 2)
                index, _, _, substitutions, declarators, steps = parsed
                return index, substitutions, declarators, steps

            # a template template-parameter declares its own parameters up to
            # its terminator, where a requires-clause may end the list.
            index += 2
            while index < length and encoding[index] != 'E':
                parsed = cls.__skip_template_parameter_declaration(encoding, arguments, substitutions, declarators, steps, index)
                index, substitutions, declarators, steps = parsed
                if encoding[index : index + 1] == 'Q':
                    parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, index + 1)
                    _, index, substitutions, declarators, steps = parsed
                    break
                continue

            # require the terminator of the template template-parameter.
            if encoding[index : index + 1] == 'E':
                return index + 1, substitutions, declarators, steps
            raise internal.exceptions.InvalidFormatError(u"{:s}.__skip_template_parameter_declaration({!r}, {:d}) : The template template-parameter is not terminated by the expected \"E\".".format('.'.join([__name__, cls.__name__]), encoding, index))

        @classmethod
        def __join_list(cls, items):
            '''Join the rendered `items` of a list with commas, rendering each argument pack as its elements and leaving out each empty item that an empty pack expansion rendered.'''
            iterable = (item if isinstance(item, tuple) else [item] for item in items)
            return ', '.join(filter(None, itertools.chain.from_iterable(iterable)))

        @classmethod
        def __bind_packs(cls, arguments, substitutions, declarators, bindings):
            '''Return the template `arguments`, `substitutions`, and `declarators` with each argument pack at a position of `bindings` replaced by the text that it is bound to, along with each table entry that renders the pack.'''
            bound = [bindings.get(position, argument) for position, argument in enumerate(arguments)]
            packs = {cls.__join_list([arguments[position]]) : text for position, text in bindings.items()}
            texts, entries = [], []

            # an entry rendering one of the packs takes the declarator of the
            # text that the pack is bound to, keeping the origin of the entry.
            for text, declarator in zip(substitutions, declarators):
                left, right, group = itertools.islice(declarator, 3)
                if left in packs and not right and not group:
                    replacement, origin = packs[left], itertools.islice(declarator, 3, None)
                    iterable = itertools.chain(cls.__argument_declarator(declarators, replacement), origin)
                    texts.append(replacement)
                    entries.append(tuple(iterable))
                else:
                    texts.append(text)
                    entries.append(declarator)
                continue
            return tuple(bound), tuple(texts), tuple(entries)

        @classmethod
        def __parse_pack_expansion(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Parse the pack expansion of a type or an expression from the Itanium-mangled `encoding` at the given `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far, rendering its pattern for each element of the argument packs that it references.'''
            Fpattern = cls.__parse_type if encoding[index : index + 2] == 'Dp' else cls.__parse_expression_operand
            parsed = Fpattern(encoding, arguments, substitutions, declarators, steps, index + 2)
            pattern, cursor, expanded_substitutions, expanded_declarators, steps = parsed
            markers = {position : '\x01{:d}\x01'.format(position) for position, argument in enumerate(arguments) if isinstance(argument, tuple)}

            # parse the pattern again with a marker standing in for every pack,
            # and the pattern references each pack whose marker it renders.
            referenced = []
            if markers:
                marked_arguments, marked_substitutions, marked_declarators = cls.__bind_packs(arguments, substitutions, declarators, markers)
                parsed = Fpattern(encoding, marked_arguments, marked_substitutions, marked_declarators, steps, index + 2)
                marked, _, _, _, steps = parsed
                referenced = sorted(position for position, marker in markers.items() if marker in marked)

            # a pattern that references no argument pack keeps its ellipsis.
            if not referenced:
                return '{:s}...'.format(pattern), cursor, expanded_substitutions, expanded_declarators, steps

            # render the pattern for each element of the first pack, binding
            # every referenced pack to its element at the same position.
            first, texts = referenced[0], []
            for element in range(len(arguments[first])):
                bindings = {position : arguments[position][element] for position in referenced if element < len(arguments[position])}
                bound_arguments, bound_substitutions, bound_declarators = cls.__bind_packs(arguments, substitutions, declarators, bindings)
                parsed = Fpattern(encoding, bound_arguments, bound_substitutions, bound_declarators, steps, index + 2)
                text, _, _, _, steps = parsed
                texts.append(text)
            return cls.__join_list(texts), cursor, expanded_substitutions, expanded_declarators, steps

        @classmethod
        def __parse_template_argument(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Parse a template argument from the Itanium-mangled `encoding` at the given `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far.'''
            length = len(encoding)

            # dispatch on the leading character of the argument.
            character = encoding[index : index + 1]
            if character == 'X':
                return cls.__parse_expression(encoding, arguments, substitutions, declarators, steps, index)
            elif character == 'L':
                parsed = cls.__parse_literal(encoding, arguments, substitutions, declarators, steps, index)
                kind, value, index, substitutions, declarators, steps = parsed
                return cls.__render_literal(kind, value), index, substitutions, declarators, steps
            elif character != 'J':
                return cls.__parse_type(encoding, arguments, substitutions, declarators, steps, index)

            # parse each element of the argument pack until its terminator.
            parts, index = [], index + 1
            while index < length and encoding[index] != 'E':
                steps = cls.__guard_step(encoding, steps) # FIXME: guard
                parsed = cls.__parse_template_argument(encoding, arguments, substitutions, declarators, steps, index)
                element, index, substitutions, declarators, steps = parsed
                parts.append(element)

            # require the argument pack to be terminated, and return the tuple
            # of the elements it renders without any empty pack expansion.
            if index < length:
                return tuple(filter(None, parts)), index + 1, substitutions, declarators, steps
            raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_template_argument({!r}, {:d}) : The argument pack is not terminated by the expected \"E\".".format('.'.join([__name__, cls.__name__]), encoding, index))

        @classmethod
        def __parse_literal(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Parse a literal from the Itanium-mangled `encoding` at the given `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far into its type and value.'''
            length = len(encoding)
            character = encoding[index + 1 : index + 2]
            if encoding[index] != 'L':
                raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_literal({!r}, {:d}) : The literal does not begin with the expected \"L\".".format('.'.join([__name__, cls.__name__]), encoding, index))
            elif character == '_' and encoding[index + 2 : index + 3] == 'Z':
                parsed = cls.__parse_external_name(encoding, arguments, substitutions, declarators, steps, index)
                text, index, substitutions, declarators, steps = parsed
                return '', text, index, substitutions, declarators, steps
            elif character in {'_', 'Z'}:
                raise internal.exceptions.UnsupportedCapability(u"{:s}.__parse_literal({!r}, {:d}) : A bare external-name literal could not be parsed due to it being unsupported.".format('.'.join([__name__, cls.__name__]), encoding, index))
            elif character in cls.__builtin_types and character not in cls.__numeric_characters:
                negative = encoding[index + 2 : index + 3] == 'n'
                start = stop = index + 3 if negative else index + 2
                while stop < length and encoding[stop] != 'E':
                    stop += 1

                # require the literal to be terminated.
                if stop >= length:
                    raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_literal({!r}, {:d}) : The literal is not terminated by the expected \"E\".".format('.'.join([__name__, cls.__name__]), encoding, index))

                # the value of a builtin literal is its signed digits.
                digits = encoding[start : stop]
                value = '-{:s}'.format(digits) if negative else digits
                return cls.__builtin_types[character], value, stop + 1, substitutions, declarators, steps

            # a literal of a user-defined enum or class type is typed by it.
            parsed = cls.__parse_type(encoding, arguments, substitutions, declarators, steps, index + 1)
            typename, cursor, substitutions, declarators, steps = parsed
            if not typename:
                return cls.__decode_unsupported_literal(encoding, index, character)

            # read the optional sign, then scan to the terminator.
            negative = encoding[cursor : cursor + 1] == 'n'
            start = stop = cursor + 1 if negative else cursor
            while stop < length and encoding[stop] != 'E':
                stop += 1

            # a terminated typed literal carries its signed digits.
            if stop < length:
                digits = encoding[start : stop]
                value = '-{:s}'.format(digits) if negative else digits
                return typename, value, stop + 1, substitutions, declarators, steps
            raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_literal({!r}, {:d}) : The cast literal is not terminated by the expected \"E\".".format('.'.join([__name__, cls.__name__]), encoding, index))

        @classmethod
        def __render_literal(cls, kind, value):
            '''Render the literal of type `kind` with the specified `value`.'''
            if not kind:
                return value
            elif kind in cls.__floating_kinds:
                return '({:s})[{:s}]'.format(kind, value)
            return cls.integer(kind, value, True)

        @classmethod
        def integer(cls, kind, value, *cast):
            '''Render the integer `value` of type `kind` as a C constant that is cast to `kind` when `cast` is true and the constant cannot decode its type.'''
            [casted] = cast if cast else [False]
            number = '{:d}'.format(value) if isinstance(value, types.integer) else value

            # a boolean is decoded by its keyword and a suffixed type by its
            # suffix, so only a constant of any other type needs the cast.
            if kind == 'bool' and number == '0':
                return 'false'
            elif kind == 'bool' and number == '1':
                return 'true'
            elif kind in cls.__integer_kind_suffixes:
                suffix = cls.__integer_kind_suffixes[kind]
                return ''.join([number, suffix])
            elif kind and casted:
                return '({:s}){:s}'.format(kind, number)
            return number

        @classmethod
        def __parse_substitution(cls, encoding, substitutions, index):
            '''Parse a substitution reference from the Itanium-mangled `encoding` at the given `index` against the recorded `substitutions`.'''
            if encoding[index] != 'S':
                raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_substitution({!r}, {:d}) : The substitution does not begin with the expected \"S\".".format('.'.join([__name__, cls.__name__]), encoding, index))

            # expand a standard-abbreviation substitution directly.
            character = encoding[index + 1 : index + 2]
            if character in cls.__std_abbreviations:
                return cls.__std_abbreviations[character], index + 2

            # resolve a substitution against the recorded substitution table.
            index, cursor = cls.__read_sequence_id(encoding, index + 1)
            position = 0 if index < 0 else index
            if position < len(substitutions):
                return substitutions[position], cursor
            raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_substitution({!r}, {:d}) : The substitution index is out of range for the ({:d}) recorded substitutions.".format('.'.join([__name__, cls.__name__]), encoding, index, len(substitutions)))

        @classmethod
        def __parse_substitution_declarator(cls, encoding, declarators, index):
            '''Resolve the declarator of the substitution from the Itanium-mangled `encoding` at the given `index` against the recorded `declarators`.'''
            if encoding[index] != 'S':
                raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_substitution_declarator({!r}, {:d}) : The substitution-declarator does not begin with the expected \"S\".".format('.'.join([__name__, cls.__name__]), encoding, index))

            # a standard abbreviation expands to a plain, ungrouped type.
            character = encoding[index + 1 : index + 2]
            if character in cls.__std_abbreviations:
                return cls.__std_abbreviations[character], '', 0, (), index + 2

            # otherwise resolve against the declarator shadow of the table.
            index, cursor = cls.__read_sequence_id(encoding, index + 1)
            position = 0 if index < 0 else index

            # a position past the recorded declarators is out of range.
            if position >= len(declarators):
                raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_substitution_declarator({!r}, {:d}) : The substitution-declarator index ({:d}) is out of range for the ({:d}) recorded declarators.".format('.'.join([__name__, cls.__name__]), encoding, index, position, len(declarators)))
            entry = declarators[position]

            # an entry that was registered without an origin has an empty one.
            if len(entry) > 3:
                left, right, group, origin = entry
            else:
                left, right, group, origin = itertools.chain(entry, [()])
            return left, right, group, origin, cursor

        @classmethod
        def __parse_template_parameter(cls, encoding, arguments, index):
            '''Parse a template-parameter reference from the Itanium-mangled `encoding` at the given `index` against the template `arguments`.'''
            if encoding[index] != 'T':
                raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_template_parameter({!r}, {:d}) : The template-parameter does not begin with the expected \"T\".".format('.'.join([__name__, cls.__name__]), encoding, index))
            elif encoding[index + 1 : index + 2] == '_':
                index, cursor = 0, index + 2
            else:
                index, cursor = cls.__read_sequence_id(encoding, index + 1)

            # resolve the parameter reference against the template arguments,
            # where the tuple of an argument pack renders its elements.
            index = 0 if index < 0 else index
            if index < len(arguments):
                return cls.__join_list([arguments[index]]), cursor
            raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_template_parameter({!r}, {:d}) : The template-parameter index ({:d}) is out of range for the ({:d}) template arguments.".format('.'.join([__name__, cls.__name__]), encoding, index, index, len(arguments)))

        @classmethod
        def __parse_nested(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Parse a nested name from the Itanium-mangled `encoding` at the given `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far.'''
            length = len(encoding)
            if encoding[index] != 'N':
                raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_nested({!r}, {:d}) : The nested name does not begin with the expected \"N\".".format('.'.join([__name__, cls.__name__]), encoding, index))

            # skip the leading cvref-qualifiers from the nested-name.
            index += 1
            while encoding[index : index + 1] in cls.__nested_name_qualifiers:
                index += 1

            # walk each component of the nested-name until its terminator.
            is_back_reference = structor = False
            current, count, specialization = '', 0, ()
            while index < length and encoding[index] != 'E':
                steps = cls.__guard_step(encoding, steps) # FIXME: guard

                # a previous component that is not a reference is a candidate.
                if count > 0 and not is_back_reference:
                    substitutions, declarators = cls.__register_substitution(substitutions, declarators, current)

                # detect whether this component is a constructor or destructor.
                character, following = encoding[index], encoding[index + 1 : index + 2]
                if character == 'C' and following in cls.__numeric_characters:
                    structor = True
                elif character == 'C' and following in {'I'}:
                    structor = True
                elif character == 'D' and following in cls.__numeric_characters:
                    structor = True
                else:
                    structor = False

                # decode this component as a substitution, a
                # template-parameter, a "decltype", or as an unqualified-name.
                if character == 'S' and count == 0:
                    current, index = cls.__parse_substitution(encoding, substitutions, index)
                    is_back_reference = True
                elif character == 'T' and count == 0:
                    current, index = cls.__parse_template_parameter(encoding, arguments, index)
                    substitutions, declarators = cls.__register_substitution(substitutions, declarators, current)
                    is_back_reference = True
                elif character == 'D' and following in {'t', 'T'} and count == 0:
                    parsed = cls.__parse_declaration_type(encoding, arguments, substitutions, declarators, steps, index)
                    current, index, substitutions, declarators, steps = parsed
                    is_back_reference = True
                else:
                    parsed = cls.__parse_unqualified(encoding, arguments, substitutions, declarators, steps, index, current)
                    component, index, substitutions, declarators, steps = parsed
                    current = '::'.join([current, component]) if current else component
                    is_back_reference = False

                # attach a template-argument group to the following component,
                # whose template is registered unless it is a back-reference.
                if encoding[index : index + 1] == 'I' and not is_back_reference:
                    substitutions, declarators = cls.__register_substitution(substitutions, declarators, current)
                    parsed = cls.__parse_template_args(encoding, arguments, substitutions, declarators, steps, index)
                    specialization, index, substitutions, declarators, steps = parsed
                    current = "{:s}<{:s}>".format(current, cls.__join_list(specialization))
                    is_back_reference = False

                # a back-reference was already registered before its arguments.
                elif encoding[index : index + 1] == 'I':
                    parsed = cls.__parse_template_args(encoding, arguments, substitutions, declarators, steps, index)
                    specialization, index, substitutions, declarators, steps = parsed
                    current = "{:s}<{:s}>".format(current, cls.__join_list(specialization))
                    is_back_reference = False

                # otherwise the component has no template arguments.
                else:
                    specialization = ()

                # a data-member prefix follows the member that it marks and is
                # not rendered as part of the name of the member it marks.
                if encoding[index : index + 1] == 'M':
                    index += 1

                # move on to the next component.
                count += 1
                continue

            # require the nested-name to be terminated before returning it.
            if index < length:
                return current, index + 1, specialization, structor, substitutions, declarators, steps
            raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_nested({!r}, {:d}) : The nested name is not terminated by the expected \"E\".".format('.'.join([__name__, cls.__name__]), encoding, index))

        @classmethod
        def __finalize_declarator(cls, left, right, group):
            '''Render a declarator from its `left` part, `right` part, and `group`.'''
            return ''.join([left, right])

        @classmethod
        def __point_declarator(cls, left, right, group, sigil):
            '''Apply the pointer or reference `sigil` to the declarator given by its `left` part, `right` part, and `group`.'''
            if group:
                return ''.join([left, '(', sigil]), ''.join([')', right]), 0
            elif right == '':
                return ''.join([left, ' ', sigil]), '', 0
            else:
                separator = '' if left and left[-1] in '(*&' else ' '
            return ''.join([left, separator, sigil]), right, 0

        @classmethod
        def __reference_declarator(cls, left, right, group, sigil):
            '''Apply the reference `sigil` to the declarator given by its `left` part, `right` part, and `group`, collapsing it with a reference that the declarator already ends with.'''
            held = '&&' if left.endswith('&&') else '&' if left.endswith('&') else ''
            if held and not group:
                collapsed = '&&' if held == sigil == '&&' else '&'
                return ''.join([left[:-len(held)], collapsed]), right, 0
            return cls.__point_declarator(left, right, group, sigil)

        @classmethod
        def __parse_type(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Parse a type from the Itanium-mangled `encoding` at the given `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far.'''
            parsed = cls.__parse_type_declarator(encoding, arguments, substitutions, declarators, steps, index)
            left, right, group, index, substitutions, declarators, steps = parsed
            return cls.__finalize_declarator(left, right, group), index, substitutions, declarators, steps

        @classmethod
        def __argument_declarator(cls, declarators, text):
            '''Return the declarator recorded in `declarators` for the template argument `text`.'''
            for entry in declarators[::-1]:
                left, right, group = itertools.islice(entry, 3)
                if right and cls.__finalize_declarator(left, right, group) == text:
                    return left, right, group
                elif group and cls.__finalize_declarator(left, right, group) == text:
                    return left, right, group
                continue
            return text, '', 0

        __regex_function_specifiers = re.compile(r'(?:\s+(?:&&|&|noexcept(?:\([^()]*\))?|throw\([^()]*\)|transaction_safe))*')
        @classmethod
        def __split_function_right(cls, right):
            '''Split the `right` part of a function declarator into its parameters, its specifiers, and the declarator of the result that encloses them.'''
            depth, stop = 0, len(right)

            # the parameters end with the parenthesis that closes their group,
            # then the specifiers follow, and the rest encloses the function.
            for offset, character in enumerate(right):
                if character == '(':
                    depth += 1
                elif character == ')' and depth == 1:
                    stop = offset + 1
                    break
                elif character == ')':
                    depth -= 1
                continue
            _, specified = cls.__regex_function_specifiers.match(right, stop).span()
            return right[:stop], right[stop : specified], right[specified:]

        @classmethod
        def __parse_type_declarator(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Parse the declarator of a type from the Itanium-mangled `encoding` at the given `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far.'''
            steps = cls.__guard_step(encoding, steps) # FIXME: guard
            length = len(encoding)

            # verify that we can parse the type and check for end-of-string.
            character = encoding[index : index + 1]
            if character == '':
                raise internal.exceptions.InvalidFormatError(u"{:s}.__parse_type_declarator({!r}, {:d}) : A type was expected but the encoding was exhausted before parsing was complete.".format('.'.join([__name__, cls.__name__]), encoding, index))

            # decode the type according to its leading character.
            pair = encoding[index : index + 2]
            if character in cls.__cv_qualifier_characters:
                labels = {label for label in []}
                while encoding[index : index + 1] in cls.__cv_qualifier_characters:
                    labels.add(cls.__itanium_qualifier_labels[encoding[index]])
                    index += 1

                # the qualifiers are rendered in the order that the demanglers
                # use, and before the type that they qualify is parsed.
                qualifiers = [label for label in ('const', 'volatile', 'restrict') if label in labels]
                named = encoding[index : index + 1] in {'S', 'T'}
                parsed = cls.__parse_type_declarator(encoding, arguments, substitutions, declarators, steps, index)
                left, right, group, index, substitutions, declarators, steps = parsed

                # a function named by a template parameter or a substitution
                # takes them inside the group of its declarator, like GNU.
                if group == 2 and named:
                    joined = ' '.join(qualifiers)
                    pleft = ''.join([left, '( ', joined])
                    pright = ''.join([')', right])
                    left, right, group = pleft, pright, 0

                # other functions put them after their own parameters, and the
                # qualified function alone is a candidate, not the bare one.
                elif group == 2:
                    signature, trailing, rest = cls.__split_function_right(right)
                    iterable = itertools.chain([signature], qualifiers)
                    right = ''.join([' '.join(iterable), trailing, rest])
                    substitutions, declarators = substitutions[:-1], declarators[:-1]

                # any other type takes them after its name in east position.
                else:
                    trailing = ' ' if left.endswith(' ') else ''
                    iterable = itertools.chain([left.rstrip()], qualifiers)
                    left = "{:s}{:s}".format(' '.join(iterable), trailing)

                # register the qualified type as a substitution.
                declarator = left, right, group
                finalized = cls.__finalize_declarator(*declarator)
                substitutions, declarators = cls.__register_substitution(substitutions, declarators, finalized, declarator)
                return left, right, group, index, substitutions, declarators, steps
            elif character == 'P':
                parsed = cls.__parse_type_declarator(encoding, arguments, substitutions, declarators, steps, index + 1)
                left, right, group, index, substitutions, declarators, steps = parsed
                left, right, group = cls.__point_declarator(left, right, group, '*')
                declarator = left, right, group
                finalized = cls.__finalize_declarator(*declarator)
                substitutions, declarators = cls.__register_substitution(substitutions, declarators, finalized, declarator)
                return left, right, group, index, substitutions, declarators, steps
            elif character == 'C':
                parsed = cls.__parse_type(encoding, arguments, substitutions, declarators, steps, index + 1)
                text, index, substitutions, declarators, steps = parsed
                text = '{:s} complex'.format(text)
                substitutions, declarators = cls.__register_substitution(substitutions, declarators, text)
                return text, '', 0, index, substitutions, declarators, steps
            elif character in cls.__ref_qualifiers:
                parsed = cls.__parse_type_declarator(encoding, arguments, substitutions, declarators, steps, index + 1)
                left, right, group, index, substitutions, declarators, steps = parsed
                left, right, group = cls.__reference_declarator(left, right, group, cls.__ref_qualifiers[character])
                declarator = left, right, group
                finalized = cls.__finalize_declarator(*declarator)
                substitutions, declarators = cls.__register_substitution(substitutions, declarators, finalized, declarator)
                return left, right, group, index, substitutions, declarators, steps
            elif pair in cls.__extended_builtin_types:
                return cls.__extended_builtin_types[pair], '', 0, index + 2, substitutions, declarators, steps
            elif character in cls.__builtin_types:
                return cls.__builtin_types[character], '', 0, index + 1, substitutions, declarators, steps
            elif character == 'D' and encoding[index + 1 : index + 2] in {'o', 'O', 'w'}:
                marker, cursor = encoding[index + 1], index + 2

                # a computed or literal exception specification follows as
                # "noexcept", a "noexcept" predicate, or a "throw" list.
                if marker == 'o':
                    specification = ' noexcept'
                elif marker == 'O':
                    parsed = cls.__parse_expression_operand(encoding, arguments, substitutions, declarators, steps, cursor)
                    predicate, cursor, substitutions, declarators, steps = parsed
                    cursor = cursor + 1 if encoding[cursor : cursor + 1] == 'E' else cursor
                    specification = ' noexcept({:s})'.format(predicate)
                else:
                    thrown = []
                    while cursor < length and encoding[cursor] != 'E':
                        steps = cls.__guard_step(encoding, steps)
                        parsed = cls.__parse_type(encoding, arguments, substitutions, declarators, steps, cursor)
                        kind, cursor, substitutions, declarators, steps = parsed
                        thrown.append(kind)
                    cursor = cursor + 1 if cursor < length else cursor
                    specification = ' throw({:s})'.format(cls.__join_list(thrown))

                # the specification follows the parameters of the function and
                # its ref-qualifier, and precedes the rest of its result.
                parsed = cls.__parse_type_declarator(encoding, arguments, substitutions, declarators, steps, cursor)
                left, right, group, cursor, substitutions, declarators, steps = parsed
                signature, trailing, rest = cls.__split_function_right(right) if group == 2 else (right, '', '')
                right = ''.join([signature, trailing, specification, rest])
                return left, right, group, cursor, substitutions, declarators, steps
            elif character == 'D':
                parsed = cls.__parse_declaration_type(encoding, arguments, substitutions, declarators, steps, index)
                text, index, substitutions, declarators, steps = parsed
                return text, '', 0, index, substitutions, declarators, steps
            elif character == 'N':
                parsed = cls.__parse_nested(encoding, arguments, substitutions, declarators, steps, index)
                text, index, _, _, substitutions, declarators, steps = parsed
                substitutions, declarators = cls.__register_substitution(substitutions, declarators, text)
                return text, '', 0, index, substitutions, declarators, steps
            elif character in cls.__numeric_characters:
                text, index = cls.__parse_source_name(encoding, index)

                # a template name is registered before its arguments are read.
                if encoding[index : index + 1] == 'I':
                    substitutions, declarators = cls.__register_substitution(substitutions, declarators, text)
                    parsed = cls.__parse_template_args(encoding, arguments, substitutions, declarators, steps, index)
                    specialization, index, substitutions, declarators, steps = parsed
                    text = "{:s}<{:s}>".format(text, cls.__join_list(specialization))

                # record the type as a substitution before returning it.
                substitutions, declarators = cls.__register_substitution(substitutions, declarators, text)
                return text, '', 0, index, substitutions, declarators, steps
            elif character == 'S' and encoding[index + 1 : index + 2] == 't':
                parsed = cls.__parse_unqualified(encoding, arguments, substitutions, declarators, steps, index + 2, 'std')
                component, index, substitutions, declarators, steps = parsed
                text = '::'.join(['std', component])

                # a standard template is registered before its arguments.
                if encoding[index : index + 1] == 'I':
                    substitutions, declarators = cls.__register_substitution(substitutions, declarators, text)
                    parsed = cls.__parse_template_args(encoding, arguments, substitutions, declarators, steps, index)
                    specialization, index, substitutions, declarators, steps = parsed
                    text = "{:s}<{:s}>".format(text, cls.__join_list(specialization))

                # record the standard type as a substitution before returning.
                substitutions, declarators = cls.__register_substitution(substitutions, declarators, text)
                return text, '', 0, index, substitutions, declarators, steps
            elif character == 'S':
                left, right, group, origin, index = cls.__parse_substitution_declarator(encoding, declarators, index)

                # a substitution registered by a templated signature is read
                # again with the template arguments of the referencing scope.
                if origin:
                    declarator = left, right, group
                    rescoped = cls.__rescope_declarator(encoding, arguments, substitutions, declarators, steps, origin, declarator)
                    left, right, group = rescoped

                # the arguments after a substituted template specialize it.
                if encoding[index : index + 1] == 'I':
                    base = cls.__finalize_declarator(left, right, group)
                    parsed = cls.__parse_template_args(encoding, arguments, substitutions, declarators, steps, index)
                    specialization, index, substitutions, declarators, steps = parsed
                    text = "{:s}<{:s}>".format(base, cls.__join_list(specialization))
                    substitutions, declarators = cls.__register_substitution(substitutions, declarators, text)
                    return text, '', 0, index, substitutions, declarators, steps
                return left, right, group, index, substitutions, declarators, steps
            elif character == 'T':
                base, index = cls.__parse_template_parameter(encoding, arguments, index)
                declarator = cls.__argument_declarator(declarators, base)
                substitutions, declarators = cls.__register_substitution(substitutions, declarators, base, declarator)

                # arguments specialize a template template-parameter.
                if encoding[index : index + 1] == 'I':
                    parsed = cls.__parse_template_args(encoding, arguments, substitutions, declarators, steps, index)
                    specialization, index, substitutions, declarators, steps = parsed
                    text = "{:s}<{:s}>".format(base, cls.__join_list(specialization))
                    substitutions, declarators = cls.__register_substitution(substitutions, declarators, text)
                    return text, '', 0, index, substitutions, declarators, steps

                # any other argument keeps the declarator it was parsed as.
                left, right, group = declarator
                return left, right, group, index, substitutions, declarators, steps
            elif character == 'F':
                return cls.__parse_function_type(encoding, arguments, substitutions, declarators, steps, index)
            elif character == 'A':
                return cls.__parse_array_type(encoding, arguments, substitutions, declarators, steps, index)
            elif character == 'M':
                return cls.__parse_pointer_to_member(encoding, arguments, substitutions, declarators, steps, index)
            elif character == 'U':
                parsed = cls.__parse_vendor_type(encoding, arguments, substitutions, declarators, steps, index)
                text, index, substitutions, declarators, steps = parsed
                return text, '', 0, index, substitutions, declarators, steps
            elif character == 'Z':
                parsed = cls.__parse_local_name(encoding, arguments, substitutions, declarators, steps, index)
                text, index, _, _, substitutions, declarators, steps = parsed
                substitutions, declarators = cls.__register_substitution(substitutions, declarators, text)
                return text, '', 0, index, substitutions, declarators, steps
            raise internal.exceptions.UnsupportedCapability(u"{:s}.__parse_type_declarator({!r}, {:d}) : The type introducer ({:s}) could not be parsed due to it being unsupported.".format('.'.join([__name__, cls.__name__]), encoding, index, character))

        @classmethod
        def __walk_encoding_name(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Walk the encoding name in `encoding` at the given `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far.'''
            character = encoding[index : index + 1]
            if character == 'N':
                parsed = cls.__parse_nested(encoding, arguments, substitutions, declarators, steps, index)
                _, index, specialization, structor, substitutions, declarators, steps = parsed
                return index, specialization, structor, substitutions, declarators, steps
            elif character == 'Z':
                return cls.__walk_local_name(encoding, arguments, substitutions, declarators, steps, index)

            # decode the top-level name as a `std` name, a substitution, a
            # source-name, or as an unqualified-name with its arguments.
            elif character == 'S' and encoding[index + 1 : index + 2] == 't':
                parsed = cls.__parse_unqualified(encoding, arguments, substitutions, declarators, steps, index + 2, 'std')
                component, index, substitutions, declarators, steps = parsed
                current = '::'.join(['std', component])
            elif character == 'S':
                current, index = cls.__parse_substitution(encoding, substitutions, index)
            elif character in cls.__numeric_characters:
                current, index = cls.__parse_source_name(encoding, index)
            else:
                parsed = cls.__parse_unqualified(encoding, arguments, substitutions, declarators, steps, index, '')
                component, index, substitutions, declarators, steps = parsed
                current = component

            # return the top-level template arguments from a trailing group.
            if encoding[index : index + 1] == 'I':
                substitutions, declarators = cls.__register_substitution(substitutions, declarators, current)
                parsed = cls.__parse_template_args(encoding, arguments, substitutions, declarators, steps, index)
                specialization, index, substitutions, declarators, steps = parsed
                return index, specialization, False, substitutions, declarators, steps
            return index, [], False, substitutions, declarators, steps

        @classmethod
        def __walk_local_name(cls, encoding, arguments, substitutions, declarators, steps, index):
            '''Walk the local name in the Itanium-mangled `encoding` at the given `index` using the template `arguments` with the `substitutions`, `declarators`, and `steps` parsed so far.'''
            length = len(encoding)

            # the enclosing function is rendered first so that the entity which
            # follows its terminator can refer to all of its substitutions.
            parsed = cls.__render_function_encoding(encoding, arguments, substitutions, declarators, steps, index + 1)
            _, cursor, substitutions, declarators, steps = parsed
            if encoding[cursor : cursor + 1] != 'E':
                raise internal.exceptions.InvalidFormatError(u"{:s}.__walk_local_name({!r}, {:d}) : The local-name scope is not terminated by the expected \"E\".".format('.'.join([__name__, cls.__name__]), encoding, index))
            cursor += 1

            # a string literal names no entity, so there is nothing to walk.
            if encoding[cursor : cursor + 1] == 's':
                return cursor + 1, [], False, substitutions, declarators, steps

            # a default argument numbers its parameter before the entity.
            elif encoding[cursor : cursor + 1] == 'd':
                cursor += 1
                while cursor < length and encoding[cursor] in cls.__numeric_characters:
                    cursor += 1

                # require the terminator of the parameter number.
                if encoding[cursor : cursor + 1] != '_':
                    raise internal.exceptions.InvalidFormatError(u"{:s}.__walk_local_name({!r}, {:d}) : The default-argument number is not terminated by the expected \"_\".".format('.'.join([__name__, cls.__name__]), encoding, index))
                cursor += 1

            # walk the entity within the scope of the enclosing function.
            parsed = cls.__walk_encoding_name(encoding, arguments, substitutions, declarators, steps, cursor)
            cursor, specialization, structor, substitutions, declarators, steps = parsed

            # a trailing discriminator numbers a repeat and is not rendered.
            if encoding[cursor : cursor + 2] == '__':
                cursor += 2
                while cursor < length and encoding[cursor] != '_':
                    cursor += 1
                cursor = cursor + 1 if cursor < length else cursor
            elif encoding[cursor : cursor + 1] == '_':
                cursor += 1
                while cursor < length and encoding[cursor] in cls.__numeric_characters:
                    cursor += 1
                return cursor, specialization, structor, substitutions, declarators, steps
            return cursor, specialization, structor, substitutions, declarators, steps

    class microsoft(object):
        """
        This namespace is responsible for navigating a Microsoft-mangled name
        structurally and returning different components without having proper
        demangling. It does this by trying to locate the boundaries between a
        qualified name and any types that may follow it. It is capable of
        decoding the function-class byte at its boundary in order to extract the
        function's access, storage-class, calling-convention, this-qualifiers,
        and its displacement if it is a virtual-adjustor thunk. It is not a
        complete demangler and will never try to be.

        This namespace was mostly written by Claude with a couple of tweaks.
        """
        __backref_cap = 10

        # microsoft operator tables.
        __operator_microsoft_single = name.__operator_microsoft_single__
        __operator_microsoft_underscored = name.__operator_microsoft_underscored__
        __operator_microsoft_dunderscored = name.__operator_microsoft_dunderscored__

        # universal operator and backtick slug tables.
        __operators__ = name.__operators__
        __backticks__ = name.__backticks__

        # mangled kinds for code and data types.
        __microsoft_code_kinds = name.__microsoft_code_kinds__
        __microsoft_data_kinds = name.__microsoft_data_kinds__

        # calling-convention characters (near/far).
        __calling_conventions = {
            'A': '__cdecl',         'B': '__cdecl',
            'C': '__pascal',        'D': '__pascal',
            'E': '__thiscall',      'F': '__thiscall',
            'G': '__stdcall',       'H': '__stdcall',
            'I': '__fastcall',      'J': '__fastcall',
            'K': None,              'L': None,
            'M': '__clrcall',       'N': '__clrcall',
            'O': '__eabi',          'P': '__eabi',
            'Q': '__vectorcall',    'R': '__vectorcall',
            'S': '__swiftcall',     'W': '__swiftasynccall',
            'U': '__preserve_most', 'V': '__preserve_none',
            'w': '__regcall',       'x': '__regcall4',
        }

        __data_prefixes = {'??_R', '??_7', '??_8', '??_9', '??_C'}
        __vtable_prefixes = {'??_7': 'vftable', '??_8': 'vbtable', '??_9': 'vcall'}
        __special_name_cv_prefixes = {'??_R4': 5, '??_7': 4, '??_8': 4}

        # primitive type names.
        __primitive_names = {
            'X': 'void',
            'D': 'char',
            'C': 'schar',
            'E': 'uchar',
            'F': 'short',
            'G': 'ushort',
            'H': 'int',
            'I': 'uint',
            'J': 'long',
            'K': 'ulong',
            'L': '__segment',
            'M': 'float',
            'N': 'double',
            'O': 'long double',
        }

        # extended type names.
        __extended_names = {
            'D': '__int8',
            'E': 'unsigned __int8',
            'F': '__int16',
            'G': 'unsigned __int16',
            'H': '__int32',
            'I': 'unsigned __int32',
            'J': '__int64',
            'K': 'unsigned __int64',
            'L': '__int128',
            'M': 'unsigned __int128',
            'N': 'bool',
            'W': 'wchar_t',
            'S': 'char16_t',
            'U': 'char32_t',
            'Q': 'char8_t',
            'P': 'auto',
            'T': 'decltype(auto)',
        }

        # mapping encoded hexadecimal digits to integers.
        __hexdigit_map = {character : index for index, character in enumerate('ABCDEFGHIJKLMNOP')}

        # access, storage, and guard-initializer (backtick) kinds.
        __access_kinds = ['private', 'protected', 'public', 'global']
        __storage_kinds = ['normal', 'static', 'virtual', 'thunk']
        __backtick_kinds = {'local static guard', 'local static thread guard', 'dynamic initializer for', 'dynamic atexit destructor for'}

        # mapping access kinds.
        kindness = [access for access in itertools.chain(*(2 * [access] for access in __access_kinds))]
        __access_map = {character : access for character, access in zip('01234567', kindness)}
        __vtor_map = {character : access for character, access in zip('012345', kindness)}
        del(kindness)

        # mapping qualifier kinds.
        __qualifier_map = {}
        for index, character in enumerate('ABCDEFGHIJKLMNOPQRSTUVWXYZ'):
            __qualifier_map[character] = [(), ('const',), ('volatile',), ('const', 'volatile',)][index & 3]
        __member_modifier_qualifiers = {'I': 'restrict', 'G': '&', 'H': '&&'}
        __pointer_qualifiers = {'P': (), 'Q': ('const',), 'R': ('volatile',), 'S': ('const', 'volatile'), 'A': (), 'B': ('volatile',)}
        __member_declarator_qualifiers = ('const', 'volatile', 'restrict', '&', '&&')
        del(index, character)

        # mapping function-attributes (access and storage).
        iterable = (itertools.chain(*(2 * [storage] for storage in __storage_kinds)))
        __funcattr_map, __storage_map = {}, {index : storage for index, storage in enumerate(iterable)}
        for index, character in enumerate('ABCDEFGHIJKLMNOPQRSTUVWXYZ'):
            group, subgroup = divmod(index, 8)
            __funcattr_map[character] = __access_kinds[group], __storage_map[subgroup]
        del(index, character, group, subgroup, iterable)

        # character sets for microsoft lexing.
        __numeric_characters = {character : int(character) for character in name.__numeric_characters__}
        __microsoft_characters = name.__microsoft_characters__
        __hexadecimal_characters = name.__hexadecimal_characters__

        __primitive_types = frozenset('XDCEFGHIJKLMNO')
        __pointer_types = frozenset('PQRSAB')
        __cv_qualifiers = frozenset('ABCDEFGH')
        __cv_class = frozenset('ABCD')
        __storage_cv_classes = frozenset('ABCDQRST')
        __reference_suffix = {'l': '&', 'r': '&&'}
        __data_storage_classes = frozenset('012345')
        __data_variable_classes = frozenset('01234')

        # the modifiers that are associated with a pointer.
        __pointer_modifiers = {
            'E': '__ptr64',
            'F': '__unaligned',
            'G': '&',
            'H': '&&',
            'I': '__restrict'
        }

        # the access of a static data member encoded in the storage-class.
        __static_member_access = {
            '0': 'private',
            '1': 'protected',
            '2': 'public',
        }

        __class_keys = frozenset('VUT')
        __nttp_compound_values = frozenset('237')

        # the codes of a value that embeds a symbol, how many displacements
        # follow a member pointer, and the kind of each value that is a leaf.
        __nttp_symbol_codes = frozenset('1EHIJ')
        __nttp_displacements = {'F': 2, 'G': 3, 'H': 1, 'I': 2, 'J': 3}
        __nttp_leaf_kinds = {
            '7': 'nttp-union',
            'A': 'nttp-float',
            'B': 'nttp-float',
            'D': 'nttp-parameter',
            'Q': 'nttp-parameter',
            'F': 'nttp-displacements',
            'G': 'nttp-displacements',
            'S': 'nttp-empty',
        }

        # the codes of an empty pack and of the separator between two packs,
        # which are decoded in a list of template arguments but are not one.
        __pack_markers = frozenset({'$S', '$$V', '$$$V', '$$Z'})

        # the qualifiers that a virtual table has after the kind of the table.
        __table_qualifiers = frozenset('ABCDQRST')

        # the special names that are followed by the kind of a table, and the
        # ones that only have numbers or codes after their name and no type.
        __table_prefixes = ('??_7', '??_8', '??_S', '??_R4')
        __untyped_prefixes = ('??_9', '??_B', '??__J', '??_R1', '??_R2', '??_R3', '??_C')

        # the character after the "?" of a local scope is its digit, or else
        # the first letter of its number, which never begins with an "A".
        __local_scope_markers = frozenset('0123456789BCDEFGHIJKLMNOP')

        __function_pointer_introducers = frozenset('678')
        __member_pointer_introducers = frozenset('QRST')
        __storageless_function_classes = frozenset('YZ')
        __special_name_prefixes = frozenset('$A')

        # the special names of a function that are surrounded in backticks, and
        # those of a function that is named for the variable that it runs for.
        __dynamic_operators = frozenset({
            'dynamic initializer for',
            'dynamic atexit destructor for'
        })

        __intrinsic_operators = frozenset({
            'vbase destructor',
            'vector deleting destructor',
            'default constructor closure',
            'scalar deleting destructor',
            'vector constructor iterator',
            'vector destructor iterator',
            'vector vbase constructor iterator',
            'virtual displacement map',
            'eh vector constructor iterator',
            'eh vector destructor iterator',
            'eh vector vbase constructor iterator',
            'copy constructor closure',
            'local vftable constructor closure',
            'placement delete closure',
            'placement delete[] closure',
            'managed vector constructor iterator',
            'managed vector destructor iterator',
            'eh vector copy constructor iterator',
            'eh vector vbase copy constructor iterator',
            'vector copy constructor iterator',
            'vector vbase copy constructor iterator',
            'managed vector copy constructor iterator'
        })

        # map an elaborated-type class-key or enum-key to its keyword.
        __tag_map = {'V': 'class', 'U': 'struct', 'T': 'union', 'W': 'enum'}

        # define the different kinds of RTTI names that are available.
        __rtti_structure_kinds = {
            '0': 'RTTI Type Descriptor',
            '1': 'RTTI Base Class Descriptor',
            '2': 'RTTI Base Class Array',
            '3': 'RTTI Class Hierarchy Descriptor',
            '4': 'RTTI Complete Object Locator',
        }

        # define the different throwinfo-related kinds and phrases so that we
        # can look each of them up and figure out how to expand each of them.
        __throwable_subkinds = {'__TI': 'throwinfo', '__CTA': 'catchabletypearray', '__CT': 'catchabletype'}
        __throwable_phrases = {'throwinfo': 'ThrowInfo', 'catchabletype': 'CatchableType', 'catchabletypearray': 'CatchableTypeArray'}

        @classmethod
        def _operator_(cls, string):
            '''Decode the operator identity and its op-code branch, an empty branch for a plain name, from the microsoft encoding in the specified mangled `string`.'''
            value = cls.operator(string)
            undecorated = name.stripped(string)
            remaining = undecorated[2:] if undecorated.startswith('??') else ''

            # choose the operator-code width from the shape of the prefix.
            if not remaining:
                width = 0
            elif remaining.startswith('$?'):
                width = 4 if remaining[2:].startswith('_') else 3
            elif remaining.startswith('$'):
                width = 1
            elif remaining.startswith('__'):
                width = 3
            elif remaining.startswith('_'):
                width = 2
            else:
                width = 1

            # report the operator code as a leaf spanning its width.
            if width > 0:
                return value, mangled.branch((2, 2 + width), 'operator-code', undecorated[2 : 2 + width], ())
            return value, mangled.branch((2, 2), 'operator-code', '', ())

        @classmethod
        def operator(cls, string):
            '''Decode the operator identity from the microsoft encoding in the specified mangled `string`.'''
            undecorated = name.stripped(string)
            remaining = undecorated[2:] if undecorated.startswith('??') else ''
            if not remaining:
                return 'plain', None

            # decode a templated operator from its "$?" encoding.
            elif remaining.startswith('$?'):
                body = remaining[2:]
                if body.startswith('_'):
                    label = cls.__operator_microsoft_underscored.get(body[1 : 2])
                else:
                    label = cls.__operator_microsoft_single.get(body[:1])
                return cls.__operator_information('template-operator', label)

            # treat a bare "$" prefix as a template function.
            elif remaining.startswith('$'):
                return 'template-function', None
            elif remaining.startswith('__'):
                label = cls.__operator_microsoft_dunderscored.get(remaining[2 : 3])
                return cls.__operator_information('special', label)
            elif remaining.startswith('_'):
                label = cls.__operator_microsoft_underscored.get(remaining[1 : 2])
                return cls.__operator_information('special', label)

            # otherwise decode it as an ordinary single-character operator.
            label = cls.__operator_microsoft_single.get(remaining[:1])
            return cls.__operator_information('operator', label)

        @classmethod
        def structor(cls, string):
            '''Decode the constructor/destructor identity from the specified Microsoft-mangled `string`.'''
            kind, label = cls.operator(string)
            return (kind, '') if kind in {'constructor', 'destructor'} else ()

        @classmethod
        def _thunk_(cls, string):
            '''Decode a microsoft thunk and its branch from the specified mangled `string`.'''
            undecorated, nullbranch = name.stripped(string), ()
            if not undecorated:
                return (), nullbranch

            # a virtual-call thunk has an adjustment but no forwarding target.
            elif undecorated.startswith('??_9'):
                marker = undecorated.find('$B')
                if marker < 0:
                    return (), nullbranch

                # decode the displacement number that follows the "$B" marker.
                displacement, index = cls.__decode_number(undecorated, marker + 2)
                if displacement is None:
                    return (), nullbranch

                # read the adjustor character that follows the displacement.
                adjustor = undecorated[index : index + 1]
                convention = cls.__calling_conventions.get(undecorated[index + 1 : index + 2], '') if adjustor else ''
                stop = len(undecorated)
                value = 'vcall', tuple([displacement]), convention or '', ()
                children = [
                    mangled.branch((0, marker + 2), 'prefix', undecorated[:marker + 2], ()),
                    mangled.branch((marker + 2, index), 'displacement', undecorated[marker + 2 : index], ()),
                    mangled.branch((index, stop), 'convention', undecorated[index : stop], ()),
                ]
                return value, mangled.branch((0, stop), 'thunk', value, tuple(children))

            # otherwise the thunk is in the function-class, decoded once.
            head, decoded = cls.__boundary(undecorated), {}
            if 0 <= head < len(undecorated):
                decoded = cls.__decode_function_class(undecorated, head)

            # check the decoded function-class for a thunk or just abort.
            if 'thunk' in decoded and decoded['thunk']:
                kind, offsets = decoded['thunk']
            else:
                return (), nullbranch

            # compute the adjustment span and synthesize the storage character.
            if kind == 'adjustor':
                character = chr(ord(undecorated[head]) - 2)
                tail = cls.__skip_number(undecorated, head + 1)

            # a vtordisp thunk synthesizes a storage char then skips numbers.
            else:
                access_index = cls.__access_kinds.index(decoded['access'])
                character = chr(ord('A') + 8 * access_index + 4)
                following = undecorated[head + 1 : head + 2]

                # skip the displacement numbers that follow the adjustor key.
                index = head + 3 if following == 'R' else head + 2
                for _ in range(4 if kind == 'vtordispex' else 2):
                    index = cls.__skip_number(undecorated, index)
                    if index < 0:
                        break
                    continue
                tail = index

            # refuse the thunk when its computed span is out of order.
            if not (0 <= head <= tail <= len(undecorated)):
                return (), nullbranch

            # split the name into the prefix and suffix around the adjustment.
            stop = len(undecorated)
            prefix, suffix = undecorated[:head], undecorated[tail:]

            # an adjustor thunk leads with a character and a displacement. if
            # it extends past the adjustor, then append a displacement child.
            adjustments = []
            if kind == 'adjustor' and tail > head + 1:
                node = mangled.branch((head, head + 1), 'adjustor-key', undecorated[head : head + 1], ())
                adjustments.append(node)

                node = mangled.branch((head + 1, tail), 'displacement', undecorated[head + 1 : tail], ())
                adjustments.append(node)

            # otherwise we can just add the adjustor thunk without the child.
            elif kind == 'adjustor':
                node = mangled.branch((head, head + 1), 'adjustor-key', undecorated[head : head + 1], ())
                adjustments.append(node)

            # a vtordisp adjustment leads with a two or three character key.
            else:
                following = undecorated[head + 1 : head + 2]
                cursor = head + 3 if following == 'R' else head + 2
                node = mangled.branch((head, cursor), 'adjustor-key', undecorated[head : cursor], ())
                adjustments.append(node)

                # record a displacement child for each trailing number.
                children = []
                for _ in range(4 if kind == 'vtordispex' else 2):
                    last, cursor = cursor, cls.__skip_number(undecorated, cursor)
                    if cursor < 0:
                        break

                    # record a displacement child spanning the number skipped.
                    node = mangled.branch((last, cursor), 'displacement', undecorated[last : cursor], ())
                    children.append(node)
                    continue

                # add the displaced children to our adjustments.
                adjustments.extend(children)

            # now we can return the value and the branch for the thunk.
            target = 'symbol', prefix + character + suffix
            value = kind, offsets, decoded.get('convention') or '', target
            children = [
                mangled.branch((0, head), 'prefix', prefix, ()),
                mangled.branch((head, tail), 'thunk-adjustment', undecorated[head : tail], tuple(adjustments)),
                mangled.branch((tail, stop), 'suffix', suffix, ()),
            ]
            return value, mangled.branch((0, stop), 'thunk', value, tuple(children))

        @classmethod
        def thunk_adjustment(cls, string):
            '''Decode the thunk adjustment identity from the specified Microsoft-mangled `string`.'''
            value, branch = cls._thunk_(string)
            if value:
                kind, offsets, convention, target = value
                return kind, offsets, convention
            return ()

        @classmethod
        def _rtti_(cls, string):
            '''Decode the RTTI subtype and its described-type branch from the specified Microsoft-mangled `string`.'''
            undecorated, nullbranch = name.stripped(string), ()

            # extract the code and use it to figure out the RTTI descriptor.
            code = undecorated[4 : 5]
            if not undecorated.startswith('??_R'):
                return (), nullbranch
            elif code not in cls.__rtti_structure_kinds:
                return (), nullbranch

            # figure out the RTTI descriptor from the code, and decode the RTTI
            # mangled prefix that is responsible for introducing the record.
            rtti_descriptor = cls.__rtti_structure_kinds.get(code)
            prefix = mangled.branch((0, 5), 'mangled-prefix', undecorated[:5], ())

            # dispatch on the RTTI code to decode the matching descriptor.
            if code == '0':
                described, stop = undecorated[5:], len(undecorated)

                # trim a trailing "@8" suffix from the type when present.
                if described.endswith('@8'):
                    described, stop = described[:-2], stop - 2
                description = ('type', described) if described else ()
                value = rtti_descriptor, description, ()

                # the described type nests its walker branch when spanning it.
                if described:
                    point, type_branch = cls._skip_type_(undecorated, 5)
                    nested = [type_branch] if type_branch and point == stop else []
                    branch = mangled.branch((5, stop), 'type', described, tuple(nested))
                    return value, mangled.branch((0, stop), 'rtti', value, (prefix, branch))

                # a type descriptor with no type carries only the prefix.
                children = [prefix]
                return value, mangled.branch((0, stop), 'rtti', value, tuple(children))

            # now we can go and decode out the "RTTI Base Class Descriptor".
            elif code == '1':
                index, numbers, number_children = 5, [], []

                # consume the four numeric fields before the base-class name.
                for _ in range(4):
                    start = index
                    number, index = cls.__decode_number(undecorated, index)

                    # emit the partial record when a number fails to decode.
                    if number is None:
                        value = rtti_descriptor, (), ()
                        return value, mangled.branch((0, start), 'rtti', value, tuple(itertools.chain([prefix], number_children)))

                    # record the number and child, then move to the next field.
                    numbers.append(number)
                    node = mangled.branch((start, index), 'number', undecorated[start : index], ())
                    number_children.append(node)
                    continue

                # the base-class name follows the four numeric fields.
                stop = cls.__skip_qualified_name(undecorated, index)
                described = ('scope', undecorated[index : stop]) if index < stop else ()
                value = rtti_descriptor, described, tuple(numbers)
                name_child = cls.__describe_rtti_name(undecorated, (index, stop)) if described else ()
                children = itertools.chain([prefix], number_children, [name_child] if name_child else [])
                return value, mangled.branch((0, max(stop, index)), 'rtti', value, tuple(children))

            # otherwise it's one of the other available RTTI descriptors.
            stop = cls.__skip_qualified_name(undecorated, 5)
            described = ('scope', undecorated[5 : stop]) if 5 < stop else ()
            value = rtti_descriptor, described, ()
            name_child = cls.__describe_rtti_name(undecorated, (5, stop)) if described else ()
            children = itertools.chain([prefix], [name_child] if name_child else [])
            return value, mangled.branch((0, max(stop, 5)), 'rtti', value, tuple(children))

        @classmethod
        def __describe_rtti_name(cls, undecorated, range=()):
            '''Return the RTTI qualified-name from the specified `undecorated` string at the specified `range`.'''
            start, stop = range if isinstance(range, tuple) and range else (0, len(undecorated))
            qualified_name = cls._skip_qualified_name_(undecorated, start)
            left, right = qualified_name.range if qualified_name else sorted((start, stop))[::-1]
            if not qualified_name:
                return mangled.branch((start, stop), 'name', undecorated[start : stop], ())
            elif left < right and right == stop:
                return qualified_name
            return mangled.branch((start, stop), 'name', undecorated[start : stop], ())

        @classmethod
        def rtti(cls, string):
            '''Decode the RTTI subtype and described reference from the specified Microsoft-mangled `string`.'''
            value, branch = cls._rtti_(string)
            return value

        @classmethod
        def throwable(cls, string):
            '''Decode the encoded throw information from the specified Microsoft-mangled `string`.'''
            undecorated = name.stripped(string)

            # try the known prefixes longest-first so that "__CTA" is matched
            # before its shorter prefix "__CT", independent of input order.
            remaining = subkind = ''
            for prefix in sorted(cls.__throwable_subkinds, key=len)[::-1]:
                if undecorated.startswith(prefix):
                    remaining, subkind = undecorated[len(prefix):], cls.__throwable_subkinds[prefix]
                    break
                continue

            # a "CatchableType" embeds a full "??_R0" descriptor along with a
            # disassembler-appended suffix that we need to discard.
            if subkind == 'catchabletype':
                descriptor = remaining
                head, separator, tail = descriptor.rpartition('_')

                # check that we have the proper header and trailer before
                # verifying the trailer contains only valid hexadecimal digits.
                trailer = {digit for digit in tail}
                if head and trailer and trailer <= cls.__hexadecimal_characters:
                    descriptor = head

                # verify that the header and trailer are correct and then strip
                # them from the descriptor so that we can get the actual type.
                if descriptor.startswith('??_R0') and descriptor.endswith('@8'):
                    typed = descriptor[len('??_R0') : -len('@8')]
                else:
                    typed = ''
                number = 0

            # if we have a subkind, then consume the leading count-or-flags
            # digits and treat whatever follows them as the embedded type.
            elif subkind:
                index = 0
                while index < len(remaining) and remaining[index] in cls.__numeric_characters:
                    index += 1

                # now we can convert them into an integer and extract the type.
                number = int(remaining[:index]) if index else 0
                typed = remaining[index:]

            # if we don't have a subkind, then there is no type to return.
            else:
                typed = ''

            # a genuine symbol always carries an embedded type. if the type is
            # missing, then the symbol does not contain a type for us.
            if typed:
                return subkind, number, typed
            return ()

        @classmethod
        def throwable_declaration(cls, string, *flags):
            '''Render the terse demangled text for the exception-handling `string` using the given `flags`.'''
            decoded = cls.throwable(string)
            if not decoded:
                return ''

            # decode the embedded type that was returned by rendering it to a
            # string and feeding it back through the demangler.
            subkind, number, typed = decoded
            rendered = '??_R0{:s}@8'.format(typed)
            descriptor = name.demangle(rendered, *flags)

            # before doing anything, we need to trim the RTTI descriptor form.
            described = descriptor.replace(" `RTTI Type Descriptor'", '')
            if described:
                return "{:s} `{:s}'".format(described, cls.__throwable_phrases[subkind])
            return ''

        @classmethod
        def _skip_type_(cls, string, index):
            '''Skip a microsoft type in the specified mangled `string` at `index`.'''
            length, start = len(string), index
            if index >= length:
                return -1, ()

            # read the introducer now that the index is in range, and check if
            # it is a digit that back-references an earlier type argument.
            character = string[index]
            if character in cls.__numeric_characters:
                return index + 1, mangled.branch((start, start + 1), 'type-backref', string[start : start + 1], ())

            # a leading question mark without the letter of a cv-qualifier is a
            # custom type, such as "<auto>", which is a name that two "@" end.
            elif character == '?' and string[index + 1 : index + 2] not in cls.__qualifier_map:
                stop = string.find('@', index + 1)

                # the name must not be empty, and a second "@" must follow it.
                if index + 1 < stop and string[stop + 1 : stop + 2] == '@':
                    return stop + 2, mangled.branch((start, stop + 2), 'custom-type', string[start : stop + 2], ())
                return -1, ()

            # if it's a leading question mark then this is a cv-qualified type.
            elif character == '?':
                if index + 2 <= length:
                    stop, inner = cls._skip_type_(string, index + 2)
                else:
                    stop, inner = -1, ()

                # wrap the cv-qualifier and the inner type as cv-type children.
                if stop >= 0:
                    branch = mangled.branch((start, start + 2), 'cv-qualifier', string[start : start + 2], ())
                    children = [branch, inner] if inner else [branch]
                    return stop, mangled.branch((start, stop), 'cv-type', string[start : stop], tuple(children))
                return -1, ()

            # a dollar sign introduces a non-type template parameter.
            elif character == '$':
                following = string[index + 1 : index + 2]

                # dispatch on the non-type template-parameter kind character.
                if following == '0':
                    stop = cls.__skip_number(string, index + 2)

                    # an integer is the number that follows its tag.
                    if stop >= 0:
                        tag = mangled.branch((start, start + 2), 'nttp-tag', string[start : start + 2], ())
                        number = mangled.branch((start + 2, stop), 'number', string[start + 2 : stop], ())
                        children = tag, number
                        return stop, mangled.branch((start, stop), 'nttp-integer', string[start : stop], children)
                    return -1, ()

                # an embedded symbol is addressed, referenced, or is the member
                # function that a member pointer with displacements points to.
                elif following in cls.__nttp_symbol_codes and string[index + 2 : index + 6] != '??_9':
                    stop = cls.__skip_type(string, start)

                    # a symbol is the embedded symbol that follows its tag.
                    if stop >= 0:
                        node = cls.__nttp_symbol(string, (start, stop))
                        return stop, node
                    return -1, ()

                # the thunk for a virtual call is addressed or referenced like
                # a symbol, and it is kept with its class when that decomposes.
                elif following in cls.__nttp_symbol_codes:
                    stop = cls.__skip_type(string, start)

                    # the thunk is the whole argument when it is skipped.
                    if stop >= 0:
                        node = cls.__nttp_vcall(string, (start, stop))
                        return stop, node
                    return -1, ()

                # a "$2" argument is a class with the values of its fields, or
                # otherwise the floating-point value of its legacy form.
                elif following == '2':
                    stop = cls.__skip_type(string, start)
                    kind = 'nttp-class' if string[index + 2 : index + 3] in cls.__class_keys else 'nttp-float'

                    # either one is kept as a leaf because it is not a type.
                    if stop >= 0:
                        return stop, mangled.branch((start, stop), kind, string[start : stop], ())
                    return -1, ()

                # any other value is only numbers, an empty pack, or a union,
                # and each one of them is kept as a leaf of its own kind.
                elif following in cls.__nttp_leaf_kinds:
                    stop = cls.__skip_type(string, start)
                    kind = cls.__nttp_leaf_kinds[following]

                    # the value is a leaf that spans the whole argument.
                    if stop >= 0:
                        return stop, mangled.branch((start, stop), kind, string[start : stop], ())
                    return -1, ()

                # a value of a deduced type follows the type, which decomposes,
                # and the value is kept with the symbol that it might embed.
                elif following == 'M':
                    point, inner = cls._skip_type_(string, index + 2)
                    stop = cls.__skip_type(string, start)

                    # both the type and the value must be skipped.
                    if point < 0:
                        return -1, ()
                    elif stop <= point:
                        return -1, ()
                    elif not inner:
                        return -1, ()
                    else:
                        tag = mangled.branch((start, start + 2), 'nttp-tag', string[start : start + 2], ())
                        children = tag, inner, cls.__nttp_value(string, (point, stop))
                    return stop, mangled.branch((start, stop), 'nttp-deduced', string[start : stop], children)

                # a doubled dollar sign introduces an extended parameter kind,
                # and a third one is another demangling of the empty pack.
                elif following == '$':
                    extension = string[index + 2 : index + 3]

                    # the type of a null pointer is a primitive that has a code
                    # of three characters, which is never a value of any kind.
                    if extension == 'T':
                        return index + 3, mangled.branch((start, start + 3), 'extended-primitive', string[start : start + 3], ())
                    elif extension in {'V', 'Z'}:
                        return index + 3, mangled.branch((start, start + 3), 'nttp-empty', string[start : start + 3], ())
                    elif string[index + 2 : index + 4] == '$V':
                        return index + 4, mangled.branch((start, start + 4), 'nttp-empty', string[start : start + 4], ())

                    # an alias template is the argument of a template template
                    # parameter, and it is only named by its qualified name.
                    elif extension == 'Y':
                        stop = cls.__skip_qualified_name(string, index + 3)
                        qualified_name = cls._skip_qualified_name_(string, index + 3) if stop >= 0 else ()

                        # the name decomposes when its span ends at the stop.
                        if stop < 0:
                            return -1, ()
                        elif qualified_name and qualified_name.range == (index + 3, stop):
                            name = qualified_name
                        else:
                            name = mangled.branch((index + 3, stop), 'name', string[index + 3 : stop], ())
                        tag = mangled.branch((start, start + 3), 'nttp-tag', string[start : start + 3], ())
                        return stop, mangled.branch((start, stop), 'nttp-alias', string[start : stop], (tag, name))

                    # an rvalue reference or a qualified type has its code, the
                    # modifiers of a pointer, a cv-class, and what it holds.
                    elif extension in 'QRSC':
                        cursor = index + 3

                        # skip the pointer modifiers before the cv-class.
                        while cursor < length and string[cursor] in cls.__pointer_modifiers:
                            cursor += 1

                        # an rvalue reference to a function has no cv-class,
                        # and the function that it refers to follows its tag.
                        if extension == 'Q' and string[cursor : cursor + 1] in cls.__function_pointer_introducers:
                            stop, inner = cls._skip_function_pointer_(string, cursor)
                            point = cursor

                        # a cv-class character introduces what is referenced.
                        elif cursor >= length:
                            return -1, ()
                        elif string[cursor] not in cls.__cv_class:
                            return -1, ()
                        else:
                            stop, inner = cls._skip_type_(string, cursor + 1)
                            point = cursor + 1

                        # a referenced type must be skipped.
                        if stop >= 0:
                            extent = start, point
                            child = mangled.branch(extent, 'nttp-reference-tag', string[start : point], ())
                            iterable = [child, inner] if inner else [child]
                            node = mangled.branch((start, stop), 'nttp-reference', string[start : stop], tuple(iterable))
                            return stop, node
                        return -1, ()

                    # an abominable function type has the qualifiers of a
                    # member function, but neither a class nor a pointer.
                    elif string[index + 2 : index + 6] == 'A8@@':
                        cursor = index + 6

                        # skip the modifiers that qualify the member function.
                        while cursor < length and string[cursor] in cls.__pointer_modifiers:
                            cursor += 1

                        # keep the run of modifiers when there is one to keep.
                        extent = index + 6, cursor
                        member = [mangled.branch(extent, 'member-modifier', string[index + 6 : cursor], ())] if index + 6 < cursor else []

                        # a cv-qualifier must follow, and then the function.
                        if string[cursor : cursor + 1] not in cls.__cv_qualifiers:
                            return -1, ()
                        member.append(mangled.branch((cursor, cursor + 1), 'cv-qualifier', string[cursor : cursor + 1], ()))
                        stop, inner = cls.__function_branch(string, (start, cursor + 1), member)

                        # the function must be skipped and decomposed.
                        if stop < 0:
                            return -1, ()
                        elif not inner:
                            return -1, ()
                        else:
                            node = mangled.branch((start, stop), 'nttp-function-pointer', string[start : stop], inner.children)
                        return stop, node
                    elif extension == 'A' and string[index + 3 : index + 4] in '678':
                        stop, inner = cls._skip_function_pointer_(string, index + 3)

                        # a function pointer must be skipped and decomposed.
                        if stop < 0:
                            return -1, ()
                        elif not inner:
                            return -1, ()
                        else:
                            value = string[start : stop]
                            node = mangled.branch((start, stop), 'nttp-function-pointer', value, inner.children)
                        return stop, node
                    elif extension == 'A':
                        return -1, ()
                    elif extension == 'B':
                        stop, inner = cls._skip_type_(string, index + 3)

                        # a modified type must be skipped after its tag.
                        if stop >= 0:
                            child = mangled.branch((start, start + 3), 'nttp-tag', string[start : start + 3], ())
                            iterable = [child, inner] if inner else [child]
                            node = mangled.branch((start, stop), 'nttp-modified', string[start : stop], tuple(iterable))
                            return stop, node
                        return -1, ()
                    return -1, ()
                return -1, ()

            # a leading underscore introduces an extended primitive type.
            elif character == '_':
                if index + 1 < length and string[index + 1] in cls.__microsoft_characters:
                    return index + 2, mangled.branch((start, start + 2), 'extended-primitive', string[start : start + 2], ())
                return -1, ()

            # a class, struct, or union key is followed by a qualified name.
            elif character in cls.__class_keys:
                stop = cls.__skip_qualified_name(string, index + 1)
                if stop < 0:
                    return -1, ()

                # reuse the decomposed name when its span matches the live end.
                qualified_name = cls._skip_qualified_name_(string, index + 1)
                if qualified_name and qualified_name.range == (index + 1, stop):
                    name = qualified_name
                else:
                    name = mangled.branch((index + 1, stop), 'name', string[index + 1 : stop], ())
                key = mangled.branch((start, start + 1), 'class-key', string[start : start + 1], ())
                return stop, mangled.branch((start, stop), 'class-type', string[start : stop], (key, name))

            # an enumeration key is followed by a qualified name.
            elif character == 'W':
                stop = cls.__skip_qualified_name(string, index + 2)
                if stop < 0:
                    return -1, ()

                # reuse the decomposed name when its span ends at the stop.
                qualified_name = cls._skip_qualified_name_(string, index + 2)
                if qualified_name and qualified_name.range == (index + 2, stop):
                    name = qualified_name
                else:
                    name = mangled.branch((index + 2, stop), 'name', string[index + 2 : stop], ())
                key = mangled.branch((start, start + 2), 'enum-key', string[start : start + 2], ())
                return stop, mangled.branch((start, stop), 'enum-type', string[start : stop], (key, name))

            # a primitive type is encoded with a single character.
            elif character in cls.__primitive_types:
                return index + 1, mangled.branch((start, start + 1), 'primitive', string[start : start + 1], ())

            # a pointer type carries modifiers, then its pointee kind.
            elif character in cls.__pointer_types:
                cursor = index + 1

                # skip the modifiers after the pointer introducer character.
                while cursor < length and string[cursor] in cls.__pointer_modifiers:
                    cursor += 1
                prefix = mangled.branch((start, cursor), 'pointer', string[start : cursor], ())

                # dispatch on the character after the modifiers to classify the
                # pointer as one to a function, a member, or a plain pointer.
                if 0 <= cursor < length and string[cursor] in cls.__function_pointer_introducers:
                    stop, function_pointer = cls._skip_function_pointer_(string, cursor)

                    # a function pointer must be skipped and decomposed.
                    if stop < 0:
                        return -1, ()
                    elif not function_pointer:
                        return -1, ()
                    else:
                        children = prefix, function_pointer
                    return stop, mangled.branch((start, stop), 'pointer-type', string[start : stop], children)
                elif 0 <= cursor < length and string[cursor] in cls.__member_pointer_introducers:
                    name = cls.__skip_qualified_name(string, cursor + 1)
                    if name < 0:
                        return -1, ()

                    # skip the pointee following the member's qualified name.
                    stop, inner = cls._skip_type_(string, name)
                    if stop < 0:
                        return -1, ()

                    # decompose the member's qualified name so its interior can
                    # nest, then reuse the decomposed name with its span.
                    qualified_name = cls._skip_qualified_name_(string, cursor + 1)
                    if qualified_name and qualified_name.range == (cursor + 1, name):
                        name_child = qualified_name
                    else:
                        extent = cursor + 1, name
                        name_child = mangled.branch(extent, 'name', string[cursor + 1 : name], ())
                    member_key = mangled.branch((cursor, cursor + 1), 'member-key', string[cursor : cursor + 1], ())
                    children = [prefix, member_key, name_child, inner] if inner else [prefix, member_key, name_child]
                    node = mangled.branch((start, stop), 'member-pointer-type', string[start : stop], tuple(children))
                    return stop, node
                elif 0 <= cursor < length and string[cursor] in cls.__cv_class:
                    stop, inner = cls._skip_type_(string, cursor + 1)

                    # a pointee that is skipped is held through its cv-class.
                    if stop >= 0:
                        cv_class = mangled.branch((cursor, cursor + 1), 'cv-class', string[cursor : cursor + 1], ())
                        children = [prefix, cv_class, inner] if inner else [prefix, cv_class]
                        return stop, mangled.branch((start, stop), 'pointer-type', string[start : stop], tuple(children))
                    return -1, ()
                return -1, ()

            # an array type carries a count, that many bounds, and then its
            # element type, which may itself nest a pointer or function.
            elif character == 'Y':
                cursor = index + 1
                count, cursor = cls.__decode_number(string, cursor)
                if not isinstance(count, types.integer):
                    return -1, ()

                # skip each dimension bound that follows the dimension count.
                for _ in range(count):
                    bound, cursor = cls.__decode_number(string, cursor)
                    if bound is None:
                        return -1, ()
                    continue

                # element type follows the dimensions and decomposes in turn.
                stop, element = cls._skip_type_(string, cursor)
                if isinstance(stop, types.integer):
                    dimensions = mangled.branch((start, cursor), 'array', string[start : cursor], ())
                    children = [dimensions, element] if element else [dimensions]
                    return stop, mangled.branch((start, stop), 'array-type', string[start : stop], tuple(children))
                return -1, ()
            return -1, ()

        @classmethod
        def _skip_template_(cls, string, index):
            '''Skip a microsoft template in the specified mangled `string` at `index`.'''
            length = len(string)
            if string[index : index + 2] != '?$':
                return ()

            # the template name begins just past the "?$" introducer.
            name_start = index + 2
            separator = string.find('@', name_start)
            if separator < 0:
                return ()

            # seed the children with a template-name leaf up to the separator.
            children = [
                mangled.branch((name_start, separator), 'template-name', string[name_start : separator], ()),
            ]

            # consume each template argument through the type walker.
            cursor = separator + 1
            while 0 <= cursor < length:
                if string[cursor] == '@':
                    return mangled.branch((index, cursor), 'template', string[index : cursor], tuple(children))

                # skip the next template argument, routing it through the type
                # walker so its interior decomposes.
                point, type_branch = cls._skip_type_(string, cursor)
                if point >= 0:
                    iterable = [type_branch] if type_branch else []
                    kind = 'pack-marker' if string[cursor : point] in cls.__pack_markers else 'template-argument'
                    node = mangled.branch((cursor, point), kind, string[cursor : point], tuple(iterable))
                    children.append(node)
                cursor = point
            return ()

        @classmethod
        def _skip_qualified_name_(cls, string, index):
            '''Skip a qualified-name in the specified Microsoft-mangled `string` at `index`.'''
            start, stop, children = index, len(string), []

            # walk each component of the qualified name, recording its child.
            point = index
            while True:
                if point >= stop:
                    return ()
                elif string[point] == '@':
                    return mangled.branch((start, point + 1), 'qualified-name', string[start : point + 1], tuple(children))
                elif string[point] in cls.__numeric_characters:
                    node = mangled.branch((point, point + 1), 'backref', string[point : point + 1], ())
                    children.append(node)
                    point += 1
                    continue
                elif string[point] == '?' and string[point + 1 : point + 2] not in cls.__special_name_prefixes:
                    scope = cls.__skip_local_scope(string, point)

                    # a local scope must be terminated by an "@" in the string.
                    if not 0 <= scope < stop:
                        return ()
                    elif string[scope] != '@':
                        return ()
                    else:
                        node = cls.__local_scope_branch(string, (point, scope))
                        children.append(node)
                    return mangled.branch((start, scope + 1), 'qualified-name', string[start : scope + 1], tuple(children))

                # a name fragment, with a template fragment nesting a branch.
                left, right = point, cls.__skip_fragment(string, point)
                if right < 0:
                    return ()
                elif right >= stop:
                    return ()
                elif string[right] != '@':
                    return ()

                # a "?$" template fragment nests when its span matches the
                # fragment end, and otherwise it is kept as a verbatim leaf.
                elif string[left : left + 2] == '?$':
                    template = cls._skip_template_(string, left)
                    if template and template.range == (left, right):
                        node = template
                    else:
                        node = mangled.branch((left, right), 'fragment', string[left : right], ())
                    children.append(node)

                # a plain name fragment is recorded as a verbatim leaf.
                else:
                    node = mangled.branch((left, right), 'fragment', string[left : right], ())
                    children.append(node)

                # now we continue on to the next point.
                point = right + 1
            return ()

        @classmethod
        def _host_(cls, string):
            '''Decode the owning qualified-name and its branch from the microsoft encoding in the specified mangled `string`.'''
            undecorated, nullbranch = name.stripped(string), ()
            kind = cls.__vtable_prefixes.get(undecorated[:4], '')
            if not kind:
                return (), nullbranch

            # after the vtable prefix, the owning class name follows.
            inner = cls._skip_qualified_name_(undecorated, 4)
            if inner:
                left, right = inner.range
                value = kind, ('scope', undecorated[4 : right]), ()
                left, right, children = 0, right, [inner]
            else:
                value = kind, (), ()
                left, right, children = 0, 4, []
            return value, mangled.branch((left, right), 'host', value, tuple(children))

        @classmethod
        def host(cls, string):
            '''Decode the special-name kind and owning-class reference from the specified Microsoft-mangled `string`.'''
            value, branch = cls._host_(string)
            return value

        @classmethod
        def _guard_(cls, string):
            '''Decode the guarded-entity identity and its branch from the microsoft encoding in the specified mangled `string`.'''
            undecorated, nullbranch = name.stripped(string), ()
            kind, label = cls.operator(undecorated)
            if kind != 'special':
                return (), nullbranch
            elif label not in cls.__backtick_kinds:
                return (), nullbranch

            # locate where the guarded entity begins past the guard prefix.
            start = 5 if undecorated.startswith('??__') else 4
            inner = start + 1 if undecorated[start : start + 1] == '?' and undecorated[start + 1 : start + 2] not in cls.__numeric_characters else start

            # the guarded entity is a qualified name, nest its producer branch.
            entity = cls._skip_qualified_name_(undecorated, inner)
            prefix = mangled.branch((0, inner), 'guard-prefix', undecorated[:inner], ())
            if entity:
                entity_start, entity_stop = entity.range
                value = label, ('name', undecorated[inner : entity_stop]), ()
                left, right, children = 0, entity_stop, [prefix, entity]
            else:
                value = label, (), ()
                left, right, children = 0, inner, [prefix]
            return value, mangled.branch((left, right), 'guard', value, tuple(children))

        @classmethod
        def guard(cls, string):
            '''Decode the guard initializer-kind and guarded-entity reference from the specified Microsoft-mangled `string`.'''
            value, branch = cls._guard_(string)
            return value

        @classmethod
        def thunk_target(cls, string):
            '''Decode the adjusted-target reference of the thunk from the specified Microsoft-mangled `string`.'''
            value, branch = cls._thunk_(string)
            if not value:
                return ()

            # the decoded value carries the adjustment and target.
            kind, offsets, convention, target = value
            return ('{:s} thunk to'.format(kind), target, ()) if target else ()

        @classmethod
        def _cast_(cls, string):
            '''Decode the cast target-type and its branch from the microsoft encoding in the specified mangled `string`.'''
            encoded, nullbranch = name.stripped(string), ()
            kind, label = cls.operator(encoded) if encoded else ('', '')
            if kind != 'cast':
                return (), nullbranch

            # decode the declarator that retrieves the cast target type.
            boundary, names, types, localscope = cls.__register_function_name(encoded)
            decoded = cls.__decode_function_class(encoded, boundary)
            isdata = True if decoded and decoded.get('data', False) else False
            start = cls.__skip_function_class(encoded, boundary) if 0 <= boundary < len(encoded) else -1
            parseable = not isdata and 0 <= start < len(encoded) and encoded[start] != '@'

            # only a parseable declarator can retrieve the cast target type.
            if parseable:
                text, stop, _, _ = cls.__decode_declarator(encoded, start, localscope, names, types)
            else:
                text, stop = '', -1

            # return the target type and interval once the declarator decodes.
            if text and 0 <= start <= stop:
                value = 'cast', ('type', encoded[start : stop]), ()
                type_end, type_branch = cls._skip_type_(encoded, start)
                nested = [type_branch] if type_branch and type_end == stop else []
                return value, mangled.branch((start, stop), 'cast-type', value, tuple(nested))
            return (), nullbranch

        @classmethod
        def cast(cls, string):
            '''Decode the target-type for a cast operator from the specified Microsoft-mangled `string`.'''
            value, branch = cls._cast_(string)
            return value

        @classmethod
        def literal(cls, string):
            '''Decode the string-literal content from the specified Microsoft-mangled `string`.'''
            undecorated = name.stripped(string)
            content_terminator = undecorated.rfind('@')
            content_delimiter = undecorated.rfind('@', 0, content_terminator) if content_terminator >= 0 else -1

            # decode the escaped content into its raw bytes.
            if not undecorated or not undecorated.startswith('??_C@'):
                return ()
            elif 0 <= content_delimiter < content_terminator:
                content = cls.__decode_literal_content(undecorated[content_delimiter + 1 : content_terminator])
            else:
                content = ''

            # if we couldn't decode anything, then just abort. otherwise decode
            # the escaped content of the string literal into readable text.
            if not content:
                return ()
            elif undecorated[6 : 7] == '1':
                return 'literal', ('literal', content.decode('utf-16-be', 'replace')), ()
            return 'literal', ('literal', content), ()

        @classmethod
        def __decode_literal_content(cls, string):
            '''Decode the literal-string from the Microsoft-mangled `string`.'''
            specials = [',', '/', '\\', ':', '.', ' ', '\n', '\t', "'", '-']
            result, index, length = bytearray(), 0, len(string)
            while index < length:
                character = string[index]
                following = string[index + 1 : index + 2]
                if character != '?':
                    result.append(ord(character))
                    index += 1
                    continue
                elif not following:
                    return b''
                elif following == '?':
                    result.append(ord('?'))
                    index += 2
                elif following in cls.__numeric_characters:
                    result.append(ord(specials[int(following)]))
                    index += 2
                elif following == '$':
                    high, low = string[index + 2 : index + 3], string[index + 3 : index + 4]
                    if any(character not in cls.__hexdigit_map for character in [high, low]):
                        return b''
                    result.append(16 * cls.__hexdigit_map[high] + cls.__hexdigit_map[low])
                    index += 4
                elif 'a' <= following <= 'z':
                    result.append(0xe1 + (ord(following) - ord('a')))
                    index += 2
                elif 'A' <= following <= 'Z':
                    result.append(0xc1 + (ord(following) - ord('A')))
                    index += 2
                else:
                    return b''
                continue
            return bytes(result)

        @classmethod
        def is_template(cls, string):
            '''Return whether the specified Microsoft-mangled `string` is a template specialization.'''
            undecorated = name.stripped(string)
            return True if undecorated and undecorated.startswith('??$') else False

        @classmethod
        def classify(cls, original, string):
            '''Classify the specified Microsoft-mangled `string` using the given `original` string.'''

            # a suffix such as "_SEH" can follow the "Z" that ends a function,
            # so without it the function-class is what identifies a function.
            prototype = string.endswith('Z') or cls.__function_class(string).get('data') is False
            if string.startswith('??'):
                kind, operator = cls.operator(original)

                # map the operator demangling to its fine slug, keeping the
                # hyphenated variation when the table has no entry for it.
                key = 'operator<cast>' if kind == 'cast' else operator
                hyphenated = operator.replace(' ', '-') if operator else 'cast'
                slug = cls.__operators__.get(key, hyphenated) if key else None

                # an RTTI structure refines its coarse slug using the subtype.
                if operator == 'RTTI':
                    subtype, _, _ = cls.rtti(original) or ('', (), ())
                    slug = cls.__operators__.get(subtype, slug)

                # otherwise we go and classify all of the remaining kinds.
                if kind == 'special' and operator in cls.__microsoft_data_kinds:
                    return 'microsoft', idaapi.FF_DATA, slug or 'special'
                elif kind == 'special' and operator in cls.__microsoft_code_kinds:
                    return 'microsoft', idaapi.FF_CODE, slug or 'special'
                elif not prototype:
                    if kind == 'template-function':
                        return 'microsoft', idaapi.FF_DATA, 'data'
                    return 'microsoft', idaapi.FF_DATA, slug or 'data'
                elif kind == 'template-function':
                    return 'microsoft', idaapi.FF_CODE, 'function'
                elif kind == 'special':
                    return 'microsoft', idaapi.FF_CODE, slug or 'special'
                elif kind == 'cast':
                    return 'microsoft', idaapi.FF_CODE, slug
                elif kind == 'template-operator':
                    return 'microsoft', idaapi.FF_CODE, slug
                return 'microsoft', idaapi.FF_CODE, slug or kind
            elif prototype:
                return 'microsoft', idaapi.FF_CODE, 'function'
            elif cls.local(string):
                return 'microsoft', idaapi.FF_DATA, 'local-static'
            return 'microsoft', idaapi.FF_DATA, 'data'

        @classmethod
        def __operator_information(cls, kind, label):
            '''Distinguish the operator type from the specified `kind` and `label`.'''
            if label == 'constructor':
                return 'constructor', label
            elif label == 'destructor':
                return 'destructor', label
            elif label == 'operator<cast>':
                return 'cast', None
            elif kind == 'template-operator':
                return 'template-operator', label
            elif label is None:
                return 'special', label
            elif label.startswith('operator'):
                return 'operator', label
            return 'special', label

        @classmethod
        def boundary(cls, string):
            '''Return the index of the specified Microsoft-mangled `string` that begins the type section.'''
            undecorated = name.stripped(string)
            return cls.__boundary(undecorated) if undecorated else -1

        @classmethod
        def __boundary(cls, string, frames=None):
            '''Locate the type-section boundary of the already-stripped Microsoft-mangled `string`, appending the index of any local-scope frame to `frames`.'''
            if not string.startswith('?'):
                return -1
            elif string.startswith(tuple(cls.__data_prefixes)):
                return -1

            # the dynamic initializer or atexit destructor of a static data
            # member embeds the symbol of the member, which "@@" terminates.
            elif string[2 : 5] in {'__E', '__F'} and string[5 : 6] == '?' and string[6 : 7] != '$':
                stop = cls.__skip_embedded_symbol(string, 5)
                return stop + 2 if 0 <= stop and string[stop : stop + 2] == '@@' else -1

            # skip the operator code and qualified-name to reach the
            # type-section boundary.
            index = cls.__skip_operator(string)
            if string[1 : 2] == '?' and index < 0:
                return -1
            elif string[1 : 2] == '?':
                boundary = cls.__skip_qualified_name(string, index, frames)
            else:
                boundary = cls.__skip_qualified_name(string, 1, frames)
            return boundary + 4 if 0 <= boundary and string[boundary : boundary + 4] == '$$J0' else boundary

        @classmethod
        def __function_class(cls, string):
            '''Locate and decode the function-class from the specified Microsoft-mangled `string`.'''
            undecorated = name.stripped(string)
            boundary = cls.__boundary(undecorated) if undecorated else -1
            if not undecorated:
                return {}
            elif boundary >= 0:
                return cls.__decode_function_class(undecorated, boundary)
            return {}

        @classmethod
        def _function_class_(cls, string):
            '''Decode the function-class section and its access, storage, convention, and qualifier leaves from the specified mangled `string`.'''
            undecorated = name.stripped(string)
            if not undecorated:
                return 'none', undecorated, {}, None, {}

            # locate the function-class boundary within the undecorated name.
            boundary = cls.__boundary(undecorated)
            if boundary < 0:
                return 'nofc', undecorated, {}, None, {}

            # decode the function-class section beginning at the boundary.
            decoded = cls.__decode_function_class(undecorated, boundary)
            if not decoded:
                return 'nofc', undecorated, {}, None, {}

            # the storage-class of data is only a leaf for a static member, as
            # its digit is then the access of the member that is static.
            elif decoded.get('data'):
                character = undecorated[boundary : boundary + 1]
                leaf = mangled.branch((boundary, boundary + 1), 'storage-class', character, ())
                leaves = {'access': leaf, 'storage': leaf} if character in cls.__static_member_access else {}
                return 'data', undecorated, decoded, None, leaves

            length, character = len(undecorated), undecorated[boundary]
            funcattr = mangled.branch((boundary, boundary + 1), 'function-attribute', undecorated[boundary : boundary + 1], ())
            children = [funcattr]

            # an extended vtordisp function-class, access and storage differ.
            if character == '$':
                index, extended = boundary + 1, False
                if undecorated[index : index + 1] == 'R':
                    extended = True
                    node = mangled.branch((index, index + 1), 'extended-marker', undecorated[index : index + 1], ())
                    children.append(node)
                    index += 1
                vtor_index = index
                access_leaf = mangled.branch((vtor_index, vtor_index + 1), 'vtor-access', undecorated[vtor_index : vtor_index + 1], ())
                children.append(access_leaf)
                storage_leaf, index = funcattr, index + 1
                start = index

                # skip the displacement numbers that follow the adjustor key.
                for _ in range(4 if extended else 2):
                    _, index = cls.__decode_number(undecorated, index)

                # emit a displacements child if the numbers advance the index.
                if index > start:
                    node = mangled.branch((start, index), 'displacements', undecorated[start : index], ())
                    children.append(node)
                scan_cv = True

            # a normal function-class is one character, access equals storage.
            else:
                mapped_access, mapped_storage = cls.__funcattr_map[character]
                storage_kind = '' if character in cls.__storageless_function_classes else mapped_storage
                access_leaf = storage_leaf = funcattr
                index = boundary + 1

                # a thunk storage-kind carries an adjustor number to skip.
                if storage_kind == 'thunk':
                    _, index = cls.__decode_number(undecorated, index)
                    node = mangled.branch((boundary + 1, index), 'thunk-adjustor', undecorated[boundary + 1 : index], ())
                    children.append(node)
                scan_cv = mapped_access != 'global' and storage_kind != 'static'

            # the modifiers and cv-qualifier appear on members and thunks.
            cv_leaf = None

            # member functions and thunks carry modifiers and a cv-qualifier.
            if scan_cv:
                start = index
                while index < length and undecorated[index] in cls.__pointer_modifiers:
                    index += 1

                # record a pointer-modifiers child when the scan consumed any.
                if index > start:
                    node = mangled.branch((start, index), 'pointer-modifiers', undecorated[start : index], ())
                    children.append(node)

                # a cv-qualifier, when present, follows the pointer modifiers.
                if index < length and undecorated[index] in cls.__cv_qualifiers:
                    cv_leaf = mangled.branch((index, index + 1), 'cv-qualifier', undecorated[index : index + 1], ())
                    children.append(cv_leaf)
                    index += 1

            # the function-class ends with its calling convention.
            convention_leaf = mangled.branch((index, index + 1), 'calling-convention', undecorated[index : index + 1], ())
            children.append(convention_leaf)
            section = mangled.branch((boundary, index + 1), 'function-class', decoded, tuple(children))
            leaves = {
                'access': access_leaf,
                'storage': storage_leaf,
                'convention': convention_leaf,
                'qualifiers': cv_leaf if cv_leaf is not None else mangled.branch((index, index), 'empty', '', ()),
            }
            return 'ok', undecorated, decoded, section, leaves

        @classmethod
        def _access_(cls, string):
            '''Decode the access of the method or static data member and the function-attribute or storage-class branch from the microsoft encoding in the specified mangled `string`.'''
            status, undecorated, decoded, section, leaves = cls._function_class_(string)
            if status == 'ok':
                return decoded['access'], leaves['access']
            elif status == 'data' and leaves:
                leaf = leaves['access']
                return cls.__static_member_access[leaf.value], leaf
            return '', ()

        @classmethod
        def _storage_(cls, string):
            '''Decode the storage-class of the method or static data member and the function-attribute or storage-class branch shared with access from the microsoft encoding in the specified mangled `string`.'''
            status, undecorated, decoded, section, leaves = cls._function_class_(string)
            if status == 'ok':
                return decoded['storage'], leaves['storage']
            elif status == 'data' and leaves:
                return 'static', leaves['storage']
            return '', ()

        @classmethod
        def _convention_(cls, string):
            '''Decode the calling-convention of the method and its branch from the microsoft encoding in the specified mangled `string`.'''
            status, undecorated, decoded, section, leaves = cls._function_class_(string)
            if status == 'ok':
                return decoded['convention'], leaves['convention']
            return '', ()

        @classmethod
        def _qualifiers_(cls, string):
            '''Decode the method cv-qualifier and its branch from the microsoft encoding in the specified mangled `string`.'''
            status, undecorated, decoded, section, leaves = cls._function_class_(string)
            if status == 'ok':
                return decoded['qualifiers'], leaves['qualifiers']
            return (), ()

        @classmethod
        def access(cls, string):
            '''Return the access of the method or static data member from the specified Microsoft-mangled `string`.'''
            decoded = cls.__function_class(string)
            if not decoded:
                return ''
            elif decoded.get('data'):
                access, _ = cls._access_(string)
                return access
            return decoded['access']

        @classmethod
        def storage(cls, string):
            '''Return the storage-class of the method or static data member from the specified Microsoft-mangled `string`.'''
            decoded = cls.__function_class(string)
            if not decoded:
                return ''
            elif decoded.get('data'):
                storage, _ = cls._storage_(string)
                return storage
            return decoded['storage']

        @classmethod
        def convention(cls, string):
            '''Return the calling-convention of the method from the specified Microsoft-mangled `string`.'''
            decoded = cls.__function_class(string)
            if not decoded:
                return ''
            elif decoded.get('data'):
                return ''
            return decoded['convention']

        @classmethod
        def result_type(cls, symbol):
            '''Return the result type for the specified Microsoft-mangled `symbol`.'''
            encoded = name.stripped(symbol)
            if not encoded:
                return ''
            elif not encoded.startswith('?'):
                return ''

            # register the function-name and decode the class at its boundary.
            boundary, names, types, localscope = cls.__register_function_name(encoded)
            decoded = {}
            if 0 <= boundary < len(encoded):
                decoded = cls.__decode_function_class(encoded, boundary)

            # a name without a function class or that is data has no result.
            if not decoded:
                return ''
            elif decoded.get('data', False):
                return ''

            # decode the declarator that demangles the function return type.
            index = cls.__skip_function_class(encoded, boundary)
            if 0 <= index < len(encoded) and encoded[index] == '@':
                text = 'void'
            elif 0 <= index < len(encoded):
                text, index, _, _ = cls.__decode_declarator(encoded, index, localscope, names, types)
            else:
                return ''
            return text if text and 0 <= index else ''

        @classmethod
        def __tag_from_type(cls, branch):
            '''Map the class-key or enum-key of the named type that the given type `branch` applies its declarators to to its elaborated-type keyword.'''
            position = cls.declarator(branch) if branch else ()

            # the keyword leads the type behind all of the declarators, reached
            # through each target and through the result of a function type.
            while position and position.kind in cls.__tag_declarators:
                if position.kind in {'function', 'function-pointer'}:
                    position = position.result
                else:
                    position = position.target
                continue

            # only a named type has the keyword, which is its leftmost key.
            leaves = mangled._collect_leaves(position.branch, {'class-key', 'enum-key'}) if position and position.kind == 'named' else []
            if leaves:
                interval, kind, value = min(leaves, key=operator.itemgetter(0))
                return cls.__tag_map.get(value[:1], '')
            return ''

        # the kinds of the declarators that the keyword of a type is behind.
        __tag_declarators = {'pointer', 'reference', 'rvalue-reference', 'member-pointer', 'array', 'function', 'function-pointer'}

        @classmethod
        def tag(cls, string):
            '''Return the leading elaborated-type keyword of the specified Microsoft-mangled `string`.'''
            encoded, decoded = name.stripped(string), {}
            if not encoded:
                return ''
            elif not encoded.startswith('?'):
                return ''

            # an RTTI type-descriptor decodes its described type right after the
            # record prefix, and the demangler renders its keyword first.
            elif encoded.startswith('??_R0'):
                _, branch = cls._skip_type_(encoded, 5)
                return cls.__tag_from_type(branch)

            # register the function-name so that the function-class can be
            # decoded at the boundary that follows the qualified name of it.
            boundary, _, _, _ = cls.__register_function_name(encoded)
            if 0 <= boundary < len(encoded):
                decoded = cls.__decode_function_class(encoded, boundary)

            # a name without a function class has no leading keyword.
            if not decoded:
                return ''

            # a data-symbol decodes its type after its storage-class digit, and
            # its keyword is rendered first for a global or a local static.
            elif decoded.get('data', False):
                if encoded[boundary : boundary + 1] in {'3', '4'}:
                    _, branch = cls._skip_type_(encoded, boundary + 1)
                    return cls.__tag_from_type(branch)
                return ''

            # a function decodes its leading type as its return-type, whose
            # keyword is only rendered first for a function that is global.
            elif decoded.get('access', '') != 'global':
                return ''

            # a global function renders the keyword of its return-type first.
            index = cls.__skip_function_class(encoded, boundary)
            if 0 <= index < len(encoded) and encoded[index] != '@':
                _, branch = cls._skip_type_(encoded, index)
                return cls.__tag_from_type(branch)
            return ''

        @classmethod
        def __special_name_qualifiers(cls, string):
            '''Return the cv-qualifiers of the special-name from the specified Microsoft-mangled `string`.'''
            undecorated = name.stripped(string)
            if not undecorated:
                return ()
            length = len(undecorated)

            # figure out where the name begins for a cv-carrying special-name.
            if undecorated[:4] in cls.__special_name_cv_prefixes:
                start = cls.__special_name_cv_prefixes[undecorated[:4]]
            elif undecorated[:5] in cls.__special_name_cv_prefixes:
                start = cls.__special_name_cv_prefixes[undecorated[:5]]
            else:
                return ()

            # if we found a qualified-name to skip, then we can reach the
            # storage segment which is a digit followed by the cv-class.
            inner = cls._skip_qualified_name_(undecorated, start)
            _, stop = inner.range if inner else (0, 0)
            storage = undecorated[stop:]
            if inner and storage[:1] in cls.__numeric_characters and storage[1 : 2] in cls.__cv_class:
                return cls.__qualifier_map[storage[1 : 2]]
            elif inner:
                return ()

            # otherwise we couldn't decompose the nested name and so we will
            # recover the cv-qualifier from the tail of the special-name.
            if length >= 3 and undecorated[-1] == '@':
                digit, cv = undecorated[-3], undecorated[-2]
                if digit in cls.__numeric_characters and cv in cls.__cv_class:
                    return cls.__qualifier_map[cv]
                return ()
            return ()

        @classmethod
        def __data_qualifiers(cls, string):
            '''Return the qualifiers of the storage-class that follows the type of the specified Microsoft-mangled data `string` as IDA renders them for the whole symbol (for a pointer they are the cv of its pointee), or an empty tuple when it has no type.'''
            stripped = name.stripped(string)

            # data has its type after the storage-class that follows its scope,
            # and skipping that type reaches the storage-class of the symbol.
            boundary = cls.__function_boundary(stripped) if stripped.startswith('?') else -1
            if 0 <= boundary < len(stripped) and stripped[boundary] in cls.__data_storage_classes:
                skip, branch = cls._skip_type_(stripped, boundary + 1)

            # a symbol without the storage-class of data has no type to skip.
            else:
                skip, branch = -1, ()

            # a type that can't be skipped has no storage-class after it.
            if skip < 0:
                return ()
            elif not branch:
                return ()

            # the storage-class is the run of modifiers and then the cv-class,
            # where the modifiers also carry the "__restrict" of the symbol.
            modifiers, index = {item for item in []}, skip
            while index < len(stripped) and stripped[index] in cls.__pointer_modifiers:
                modifiers.add(stripped[index])
                index += 1

            # the cv-class gives the qualifiers, with the "restrict" of an "I"
            # modifier, and any other character leaves the storage unqualified.
            if index < len(stripped) and stripped[index] in cls.__storage_cv_classes:
                present = {item for item in cls.__qualifier_map[stripped[index]]}
                present.update(['restrict'] if 'I' in modifiers else [])
                return tuple(item for item in ('const', 'volatile', 'restrict') if item in present)
            return ()

        @classmethod
        def qualifiers(cls, string):
            '''Return a tuple containing the qualifiers of the specified Microsoft-mangled `string`.'''
            decoded = cls.__function_class(string)
            if decoded and decoded.get('data'):
                return cls.__special_name_qualifiers(string) or cls.__data_qualifiers(string)
            elif decoded:
                return decoded['qualifiers']
            return cls.__special_name_qualifiers(string)

        @classmethod
        def __pointer_qualifier_names(cls, code):
            '''Return the qualifiers of the pointer or reference that is introduced by the given Microsoft `code`.'''
            letter, modifiers = code[:1], code[1:]
            iterable = (cls.__pointer_modifiers[modifier] for modifier in modifiers if modifier in cls.__pointer_modifiers)
            return tuple(itertools.chain(cls.__pointer_qualifiers.get(letter, ()), iterable))

        @classmethod
        def __component_arguments(cls, branch):
            '''Return the branch of each template argument that belongs to the component of a name at the specified `branch`.'''
            arguments = [child for child in branch.children if child.kind == 'template-argument'] if branch else []
            return [inner for argument in arguments for inner in argument.children]

        @classmethod
        def __local_scope_components(cls, branch):
            '''Return the branch, the template arguments, and the parameters of the enclosing symbol and of the discriminator for the local scope at the specified `branch`.'''
            [discriminator, enclosing] = branch.children
            offset, _ = enclosing.range
            components = cls.name_components(enclosing.value)
            [(_, arguments, _)] = components[-1:] if components else [((), [], [])]
            parameters = cls.parameters(enclosing.value)
            if [(parameter.kind, parameter.value) for parameter in parameters] == [('primitive', 'X')]:
                parameters = []
            arguments, parameters = ([mangled._branch_moved(item, offset) for item in items] for items in [arguments, parameters])
            return [(enclosing, arguments, parameters), (discriminator, [], [])]

        @classmethod
        def components(cls, branch):
            '''Return the branch, the template arguments, and the parameters for each component of the name at the specified `branch`.'''
            kind, children = (branch.kind, branch.children) if branch else ('', ())
            names = [child for child in children if child.kind in {'qualified-name', 'class-type', 'enum-type', 'cv-type', 'type'}]

            # a type is named by the qualified name that is inside of it.
            if kind != 'qualified-name':
                return cls.components(names[-1]) if names else [(branch, [], [])]

            # a name begins with its leaf, and it ends with the local scope
            # that has the symbol of the function that encloses all of it.
            result = []
            for child in children[::-1]:
                if child.kind == 'local-scope':
                    result.extend(cls.__local_scope_components(child))
                else:
                    result.append((child, cls.__component_arguments(child), []))
                continue
            return result

        @classmethod
        def name_components(cls, string):
            '''Return the branch, the template arguments, and the parameters for each component of the name declared by the specified Microsoft-mangled `string`.'''
            _, record = cls._rtti_(string) if string.startswith('??_R') else ((), ())
            described = [child for child in record.children if child.kind == 'qualified-name'] if record else []
            start = cls.__skip_operator(string) if string[1 : 2] == '?' else 1

            # a type-descriptor has no scope, as it only has the type that it
            # describes, and a base-class one has its numbers before its name.
            if string.startswith('??_R0'):
                qualified = ()
            elif described:
                [qualified] = described[:1]
            else:
                qualified = cls._skip_qualified_name_(string, start) if start >= 0 else ()

            # an operator or a template is encoded in front of its own scope,
            # and it might be the only component when it does not have a scope.
            result = cls.components(qualified) if qualified and qualified.children else []
            if string[1 : 2] != '?':
                return result
            _, branch = cls._template_(string)
            point, _ = qualified.range if qualified else (start, start)
            stop = point if point > 0 else len(string)
            leaf = mangled.branch((1, stop), 'component', string[1 : stop], branch.children if branch else ())
            return result + [(leaf, cls.__component_arguments(leaf), [])]

        @classmethod
        def declarator(cls, branch):
            '''Return the declarator position of the specified Microsoft `branch` with the position of what it holds.'''
            empty = mangled.position('', branch or (), (), '', (), (), (), (), (), ())

            # an empty branch is not a type, so its position is the empty one.
            kind, children = (branch.kind, branch.children) if branch else ('', ())
            if not kind:
                return empty

            # a pointer or a reference holds a function as it is, and any other
            # type through the cv-class that qualifies the type that it holds.
            elif kind == 'pointer-type':
                codes = [child.value for child in children if child.kind == 'pointer']
                classes = [child.value for child in children if child.kind == 'cv-class']
                inners = [child for child in children if child.kind not in {'pointer', 'cv-class'}]
                [code], [inner] = codes if codes else [''], inners if inners else [()]

                # the code qualifies the pointer with its letter and modifiers,
                # and the cv-class qualifies the type that is pointed to.
                qualifiers = cls.__pointer_qualifier_names(code)
                target = cls.declarator(inner) if inner else ()
                cv = [qualifier for value in classes for qualifier in cls.__qualifier_map.get(value, ())]

                # a pointer to a function is a function pointer, and any other
                # pointer or reference holds its target with the cv-class.
                if inner and inner.kind == 'function-pointer' and code[:1] not in {'A', 'B'}:
                    hosts = [child for child in inner.children if child.kind in {'qualified-name', 'name'}]

                    # a member function is hosted by the class that it is in.
                    if hosts and hosts[0]:
                        return empty._replace(kind='function-pointer', qualifiers=qualifiers, convention=target.convention, target=target, host=cls.declarator(hosts[0]), result=target.result, parameters=target.parameters)
                    return empty._replace(kind='function-pointer', qualifiers=qualifiers, convention=target.convention, target=target, host=(), result=target.result, parameters=target.parameters)
                elif code[:1] in {'A', 'B'} and target:
                    return empty._replace(kind='reference', qualifiers=qualifiers, target=mangled._declarator_qualified(target, cv))
                elif code[:1] in {'A', 'B'}:
                    return empty._replace(kind='reference', qualifiers=qualifiers, target=())
                elif target:
                    return empty._replace(kind='pointer', qualifiers=qualifiers, target=mangled._declarator_qualified(target, cv))
                return empty._replace(kind='pointer', qualifiers=qualifiers, target=())

            # a pointer to a data member is hosted by the class that it names,
            # and the key of the member is the cv-class of the type it holds.
            elif kind == 'member-pointer-type' and len(children) == 4:
                prefix, key, host, member = children
                target = mangled._declarator_qualified(cls.declarator(member), cls.__qualifier_map.get(key.value, ()))
                return empty._replace(kind='member-pointer', qualifiers=cls.__pointer_qualifier_names(prefix.value), target=target, host=cls.declarator(host))

            # a function type has its result, its parameters, and a convention.
            elif kind in {'function-pointer', 'nttp-function-pointer'}:
                results = [inner for child in children if child.kind == 'result' for inner in child.children]
                parameters = [inner for child in children if child.kind == 'parameter' for inner in child.children]
                conventions = [cls.__calling_conventions.get(child.value) or '' for child in children if child.kind == 'convention']
                [result], [convention] = results if results else [()], conventions if conventions else ['']

                # the qualifiers of a member function are from its cv-qualifier
                # and its modifiers, and "noexcept" comes from the terminator.
                present = {qualifier for child in children if child.kind == 'cv-qualifier' for qualifier in cls.__qualifier_map.get(child.value, ())}
                present.update(cls.__member_modifier_qualifiers[character] for child in children if child.kind == 'member-modifier' for character in child.value if character in cls.__member_modifier_qualifiers)
                iterable = (qualifier for qualifier in cls.__member_declarator_qualifiers if qualifier in present)
                qualifiers = tuple(itertools.chain(iterable, ['noexcept' for child in children if child.kind == 'noexcept']))
                return empty._replace(kind='function', qualifiers=qualifiers, convention=convention, result=cls.declarator(result) if result else (), parameters=tuple(map(cls.declarator, parameters)))

            # an array holds its element, with the bounds of every dimension
            # decoded from the count of dimensions that precede the bounds.
            elif kind == 'array-type' and len(children) == 2:
                prefix, element = children
                count, cursor = cls.__decode_number(prefix.value, 1)

                # decode the bound of each dimension that the count is for.
                bounds, count = [], count if isinstance(count, types.integer) else 0
                for index in range(count):
                    bound, cursor = cls.__decode_number(prefix.value, cursor)
                    bounds.append(bound if isinstance(bound, types.integer) else Ellipsis)
                return empty._replace(kind='array', target=cls.declarator(element), dimensions=tuple(bounds))

            # a cv-qualified type is the type that it qualifies with the
            # qualifiers added to the ones that the type has of its own.
            elif kind == 'cv-type' and len(children) == 2:
                qualifier, inner = children
                position = mangled._declarator_qualified(cls.declarator(inner), cls.__qualifier_map.get(qualifier.value[-1:], ()))
                return position._replace(branch=branch)

            # a tag is followed by its cv-class and the type that it qualifies,
            # but a function that is referenced follows the tag without one.
            elif kind == 'nttp-reference' and len(children) == 2:
                tag, inner = children
                function = inner.kind == 'function-pointer'
                codes = tag.value[3:] if function else tag.value[3:-1]
                cv = () if function else cls.__qualifier_map.get(tag.value[-1:], ())
                target = mangled._declarator_qualified(cls.declarator(inner), cv)

                # a tag for a qualified type adds nothing but its qualifiers.
                if tag.value[:3] == '$$C':
                    return target._replace(branch=branch)

                # any other tag is an rvalue reference, which its code can make
                # volatile, with the modifiers between its code and cv-class.
                modifiers = (cls.__pointer_modifiers[modifier] for modifier in codes if modifier in cls.__pointer_modifiers)
                qualifiers = tuple(itertools.chain(['volatile'] if tag.value[:3] == '$$R' else [], modifiers))
                return empty._replace(kind='rvalue-reference', qualifiers=qualifiers, target=target)

            # the type that a type descriptor describes is the position of the
            # one type that it holds, which the walker decomposed in its place.
            elif kind == 'type' and len(children) == 1:
                [inner] = children
                return cls.declarator(inner)._replace(branch=branch)

            # an array tag adds no declarator of its own, a back-reference is
            # not followed, and an ellipsis stands for any number of arguments.
            elif kind == 'nttp-modified' and len(children) == 2:
                _, inner = children
                return cls.declarator(inner)._replace(branch=branch)
            elif kind == 'type-backref':
                return empty._replace(kind='back-reference')
            elif kind == 'ellipsis':
                return empty._replace(kind='ellipsis')

            # a named type has the template arguments of its leaf, which is the
            # first component of the qualified name that the type is named by.
            names = [child for child in children if child.kind == 'qualified-name'] if kind in {'class-type', 'enum-type'} else [branch]
            [name] = names if names else [()]
            leaves = [component for component in name.children[:1] if component.kind == 'template'] if name and name.kind == 'qualified-name' else []
            arguments = [inner for leaf in leaves for argument in leaf.children if argument.kind == 'template-argument' for inner in argument.children]
            return empty._replace(kind='named', arguments=tuple(map(cls.declarator, arguments)))

        @classmethod
        def _local_(cls, string):
            '''Decode the outermost local-scope and its branch from the specified Microsoft-mangled `string`.'''
            undecorated, nullbranch = name.stripped(string), ()
            if not undecorated:
                return (), nullbranch

            # extract the first qualified-name to get the outermost frame.
            frames = [] # FIXME: not-functionally safe
            if cls.__boundary(undecorated, frames) < 0:
                return (), nullbranch
            elif not frames:
                return (), nullbranch

            # decode the collected frame into its index, value, and symbol.
            boundary, scope = -1, cls.__decode_local_scope(undecorated, frames[0])
            if scope:
                value, (start, stop) = scope
                boundary = undecorated.find('@')

            # build the local value and its branch from the leaf of the name.
            if boundary > 1:
                leaf = undecorated[1 : boundary]
                local_value = value, undecorated[start : stop], leaf
                return local_value, mangled.branch((start, stop), 'local', local_value, ())
            return (), nullbranch

        @classmethod
        def local(cls, string):
            '''Return a tuple containing the outermost local-scope from the specified Microsoft-mangled `string`.'''
            value, branch = cls._local_(string)
            return value

        @classmethod
        def __local_components(cls, string, range=()):
            '''Return the components of the qualified-name in `string` at the given `range`.'''
            start, stop = range if isinstance(range, tuple) and range else (0, len(string))
            components, point = [], start

            # walk each delimited component until the type-section sentinel.
            while point < stop:
                left = point
                following = string[point + 1 : point + 2] if point + 1 < stop else ''

                # consume the separator between two components and try again.
                if string[point : point + 1] == '@' and point + 1 < stop and string[point + 1 : point + 2] != '@':
                    point += 1
                    continue

                # examine the next character to figure out the type to use.
                elif string[point : point + 1] == '@':
                    right = stop + 1
                elif string[point : point + 2] == '?$':
                    right, kind = cls.__skip_template(string, point), 'template'
                elif string[point : point + 2] == '?A':
                    right, kind = string.find('@', point), 'anonymous'
                elif string[point : point + 1] == '?' and following in cls.__local_scope_markers:
                    right, kind = cls.__skip_local_scope(string, point), 'local'
                elif string[point : point + 1] in cls.__numeric_characters:
                    right, kind = point + 1, 'backreference'
                else:
                    right, kind = string.find('@', point), 'name'

                # if we are still in-bounds, then keep adding local components.
                if left < right <= stop:
                    component = (left, right), kind
                    _, point = components.append(component), right
                else:
                    point = stop
                continue
            return components

        @classmethod
        def __local_argument_spans(cls, string, range=()):
            '''Return the argument spans of the template occupying `string` at the given `range`.'''
            start, stop = range if isinstance(range, tuple) and range else (0, len(string))
            index = start + 3 if string[start : start + 3] == '??$' else start + 2
            separator = string.find('@', index)
            index = separator + 1 if 0 <= separator < stop else stop

            # iterate through each argument span until the terminal "@".
            arguments = []
            while index < stop:
                sliced = string[index:]
                point = cls.__skip_type(string, index) if sliced[:1] != '@' else stop
                if string[index : index + 1] == '@':
                    break
                elif index < point <= stop and string[index : point] in cls.__pack_markers:
                    index = point
                elif index < point <= stop:
                    argument = index, point
                    _, index = arguments.append(argument), point
                else:
                    index = stop
                continue
            return arguments

        @classmethod
        def __local_template_span(cls, string, range=()):
            '''Return the span of the first template group within `string` at the given `range`.'''
            start, stop = range if isinstance(range, tuple) and range else (0, len(string))
            index = start
            while index < stop - 1:
                if string[index : index + 2] == '?$':
                    return index, cls.__skip_template(string, index)
                index += 1
            return ()

        @classmethod
        def __local_outer_scope(cls, string, range=()):
            '''Return the outermost local-scope marker within `string` at the given `range`.'''
            start, stop = range if isinstance(range, tuple) and range else (0, len(string))
            index, result = start, ()
            while index < stop:
                pair = string[index : index + 2]
                marker = pair[:1] == '?' and index + 1 < stop and pair[1:] in cls.__local_scope_markers
                frame = cls.__local_number(string, index) if marker else ()
                number, enclosing = frame or (None, (-1, -1))
                enclosing_start, enclosing_stop = enclosing

                # a frame within the range is the outermost one.
                if frame and enclosing_stop <= stop:
                    result = number, (enclosing_start, enclosing_stop)
                    index = stop
                    continue
                index += 1
            return result

        @classmethod
        def __local_number(cls, string, index):
            '''Return the number of the local scope at the given `index` of the specified Microsoft-mangled `string` and the range of the symbol that encloses it.'''
            decoded = cls.__decode_local_scope(string, index)

            # a local scope that cannot be decoded has no number and no range.
            if decoded:
                value, enclosing = decoded
                number = value + 1 if string[index + 1 : index + 2] in cls.__numeric_characters else value
                return number, enclosing
            return ()

        @classmethod
        def __local_argument_references(cls, string, range, path):
            '''Return the scope references for local scopes within the argument type of `string` at the given `range`, located under `path`, descending its template arguments.'''
            start, stop = range if isinstance(range, tuple) and range else (0, len(string))
            references = []

            # a locally-scoped argument contributes a reference at this path.
            marker = cls.__local_outer_scope(string, (start, stop))
            if marker:
                discriminator, enclosing = marker
                enclosing_start, enclosing_stop = enclosing
                locator = 'symbol', string[enclosing_start : enclosing_stop]
                references.append(('scope', locator, tuple([discriminator]), path))

            # descend the template arguments from this type for deeper scopes.
            template = cls.__local_template_span(string, (start, stop))
            if not template:
                return references

            # use the argument spans to select all of the references.
            arguments = cls.__local_argument_spans(string, template)
            for index, argument in enumerate(arguments):
                iterable = itertools.chain(path, [index])
                references.extend(cls.__local_argument_references(string, argument, tuple(iterable)))
            return references

        @classmethod
        def __standalone_type(cls, string, range):
            '''Return whether the integral type at the given `range` of the Microsoft-mangled `string` holds no back-references.'''
            start, stop = range if isinstance(range, tuple) and range else (0, len(string))

            # a builtin type has no name, and an enumeration decodes its name
            # only after the code that its underlying integer type is given.
            if '@' not in string[start : stop]:
                return True
            elif string[start : start + 1] == 'W':
                qualified = cls._skip_qualified_name_(string, start + 2)
            else:
                qualified = mangled.branch()

            # each component must be a plain fragment, as a back-reference or a
            # template may depend on a name that the standalone type lacks.
            if qualified and qualified.children:
                iterable = (child.kind for child in qualified.children)
                return all(kind == 'fragment' for kind in iterable)
            return False

        @classmethod
        def __integer_reference(cls, string, range, path):
            '''Return the reference to the integer that is the non-type template argument of `string` at the given `range` under the template-argument `path`.'''
            start, stop = range if isinstance(range, tuple) and range else (0, len(string))
            deduced = string[start : start + 2] == '$M'
            point = cls.__skip_type(string, start + 2) if deduced else start + 1

            # an integer is a "0" followed by its number, and a value of a
            # deduced type follows that type, which is kept for its cast.
            if not start < point < stop:
                value, index = None, -1
            elif string[point : point + 1] == '0':
                value, index = cls.__decode_number(string, point + 1)
            else:
                value, index = None, -1

            # the number has to span the rest of the argument to be an integer.
            if value is None:
                return ()
            elif index != stop:
                return ()

            # only a deduced integer encodes the type that it is cast to, kept
            # when it holds no back-reference that would resolve elsewhere.
            standalone = deduced and cls.__standalone_type(string, (start + 2, point))
            typed = string[start + 2 : point] if standalone else ''
            return 'literal', ('type', typed), tuple([value]), path

        @classmethod
        def __template_argument_references(cls, string, range, path):
            '''Return the type and integer references within the template argument of `string` at the given `range` under the given `path`.'''
            start, stop = range if isinstance(range, tuple) and range else (0, len(string))

            # only add a reference if it is an integer argument. if it's not an
            # integer reference, treat it as a type that references itself.
            if string[start : start + 1] == '$':
                record = cls.__integer_reference(string, (start, stop), path)
            else:
                record = ('type', ('type', string[start : stop]), (), path)
            references = [record] if record else []

            # descend into a nested template for the given argument.
            template = cls.__local_template_span(string, (start, stop))
            if not template:
                return references

            # collect the references of each argument under its own path.
            arguments = cls.__local_argument_spans(string, template)
            for index, argument in enumerate(arguments):
                iterable = itertools.chain(path, [index])
                references.extend(cls.__template_argument_references(string, argument, tuple(iterable)))
            return references

        @classmethod
        def locals(cls, string):
            '''Return a list of all the local-scope references within the name of the specified Microsoft-mangled `string`.'''
            references, stripped = [], name.stripped(string)
            boundary = cls.__boundary(stripped)
            limit = boundary if boundary and boundary > 0 else len(stripped)
            start = cls.__skip_operator(stripped) if stripped[1 : 2] == '?' else 1

            # a local component is an enclosing scope whose symbol may hold a
            # template. a template carries all of its arguments directly.
            components = cls.__local_components(stripped, (start, limit)) if stripped.startswith('?') else []
            for index, component in enumerate(components[::-1]):
                (start, stop), kind = component

                # a local scope holds the template of its enclosing symbol.
                if kind == 'local':
                    number, enclosing = cls.__local_number(stripped, start)
                    left, right = enclosing
                    locator = 'symbol', stripped[left : right]
                    references.append(('scope', locator, tuple([number]), tuple([index])))
                    template = cls.__local_template_span(stripped, (left, right))
                elif kind == 'template':
                    template = start, stop
                else:
                    template = ()

                # gather any references found in the template arguments.
                spans = cls.__local_argument_spans(stripped, template) if template else []
                for argument, (left, right) in enumerate(spans):
                    path = index, argument
                    references.extend(cls.__local_argument_references(stripped, (left, right), path))
                continue
            return references

        @classmethod
        def __function_boundary(cls, stripped):
            '''Return the end of the function-name for the Microsoft-mangled string that has been `stripped`.'''
            boundary = cls.__boundary(stripped)
            if boundary < 0:
                boundary, _, _, _ = cls.__register_function_name(stripped)
            return boundary

        @classmethod
        def parameters(cls, string):
            '''Decode the list of parameter-type branches from the specified Microsoft-mangled `string`.'''
            stripped = name.stripped(string)
            length, boundary = len(stripped), cls.__function_boundary(stripped) if stripped.startswith('?') else len(stripped)

            # decode the function class from the stripped string.
            decoded = cls.__decode_function_class(stripped, boundary) if 0 <= boundary < length else {}
            if decoded.get('data', True):
                return []

            # the result type occupies position zero and the parameters follow.
            index = cls.__skip_function_class(stripped, boundary)
            position = 0
            if 0 <= index < length and stripped[index : index + 1] == '@':
                index, position = index + 1, 1

            # iterate through all of the parameters.
            parameters, parameter, guard, terminated = [], position, 0, False
            while 0 <= index < length and guard < 0x100:    # FIXME: guard
                guard += 1

                # a "Z" ending a list that is not void or terminated by an "@"
                # is an ellipsis which we need to keep as the final parameter.
                character = stripped[index : index + 1]
                if character == 'Z' and not terminated:
                    parameters.append(mangled.branch((index, index + 1), 'ellipsis', character, ()))
                    break

                # if we hit any other "Z", then we can terminate the scan.
                elif character == 'Z':
                    break

                # if we encountered the "@" for the separator, then continue.
                elif character == '@':
                    index, terminated = index + 1, True
                    continue

                # now we can skip the type that follows and extract the branch.
                skip, branch = cls._skip_type_(stripped, index)
                if not branch or skip <= index:
                    break

                # if we have parameters, capture a branch for the argument.
                elif parameter >= 1:
                    parameters.append(branch)
                    terminated = terminated or (parameter == 1 and branch.value == 'X')

                # continue onward towards the very next parameter.
                parameter, index = parameter + 1, skip
            return parameters

        @classmethod
        def signature_references(cls, string):
            '''Return the local-scope references within the signature of the specified Microsoft-mangled `string`.'''
            references, stripped = [], name.stripped(string)
            length = len(stripped)

            # get the bounds of the name and decode the class that follows it.
            boundary = cls.__function_boundary(stripped) if stripped.startswith('?') else length
            decoded = cls.__decode_function_class(stripped, boundary) if 0 <= boundary < length else {}

            # only a function has a signature after its function class.
            if decoded.get('data') is False:
                index = cls.__skip_function_class(stripped, boundary)
            else:
                index = length

            # position 0 is the slot for return. so if we find an "@", then
            # that is saying that there is no return type and we skip past it.
            position = 0
            if 0 <= index < length and stripped[index : index + 1] == '@':
                index, position = index + 1, 1

            # each remaining is the next path index up to the "Z" terminator.
            parameter = position
            while 0 <= index < length:
                if stripped[index : index + 1] == 'Z':
                    index = length
                    continue

                # advance past a separator without capturing it.
                elif stripped[index : index + 1] == '@':
                    index += 1
                    continue

                # grab the local references carried by the current position.
                stop = cls.__skip_type(stripped, index)
                if index < stop:
                    references.extend(cls.__local_argument_references(stripped, (index, stop), tuple([parameter])))
                    parameter += 1
                    index = stop
                else:
                    index = length
                continue
            return references

        @classmethod
        def result(cls, string):
            '''Decode the result type from the specified Microsoft-mangled `string`.'''
            stripped = name.stripped(string)
            if stripped.startswith('?'):
                boundary = cls.__function_boundary(stripped)
            else:
                boundary = len(stripped)

            # decode the function class to determine whether it's data or not.
            if 0 <= boundary < len(stripped):
                decoded = cls.__decode_function_class(stripped, boundary)
            else:
                decoded = {}

            # if it's data, then there is nothing to return.
            if decoded.get('data', True):
                index = -1
            else:
                index = cls.__skip_function_class(stripped, boundary)

            # if the "@" isn't marking a function with no result type, then go
            # ahead and skip the result type so that we can return its branch.
            if 0 <= index < len(stripped) and stripped[index : index + 1] != '@':
                skip, branch = cls._skip_type_(stripped, index)
            else:
                skip, branch = -1, ()
            return branch

        @classmethod
        def type(cls, string):
            '''Decode the structure of a data symbol type from the specified Microsoft-mangled `string`.'''
            stripped = name.stripped(string)
            boundary = cls.__function_boundary(stripped) if stripped.startswith('?') else -1
            decoded = cls.__decode_function_class(stripped, boundary) if 0 <= boundary < len(stripped) else {}
            variable = decoded.get('data', False) and stripped[boundary : boundary + 1] in cls.__data_variable_classes

            # only the storage-class of a variable is followed by its type, as
            # that of a special name is followed by its qualifiers and target.
            index = boundary + 1 if variable else -1
            if 0 <= index < len(stripped):
                skip, branch = cls._skip_type_(stripped, index)
                return branch if skip >= 0 else ()
            return ()

        @classmethod
        def template_references(cls, string):
            '''Return the type and integer references within the template arguments in the name of the specified Microsoft-mangled `string`.'''
            references, stripped = [], name.stripped(string)
            boundary = cls.__boundary(stripped)
            start = cls.__skip_operator(stripped) if stripped[1 : 2] == '?' else 1
            stop = boundary if boundary and boundary > 0 else len(stripped)
            if not stripped.startswith('?'):
                return []

            # walk through the components looking for template references.
            components = cls.__local_components(stripped, (start, stop))
            for index, component in enumerate(components[::-1]):
                range, kind = component

                # only a template component carries type references.
                if kind == 'template':
                    spans = cls.__local_argument_spans(stripped, range)
                else:
                    spans = []

                # collect the references of each argument under its own path.
                path = [index]
                for index, span in enumerate(spans):
                    iterable = cls.__template_argument_references(stripped, span, tuple(itertools.chain(path, [index])))
                    references.extend(iterable)
                continue

            # the template of the name itself holds the innermost arguments and
            # is placed after the enclosing scopes with the next path index.
            _, branch = cls._template_(stripped)
            children = branch.children if branch else ()
            arguments = [child for child in children if child.kind == 'template-argument']
            for index, child in enumerate(arguments):
                path = len(components), index
                references.extend(cls.__template_argument_references(stripped, child.range, path))
            return references

        @classmethod
        def _anonymous_(cls, string):
            '''Decode the outermost anonymous-namespace tag and its branch from the specified Microsoft-mangled `string`.'''
            undecorated, nullbranch = name.stripped(string), ()
            if not undecorated.startswith('?'):
                return (), nullbranch

            # reduce the string to the scope that precedes the name boundary,
            # then search that region for a microsoft anonymous-namespace tag.
            boundary = cls.__boundary(undecorated)
            region = undecorated if boundary < 0 else undecorated[:boundary]
            index = region.find('?A')

            # examine each "?A", returning the first well-formed anonymous tag.
            while index >= 0:
                if region[index + 2 : index + 3] == '@':
                    value = 'name', '?A'
                    branch = mangled.branch((index, index + 2), 'anonymous-tag', region[index : index + 2], ())
                    return value, mangled.branch((index, index + 2), 'anonymous', value, tuple([branch]))
                elif region[index + 2 : index + 4] != '0x':
                    index = region.find('?A', index + 2)
                    continue

                # a numbered anonymous namespace carries a hexadecimal
                # discriminator after its tag so we gather all the hex digits.
                scan = index + 4
                while scan < len(region) and region[scan] in name.__hexadecimal_characters__:
                    scan += 1

                # a numbered tag terminates at "@" after the discriminator.
                if region[scan : scan + 1] == '@':
                    value = 'name', region[index : scan]
                    children = [
                        mangled.branch((index, index + 4), 'anonymous-tag', region[index : index + 4], ()),
                    ]

                    # append a discriminator only when hex digits were present.
                    if scan > index + 4:
                        node = mangled.branch((index + 4, scan), 'discriminator', region[index + 4 : scan], ())
                        children.append(node)
                    return value, mangled.branch((index, scan), 'anonymous', value, tuple(children))

                # no valid tag here, so advance to the next "?A" occurrence.
                index = region.find('?A', index + 2)
                continue

            return (), nullbranch

        @classmethod
        def anonymous(cls, string):
            '''Return the outermost anonymous-namespace scope from the specified Microsoft-mangled `string`.'''
            value, branch = cls._anonymous_(string)
            if value:
                return ('anonymous namespace', value, ())
            return ()

        @classmethod
        def adjustor(cls, string):
            '''Return the virtual-adjustor thunk displacement from the specified Microsoft-mangled `string`.'''
            decoded = cls.__function_class(string)
            if decoded and 'data' in decoded and decoded['data']:
                return None
            elif decoded and 'adjustor' in decoded:
                return decoded['adjustor']
            return None

        @classmethod
        def displacements(cls, string):
            '''Return the integer displacements from the specified Microsoft-mangled `string`.'''
            undecorated = name.stripped(string)
            if undecorated.startswith('??_R1'):
                index, numbers = 5, []
                for _ in range(4):
                    value, index = cls.__decode_number(undecorated, index)
                    if value is None:
                        return ()
                    numbers.append(value)
                return tuple(numbers)
            return ()

        @classmethod
        def is_data(cls, string):
            '''Return whether the specified Microsoft-mangled `string` is describing data.'''
            decoded = cls.__function_class(string)
            if decoded and 'data' in decoded:
                return decoded['data']
            return False

        @classmethod
        def _template_(cls, string):
            '''Decode the raw template arguments and their branch from the specified Microsoft-mangled `string`.'''
            undecorated, nullbranch = name.stripped(string), ()
            separator = undecorated.find('@', 3)
            if not undecorated:
                return '', nullbranch
            elif not undecorated.startswith('??$'):
                return '', nullbranch
            elif undecorated[3 : 4] == '?':
                start = cls.__operator_extent(undecorated, 3)
            elif separator < 0:
                return '', nullbranch
            else:
                start = separator + 1

            # walk each argument type until the "@" terminator closes the list.
            index, length, children = start, len(undecorated), []
            while index < length and undecorated[index] != '@':
                following = cls.__skip_type(undecorated, index)
                if following < 0:
                    return '', nullbranch

                # decompose the argument with the type walker, but keep it as a
                # leaf over the whole type when the walker ends elsewhere.
                point, inner = cls._skip_type_(undecorated, index)
                branch = [inner] if inner and point == following else []
                kind = 'pack-marker' if undecorated[index : following] in cls.__pack_markers else 'template-argument'
                node = mangled.branch((index, following), kind, undecorated[index : following], tuple(branch))
                children.append(node)
                index = following

            # now we can slice the string to return the raw template-arguments.
            if index < length:
                value = undecorated[start : index]
                return value, mangled.branch((start, index), 'template-arguments', value, tuple(children))
            return '', nullbranch

        @classmethod
        def template(cls, string):
            '''Return the raw template-arguments from the specified Microsoft-mangled `string`.'''
            value, branch = cls._template_(string)
            return value

        @classmethod
        def __decode_number(cls, string, index):
            '''Decode an encoded integer at the given `index` of the specified Microsoft-mangled `string`.'''
            length, negative = len(string), False
            if string[index : index + 1] == '?':
                negative, index = True, index + 1

            # decode a small number encoded as a single one-biased digit.
            character = string[index : index + 1]
            if character in cls.__numeric_characters:
                value = int(character) + 1
                return -value if negative else +value, index + 1

            # reject anything that is not a hexadecimal digit.
            elif character not in cls.__hexdigit_map:
                return None, index

            # scan across the run of hexadecimal digits.
            scan = index
            while scan < length and string[scan] in cls.__hexdigit_map:
                scan += 1

            # convert the hexadecimal digits into a signed integer.
            if scan < length and string[scan] == '@':
                iterable = map(functools.partial(operator.getitem, cls.__hexdigit_map), string[index : scan])
                value = functools.reduce(lambda agg, digit: 16 * agg + digit, iterable, 0)
                return -value if negative else +value, scan + 1
            return None, index

        @classmethod
        def __decode_function_class(cls, string, index):
            '''Decode the function-class at the given `index` of the specified Microsoft-mangled `string`.'''
            length = len(string)

            # check if the character is an extended function-class or data.
            character = string[index] if index < length else ''
            if character == '$':
                return cls.__decode_extended_function_class(string, index)
            elif character in cls.__numeric_characters:
                return {'data': True}
            elif character not in cls.__funcattr_map:
                return {}

            # figure out the access and storage for the function-attributes.
            access, storage_kind = cls.__funcattr_map[character]
            storage = '' if character in 'YZ' else storage_kind

            # if it is a thunk, then decode the adjustor from it.
            if storage == 'thunk':
                adjustor, index = cls.__decode_number(string, index + 1)
                thunk_kind, displacements = 'adjustor', [] if adjustor is None else [idaapi.as_signed(adjustor, 32)]
            else:
                adjustor, thunk_kind, displacements = None, '', []
                index = index + 1

            if thunk_kind == 'adjustor' and not displacements:
                return {}
            elif thunk_kind:
                thunk = (thunk_kind, tuple(displacements))
            else:
                thunk = ()

            # gather the function-class cv-qualifiers for a non-static member.
            qualifiers = ()
            if access != 'global' and storage != 'static':
                modifiers = {item for item in []}
                while index < length and string[index] in cls.__pointer_modifiers:
                    modifiers.add(string[index])
                    index += 1

                if index < length and string[index] in cls.__cv_qualifiers:
                    cv, next = cls.__qualifier_map[string[index]], index + 1
                else:
                    cv, next = (), -1
                index = next

                # the pointer-modifier run also carries the "__restrict" and
                # the reference-qualifier, so merge them with the cv-qualifier
                # in the canonical order shared with the itanium decoder.
                present = {item for item in cv}
                present.update(label for character, label in cls.__member_modifier_qualifiers.items() if character in modifiers)
                qualifiers = tuple(item for item in ('const', 'volatile', 'restrict', '&', '&&') if item in present)

            # validate the index and return the decoded result unless it is out
            # of bounds. otherwise, return an empty result as a failure.
            if index < length and string[index] in cls.__calling_conventions:
                result = {}
                result['data'] = False
                result['character'] = character
                result['access'] = access
                result['storage'] = storage
                result['convention'] = cls.__calling_conventions[string[index]] or ''
                result['qualifiers'] = qualifiers
                result['thunk'] = thunk
                if isinstance(adjustor, types.integer):
                    result['adjustor'] = idaapi.as_signed(adjustor, 32)
                return result
            return {}

        @classmethod
        def __decode_extended_function_class(cls, string, index):
            '''Decode an encoded displacement associated with a function-class at the given `index` of the specified Microsoft-mangled `string`.'''
            length = len(string)

            # skip over the extended function-class and look for an adjustment.
            index, extended = index + 1, False
            if string[index : index + 1] == 'R':
                extended, index = True, index + 1

            # its access is encoded as a digit which we use to retrieve it.
            character = string[index : index + 1]
            if character not in cls.__vtor_map:
                return {}
            access, index = cls.__vtor_map[character], index + 1

            # a vtordispex has four displacements whereas a vtordisp has two.
            numbers = []
            for _ in range(4 if extended else 2):
                value, index = cls.__decode_number(string, index)
                if value is None:
                    return {}
                numbers.append(value)
            iterable = (idaapi.as_signed(unsigned, 32) for unsigned in numbers)
            thunk = 'vtordispex' if extended else 'vtordisp', tuple(iterable)

            # next we'll need to gather the qualifiers for these thunks.
            modifiers = {item for item in []}
            while index < length and string[index] in cls.__pointer_modifiers:
                modifiers.add(string[index])
                index += 1

            # validate the calling-convention and return the decoded result. if
            # it's invalid then we abort and return an empty dictionary.
            has_qualifier_map = string[index : index + 1] in cls.__cv_qualifiers
            has_convention = string[index + 1 : index + 2] in cls.__calling_conventions
            if index + 1 < length and has_qualifier_map and has_convention:
                result = {}
                result['data'] = False
                result['access'] = access
                result['storage'] = 'thunk'
                present = {item for item in cls.__qualifier_map[string[index]]}
                present.update(label for character, label in cls.__member_modifier_qualifiers.items() if character in modifiers)
                iterable = (item for item in ['const', 'volatile', 'restrict', '&', '&&'] if item in present)
                result['qualifiers'] = tuple(iterable)
                result['convention'] = cls.__calling_conventions[string[index + 1]] or ''
                result['adjustor'] = None
                result['thunk'] = thunk
                result['character'] = character
                return result
            return {}

        @classmethod
        def __skip_number(cls, string, index):
            '''Skip an encoded integer at the given `index` of the specified Microsoft-mangled `string`.'''
            length = len(string)
            point = index + 1 if 0 <= index < length and string[index] == '?' else index
            character = string[point] if 0 <= point < length else ''
            stop = string.find('@', index)
            iterable = (ch for ch in string[point : stop])
            if '0' <= character <= '9':
                scan = point + 1
            elif character and point < stop and all(ch in cls.__hexdigit_map for ch in iterable):
                scan = stop + 1
            else:
                scan = -1
            return scan

        @classmethod
        def __skip_operator(cls, string):
            '''Skip the operator code for the specified Microsoft-mangled `string`.'''
            character = string[2 : 3]
            if not character:
                return -1
            elif character == '_':
                return 5 if string[3 : 4] in {'_', 'R'} else 4
            elif character != '$':
                return 3

            # skip the name or operator, then arguments until the closing "@".
            separator, character = string.find('@', 3), string[3 : 4]
            index = cls.__operator_extent(string, 3) if character == '?' else separator + 1
            if character != '?' and separator < 0:
                return -1

            # skip each type we encounter in the operator.
            while True:
                if index >= len(string):
                    break
                elif string[index] == '@':
                    return index + 1

                # skip the type at this position, bailing if it is malformed.
                index = cls.__skip_type(string, index)
                if index < 0:
                    break
                continue
            return -1

        @classmethod
        def __operator_extent(cls, string, index):
            '''Return the index that follows the code of the operator at the given `index` of the specified Microsoft-mangled `string`.'''
            code = string[index + 1 : index + 3]
            if string[index + 1 : index + 4] == '__K':
                stop = string.find('@', index + 4)
                return stop + 1 if stop > index + 4 else -1
            elif code == '__':
                return index + 4
            elif code[:1] == '_':
                return index + 3
            return index + 2

        @classmethod
        def __skip_qualified_name(cls, string, index, frames=None):
            '''Skip the qualified-name at the given `index` of the specified Microsoft-mangled `string` while recording the index of its local-scope in `frames`.'''
            length = len(string)
            while True:
                if index >= length:
                    break
                elif string[index] == '@':
                    return index + 1
                elif string[index] in cls.__numeric_characters:
                    index += 1
                    continue
                elif string[index] == '?' and string[index + 1 : index + 2] not in {'$', 'A'}:
                    isinstance(frames, types.list) and frames.append(index)
                    skip = cls.__skip_local_scope(string, index)
                    if 0 <= skip < length and string[skip] == '@':
                        return skip + 1
                    return -1

                # skip a single name-fragment and continue past its separator.
                index = cls.__skip_fragment(string, index)
                if index < 0:
                    break
                elif index >= length:
                    break
                elif string[index] != '@':
                    break
                index += 1
            return -1

        @classmethod
        def __skip_fragment(cls, string, index):
            '''Skip a single name-fragment at the given `index` of the specified Microsoft-mangled `string`.'''
            separator = string.find('@', index)
            if string[index : index + 1] in cls.__numeric_characters:
                return -1
            elif string[index : index + 2] == '?$':
                return cls.__skip_template(string, index)
            elif string[index : index + 1] == '?' and string[index + 1 : index + 2] == 'A':
                return -1 if separator < 0 else separator
            elif string[index : index + 1] == '?':
                return -1
            return -1 if separator < 0 else separator

        @classmethod
        def __skip_template(cls, string, index):
            '''Skip the template component at the given `index` of the specified Microsoft-mangled `string`.'''
            length, index = len(string), index + 2
            separator = string.find('@', index)
            index = separator if separator < 0 else separator + 1
            while 0 <= index < length:
                if index < length and string[index] == '@':
                    return index
                elif index < length:
                    index = cls.__skip_type(string, index)
                else:
                    break
                continue
            return -1

        @classmethod
        def __skip_type(cls, string, index):
            '''Skip a single type or template-argument at the given `index` of the specified Microsoft-mangled `string`.'''
            length = len(string)
            if index >= length:
                return -1

            # check if the type is a back-reference or if it is cv-qualified.
            character = string[index]
            if character in cls.__numeric_characters:
                return index + 1

            # a question mark without the letter of a cv-qualifier is a custom
            # type, which is a name that is terminated by two "@" characters.
            elif character == '?' and string[index + 1 : index + 2] not in cls.__qualifier_map:
                stop = string.find('@', index + 1)
                return stop + 2 if index + 1 < stop and string[stop + 1 : stop + 2] == '@' else -1
            elif character == '?':
                return cls.__skip_type(string, index + 2) if index + 2 <= length else -1

            # this is for the whole family of non-type template-parameters.
            elif character == '$':
                following = string[index + 1 : index + 2]
                if following in {'0', '1', '7', 'A', 'B', 'E'}:
                    return cls.__skip_nttp_value(string, index + 1)
                elif following == '2' and string[index + 2 : index + 3] in cls.__class_keys:
                    return cls.__skip_nttp_value(string, index + 1)

                # a floating-point value in its legacy form is a mantissa and
                # then an exponent, where a missing exponent is its terminator.
                elif following == '2':
                    mantissa = cls.__skip_number(string, index + 2)
                    exponent = cls.__skip_number(string, mantissa) if mantissa >= 0 else -1
                    terminated = exponent < 0 and mantissa >= 0 and string[mantissa : mantissa + 1] == '@'
                    return mantissa + 1 if terminated else exponent

                # the index of a parameter is a number, and a member pointer
                # has displacements after the symbol of its member function.
                elif following in {'D', 'Q'}:
                    return cls.__skip_number(string, index + 2)
                elif following in {'F', 'G'}:
                    return cls.__skip_numbers(string, index + 2, cls.__nttp_displacements[following])
                elif following in {'H', 'I', 'J'}:
                    symbol = cls.__skip_embedded_symbol(string, index + 2)
                    return cls.__skip_numbers(string, symbol, cls.__nttp_displacements[following])
                elif following == 'M':
                    cursor = cls.__skip_type(string, index + 2)
                    return -1 if cursor < 0 else cls.__skip_nttp_value(string, cursor)
                elif following == 'S':
                    return index + 2
                elif following == '$':
                    extended = string[index + 2 : index + 3]
                    if extended in 'VTZ':
                        return index + 3
                    elif string[index + 2 : index + 4] == '$V':
                        return index + 4
                    elif extended == 'Y':
                        return cls.__skip_qualified_name(string, index + 3)
                    elif extended in 'QRSC':
                        index += 3
                        while index < length and string[index] in cls.__pointer_modifiers:
                            index += 1

                        # an rvalue reference to a function is followed by the
                        # function, and any other one by a cv-class and a type.
                        if extended == 'Q' and string[index : index + 1] in cls.__function_pointer_introducers:
                            return cls.__skip_function_pointer(string, index)
                        elif index >= length:
                            return -1
                        elif string[index] not in cls.__cv_class:
                            return -1
                        return cls.__skip_type(string, index + 1)

                    # an abominable function type has the qualifiers of a
                    # member function before its convention, but no class.
                    elif string[index + 2 : index + 6] == 'A8@@':
                        index += 6

                        # skip the modifiers that qualify the member function.
                        while index < length and string[index] in cls.__pointer_modifiers:
                            index += 1

                        # the cv-qualifier and the convention are required.
                        if string[index : index + 1] not in cls.__cv_qualifiers:
                            return -1
                        elif string[index + 1 : index + 2] not in cls.__calling_conventions:
                            return -1
                        index = cls.__skip_type(string, index + 2)
                        return cls.__skip_parameters(string, index) if 0 <= index < length else -1

                    # a function pointer is introduced by its own kind.
                    elif extended == 'A' and string[index + 3 : index + 4] in '678':
                        return cls.__skip_function_pointer(string, index + 3)
                    elif extended == 'A':
                        return -1
                    elif extended == 'B':
                        return cls.__skip_type(string, index + 3)
                    return -1
                return -1
            elif character == '_':
                if index + 1 < length and string[index + 1] in cls.__microsoft_characters:
                    return index + 2
                return -1
            elif character in 'VUT':
                return cls.__skip_qualified_name(string, index + 1)
            elif character == 'W':
                return cls.__skip_qualified_name(string, index + 2)
            elif character in cls.__primitive_types:
                return index + 1
            elif character in cls.__pointer_types:
                index += 1
                while index < length and string[index] in cls.__pointer_modifiers:
                    index += 1

                # dispatch on the pointer target which is a function-pointer or
                # member-pointer, a qualified pointee, or a cv-qualified type.
                if 0 <= index < length and string[index] in '678':
                    return cls.__skip_function_pointer(string, index)
                elif 0 <= index < length and string[index] in 'QRST':
                    index = cls.__skip_qualified_name(string, index + 1)
                    return -1 if index < 0 else cls.__skip_type(string, index)
                elif 0 <= index < length and string[index] in cls.__cv_class:
                    return cls.__skip_type(string, index + 1)
                return -1

            # an array type is the count of its dimensions, the bound of each
            # one of them, and then the type of the element that it holds.
            elif character == 'Y':
                count, cursor = cls.__decode_number(string, index + 1)
                if not isinstance(count, types.integer):
                    return -1
                for _ in range(count):
                    bound, cursor = cls.__decode_number(string, cursor)
                    if not isinstance(bound, types.integer):
                        return -1
                    continue
                return cls.__skip_type(string, cursor)
            return -1

        @classmethod
        def __skip_numbers(cls, string, index, count):
            '''Skip the given `count` of encoded integers at the given `index` of the specified Microsoft-mangled `string`.'''

            # each integer begins where the one before it was terminated.
            for _ in range(count):
                index = cls.__skip_number(string, index) if index >= 0 else -1
            return index

        @classmethod
        def __skip_nttp_value(cls, string, index):
            '''Skip the value of a non-type template-parameter at the given `index` of the specified Microsoft-mangled `string`.'''
            length, code = len(string), string[index : index + 1]

            # an integer or floating-point value is a number, and a missing
            # value is only the terminator that would have followed it.
            if code in {'0', 'A', 'B'}:
                return cls.__skip_number(string, index + 1)
            elif code == '@':
                return index + 1
            elif code in {'1', 'E'}:
                return cls.__skip_embedded_symbol(string, index + 1)
            elif code in {'F', 'G'}:
                return cls.__skip_numbers(string, index + 1, cls.__nttp_displacements[code])
            elif code in {'H', 'I', 'J'}:
                symbol = cls.__skip_embedded_symbol(string, index + 1)
                return cls.__skip_numbers(string, symbol, cls.__nttp_displacements[code])
            elif code == 'C':
                count = length - index - len(string[index:].lstrip('C'))
                cursor = cls.__skip_nttp_value(string, index + count)

                # skip each subscript, an integer value and its terminator.
                while count > 0 and cursor >= 0:
                    point = cls.__skip_number(string, cursor + 1)

                    # a subscript is consumed when its number is terminated.
                    if string[cursor : cursor + 1] == '0' and string[point : point + 1] == '@':
                        cursor, count = point + 1, count - 1
                        continue
                    return -1
                return cursor

            # a class follows its type with each field value, after the type of
            # a scalar field, up to the terminator that ends the class.
            elif code == '2':
                cursor = cls.__skip_type(string, index + 1)
                while 0 <= cursor < length and string[cursor] != '@':
                    # a compound field has no type before its value.
                    if string[cursor] not in cls.__nttp_compound_values:
                        cursor = cls.__skip_type(string, cursor)

                    cursor = cls.__skip_nttp_value(string, cursor) if cursor >= 0 else -1
                return cursor + 1 if 0 <= cursor < length else -1

            # a union follows its type with a field name and its value, and an
            # array with each element value, each with its own terminator.
            elif code == '7':
                cursor = cls.__skip_type(string, index + 1)
                stop = string.find('@', cursor) if cursor >= 0 else -1
                cursor = cls.__skip_nttp_value(string, stop + 1) if stop >= 0 else -1
                return cursor + 1 if 0 <= cursor < length and string[cursor] == '@' else -1
            elif code == '3':
                cursor = cls.__skip_type(string, index + 1)
                while 0 <= cursor < length and string[cursor] != '@':
                    cursor = cls.__skip_nttp_value(string, cursor)
                    cursor = cursor + 1 if 0 <= cursor < length and string[cursor] == '@' else -1
                return cursor + 1 if 0 <= cursor < length else -1
            return -1

        @classmethod
        def __skip_parameters(cls, string, index):
            '''Skip a parameter-list and terminator at the given `index` of the specified Microsoft-mangled `string`.'''
            length = len(string)
            if index < length and string[index] == 'X':
                index += 1

            # skip each parameter type until the list terminator, where a "Z"
            # in place of the "@" is the ellipsis that terminates the list.
            elif index < length:
                while index < length and string[index] not in '@Z':
                    index = cls.__skip_type(string, index)
                    if index < 0:
                        return -1
                    continue
                index += 1 if index < length and string[index] in '@Z' else 0

            # the throw specification is either a "Z" or a "_E" for noexcept,
            # and a "Z" that follows "_E" ends the list that encloses this one.
            if index < length and string[index] == 'Z':
                return index + 1
            elif string[index : index + 2] == '_E':
                return index + 2
            return -1

        @classmethod
        def __skip_function_pointer(cls, string, index):
            '''Skip a function or pointer-to-member at the given `index` of the specified Microsoft-mangled `string`.'''
            length, kind = len(string), string[index]
            index += 1

            # check if it is a pointer-to-member function which has both
            # pointer modifiers and cv-qualifiers that need to be skipped.
            if kind == '8':
                index = cls.__skip_qualified_name(string, index)
                while 0 <= index < length and string[index] in cls.__pointer_modifiers:
                    index += 1

                # bail out when the qualified-name failed, then consume the
                # cv-qualifier of the member function if one is present.
                if index < 0:
                    return -1
                index += 1 if index < length and string[index] in cls.__cv_qualifiers else 0

            # check for a calling convention so that we can go ahead and skip
            # both its result type and any parameters that it might have.
            if 0 <= index < length and string[index] in cls.__calling_conventions:
                index = cls.__skip_type(string, index + 1)
                return cls.__skip_parameters(string, index) if 0 <= index < length else -1
            return index

        @classmethod
        def _skip_function_pointer_(cls, string, index):
            '''Skip a function or pointer-to-member function at the given `index` of the specified Microsoft-mangled `string`.'''
            length, start, kind = len(string), index, string[index]

            # a pointer-to-member function carries the member class name and an
            # optional cv-qualifier, and both precede the calling convention.
            member, index = [], index + 1
            if kind == '8':
                point = cls.__skip_qualified_name(string, index)
                if point < 0:
                    return -1, ()

                # reuse the decomposed name of the class when its span matches
                # the live end, and otherwise keep the name as a verbatim leaf.
                qualified_name = cls._skip_qualified_name_(string, index)
                if qualified_name and qualified_name.range == (index, point):
                    child = qualified_name
                else:
                    child = mangled.branch((index, point), 'name', string[index : point], ())
                children = [child]

                # the modifiers of a member function precede its cv-qualifier,
                # and they carry its "__restrict" and its reference-qualifier.
                index = point
                while 0 <= index < length and string[index] in cls.__pointer_modifiers:
                    index += 1

                # keep the run of the modifiers when there is one to keep.
                if point < index:
                    child = mangled.branch((point, index), 'member-modifier', string[point : index], ())
                    children.append(child)

                if 0 <= index < length and string[index] in cls.__cv_qualifiers:
                    child = mangled.branch((index, index + 1), 'cv-qualifier', string[index : index + 1], ())
                    children.append(child)
                    index += 1
                member.extend(children)
            return cls.__function_branch(string, (start, index), member)

        @classmethod
        def __function_branch(cls, string, range, member):
            '''Decode the function type that follows the prefix within `range` of the specified Microsoft-mangled `string`, with the `member` branches that the prefix holds.'''
            start, stop = range if isinstance(range, tuple) and range else (0, len(string))
            length, index = len(string), stop

            # the calling convention precedes the result type and parameters.
            if not (0 <= index < length and string[index] in cls.__calling_conventions):
                return -1, ()
            convention = mangled.branch((index, index + 1), 'convention', string[index : index + 1], ())
            index += 1

            # the result type follows the calling convention.
            stop, inner = cls._skip_type_(string, index)
            if stop < 0:
                return -1, ()

            iterable = [inner] if inner else []
            result = mangled.branch((index, stop), 'result', string[index : stop], tuple(iterable))
            index = stop

            # a single "X" decodes an empty parameter list, otherwise each
            # parameter type runs up to the "@" or "Z" terminator of the list.
            parameters = []
            if 0 <= index < length and string[index] == 'X':
                index += 1
            elif 0 <= index < length:
                while 0 <= index < length and string[index] not in '@Z':
                    stop, parameter = cls._skip_type_(string, index)
                    if index < stop and parameter:
                        parameters.append(mangled.branch((index, stop), 'parameter', string[index : stop], tuple([parameter])))
                    else:
                        return -1, ()
                    index = stop

                # a "Z" instead of "@" ends the list with an ellipsis, which is
                # kept as a parameter of its own before the terminator follows.
                if 0 <= index < length and string[index] == 'Z':
                    ellipsis = mangled.branch((index, index + 1), 'ellipsis', string[index : index + 1], ())
                    parameters.append(mangled.branch((index, index + 1), 'parameter', string[index : index + 1], tuple([ellipsis])))
                index += 1 if 0 <= index < length and string[index] in '@Z' else 0

            # consume the terminator, allowing for a throw specification. a "Z"
            # after a noexcept "_E" belongs to the list that encloses this one.
            specification = []
            if 0 <= index < length and string[index] == 'Z':
                index += 1
            elif string[index : index + 2] == '_E':
                specification.append(mangled.branch((index, index + 2), 'noexcept', string[index : index + 2], ()))
                index += 2
            else:
                return -1, ()

            children = itertools.chain([result, convention], member, tuple(parameters), specification)
            return index, mangled.branch((start, index), 'function-pointer', string[start : index], tuple(children))

        @classmethod
        def __skip_function_class(cls, string, index):
            '''Skip the function-class at the given `index` of the specified Microsoft-mangled `string`.'''
            index = index + 4 if string[index : index + 4] == '$$J0' else index
            length, character = len(string), string[index] if index < len(string) else ''
            if not character:
                return -1

            # if the character is a digit, then this isn't a function-class.
            elif character in cls.__numeric_characters:
                return -1

            # handle the virtual-displacement if it is next. if its access kind
            # is invalid, then we can just abort with a negative index.
            elif character == '$':
                extended, index = (True, index + 2) if string[index + 1 : index + 2] == 'R' else (False, index + 1)
                if string[index : index + 1] not in cls.__vtor_map:
                    return -1

                # skip the virtual-displacement numbers of the function-class.
                index += 1
                for _ in range(4 if extended else 2):
                    value, index = cls.__decode_number(string, index)
                    if value is None:
                        return -1
                    continue

                # skip past any pointer modifiers.
                while index < length and string[index] in cls.__pointer_modifiers:
                    index += 1

                # a pointer-to-member function-class has a cv-qualifier at this
                # position, so step past it when present and give up otherwise.
                if 0 <= index < length and string[index] in cls.__cv_qualifiers:
                    index = index + 1
                else:
                    return -1

                # a calling-convention has to follow the cv-qualifier, so
                # return the position past it when present, otherwise give up.
                if 0 <= index < length and string[index] in cls.__calling_conventions:
                    return index + 1
                return -1

            # first verify that we have a valid function-attribute and then
            # skip over it since we already grabbed it into `character`.
            if character not in cls.__funcattr_map:
                return -1
            index += 1

            # if it's a global access or static storage, then we don't have
            # anything to decode. if it's a thunk, then decode an integer.
            access, storage = cls.__funcattr_map[character]
            if access == 'global' or storage == 'static':
                if index < length and string[index] in cls.__calling_conventions:
                    return index + 1
                return -1
            elif storage == 'thunk':
                adjustor, index = cls.__decode_number(string, index)
            else:
                adjustor, index = ~0, index

            # if we couldn't decode the number, then return a negative index.
            if adjustor is None or index < 0:
                return -1

            # skip any pointer modifiers and then verify cv-qualifiers.
            while 0 <= index < length and string[index] in cls.__pointer_modifiers:
                index += 1
            index = index + 1 if 0 <= index < length and string[index] in cls.__cv_qualifiers else -1
            return index + 1 if index < length and string[index] in cls.__calling_conventions else -1

        @classmethod
        def __skip_function_signature(cls, string, index):
            '''Skip a whole function signature at the given `index` of the specified Microsoft-mangled `string`.'''
            index = cls.__skip_function_class(string, index)
            if 0 <= index < len(string) and string[index] == '@':
                index += 1
            elif 0 <= index < len(string):
                index = cls.__skip_type(string, index)
            return -1 if index < 0 else cls.__skip_parameters(string, index)

        @classmethod
        def __nttp_symbol(cls, string, range=()):
            '''Decode the specified Microsoft-mangled `string` at the given `range` as a non-type template-parameter symbol composed of its tag, embedded symbol, and optional trailing number.'''
            start, stop = range if isinstance(range, tuple) and range else (0, len(string))

            # the tag is the code after a "$", or only the code for the value
            # of a deduced type, and the embedded symbol follows the tag.
            point = start + 2 if string[start : start + 1] == '$' else start + 1
            boundary = cls.__skip_embedded_symbol(string, point)
            if boundary < 0:
                value = string[start : stop]
                return mangled.branch((start, stop), 'nttp-symbol', value, ())

            # first the tag and the embedded symbol that follows it.
            marker = string[start : point]
            text = string[point : boundary]
            children = [
                mangled.branch((start, point), 'nttp-tag', marker, ()),
                mangled.branch((point, boundary), 'symbol', text, ()),
            ]

            # then an optional trailing number when the parameter has one.
            if stop > boundary:
                digits = string[boundary : stop]
                node = mangled.branch((boundary, stop), 'number', digits, ())
                children.append(node)

            # now return the branch for the non-type template-parameter symbol.
            value, nodes = string[start : stop], tuple(children)
            return mangled.branch((start, stop), 'nttp-symbol', value, nodes)

        @classmethod
        def __nttp_value(cls, string, range=()):
            '''Decode the specified Microsoft-mangled `string` at the given `range` as the value of a non-type template-parameter that follows its type.'''
            start, stop = range if isinstance(range, tuple) and range else (0, len(string))
            code = string[start : start + 1]

            # a number is a leaf, and a symbol decomposes like the symbol of a
            # template argument, but any other value is kept whole as a leaf.
            if code in {'0', 'A', 'B', '@'}:
                return mangled.branch((start, stop), 'nttp-number', string[start : stop], ())
            elif code in {'F', 'G'}:
                return mangled.branch((start, stop), 'nttp-displacements', string[start : stop], ())
            elif code in {'1', 'E', 'H', 'I', 'J'} and string[start + 1 : start + 2] == '?' and string[start + 1 : start + 5] != '??_9':
                return cls.__nttp_symbol(string, (start, stop))
            elif code in {'1', 'E', 'H', 'I', 'J'} and string[start + 1 : start + 5] == '??_9':
                return cls.__nttp_vcall(string, (start, stop))
            return mangled.branch((start, stop), 'nttp-value', string[start : stop], ())

        @classmethod
        def __nttp_vcall(cls, string, range=()):
            '''Decode the specified Microsoft-mangled `string` at the given `range` as the address of the thunk for a virtual call, composed of its tag and the name of its class.'''
            start, stop = range if isinstance(range, tuple) and range else (0, len(string))

            # the tag is the code with the "??_9" of the thunk, after a "$"
            # unless it is the value of a deduced type, and the class follows.
            point = start + 6 if string[start : start + 1] == '$' else start + 5
            boundary = cls.__skip_qualified_name(string, point)
            qualified_name = cls._skip_qualified_name_(string, point) if 0 <= boundary else ()

            # the thunk is decomposed when the name of its class spans the
            # whole qualified name, and it is kept as a leaf otherwise.
            if qualified_name and qualified_name.range == (point, boundary):
                tag = mangled.branch((start, point), 'nttp-tag', string[start : point], ())
                children = tag, qualified_name
            else:
                children = ()
            return mangled.branch((start, stop), 'nttp-vcall', string[start : stop], children)

        @classmethod
        def __skip_embedded_symbol(cls, string, index):
            '''Skip a completely nested and mangled symbol at the given `index` of the specified Microsoft-mangled `string`.'''
            boundary = cls.__boundary(string[index:]) if string[index : index + 1] == '?' else -1

            # the thunk of a virtual call and a virtual table are special names
            # without a function-class or a type, so each has its own layout.
            if string[index : index + 4] == '??_9':
                return cls.__skip_vcall_symbol(string, index)
            elif string[index : index + 4] in {'??_7', '??_8'}:
                return cls.__skip_table_symbol(string, index)
            elif boundary < 0:
                return -1

            # an embedded symbol is a data-symbol when a storage-class digit
            # follows its qualified name. otherwise it's a function-class.
            start = index + boundary
            if 0 <= start < len(string) and string[start] in cls.__data_storage_classes:
                return cls.__skip_data_symbol(string, start)

            # an extern "C" function has neither a type nor any parameters.
            elif string[start : start + 1] == '9':
                stop, _ = cls.__skip_extern_function(string, start)
                return stop
            return cls.__skip_function_signature(string, start)

        @classmethod
        def __skip_vcall_symbol(cls, string, index):
            '''Skip the symbol of the thunk for a virtual call at the given `index` of the specified Microsoft-mangled `string`.'''
            cursor = cls.__skip_qualified_name(string, index + 4) if string[index : index + 4] == '??_9' else -1

            # the class is followed by the offset of the function after a "$B".
            if 0 <= cursor and string[cursor : cursor + 2] == '$B':
                cursor = cls.__skip_number(string, cursor + 2)
            else:
                cursor = -1

            # then the "A" of a flat thunk and the calling convention it uses.
            if 0 <= cursor and string[cursor : cursor + 1] == 'A' and string[cursor + 1 : cursor + 2] in cls.__calling_conventions:
                return cursor + 2
            return -1

        @classmethod
        def __skip_table_symbol(cls, string, index):
            '''Skip the symbol of a virtual table at the given `index` of the specified Microsoft-mangled `string`.'''
            cursor = cls.__skip_qualified_name(string, index + 4) if string[index : index + 4] in {'??_7', '??_8'} else -1

            # the class is followed by the kind of the table and its qualifier.
            if cursor < 0:
                return -1
            elif string[cursor : cursor + 1] not in {'6', '7'}:
                return -1
            elif string[cursor + 1 : cursor + 2] not in cls.__table_qualifiers:
                return -1
            cursor += 2

            # each class that the table is for is a qualified name, and an "@"
            # terminates the list of them, which is empty for most tables.
            while 0 <= cursor < len(string) and string[cursor] != '@':
                cursor = cls.__skip_qualified_name(string, cursor)
            return cursor + 1 if 0 <= cursor < len(string) else -1

        @classmethod
        def __skip_extern_function(cls, string, index):
            '''Skip the function-class of an extern "C" function at the given `index` of the specified Microsoft-mangled `string`.'''
            if string[index : index + 1] != '9':
                return -1, ''

            # scan the digits of a size that can follow the "@" after the "9".
            scan = index + 2
            while scan < len(string) and string[scan] in cls.__numeric_characters:
                scan += 1

            # on x86, the size of a stdcall function's arguments can follow the
            # "9" as a number that the "@" closing the symbol terminates.
            if string[index + 1 : index + 2] == '@' and scan > index + 2 and string[scan : scan + 1] == '@':
                return scan, string[index + 2 : scan]
            return index + 1, ''

        @classmethod
        def __skip_data_symbol(cls, string, index):
            '''Skip a mangled data-symbol at the given `index` of the specified Microsoft-mangled `string`.'''
            length = len(string)

            # a data-symbol starts with a storage-class digit, or we abort.
            if index < length and string[index] in cls.__data_storage_classes:
                index = cls.__skip_type(string, index + 1)
            else:
                index = -1

            # if we couldn't skip the type, then we also abort.
            if index < 0:
                return -1

            # the variable carries its own pointer modifiers, so skip them too.
            while index < length and string[index] in cls.__pointer_modifiers:
                index += 1

            # the data-symbol closes with a cv-class, but a pointer to a member
            # closes with the qualifier of the member and then its class.
            if index < length and string[index] in cls.__member_pointer_introducers:
                return cls.__skip_qualified_name(string, index + 1)
            elif index < length and string[index] in cls.__cv_class:
                return index + 1
            return -1

        @classmethod
        def __decode_local_scope(cls, string, index):
            '''Decode the local-scope frame at the given `index` of the specified Microsoft-mangled `string`.'''
            length = len(string)
            if string[index : index + 1] != '?':
                return ()
            elif index + 1 < length and string[index + 1] in cls.__numeric_characters:
                value = int(string[index + 1])
                start = index + 3 if string[index + 2 : index + 3] == '?' else -1

            # any other discriminator is an encoded number, which is also ended
            # by the "?" that separates it from the symbol that encloses it.
            else:
                value, cursor = cls.__decode_number(string, index + 1)
                start = cursor + 1 if value is not None and string[cursor : cursor + 1] == '?' else -1

            # handle the enclosed symbol that should follow.
            if not 0 <= start < length:
                return ()
            elif string[start] != '?':
                return ()

            # an enclosed symbol that is skipped completes the local scope.
            stop = cls.__skip_embedded_symbol(string, start)
            if stop >= 0:
                enclosing = start, stop
                return value, enclosing
            return ()

        @classmethod
        def __skip_local_scope(cls, string, index):
            '''Skip a locally-scoped fragment at the given `index` of the specified Microsoft-mangled `string`.'''
            decoded = cls.__decode_local_scope(string, index)
            _, enclosing = decoded or (None, (-1, -1))
            _, index = enclosing
            return index

        @classmethod
        def __local_scope_branch(cls, string, range=()):
            '''Decode the specified Microsoft-mangled `string` at the given `range` as a local-scope composed of its discriminator and enclosing symbol.'''
            start, stop = range if isinstance(range, tuple) and range else (0, len(string))
            decoded = cls.__decode_local_scope(string, start)
            if not decoded:
                value = string[start : stop]
                return mangled.branch((start, stop), 'local-scope', value, ())

            # the children are the discriminator, and then the decoded segment
            # of the enclosing symbol, which runs to the end of the scope.
            children = []
            _, (left, right) = decoded
            children.append(mangled.branch((start, left), 'discriminator', string[start : left], ()))
            children.append(mangled.branch((left, right), 'enclosing', string[left : right], ()))
            return mangled.branch((start, stop), 'local-scope', string[start : stop], tuple(children))

        @classmethod
        def __anonymous_namespace(cls, encoded, range=()):
            '''Return whether the name fragment in `encoded` at the given `range` is the "?A" of an anonymous namespace followed by a hexadecimal key or no key.'''
            index, stop = range if isinstance(range, tuple) and range else (0, len(encoded))
            key = encoded[index + 2 : stop]
            if encoded[index : index + 2] != '?A':
                return False
            elif not key:
                return True
            elif key[:2] != '0x':
                return False
            return len(key) > len('0x') and all(digit in _string.hexdigits for digit in key[2:])

        @classmethod
        def __decode_anonymous_namespace(cls, encoded, index):
            '''Decode the anonymous-namespace name in the string specified by `encoded` at the given `index`.'''
            stop = encoded.find('@', index)
            if stop < 0:
                raise internal.exceptions.InvalidFormatError(u"{:s}.__decode_anonymous_namespace({!r}, {:d}) : The anonymous-namespace name is not terminated due to missing a \"@\".".format('.'.join([__name__, cls.__name__]), encoded, index))

            # reject a fragment whose key is not that of an anonymous
            # namespace, such as the type that a type descriptor encodes.
            elif not cls.__anonymous_namespace(encoded, (index, stop)):
                raise internal.exceptions.UnsupportedCapability(u"{:s}.__decode_anonymous_namespace({!r}, {:d}) : An anonymous-namespace name could not be parsed due to being unsupported.".format('.'.join([__name__, cls.__name__]), encoded, index))
            return 'lit', "`anonymous namespace'", stop

        @classmethod
        def __decode_nttp_arg(cls, encoded, index, localscope, names, types):
            '''Decode an argument for the non-type template-parameter symbol in `encoded` at the given `index` using the `localscope` flag and the back-reference `names` and `types`.'''
            prefix, pair = encoded[index : index + 3], encoded[index : index + 2]
            if prefix in {'$$C', '$$Q', '$$R', '$$S'}:
                return cls.__decode_declarator(encoded, index, localscope, names, types)
            elif prefix == '$$A':
                return cls.__decode_abstract_function(encoded, index + 3, localscope, names, types)
            elif prefix == '$$T':
                return 'std::nullptr_t', index + 3, names, types
            elif prefix == '$$B':
                return cls.__decode_declarator(encoded, index + 3, localscope, names, types)

            # a value introduced by its own code is decoded without a type,
            # except a float in the legacy form of a mantissa and an exponent.
            elif pair == '$2' and encoded[index + 2 : index + 3] in cls.__class_keys:
                return cls.__decode_nttp_value(encoded, index + 1, localscope, names, types, False)
            elif pair == '$2':
                text, index = cls.__decode_nttp_float(encoded, index + 2)
                return text, index, names, types
            elif pair in {'$0', '$1', '$7', '$A', '$B', '$E'}:
                return cls.__decode_nttp_value(encoded, index + 1, localscope, names, types, False)

            # a value of a deduced type follows its type, which is only decoded
            # for its back-references and is skipped when it cannot be decoded.
            elif pair == '$M':
                _, cursor, names, types = cls.__decode_declarator(encoded, index + 2, localscope, names, types)
                cursor = cls.__skip_type(encoded, index + 2) if cursor < 0 else cursor

                # a type that is neither decoded nor skipped leaves no value.
                if cursor < 0:
                    return '', -1, names, types
                return cls.__decode_nttp_value(encoded, cursor, localscope, names, types, False)

            # a placeholder names the index of its parameter or fails without
            # one, and a member pointer lists each of its displacements.
            elif pair == '$D':
                value, index = cls.__decode_number(encoded, index + 2)
                if value is None:
                    return '', -1, names, types
                return "`template-parameter'{:d}".format(value), index, names, types
            elif pair == '$Q':
                value, index = cls.__decode_number(encoded, index + 2)
                if value is None:
                    return '', -1, names, types
                return "`non-type-template-parameter'{:d}".format(value), index, names, types
            elif pair in {'$F', '$G'}:
                count = 2 if pair == '$F' else 3
                text, index = cls.__decode_nttp_members(encoded, index + 2, count)
                return text, index, names, types
            elif pair in {'$H', '$I', '$J'}:
                count = {'$H': 1, '$I': 2, '$J': 3}[pair]
                text, index, names, types = cls.__decode_member_pointer(encoded, index + 2, count, names, types)
                return text, index, names, types
            return '', -1, names, types

        @classmethod
        def __decode_nttp_value(cls, encoded, index, localscope, names, types, scalar):
            '''Decode the value of a non-type template-parameter in `encoded` at the given `index` using the `localscope` flag and the back-reference `names` and `types`, after the code of its type when `scalar` is set and the value is not a class, union, or array.'''
            if scalar and encoded[index : index + 1] not in cls.__nttp_compound_values:
                _, index, names, types = cls.__decode_declarator(encoded, index, localscope, names, types)

            # fail when the code of the scalar type could not be decoded.
            if index < 0:
                return '', -1, names, types
            code = encoded[index : index + 1]

            # an integer is a number, and a missing value is its terminator.
            if code == '0':
                value, cursor = cls.__decode_number(encoded, index + 1)
                if value is None:
                    return '', -1, names, types
                return '{:d}'.format(value), cursor, names, types
            elif code == '@':
                return '', index + 1, names, types

            # a floating-point value carries the bits of its float or double.
            elif code in {'A', 'B'}:
                bits, cursor = cls.__decode_number(encoded, index + 1)

                # fail when the bits cannot be decoded, and render them in hex.
                if bits is None:
                    return '', -1, names, types
                elif code == 'A':
                    return '(float)[{:08x}]'.format(bits & 0xffffffff), cursor, names, types
                return '(double)[{:016x}]'.format(bits & 0xffffffffffffffff), cursor, names, types

            # the address of the thunk that calls a virtual function names its
            # class, the offset of the function, and its calling convention.
            elif code == '1' and encoded[index + 1 : index + 5] == '??_9':
                parsed = cls.__decode_qualified_name(encoded, index + 5, localscope, names, types)
                scope, cursor, names, types = parsed

                # the offset of the function follows its "$B" marker.
                if encoded[cursor : cursor + 2] == '$B':
                    offset, cursor = cls.__decode_number(encoded, cursor + 2)
                else:
                    offset, cursor = None, -1

                # fail unless the offset is followed by the "A" of a flat thunk
                # and by a calling convention that is valid for the thunk.
                if offset is None:
                    return '', -1, names, types
                elif encoded[cursor : cursor + 1] != 'A':
                    return '', -1, names, types
                elif encoded[cursor + 1 : cursor + 2] not in cls.__calling_conventions:
                    return '', -1, names, types
                else:
                    text = "&[thunk]: {:s}::`vcall'{{{:d}, {{flat}}}}".format(scope, offset)
                return text, cursor + 2, names, types

            # a pointer addresses the symbol that follows, which a reference
            # names directly instead of taking the address of the symbol.
            elif code in {'1', 'E'}:
                text, cursor, names, types = cls.__decode_embedded(encoded, index + 1, names, types)

                # a pointer takes the address of the decoded symbol.
                if cursor >= 0:
                    decoding = '&{:s}' if code == '1' else '{:s}'
                    return decoding.format(text), cursor, names, types
                return '', -1, names, types

            # the address of an array element marks each subscript with a "C",
            # then lists each one after the address as a terminated integer.
            elif code == 'C':
                count = len(encoded) - index - len(encoded[index:].lstrip('C'))
                parsed = cls.__decode_nttp_value(encoded, index + count, localscope, names, types, False)
                text, cursor, names, types = parsed
                subscripts = []

                # decode each subscript as an integer value and its terminator.
                for _ in range(count):
                    if 0 <= cursor and encoded[cursor : cursor + 1] == '0':
                        value, cursor = cls.__decode_number(encoded, cursor + 1)
                    else:
                        value, cursor = None, -1

                    # fail without the number or terminator of a subscript.
                    if value is None:
                        return '', -1, names, types
                    elif encoded[cursor : cursor + 1] != '@':
                        return '', -1, names, types
                    subscripts.append('[{:d}]'.format(value))
                    cursor += 1
                    continue
                return ''.join(itertools.chain([text], subscripts)), cursor, names, types

            # a class names its type and the value of each field, each after
            # the code of its scalar type, up to the terminator of the class.
            elif code == '2':
                kind, cursor, names, types = cls.__decode_declarator(encoded, index + 1, localscope, names, types)
                fields = []
                while 0 <= cursor < len(encoded) and encoded[cursor] != '@':
                    parsed = cls.__decode_nttp_value(encoded, cursor, localscope, names, types, True)
                    value, cursor, names, types = parsed
                    fields.append(value)

                # require the terminator of the fields.
                if not 0 <= cursor < len(encoded):
                    return '', -1, names, types
                return '{:s}{{{:s}}}'.format(kind, ', '.join(fields)), cursor + 1, names, types

            # a union names its type, the field that it initializes, and the
            # value of the field, which is ended by the union's terminator.
            elif code == '7':
                kind, start, names, types = cls.__decode_declarator(encoded, index + 1, localscope, names, types)
                stop = encoded.find('@', start) if start >= 0 else -1

                # fail without the terminator of the field name.
                if stop < 0:
                    return '', -1, names, types
                parsed = cls.__decode_nttp_value(encoded, stop + 1, localscope, names, types, False)
                value, cursor, names, types = parsed

                # fail without the value or the terminator of the union.
                if cursor < 0:
                    return '', -1, names, types
                elif encoded[cursor : cursor + 1] != '@':
                    return '', -1, names, types
                else:
                    text = '{:s}{{.{:s}={:s}}}'.format(kind, encoded[start : stop], value)
                return text, cursor + 1, names, types

            # an array names the type of its elements and lists the value of
            # each element with its own terminator, up to a final terminator.
            elif code == '3':
                _, cursor, names, types = cls.__decode_declarator(encoded, index + 1, localscope, names, types)
                elements = []
                while 0 <= cursor < len(encoded) and encoded[cursor] != '@':
                    parsed = cls.__decode_nttp_value(encoded, cursor, localscope, names, types, False)
                    value, cursor, names, types = parsed

                    # fail without the value or the terminator of the element.
                    if cursor < 0:
                        return '', -1, names, types
                    elif encoded[cursor : cursor + 1] != '@':
                        return '', -1, names, types
                    elements.append(value)
                    cursor += 1
                    continue

                # require the final terminator of the elements.
                if 0 <= cursor < len(encoded):
                    return '{{{:s}}}'.format(', '.join(elements)), cursor + 1, names, types
                return '', -1, names, types
            return '', -1, names, types

        @classmethod
        def __decode_nttp_members(cls, encoded, index, count):
            '''Decode `count` displacement numbers from the `encoded` string at the given `index`.'''
            numbers = []
            for _ in range(count):
                value, index = cls.__decode_number(encoded, index)
                if value is None:
                    return '', -1
                numbers.append('{:d}'.format(value))
            return '{{{:s}}}'.format(', '.join(numbers)), index

        @classmethod
        def __decode_nttp_float(cls, encoded, index):
            '''Decode a floating-point non-type template parameter from the `encoded` string at the given `index`.'''
            negative = encoded[index : index + 1] == '?'
            mantissa, index = cls.__decode_number(encoded, index)
            if mantissa is None:
                return '', -1

            # the exponent is a second number.
            exponent, index = cls.__decode_number(encoded, index)
            if exponent is None and encoded[index : index + 1] != '@':
                return '', -1
            elif exponent is None:
                exponent, index = 0, index + 1

            # place the decimal point after the first mantissa digit.
            digits = '{:d}'.format(abs(mantissa))
            if len(digits) == 1:
                fraction = '{:s}.'.format(digits)
            else:
                fraction = '{:s}.{:s}'.format(digits[0], digits[1:])

            # a negative mantissa is decoded with its sign.
            sign = '-' if negative else ''
            return '{:s}{:s}e{:d}'.format(sign, fraction, exponent), index

        @classmethod
        def __decode_member_pointer(cls, encoded, index, count, names, types):
            '''Decode a pointer-to-member function with `count` displacements from the `encoded` string at the given `index` using the back-reference `names` and `types` of its enclosing symbol.'''
            text, index, names, types = cls.__decode_embedded(encoded, index, names, types)

            # fail when the symbol of the member function was not decoded.
            if index < 0:
                return '', -1, names, types

            # decode each displacement that follows the symbol.
            numbers = []
            while len(numbers) < count:
                value, index = cls.__decode_number(encoded, index)
                if value is None:
                    return '', -1, names, types
                numbers.append('{:d}'.format(value))
            return '{{{:s}, {:s}}}'.format(text, ', '.join(numbers)), index, names, types

        @classmethod
        def __decode_embedded(cls, encoded, index, names, types):
            '''Decode the symbol embedded at the given `index` of the `encoded` string using the back-reference `names` and `types` of its enclosing symbol, which it continues.'''
            encoding, label = encoded[index:], ''

            # fail unless the embedded symbol starts with its "?".
            if not encoding.startswith('?'):
                return '', -1, names, types

            # a template symbol decodes its name so that it is not registered.
            elif encoding[1 : 3] == '?$' and encoding[3 : 4] != '?':
                kind, payload, stop = cls.__decode_template_fragment(encoding, 1, False)
                scope, cursor, names, types = cls.__decode_qualified_name(encoding, stop + 1, False, names, types)
                token = cls.__fragment_token(kind, payload)
                leaf = cls.__assemble_name([token])
                name = '::'.join(filter(None, [scope, leaf]))

            # an operator is named by its code, which is not registered either.
            elif encoding[1 : 2] == '?':
                label, name, cursor, names, types = cls.__decode_operator_name(encoding, 1, names, types)

            # any other qualified name registers every fragment it shares.
            else:
                name, cursor, names, types = cls.__decode_qualified_name(encoding, 1, False, names, types)

            # decode the function class only after the qualified name.
            if name and cursor >= 0:
                decoded = cls.__decode_function_class(encoding, cursor)
            else:
                decoded = {}

            # fail when either the name or its function class is missing.
            if not decoded:
                return '', -1, names, types

            # an extern "C" function is only its name, with the size of its
            # arguments when the stdcall convention of x86 decorated it.
            elif encoding[cursor : cursor + 1] == '9':
                stop, size = cls.__skip_extern_function(encoding, cursor)
                decorated = '@'.join(filter(None, [name, size]))
                return 'extern "C" {:s}'.format(decorated), index + stop, names, types

            # a data symbol is a storage-class digit, type, and the qualifiers.
            elif decoded.get('data'):
                start, access = cursor + 1, cls.__static_member_access.get(encoding[cursor], '')
                prefix = '{:s}: static '.format(access) if access else ''
                kind, cursor, names, types = cls.__decode_declarator(encoding, start, False, names, types)

                # fail when the type of the variable could not be decoded.
                if not kind:
                    return '', -1, names, types
                elif cursor < 0:
                    return '', -1, names, types

                # a pointer variable repeats its modifiers and the qualifiers
                # of what it holds, followed by the class of a data member.
                elif encoding[start] in cls.__pointer_types:
                    while encoding[cursor : cursor + 1] in cls.__pointer_modifiers:
                        cursor += 1

                    # a data member registers the name fragments of its class,
                    # and anything else consumes the cv-class of what is held.
                    if encoding[cursor : cursor + 1] in cls.__member_pointer_introducers:
                        _, cursor, names, types = cls.__decode_qualified_name(encoding, cursor + 1, False, names, types)
                    elif encoding[cursor : cursor + 1] in cls.__cv_class:
                        cursor += 1

                    # the declarator already rendered what the pointer repeats,
                    # so only the name of the pointer variable follows it.
                    return '{:s}{:s} {:s}'.format(prefix, kind, name), index + cursor, names, types

                # the cv-class qualifies the type of any other variable.
                elif encoding[cursor : cursor + 1] in cls.__cv_class:
                    qualifiers = cls.__cv_qualifier_text(encoding[cursor])
                    return '{:s}{:s}{:s} {:s}'.format(prefix, kind, qualifiers, name), index + cursor + 1, names, types
                return '{:s}{:s} {:s}'.format(prefix, kind, name), index + cursor, names, types

            # skip the function class to the result slot, where an at-sign is
            # the empty result that is used by any of the constructors.
            cursor = cls.__skip_function_class(encoding, cursor)
            constructor = 0 <= cursor < len(encoding) and encoding[cursor] == '@'
            if constructor:
                result, cursor = '', cursor + 1
            elif 0 <= cursor < len(encoding):
                result, cursor, names, types = cls.__decode_declarator(encoding, cursor, False, names, types)
            else:
                result, cursor = '', -1

            # fail without a result slot, or with a result that is neither the
            # empty result of a constructor nor a type that can be decoded.
            if cursor < 0:
                return '', -1, names, types
            elif not (result or constructor):
                return '', -1, names, types

            # a conversion operator is named by the type that it results in.
            elif label == 'operator<cast>':
                name = '{:s} {:s}'.format(name, result)

            # decode the parameters, rendering an empty list as "void".
            parsed = cls.__decode_parameters(encoding, cursor, False, names, types)
            parameters, count, cursor, names, types, specification = parsed
            inner = ', '.join(parameters) if parameters else 'void'

            # prefix the signature with the member access, the storage-class of
            # a static or virtual member, and the result type when present.
            access, storage = decoded.get('access', ''), decoded.get('storage', '')
            prefix = '{:s}: '.format(access) if access and access != 'global' else ''
            keyword = '{:s} '.format(storage) if storage in {'virtual', 'static'} else ''
            spaced = '{:s} '.format(result) if result else ''

            # follow the parameters with the qualifiers of a member function
            # and then with the exception specification of the function.
            qualifiers = ''.join(' {:s}'.format(qualifier) for qualifier in decoded.get('qualifiers', ()))
            text = ''.join([prefix, keyword, spaced, name, '(', inner, ')', qualifiers, specification])
            return text, index + cursor, names, types

        @classmethod
        def __decode_operator_code(cls, encoded, index):
            '''Decode the label of the operator code in `encoded` at the given `index`.'''
            code = encoded[index + 1 : index + 4]
            if code[:1] != '_':
                return cls.__operator_microsoft_single.get(code[:1], ''), index + 2
            elif code[1 : 2] == '_':
                return cls.__operator_microsoft_dunderscored.get(code[2 : 3], ''), index + 4
            return cls.__operator_microsoft_underscored.get(code[1 : 2], ''), index + 3

        @classmethod
        def __decode_operator_name(cls, encoded, index, names, types):
            '''Decode the name of the operator from `encoded` at the given `index` and the scope that follows it using the back-reference `names` and `types`.'''
            template = encoded[index : index + 3] == '?$?'
            start = index + 2 if template else index
            label, cursor = cls.__decode_operator_code(encoded, start)

            # an operator template follows its code with its own arguments, and
            # their "@" terminator precedes the scope of the operator itself.
            if template:
                arguments, cursor = cls.__decode_template_arguments(encoded, cursor, False, ())
                tokens, cursor, names, types = cls.__decode_qualified_tokens(encoded, cursor + 1, False, names, types)
                member = ''

            # the dynamic initializer or atexit destructor of a static data
            # member embeds the symbol of the member, which two "@" close.
            elif label in cls.__dynamic_operators and encoded[cursor : cursor + 1] == '?' and encoded[cursor + 1 : cursor + 2] != '$':
                arguments, tokens = [], []
                member, cursor, names, types = cls.__decode_embedded(encoded, cursor, names, types)
                cursor = cursor + 2 if 0 <= cursor and encoded[cursor : cursor + 2] == '@@' else -1
            else:
                arguments, member = [], ''
                tokens, cursor, names, types = cls.__decode_qualified_tokens(encoded, cursor, False, names, types)

            # a structor is named by the class that it constructs or destroys.
            if label == 'constructor':
                leaf = cls.__assemble_name(tokens[:1])
            elif label == 'destructor':
                leaf = '~{:s}'.format(cls.__assemble_name(tokens[:1]))

            # a conversion operator is followed by its result type, which its
            # caller appends, and a coroutine operator decodes its keyword.
            elif label == 'operator<cast>':
                leaf = 'operator'
            elif label == 'co_await':
                leaf = 'operator co_await'

            # the dynamic initializer or atexit destructor of a static data
            # member is named for the symbol of the member within backticks.
            elif label in cls.__dynamic_operators and member:
                leaf = "`{:s} `{:s}''".format(label, member)

            # a dynamic initializer or atexit destructor is named for the
            # variable that follows its code, and has no scope of its own.
            elif label in cls.__dynamic_operators:
                variable = cls.__assemble_name(tokens)
                leaf, tokens = "`{:s} '{:s}''".format(label, variable), []

            # an intrinsic function is named by its label within backticks.
            elif label in cls.__intrinsic_operators:
                leaf = "`{:s}'".format(label)

            # fail on any special name that does not name an operator.
            elif not label.startswith('operator'):
                raise internal.exceptions.UnsupportedCapability(u"{:s}.__decode_operator_name({!r}, {:d}) : The special name ({:s}) of an embedded symbol could not be decoded due to it being unsupported.".format('.'.join([__name__, cls.__name__]), encoded, index, label))

            # any other operator is named by its label.
            else:
                leaf = label

            # the operator is the innermost token of its qualified name.
            if template:
                token = 'tmpl', leaf, arguments
            else:
                token = 'lit', leaf
            iterable = itertools.chain([token], tokens)
            return label, cls.__assemble_name(iterable), cursor, names, types

        @classmethod
        def __decode_abstract_function(cls, encoded, index, localscope, names, types):
            '''Decode an abstract function type in `encoded` at the given `index` using the `localscope` flag and the back-reference `names` and `types`.'''
            kind, length = encoded[index : index + 1], len(encoded)

            # only the plain abstract function type is supported.
            if kind != '6':
                return '', -1, names, types
            index += 1

            # a valid calling convention must follow, but it is not kept.
            if not 0 <= index < length:
                return '', -1, names, types
            elif encoded[index] not in cls.__calling_conventions:
                return '', -1, names, types

            # decode the return type, which the function shape requires.
            result, index, names, types = cls.__decode_declarator(encoded, index + 1, localscope, names, types)
            if not result:
                return '', -1, names, types
            elif index < 0:
                return '', -1, names, types

            # decode the list of parameters that follows the return type.
            else:
                parsed = cls.__decode_parameters(encoded, index, localscope, names, types)
                parameters, count, index, names, types, specification = parsed
                inner = ', '.join(parameters) if parameters else 'void'
            return '{:s} ({:s}){:s}'.format(result, inner, specification), index, names, types

        @classmethod
        def __decode_nttp_base(cls, encoded, index):
            '''Decode the base-type from the non-type template-parameter in `encoded` at the given `index`.'''
            if encoded[index : index + 3] == '$$T':
                return 'std::nullptr_t', index + 3
            return '', -1

        @classmethod
        def __decode_extended_primitive(cls, encoded, index, character):
            '''Decode the extended primitive type `character` in the string specified by `encoded` at the given `index`.'''
            raise internal.exceptions.UnsupportedCapability(u"{:s}.__decode_extended_primitive({!r}, {:d}) : The extended primitive type ({:s}) could not be parsed due to being unsupported.".format('.'.join([__name__, cls.__name__]), encoded, index, character))

        @classmethod
        def __register_name(cls, names, token):
            '''Return the back-reference `names` extended by `token` while they are below the back-reference limit.'''
            if len(names) < cls.__backref_cap:
                return tuple(itertools.chain(names, [token]))
            return names

        @classmethod
        def __register_type(cls, types, text):
            '''Return the back-reference `types` extended by `text` while they are below the back-reference limit.'''
            if len(types) < cls.__backref_cap:
                return tuple(itertools.chain(types, [text]))
            return types

        @classmethod
        def __decorate(cls, base, const, volatile, pointers, reference):
            '''Render the `base` type with its `const` and `volatile` qualifiers, the `pointers` that address it, and its `reference` qualifier.'''
            suffixes = []
            suffixes.append('const') if const else suffixes
            suffixes.append('volatile') if volatile else suffixes
            suffixes.append(pointers) if pointers else suffixes

            # append the reference-qualifier to the type decorations, and then
            # separate them from the base type if we appended any of them.
            if reference == 'r':
                suffixes.append('&&')
            elif reference == 'l':
                suffixes.append('&')
            decorations = " {:s}".format(' '.join(suffixes)) if suffixes else ''
            return "{:s}{!s}".format(base, decorations)

        @classmethod
        def __assemble_name(cls, tokens):
            '''Assemble the qualified name from the name-fragment `tokens` that are ordered from the innermost scope.'''
            texts = []
            for token in tokens:
                [head] = token[:1]

                # a template token holds its name and then its arguments.
                if head == 'tmpl':
                    head, basename, arguments = token
                    texts.append('{:s}<{:s}>'.format(basename, ', '.join(arguments)))

                # any other token holds only its literal.
                else:
                    head, literal = token
                    texts.append(literal)
                continue
            return '::'.join(texts[::-1])

        @classmethod
        def __decode_name_fragment(cls, encoded, index, localscope):
            '''Decode the name fragment in `encoded` at the given `index` under the `localscope` flag.'''
            character, stop = encoded[index : index + 1], encoded.find('@', index)
            if encoded[index : index + 2] == '?$':
                return cls.__decode_template_fragment(encoded, index, localscope)
            elif character == '?' and encoded[index + 1 : index + 2] == 'A':
                return cls.__decode_anonymous_namespace(encoded, index)
            elif character == '?':
                raise internal.exceptions.UnsupportedCapability(u"{:s}.__decode_name_fragment({!r}, {:d}) : A special name fragment could not be parsed due to it being unsupported.".format('.'.join([__name__, cls.__name__]), encoded, index))
            elif stop < 0:
                raise internal.exceptions.InvalidFormatError(u"{:s}.__decode_name_fragment({!r}, {:d}) : The name fragment is not terminated due to missing a \"@\".".format('.'.join([__name__, cls.__name__]), encoded, index))
            return 'lit', encoded[index : stop], stop

        @classmethod
        def __decode_template_fragment(cls, encoded, index, localscope):
            '''Decode the template name fragment in `encoded` at the given `index` with its arguments in their own back-reference scope under the `localscope` flag.'''
            start, stop = index + 2, encoded.find('@', index + 2)

            # fail when the name of the template is not terminated by a "@".
            if stop < 0:
                raise internal.exceptions.InvalidFormatError(u"{:s}.__decode_template_fragment({!r}, {:d}) : The encoded template name is malformed and missing a \"@\".".format('.'.join([__name__, cls.__name__]), encoded, index))

            # reject a template whose name is a back-reference or fragment.
            basename = encoded[start : stop]
            if basename[:1] in cls.__numeric_characters:
                raise internal.exceptions.UnsupportedCapability(u"{:s}.__decode_template_fragment({!r}, {:d}) : A special template name could not be parsed due to it being unsupported.".format('.'.join([__name__, cls.__name__]), encoded, index))
            elif basename[:1] == '?':
                raise internal.exceptions.UnsupportedCapability(u"{:s}.__decode_template_fragment({!r}, {:d}) : A special template name could not be parsed due to it being unsupported.".format('.'.join([__name__, cls.__name__]), encoded, index))

            # the template name is in the very first back-reference.
            token = 'lit', basename
            registered = cls.__register_name((), token)
            arguments, index = cls.__decode_template_arguments(encoded, stop + 1, localscope, registered)
            return 'tmpl', (basename, arguments), index

        @classmethod
        def __decode_template_arguments(cls, encoded, index, localscope, names):
            '''Decode the template arguments in `encoded` at the given `index` using the `localscope` flag with their own back-reference `names`.'''
            length, types, arguments, packs = len(encoded), (), [], False

            # decode each argument until the "@" terminator, where only the
            # parameters of a function type become type back-references.
            while index < length and encoded[index] != '@':
                previous = index

                # an empty parameter pack, "$S", is not an argument.
                if encoded[index : index + 2] == '$S':
                    index, packs = index + 2, True
                    continue

                # the "$$Z" separating two parameter packs is not an argument.
                elif encoded[index : index + 3] == '$$Z':
                    index, packs = index + 3, True
                    continue

                # an empty parameter pack, "$$V" or "$$$V", is not an argument.
                elif encoded[index : index + 4] == '$$$V':
                    index, packs = index + 4, True
                    continue
                elif encoded[index : index + 3] == '$$V':
                    index, packs = index + 3, True
                    continue

                # decode a single template argument.
                text, index, names, types = cls.__decode_template_arg(encoded, index, localscope, names, types)

                # fail when the argument is malformed or makes no progress.
                if index < 0:
                    raise internal.exceptions.InvalidFormatError(u"{:s}.__decode_template_arguments({!r}, {:d}) : An encoded template argument is malformed and could not be decoded.".format('.'.join([__name__, cls.__name__]), encoded, index))
                elif index <= previous:
                    raise internal.exceptions.InvalidFormatError(u"{:s}.__decode_template_arguments({!r}, {:d}) : An encoded template argument is malformed and could not be decoded.".format('.'.join([__name__, cls.__name__]), encoded, index))

                # collect the decoded argument.
                arguments.append(text)

                # fail when the argument list exceeds the supported size.
                if len(arguments) > 0x200:
                    raise internal.exceptions.InvalidFormatError(u"{:s}.__decode_template_arguments({!r}, {:d}) : The template argument list exceeds the maximum supported size ({:d}).".format('.'.join([__name__, cls.__name__]), encoded, index, 0x200))
                continue

            # return any arguments or packs once they are terminated, failing
            # when there are neither or when they are not terminated by an "@".
            if arguments and index < length:
                return arguments, index
            elif packs and index < length:
                return arguments, index
            elif index < length:
                raise internal.exceptions.InvalidFormatError(u"{:s}.__decode_template_arguments({!r}, {:d}) : The template specialization being decoded had no arguments.".format('.'.join([__name__, cls.__name__]), encoded, index))
            raise internal.exceptions.InvalidFormatError(u"{:s}.__decode_template_arguments({!r}, {:d}) : The template argument list being decoded is not terminated.".format('.'.join([__name__, cls.__name__]), encoded, index))

        @classmethod
        def __fragment_token(cls, fragment_kind, payload):
            if fragment_kind == 'tmpl':
                basename, argtexts = payload
                return 'tmpl', basename, argtexts
            return 'lit', payload

        @classmethod
        def __decode_qualified_tokens(cls, encoded, index, localscope, names, types):
            '''Decode the name-fragment tokens of the qualified name in `encoded` at the given `index` using the `localscope` flag with the back-reference `names` and `types`.'''
            length, guard, tokens = len(encoded), 0, []
            while True:
                guard += 1
                character = encoded[index] if 0 <= index < len(encoded) else ''

                # fail when we make no progress or the name is not terminated.
                if guard > 4096:
                    raise internal.exceptions.InvalidFormatError(u"{:s}.__decode_qualified_tokens({!r}, {:d}) : The qualified name made no progress during decoding.".format('.'.join([__name__, cls.__name__]), encoded, index))
                elif not character:
                    raise internal.exceptions.InvalidFormatError(u"{:s}.__decode_qualified_tokens({!r}, {:d}) : The qualified name being decoded is not terminated.".format('.'.join([__name__, cls.__name__]), encoded, index))

                # the terminator completes the qualified name.
                elif character == '@':
                    index += 1
                    break

                # a digit is a back-reference to a registered name fragment.
                elif character in cls.__numeric_characters:
                    digit, index = cls.__numeric_characters[character], index + 1

                    # fail when back-references were disabled by a skipped
                    # local scope, or when the back-reference is out of range.
                    if localscope:
                        raise internal.exceptions.InvalidFormatError(u"{:s}.__decode_qualified_tokens({!r}, {:d}) : A local-scope back-reference being decoded is out of range.".format('.'.join([__name__, cls.__name__]), encoded, index))
                    elif digit >= len(names):
                        raise internal.exceptions.InvalidFormatError(u"{:s}.__decode_qualified_tokens({!r}, {:d}) : A name back-reference being decoded is out of range.".format('.'.join([__name__, cls.__name__]), encoded, index))
                    tokens.append(names[digit])
                    continue

                # a local scope is a discriminator and the symbol of the
                # function enclosing the name, completing the qualified name.
                elif character == '?' and encoded[index + 1 : index + 2] not in {'$', 'A'}:
                    number, cursor = cls.__decode_number(encoded, index + 1)

                    # require the discriminator and the "?" that introduces the
                    # symbol of the function that encloses the local scope.
                    if number is None:
                        raise internal.exceptions.InvalidFormatError(u"{:s}.__decode_qualified_tokens({!r}, {:d}) : A local-scope qualified name being decoded is malformed.".format('.'.join([__name__, cls.__name__]), encoded, index))
                    elif encoded[cursor : cursor + 1] != '?':
                        raise internal.exceptions.InvalidFormatError(u"{:s}.__decode_qualified_tokens({!r}, {:d}) : A local-scope qualified name being decoded is malformed.".format('.'.join([__name__, cls.__name__]), encoded, index))
                    symbol, cursor, names, types = cls.__decode_embedded(encoded, cursor + 1, names, types)

                    # fail when the symbol was not decoded or lacks its "@".
                    if cursor < 0:
                        raise internal.exceptions.InvalidFormatError(u"{:s}.__decode_qualified_tokens({!r}, {:d}) : A local-scope qualified name being decoded is malformed.".format('.'.join([__name__, cls.__name__]), encoded, index))
                    elif encoded[cursor : cursor + 1] != '@':
                        raise internal.exceptions.InvalidFormatError(u"{:s}.__decode_qualified_tokens({!r}, {:d}) : A local-scope qualified name being decoded is malformed.".format('.'.join([__name__, cls.__name__]), encoded, index))

                    # a decoded symbol and its "@" complete the qualified name.
                    discriminator = 'lit', "`{:d}'".format(number)
                    enclosing = 'lit', "`{:s}'".format(symbol)
                    tokens.extend([discriminator, enclosing])
                    index = cursor + 1
                    break

                # decode the next name-fragment into a token.
                kind, payload, stop = cls.__decode_name_fragment(encoded, index, localscope)
                if kind == 'tmpl':
                    basename, arguments = payload
                    token = 'tmpl', basename, arguments
                else:
                    token = 'lit', payload

                # record the fragment as a back-reference and add to the name.
                names = cls.__register_name(names, token)
                _, index = tokens.append(token), stop + 1
            return tokens, index, names, types

        @classmethod
        def __decode_qualified_name(cls, encoded, index, localscope, names, types):
            '''Decode the qualified name in `encoded` at the given `index` using the `localscope` flag with the specified back-reference `names` and `types`.'''
            tokens, index, names, types = cls.__decode_qualified_tokens(encoded, index, localscope, names, types)
            return cls.__assemble_name(tokens), index, names, types

        @classmethod
        def __decode_template_arg(cls, encoded, index, localscope, names, types):
            '''Decode the template argument in `encoded` at the given `index` using the `localscope` flag and the back-reference `names` and `types`.'''
            character = encoded[index : index + 1]
            if character == '$':
                return cls.__decode_nttp_arg(encoded, index, localscope, names, types)
            return cls.__decode_one_type(encoded, index, localscope, names, types)

        @classmethod
        def __decode_member_qualifier(cls, encoded, index):
            '''Decode the cv-qualifier of the member function whose class is named in `encoded` at the given `index`.'''
            length, index = len(encoded), cls.__skip_qualified_name(encoded, index)
            if index < 0:
                raise internal.exceptions.UnsupportedCapability(u"{:s}.__decode_member_qualifier({!r}, {:d}) : A pointer-to-member-function class could not be decoded due to it being unsupported.".format('.'.join([__name__, cls.__name__]), encoded, index))

            # skip the pointer modifiers on the member's class.
            while 0 <= index < length and encoded[index] in cls.__pointer_modifiers:
                index += 1

            # read the member function's cv-qualifier when present.
            has_cv_qualifier = index < length and encoded[index] in cls.__cv_qualifiers
            member = cls.__cv_qualifier_text(encoded[index]) if has_cv_qualifier else ''
            return member, index + 1 if has_cv_qualifier else index

        @classmethod
        def __decode_function_pointer(cls, encoded, index, localscope, names, types, pointers, reference):
            '''Decode the function pointer in `encoded` at the given `index` using the `localscope` flag and the back-reference `names` and `types` with the given `pointers` that address the function and their `reference` qualifier.'''
            kind, length = encoded[index], len(encoded)

            # the class of a member function registers its name fragments and
            # then prefixes the pointers that address the member function.
            if kind == '8':
                scope, _, names, types = cls.__decode_qualified_name(encoded, index + 1, localscope, names, types)
                pointers = '{:s}::{:s}'.format(scope, pointers) if pointers else pointers
                member, index = cls.__decode_member_qualifier(encoded, index + 1)

            # any other function pointer has no class to qualify it.
            else:
                member, index = '', index + 1

            # fail without the calling convention of the function.
            if not 0 <= index < length:
                raise internal.exceptions.InvalidFormatError(u"{:s}.__decode_function_pointer({!r}, {:d}) : The decoded function pointer has no calling-convention.".format('.'.join([__name__, cls.__name__]), encoded, index))
            elif encoded[index] not in cls.__calling_conventions:
                raise internal.exceptions.InvalidFormatError(u"{:s}.__decode_function_pointer({!r}, {:d}) : The decoded function pointer has no calling-convention.".format('.'.join([__name__, cls.__name__]), encoded, index))
            keyword = cls.__calling_conventions[encoded[index]]

            # decode the pointed-to function's return type.
            result, index, names, types = cls.__decode_declarator(encoded, index + 1, localscope, names, types)
            if not result:
                raise internal.exceptions.InvalidFormatError(u"{:s}.__decode_function_pointer({!r}, {:d}) : The function pointer return type is malformed and could not be decoded.".format('.'.join([__name__, cls.__name__]), encoded, index))

            # decode the parameters of the function, rendering none as "void".
            parsed = cls.__decode_parameters(encoded, index, localscope, names, types)
            parameters, count, index, names, types, specification = parsed
            inner = ', '.join(parameters) if parameters else 'void'

            # join the calling convention, the pointers, and the reference
            # suffix with spaces into the declarator of the function pointer.
            declarators = []
            declarators.extend([keyword, pointers])

            # a reference suffix follows the pointers when there is one.
            if reference in cls.__reference_suffix:
                declarators.append(cls.__reference_suffix[reference])

            # the declarator is parenthesized before the parameters, without
            # the empty pointers or calling convention that it might not have.
            declarator = ' '.join(filter(None, declarators))
            text = '{:s} ({:s})({:s}){:s}{:s}'.format(result, declarator, inner, member, specification)
            return text, index, names, types

        @classmethod
        def __cv_qualifier_text(cls, character):
            qualifiers = cls.__qualifier_map.get(character, ())
            iterable = filter(None, ['const' if 'const' in qualifiers else '', 'volatile' if 'volatile' in qualifiers else ''])
            filtered = [qualifier for qualifier in iterable]
            return " {:s}".format(' '.join(filtered)) if filtered else ''

        @classmethod
        def __decode_parameters(cls, encoded, index, localscope, names, types):
            '''Decode the parameter list in `encoded` at the given `index` using the `localscope` flag and the back-reference `names` and `types`.'''
            length, parameters = len(encoded), []
            void = index < length and encoded[index] == 'X'
            index += 1 if void else 0
            while not void and index < length and encoded[index] not in '@Z':
                previous = index
                text, index, names, types = cls.__decode_declarator(encoded, index, localscope, names, types)

                # fail when the parameter is malformed or makes no progress.
                if not text:
                    raise internal.exceptions.UnsupportedCapability(u"{:s}.__decode_parameters({!r}, {:d}) : An encoded parameter type was malformed and could not be decoded.".format('.'.join([__name__, cls.__name__]), encoded, index))
                elif index < 0:
                    raise internal.exceptions.UnsupportedCapability(u"{:s}.__decode_parameters({!r}, {:d}) : An encoded parameter type was malformed and could not be decoded.".format('.'.join([__name__, cls.__name__]), encoded, index))
                elif index <= previous:
                    raise internal.exceptions.InvalidFormatError(u"{:s}.__decode_parameters({!r}, {:d}) : The parameter list made no progress while trying to decode it.".format('.'.join([__name__, cls.__name__]), encoded, index))
                elif index - previous > 1:
                    types = cls.__register_type(types, text)

                # collect the decoded parameter.
                parameters.append(text)
                if len(parameters) > 0x200:
                    raise internal.exceptions.InvalidFormatError(u"{:s}.__decode_parameters({!r}, {:d}) : The parameter list exceeds the maximum supported size ({:d}).".format('.'.join([__name__, cls.__name__]), encoded, index, 0x200))
                continue

            # consume the parameter terminator, treating "Z" as an ellipsis.
            if not void and index < length and encoded[index] == '@':
                index += 1
            elif not void and index < length and encoded[index] == 'Z':
                parameters.append('...')
                index += 1

            # consume the terminator and any trailing exception-specification,
            # where "_E" is noexcept, and any "Z" after it ends the outer list.
            if index < length and encoded[index] == 'Z':
                index += 1
            elif encoded[index : index + 2] == '_E':
                return parameters, 1 + len(parameters), index + 2, names, types, ' noexcept'
            elif encoded[index : index + 2] == '_F':
                raise internal.exceptions.InvalidFormatError(u"{:s}.__decode_parameters({!r}, {:d}) : The exception specification is malformed and could not be decoded.".format('.'.join([__name__, cls.__name__]), encoded, index))
            return parameters, 1 + len(parameters), index, names, types, ''

        @classmethod
        def __decode_function_pointer_pointee(cls, encoded, index, localscope, names, types, pointers, reference):
            '''Decode the function in `encoded` at the given `index` that is addressed by the `pointers` and the `reference` qualifier using the `localscope` flag with the given back-reference `names` and `types`.'''
            try:
                result = cls.__decode_function_pointer(encoded, index, localscope, names, types, pointers, reference)

            # a malformed or unsupported function is not decoded.
            except (internal.exceptions.InvalidFormatError, internal.exceptions.UnsupportedCapability):
                return '', -1, names, types
            return result

        @classmethod
        def __decode_declarator(cls, encoded, index, localscope, names, types):
            '''Decode the declarator in `encoded` at the given `index` using the `localscope` flag and the back-reference `names` and `types`.'''
            length, reference, pointers, guard = len(encoded), '', '', 0

            # the qualifiers that are next, which is either a pointer or type.
            held_const = held_volatile = 0
            while True:
                guard += 1
                character = encoded[index] if index < length else ''

                # fail when the declarator runs away or the encoding runs out.
                if guard > 0x2000:  # FIXME: guard
                    return '', -1, names, types
                elif not character:
                    return '', -1, names, types

                # fold a cv-qualifier into the declarator unless the "?" begins
                # a custom type, which is then decoded as the base type.
                elif character == '?' and encoded[index + 1 : index + 2] in cls.__qualifier_map:
                    qualifiers = cls.__qualifier_map.get(encoded[index + 1 : index + 2], ())
                    held_const |= 'const' in qualifiers
                    held_volatile |= 'volatile' in qualifiers
                    index += 2

                # fold an encoded qualifier and cv-class into the declarator.
                elif encoded[index : index + 2] == '$$' and encoded[index + 2 : index + 3] in 'QRSC':
                    extension, index = encoded[index + 2], index + 3
                    reference = 'r' if extension in 'QRS' else reference
                    while index < length and encoded[index] in cls.__pointer_modifiers:
                        index += 1

                    # an rvalue reference to a function is decoded with the
                    # reference qualifier like the pointer to a function.
                    if extension == 'Q' and encoded[index : index + 1] in {'6', '7', '8'}:
                        return cls.__decode_function_pointer_pointee(encoded, index, localscope, names, types, pointers, reference)

                    # require the qualifier to be followed by a cv-class.
                    elif index >= length:
                        return '', -1, names, types
                    elif encoded[index] not in cls.__cv_class:
                        return '', -1, names, types

                    # fold the reference-qualifier into the declarator.
                    qualifiers = cls.__qualifier_map.get(encoded[index], ())
                    held_const = 'const' in qualifiers
                    held_volatile = 'volatile' in qualifiers
                    index += 1

                # fold a pointer and its modifiers into the declarator.
                elif character in cls.__pointer_types:
                    reference = 'l' if character in 'AB' else reference

                    # a pointer is qualified by its letter and by what held it.
                    qualifiers = []
                    qualifiers.append(('const', held_const or character in 'QS'))
                    qualifiers.append(('volatile', held_volatile or character in 'RS'))

                    # only the qualifiers that are present decode the level.
                    own = [qualifier for qualifier, present in qualifiers if present]
                    level = '*{:s}'.format(' '.join(own))

                    # a reference adds no level, and any other pointer is
                    # rendered before all of the pointers that it holds.
                    if character not in 'AB':
                        separator = ' ' if own and pointers else ''
                        pointers = ''.join([level, separator, pointers])
                    index += 1
                    while index < length and encoded[index] in cls.__pointer_modifiers:
                        index += 1

                    # hand things off to the function-pointer decoder.
                    following = encoded[index : index + 1]
                    if following in '678':
                        return cls.__decode_function_pointer_pointee(encoded, index, localscope, names, types, pointers, reference)

                    # a pointer to a data member follows the qualifier of the
                    # member with its class, which then prefixes the "*".
                    elif following in cls.__member_pointer_introducers and character not in 'AB':
                        try:
                            parsed = cls.__decode_qualified_name(encoded, index + 1, localscope, names, types)
                            scope, cursor, names, types = parsed

                        # fail when the class of the member cannot be decoded.
                        except (internal.exceptions.InvalidFormatError, internal.exceptions.UnsupportedCapability):
                            return '', -1, names, types

                        pointers = '{:s}::{:s}'.format(scope, pointers)

                    # fail on a reference to a data member, or on anything that
                    # is not the cv-class of what is held by the pointer.
                    elif following not in cls.__cv_class:
                        return '', -1, names, types

                    # a cv-class is immediately followed by what it qualifies.
                    else:
                        cursor = index + 1

                    # fold the qualifiers of what is held into the declarator.
                    qualifiers = cls.__qualifier_map.get(following, ())
                    held_const = 'const' in qualifiers
                    held_volatile = 'volatile' in qualifiers
                    index = cursor

                # stop once the prefix ends and the base type begins.
                else:
                    break
                continue

            # decode the base type, failing on any unsupported form.
            try:
                base, index, names, types = cls.__decode_base_type(encoded, index, localscope, names, types)
            except (internal.exceptions.InvalidFormatError, internal.exceptions.UnsupportedCapability):
                return '', -1, names, types

            # an array renders its dimensions after the pointers or reference
            # to it, which are parenthesized together with their qualifiers.
            if isinstance(base, tuple):
                return cls.__decorate_array(base, held_const, held_volatile, pointers, reference), index, names, types

            # decorate the base type with accumulated qualifiers and pointers.
            elif base:
                return cls.__decorate(base, held_const, held_volatile, pointers, reference), index, names, types
            return '', -1, names, types

        @classmethod
        def __decorate_array(cls, array, const, volatile, pointers, reference):
            '''Render the `array` marker with the `const` and `volatile` qualifiers of its elements, the `pointers` that address it, and its `reference` qualifier.'''
            element, dimensions = array
            candidates = [('const', const), ('volatile', volatile)]
            qualifiers = [qualifier for qualifier, present in candidates if present]
            held = ' '.join(itertools.chain([element], qualifiers))
            bounds = ''.join('[{:d}]'.format(dimension) if dimension else '[]' for dimension in dimensions)

            # a bare array decodes its bounds right after the element type.
            if not pointers and reference not in cls.__reference_suffix:
                return '{:s} {:s}'.format(held, bounds)

            # a pointer or a reference to an array is parenthesized with the
            # qualifiers of the pointer before the bounds of the array.
            sigils = ''.join(itertools.chain([pointers], [cls.__reference_suffix.get(reference, '')]))
            return '{:s} ({:s}){:s}'.format(held, sigils, bounds)

        @classmethod
        def __decode_type_backref(cls, digit, index, localscope, types):
            '''Resolve the type back-reference `digit` at the given `index` against the back-reference `types` under the `localscope` flag.'''
            if localscope:
                raise internal.exceptions.InvalidFormatError(u"{:s}.__decode_type_backref({!r}, {:d}) : A local-scope back-reference is out of range.".format('.'.join([__name__, cls.__name__]), digit, index))
            elif digit < len(types):
                return types[digit], index + 1
            raise internal.exceptions.InvalidFormatError(u"{:s}.__decode_type_backref({!r}, {:d}) : A type back-reference is out of range.".format('.'.join([__name__, cls.__name__]), digit, index))

        @classmethod
        def __decode_base_type(cls, encoded, index, localscope, names, types):
            '''Decode the base type from the specified `encoded` string at `index` using the `localscope` flag and the back-reference `names` and `types`.'''
            length = len(encoded)
            character = encoded[index] if index < len(encoded) else ''
            if not character:
                return '', -1, names, types
            elif character in cls.__numeric_characters:
                text, index = cls.__decode_type_backref(cls.__numeric_characters[character], index, localscope, types)
                return text, index, names, types
            elif character == '_' and encoded[index + 1 : index + 2] in cls.__extended_names:
                following = encoded[index + 1 : index + 2]
                return cls.__extended_names[following], index + 2, names, types
            elif character == '_':
                following = encoded[index + 1 : index + 2]
                return cls.__decode_extended_primitive(encoded, index, following)
            elif character in cls.__primitive_names:
                return cls.__primitive_names[character], index + 1, names, types
            elif character in 'VUT':
                text, index, names, types = cls.__decode_qualified_name(encoded, index + 1, localscope, names, types)
                return text, index, names, types
            elif character == 'W':
                text, index, names, types = cls.__decode_qualified_name(encoded, index + 2, localscope, names, types)
                return text, index, names, types
            elif character == '$':
                text, index = cls.__decode_nttp_base(encoded, index)
                return text, index, names, types

            # a custom type like the "<auto>" placeholder is a name that two
            # "@" terminate, and it is registered as a name back-reference.
            elif character == '?':
                stop = encoded.find('@', index + 1)
                if stop >= 0 and encoded[stop + 1 : stop + 2] == '@':
                    text = encoded[index + 1 : stop]
                    names = cls.__register_name(names, ('lit', text))
                    return text, stop + 2, names, types
                raise internal.exceptions.InvalidFormatError(u"{:s}.__decode_base_type({!r}, {:d}) : The custom type is not terminated due to missing a \"@\".".format('.'.join([__name__, cls.__name__]), encoded, index))

            # an array lists its number of dimensions, each dimension, and then
            # its element type, which the declarator renders around a marker.
            elif character == 'Y':
                count, cursor = cls.__decode_number(encoded, index + 1)

                # fail when the number of dimensions cannot be decoded.
                if count is None:
                    return '', -1, names, types
                elif count < 0:
                    return '', -1, names, types

                # decode each dimension that precedes the element type, failing
                # as soon as any one of the dimensions cannot be decoded.
                dimensions = []
                while len(dimensions) < count:
                    dimension, cursor = cls.__decode_number(encoded, cursor)

                    # fail when the dimension cannot be decoded.
                    if dimension is None:
                        return '', -1, names, types
                    dimensions.append(dimension)

                # decode the element type, failing when it cannot be decoded,
                # and then pair the element type with all of its dimensions.
                element, cursor, names, types = cls.__decode_declarator(encoded, cursor, localscope, names, types)
                if not element:
                    return '', -1, names, types
                elif cursor < 0:
                    return '', -1, names, types
                else:
                    decoded = element, tuple(dimensions)
                return decoded, cursor, names, types
            raise internal.exceptions.UnsupportedCapability(u"{:s}.__decode_base_type({!r}, {:d}) : The base type ({:s}) could not be decoded due to it being unsupported.".format('.'.join([__name__, cls.__name__]), encoded, index, character))

        @classmethod
        def __decode_one_type(cls, encoded, index, localscope, names, types):
            '''Decode a single type in `encoded` at the given `index` using the `localscope` flag and the back-reference `names` and `types`.'''
            return cls.__decode_declarator(encoded, index, localscope, names, types)

        @classmethod
        def __register_qualified_name(cls, encoded, index, names, types):
            '''Register the qualified name in `encoded` at the given `index` onto the specified back-reference `names` and `types`.'''
            length, guard = len(encoded), 0
            while True:
                guard += 1
                character = encoded[index] if index < length else ''

                # fail when we make no progress or it ends before a terminator.
                if guard > 4096:
                    return -1, names, types, False
                elif not character:
                    return -1, names, types, False

                # the terminator completes the qualified name.
                elif character == '@':
                    return index + 1, names, types, False

                # skip past a back-reference digit.
                elif character in cls.__numeric_characters:
                    index += 1
                    continue

                # an anonymous namespace or other "?A" fragment is a literal.
                elif character == '?' and encoded[index + 1 : index + 2] == 'A':
                    stop = encoded.find('@', index)

                    # fail when the fragment is not terminated by its "@".
                    if stop < 0:
                        return -1, names, types, False

                    # decode anonymous namespace, and keep any other fragment.
                    if cls.__anonymous_namespace(encoded, (index, stop)):
                        _, payload, stop = cls.__decode_anonymous_namespace(encoded, index)
                    else:
                        payload = encoded[index : stop]

                    # register the fragment as a literal back-reference.
                    token = 'lit', payload
                    names = cls.__register_name(names, token)
                    index = stop + 1
                    continue

                # a local scope decodes a symbol with shared back-references.
                elif character == '?' and encoded[index + 1 : index + 2] != '$':
                    number, cursor = cls.__decode_number(encoded, index + 1)
                    symbolic = number is not None and encoded[cursor : cursor + 1] == '?'

                    # decode a scope that has a discriminator followed by the
                    # "?" of its symbol, which itself might not be supported.
                    try:
                        if symbolic:
                            _, cursor, names, types = cls.__decode_qualified_name(encoded, index, False, names, types)
                        else:
                            cursor = -1

                    # a scope that cannot be decoded is skipped instead.
                    except (internal.exceptions.InvalidFormatError, internal.exceptions.UnsupportedCapability):
                        cursor = -1

                    # return past a decoded scope.
                    if cursor >= 0:
                        return cursor, names, types, False

                    # skip any other scope, disabling the back-references after
                    # it, and return past the "@" that ends the skipped scope.
                    skip = cls.__skip_local_scope(encoded, index)
                    if 0 <= skip < length and encoded[skip] == '@':
                        return skip + 1, names, types, True
                    return -1, names, types, True

                # decode the next name-fragment, failing on an unsupported one.
                try:
                    kind, payload, stop = cls.__decode_name_fragment(encoded, index, False)

                # a malformed or unsupported fragment fails the registration.
                except (internal.exceptions.InvalidFormatError, internal.exceptions.UnsupportedCapability):
                    return -1, names, types, False

                # register the fragment as a back-reference.
                token = cls.__fragment_token(kind, payload)
                names = cls.__register_name(names, token)
                index = stop + 1
            return -1, names, types, False

        @classmethod
        def __register_function_name(cls, encoded):
            '''Register the function name of the specified `encoded` string onto new back-reference names and types.'''
            if not encoded.startswith('?'):
                return -1, (), (), False

            # an RTTI type descriptor names a type rather than a function.
            elif encoded.startswith('??_R0'):
                return -1, (), (), False

            # register a plain qualified function-name that has no operator.
            elif encoded[1 : 2] != '?':
                return cls.__register_qualified_name(encoded, 1, (), ())

            # the dynamic initializer or atexit destructor of a static data
            # member embeds the symbol of the member instead of a name.
            elif encoded[2 : 5] in {'__E', '__F'} and encoded[5 : 6] == '?' and encoded[6 : 7] != '$':
                return cls.__register_static_member(encoded, 5)

            # skip the operator code to the qualified function-name.
            start = cls.__skip_operator(encoded)

            # register the qualified function-name that follows the operator.
            if start >= 0:
                return cls.__register_qualified_name(encoded, start, (), ())
            return -1, (), (), False

        @classmethod
        def __register_static_member(cls, encoded, index):
            '''Register the static data member embedded in `encoded` at the given `index` onto new back-reference names and types.'''
            try:
                _, cursor, names, types = cls.__decode_embedded(encoded, index, (), ())

            # a member that is malformed or unsupported fails the registration.
            except (internal.exceptions.InvalidFormatError, internal.exceptions.UnsupportedCapability):
                return -1, (), (), False

            # the symbol of the member is closed by the "@" that ends the name
            # of the operator and then by the "@" that ends its qualified name.
            if 0 <= cursor and encoded[cursor : cursor + 2] == '@@':
                return cursor + 2, names, types, False
            return -1, (), (), False

    # Now we go and copy our operator tables used for mapping unparsable types
    # and operators into ones that take. These come from the `name` namespace.
    __operators__ = name.__operators__
    __backticks__ = name.__backticks__
    __backtick_prefixes = name.__backtick_prefixes__

    # Inverse of the backtick table mapping a slug back to its verbatim group.
    __backtick_slugs__ = {}
    __backtick_templates__ = {}
    for group, slug in __backticks__.items():
        Fcount = lambda slug, backticks=__backticks__: sum(1 for _, other in backticks.items() if other == slug)
        if Fcount(slug) != 1:
            continue
        elif '$' in slug:
            continue
        elif slug in {'tp', 'TP', 'A', 'a', 'C', 'S', 'P', 'tn', 'fn', 'pr', 'FN', 'PR', 'TN'}:
            continue
        elif slug[:2] in {'fn', 'pr'}:
            continue
        elif slug[:1] == 'H' and len(slug) == 3:
            continue
        elif '{}' in group or '()' in group:
            __backtick_templates__[slug] = group
        elif group not in __backtick_prefixes:
            __backtick_slugs__[slug] = group
        continue

    # The dynamic initializer and atexit destructor prefixes do not have a "{}"
    # key, so we synthesize our own brace template from the prefix body.
    for key in __backtick_prefixes:
        slug = __backticks__.get(key)
        if not slug:
            continue
        elif not key.startswith('`dynamic'):
            continue
        elif not key.endswith("'"):
            continue
        elif Fcount(slug) != 1 or '$' in slug:
            continue
        __backtick_templates__[slug] = key[:-1] + "{}'"
        continue
    del(group, slug, key, Fcount)

    # A list of tokens to parse out segments from an unmangled name.
    _TOKENS = ['()', '<>', '[]', '{}', "`'", ',', ['::']]
    _TYPE_TOKENS = ['()', '<>', '[]', '{}', "`'", ' ', ',', '*', '&', ['::']]

    # Regular expression for fixing unparsable Itanium special operators.
    _ITANIUM_SPECIAL = re.compile(r"^\s*`[^`']* for'(.*)$", re.DOTALL)

    # Characters for a name that are actually parser-safe.
    _SAFE = frozenset(itertools.chain('_', 'abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', '0123456789'))

    # Tokens that should be stripped since they don't add anything useful.
    _ELABORATED = re.compile(r"(?<![A-Za-z0-9_$])(?:{:s}) ".format('|'.join(['class', 'struct', 'enum', 'union'])))

    # Translation table for filtering out non-hexadecimal digits.
    _HEXDIGITS = bytearray(map(utils.fcondition(functools.partial(operator.contains, b'0123456789abcdefABCDEF'))(utils.fidentity, utils.fconstant(0)), range(0x100)))

    # Tokens that represent exception types in the unmangled symbol.
    _EXCEPTION_SPECIFICATION = re.compile(r"(?:^|\s)(?:{:s})\Z".format('|'.join(['throw', 'noexcept'])))

    # Mapping of types to their corresponding codes.
    _TYPECODE_SPELL = {
        'void': 'v',
        'size_t': 'uq',
        'ptrdiff_t': '_q',
        'uintptr_t': 'uq',
        'intptr_t': '_q',

        '__int8': '_b',
        '__int16': '_w',
        '__int32': '_i',
        '__int64': '_q',

        'signed __int8': 'sb',
        'signed __int16': 'sw',
        'signed __int32': 'si',
        'signed __int64': 'sq',

        'unsigned __int8': 'ub',
        'unsigned __int16': 'uw',
        'unsigned __int32': 'ui',
        'unsigned __int64': 'uq',

        'bool': 'b',
        'char': 'cb', 'char8_t': 'cb', 'char16_t': 'cw', 'char32_t': 'ci',
        'wchar_t': 'cw',

        'short': '_w', 'short int': '_w',
        'int': '_i', 'long': '_i', 'long int': '_i', 'long long': '_q',
        'float': 'f', 'double': 'd', 'long double': 'g',

        'signed': 'si',
        'signed char': 'sb',
        'signed short': 'sw',
        'signed int': 'si',
        'signed long': 'si',
        'signed long long': 'sq',

        'unsigned': 'ui',
        'unsigned char': 'ub',
        'unsigned short': 'uw',
        'unsigned int': 'ui',
        'unsigned long': 'ui',
        'unsigned long long': 'uq',
    }

    # Mapping of type codes back to their corresponding types.
    _TYPECODE_UNSPELL = {
        'v': 'void', 'b': 'bool',
        'f': 'float', 'd': 'double', 'g': 'long double',

        'cb': 'char',
        'cw': 'wchar_t',
        'ci': 'char32_t',

        '_b': '__int8',
        '_w': 'short',
        '_i': 'int',
        '_q': '__int64',

        'sb': 'signed char',
        'sw': 'signed short',
        'si': 'signed int',
        'sq': 'signed __int64',

        'ub': 'unsigned char',
        'uw': 'unsigned short',
        'ui': 'unsigned int',
        'uq': 'unsigned __int64',
    }

    # create a regular expression for matching all of the available qualifiers.
    __typecode_qualifiers = [
        'const',
        'volatile',
        '__ptr32',
        '__ptr64',
        '__restrict',
        '__unaligned',
        '__sptr',
        '__uptr',
        '__cdecl',
        '__stdcall',
        '__thiscall',
        '__fastcall',
        '__vectorcall',
        '__clrcall',
    ]
    _TYPECODE_QUALIFIERS = re.compile(r"\b(?:{:s})\b".format('|'.join(__typecode_qualifiers)))

    # strip or decode the matching codes from a mangled name.
    _STRIP_TYPECODES = re.compile(r'^(\$O\$\d+_[0-9a-f]{8})\$.*\$o\$$', re.S)
    _DECODE_TYPECODES = re.compile(r'\$O\$\d+_[0-9a-f]{8}\$(.*)\$o\$\Z', re.S)

    _FN_MARKER = re.compile(r'^(\d+)([ctsfvl]?)([KVR]*)$')
    _BLANK_RETURN = '$_$'
    _INTEGER_LITERAL = re.compile(r'^-?\d+$')

    # mapping of calling conventions to their codes.
    _CONVENTION_SPELL = {
        '__cdecl': 'c',
        '__thiscall': 't',
        '__stdcall': 's',
        '__fastcall': 'f',
        '__vectorcall': 'v',
        '__clrcall': 'l',
    }

    # mapping of codes to their calling conventions.
    _CONVENTION_UNSPELL = {
        'c': '__cdecl',
        't': '__thiscall',
        's': '__stdcall',
        'f': '__fastcall',
        'v': '__vectorcall',
        'l': '__clrcall'
    }

    _PROTOTYPE_CONVENTION = re.compile(r"\b(?:{:s})\b".format('|'.join(_CONVENTION_SPELL)))
    _PROTOTYPE_PREFIX = re.compile(r"^\s*(?:\[thunk\]:\s*)?(?:(?:public|private|protected)\s*:\s*)?(?:(?:virtual|static)\s+)*")

    __ACCESS_CODE = {
        'global': '0',
        'public': '1',
        'protected': '2',
        'private': '3',
    }

    __STORAGE_CODE = {
        'virtual': 'v',
        'static': 's',
        'normal': '0',
        'thunk': 'v',
        '': '0'
    }

    @classmethod
    def encode(cls, demangled):
        '''Encode the specified `demangled` string into a parsable identifier.'''
        demangled = cls._ELABORATED.sub('', demangled)
        result, index, length = [], 0, len(demangled)
        tokens = {'<': '$tp$', '>': '$TP$', ',': '$C$', '$': '$$'}
        while index < length:
            character = demangled[index]
            if character == '`':
                close = cls.__match_backtick(demangled, index)
                if close > index:
                    result.append(cls.__backtick(demangled[index : close + 1]))
                    index = close + 1
                    continue

                # an unpaired backtick is not a group, so hex-escape it like
                # any other character that is not in the parser-safe set.
                result.append('$H{:02x}$'.format(ord(character) & 0xff))
                index += 1
                continue
            elif character in cls._SAFE:
                input = output = character
            elif demangled[index : index + 2] == '::':
                input = output = '::'
            elif character in tokens:
                input, output = character, tokens[character]
            else:
                input, output = character, '$H{:02x}$'.format(ord(character) & 0xff)
            index, _ = index + len(input), result.append(output)
        return ''.join(result)

    @classmethod
    def __isolate_prototype_name(cls, declaration):
        '''Return the qualified-name from the demangled function specified by `declaration`.'''
        masked, depth, backtick = [], 0, False
        for character in declaration:
            if backtick:
                masked.append(' ')
                backtick = character != "'"
            elif character == '`':
                masked.append(' ')
                backtick = True
            elif character in {'(', '<', '[', '{'}:
                depth, _ = depth + 1, masked.append(' ')
            elif character in {')', '>', ']', '}'}:
                depth, _ = max(0, depth - 1), masked.append(' ')
            else:
                masked.append(' ' if depth else character)
            continue
        masked = ''.join(masked)

        # the qualified name follows the last top-level calling convention. if
        # none, then only drop a leading access-specifier and storage-class.
        matches = [match for match in cls._PROTOTYPE_CONVENTION.finditer(masked)]
        if matches:
            name = declaration[matches[-1].end():].strip()
        else:
            name = cls._PROTOTYPE_PREFIX.sub('', declaration).strip()
        return name or declaration

    @classmethod
    def __mask_groups(cls, text, remove=False):
        '''Blank the delimiters and contents of any nested group or backtick span in `text`, or delete them when `remove` is true, preserving only its top-level structure.'''
        masked, depth, backtick = [], 0, False
        for character in text:
            grouped = True
            if backtick:
                backtick = character != "'"
            elif character == '`':
                backtick = True
            elif character in {'(', '<', '[', '{'}:
                depth += 1
            elif character in {')', '>', ']', '}'}:
                depth = max(0, depth - 1)
            elif depth:
                pass
            else:
                grouped = False

            # keep the top-level characters, blanking or dropping grouped ones.
            if not grouped:
                masked.append(character)
            elif not remove:
                masked.append(' ')
            continue
        return ''.join(masked)

    @classmethod
    def __encode_prototype(cls, declaration):
        '''Encode the specified named function `declaration` as its qualified name.'''
        stripped = declaration.strip()

        # if the entire declaration is wrapped in a backtick group, unwrap it.
        close = cls.__match_backtick(stripped, 0) if stripped[:1] == '`' else -1
        if close == len(stripped) - 1:
            unwrapped = stripped[1 : close].strip()
        else:
            unwrapped = stripped

        # a named prototype must have a top-level calling convention. abstract
        # function types (which have no name) are left for the general encoder.
        if not cls._PROTOTYPE_CONVENTION.search(cls.__mask_groups(unwrapped)):
            return ''

        # find the top-level parameter group exactly as `parsable` does.
        _, tree, _ = token.parse(unwrapped, cls._TOKENS)
        left, right = extract.enclosure(unwrapped, (), tree.get(None, []), group='()', exclude=cls._EXCEPTION_SPECIFICATION)
        if left >= right:
            return ''

        # isolate the qualified name and verify that no residual return-type or
        # specifier token survives at the top level after removing the groups.
        stripped = unwrapped[:left].rstrip()
        isolated = cls.__isolate_prototype_name(stripped)
        if isolated and ' ' not in cls.__mask_groups(isolated, remove=True):
            return cls.__encode_qualified_name(isolated)
        return ''

    @classmethod
    def __match_backtick(cls, demangled, start):
        '''Return the index of the closing backtick from the specified `demangled` string at `start`.'''
        depth, index, length = 0, start, len(demangled)
        while index < length:
            character = demangled[index]
            if character == '`':
                depth += 1
            elif character == "'" and depth > 1:
                depth -= 1
            elif character == "'" and depth > 0:
                return index
            index += 1
        return -1

    @classmethod
    def __backtick(cls, group):
        '''Resolve the demangled backtick `group` into a parsable slug.'''
        table = cls.__backticks__
        if group in table:
            slug = table[group]
            return '${:s}$'.format(slug) if slug in cls.__backtick_slugs__ else slug

        # match a known backtick-prefix and encode whatever payload follows it.
        for key in cls.__backtick_prefixes:
            if group.startswith(key):
                payload = group[len(key):]
                payload = payload[:-1] if payload.endswith("'") else payload
                return table[key] + cls.encode(payload) if payload else table[key]
            continue

        # no known prefix matched, so unwrap the group and encode its contents,
        # where a bare number is the index of a local scope rather than a name.
        inner = group[+1 : -1] if group.startswith('`') and group.endswith("'") else group
        if inner.isdigit():
            return 'local_{:s}'.format(inner)
        return cls.__encode_qualified_name(inner)

    @classmethod
    def decode(cls, identifier):
        '''Decode the encoded string specified by `identifier` back to its unmangled name.'''
        result, index, length = [], 0, len(identifier)
        tokens = {'tp': '<', 'TP': '>', 'A': '<', 'a': '>', 'C': ',', 'S': '$'}
        while index < length:
            if identifier[index] != '$':
                index, _ = index + 1, result.append(identifier[index])
                continue

            # interpret the marker delimited by the surrounding "$" characters.
            close = identifier.find('$', index + 1)
            code = identifier[index + 1 : close]
            if close <= index:
                next, output = index + 1, '$'
            elif close == index + 1:
                next, output = close + 1, '$'
            elif code == 'tn':
                piece, after = cls.__decode_general_type(identifier, index)
                next, output = (index + 1, '$') if not piece else (after, piece)
            elif code in tokens:
                next, output = close + 1, tokens[code]
            elif code == 'P':
                stop = identifier.find('$p$', close)
                if stop < 0:
                    numbers, index_output = [], (index + 1, '$')
                else:
                    numbers = cls.__decode_displacements(identifier[index : stop + len('$p$')])
                    index_output = stop + len('$p$'), '({:s})'.format(', '.join('{:d}'.format(number) for number in numbers))
                next, output = index_output
            elif code[:1] == 'H' and len(code) == 3:
                selected = code[1:]
                if selected.translate(cls._HEXDIGITS) == selected:
                    next_output = close + 1, chr(int(selected, 16))
                else:
                    next_output = index + 1, '$'
                next, output = next_output
            elif code[:2] == 'fn':
                piece, after = cls.__decode_general_type(identifier, index)
                next, output = (after, piece) if piece else (index + 1, '$')
            elif code[:2] == 'pr':
                piece, after = cls.__decode_prototype(identifier, index)
                next, output = (after, piece) if piece else (index + 1, '$')
            elif code in ('FN', 'PR', 'TN'):
                next, output = close + 1, ''
            elif code in cls.__backtick_templates__:
                template, rest = cls.__backtick_templates__[code], identifier[close + 1:]
                if rest.startswith('$P$'):
                    stop = identifier.find('$p$', close + 1)
                    numbers = cls.__decode_displacements(identifier[close + 1 : stop + len('$p$')]) if stop >= 0 else ()
                    payload, after = ', '.join('{:d}'.format(number) for number in numbers), (stop + len('$p$') if stop >= 0 else close + 1)
                elif rest.startswith('$bg$'):
                    stop = identifier.find('$BG$', close + 1)
                    payload = cls.decode(identifier[close + 1 + len('$bg$') : stop]) if stop >= 0 else ''
                    after = stop + len('$BG$') if stop >= 0 else close + 1
                else:
                    payload, after = '', close + 1
                filled = template.replace('{}', '{' + payload + '}', 1) if '{}' in template else template.replace('()', '(' + payload + ')', 1)
                next, output = after, filled
            elif code in cls.__backtick_slugs__:
                next, output = close + 1, cls.__backtick_slugs__[code]
            else:
                next, output = index + 1, '$'
            index, _ = next, result.append(output)
        return ''.join(result)

    @classmethod
    def __stripped(cls, string):
        '''Strip all prefixes and suffixes that are unrelated to the unmangled `string`.'''
        return name.stripped(string)

    @classmethod
    def __split_namespace(cls, tree, string, range=()):
        '''Split the given `range` of the "::"-delimited `string` using the specified parse `tree`.'''
        splitted = token.split(string, range, tree.get(None, []), {'::'})
        iterable = itertools.chain(*(token.segments(range) for range, _ in splitted))
        return [string[left : right] for left, right in iterable]

    @classmethod
    def __parameter_arity(cls, tree, string, range=()):
        '''Use the specified `tree` to return the number of parameters from the given `range` of `string`.'''
        left, right = range if isinstance(range, tuple) and range else (0, len(string))
        inner = string[left + 1 : right - 1].strip()
        if inner and inner != 'void':
            pieces = extract.parameters(tree, string, range)
            return sum(1 for (left, right), _ in pieces if string[left : right].strip())
        return 0

    @classmethod
    def __operator_map(cls, operator, terminal, mangled=''):
        '''Return the label for the specified `operator` or `terminal` if no operator was provided, using the displacements from the `mangled` string.'''
        kind, identifier = operator
        if kind in {'constructor', 'destructor'}:
            return cls.__operators__[kind]
        elif kind == 'cast':
            stripped = terminal.strip()
            if stripped.startswith('operator_cast'):
                return cls.encode(stripped)
            trimmed = stripped[len('operator'):].strip() if stripped.startswith('operator') else stripped
            substituted = re.sub(r'(?:\s+(?:const|volatile)|\s*&&?|\s*__ptr\d+)+$', '', trimmed).strip()
            result = "operator_cast_{:s}".format(cls.encode(substituted)) if substituted else 'operator_cast'
        elif kind in {'operator', 'template-operator'}:
            result = identifier or "operator_{:s}".format(cls.encode(terminal))
        elif (kind, identifier) == ('special', 'rtti'):
            return cls.__rtti_map(terminal, mangled)
        elif kind in {'special'}:
            match = re.search(r'\{[^{}]*\}', terminal) or re.search(r"'[^']+'", terminal)
            matched = terminal[1 + match.start() : match.end() - 1] if match else ''
            if identifier in cls.__backtick_templates__:
                return '${:s}$$bg${:s}$BG$'.format(identifier, cls.encode(matched))
            base = identifier or cls.encode(terminal)
            result = "{:s}{:s}".format(base, cls.encode(matched))
        else:
            return ''
        return result

    @classmethod
    def __rtti_map(cls, terminal, mangled=''):
        '''Return the encoded identifier for the specified RTTI `terminal` using the displacements from the `mangled` string.'''
        match  = re.search(r"`([^`']*)'", terminal)
        prefix = terminal[:match.start()].strip() if match else ''
        label  = match.group(1) if match else terminal
        if re.search(r'[Bb]ase [Cc]lass [Dd]escriptor at', label):
            res = '$rtti_base_descriptor_$' + cls.__encode_displacements(cls.displacements(mangled))
        else:
            res = cls.__operators__.get(label, 'rtti')
        return '::'.join([cls.encode(prefix), res]) if prefix else res

    @classmethod
    def __itanium_special_map(cls, label, name, mangled=''):
        '''Return the encoded `label` for the itanium `mangled` symbol or the operator specified by `name`.'''
        match = cls._ITANIUM_SPECIAL.match(name) if name else None
        matched = match.group(1).strip() if match else None
        if not matched:
            packed = mangled or name or ''
            checksum = zlib.crc32(packed.encode('utf-8', 'replace')) & 0XFFFFFFFF
            return '{:s}_{:08x}'.format(label or 'special', checksum)

        # if we matched a special, then parse it and split out the namespace.
        _, tree, _ = token.parse(matched, cls._TOKENS)
        names = cls.__split_namespace(tree, matched, ())
        if not names:
            return label or 'special'

        # now we can reattach the label to the namespace we split up.
        iterable = map(cls.encode, names)
        return '::'.join(filter(None, itertools.chain(iterable, [label or 'special'])))

    @classmethod
    def __qualified_name(cls, name, operator, scheme, mangled=''):
        '''Return the encoded qualified `name` and `operator` for the specified `scheme` targeting the given `mangled` symbol.'''
        local = cls.local(mangled) if mangled else ()

        # if we didn't find a local-scope or an operator, then encode the name.
        if not local and not operator:
            return cls.__encode_qualified_name(name)

        # try and unpack the operator and figure out the enclosing name.
        kind, label = operator or ('', '')
        if local and kind in {'', 'plain'}:
            index, enclosing, leaf = local
            return '::'.join([cls.parsable(enclosing), 'local_{:d}'.format(index), cls.__encode_qualified_name(leaf)])

        # otherwise fall back to encoding the name if there is no operator.
        if not operator:
            return cls.__encode_qualified_name(name)

        # figure out how to process the qualified name for the given operator.
        elif kind in ('plain', 'template-function'):
            return cls.__encode_qualified_name(name)

        # if it's a special itanium operator, then we're in the wrong function.
        elif (scheme, kind) == ('itanium', 'special'):
            return cls.__itanium_special_map(label, name, mangled)

        # otherwise, we go ahead and parse the name out of what we've got.
        _, tree, _ = token.parse(name, cls._TOKENS)
        split = cls.__split_namespace(tree, name, ())
        if kind == 'cast':
            iterable = (index for index, name in enumerate(split) if re.match(r'operator\b', name.strip()))
            boundary = next(iterable, None)
            iterable = itertools.chain(split[:boundary], ['::'.join(split[boundary:])])
            names = [name for name in iterable]
        else:
            names = split
        terminal = names[-1] if names else name

        # then we map it into a label that we can actually parse.
        label = cls.__operator_map(operator, terminal, mangled)
        if not label:
            return cls.encode(name)

        # if there aren't any name components, then return just the label.
        elif not names[:-1]:
            return label

        # replace the trailing name from our names with the label.
        iterable = map(cls.__encode_qualified_name, names[:-1])
        return '::'.join(itertools.chain(iterable, [label]))

    @classmethod
    def __discriminator(cls, parameter, arity):
        '''Return the encoded `parameter` for the specified `arity`.'''
        res = parameter.encode('utf-8', 'replace')
        checksum = zlib.crc32(res) & 0XFFFFFFFF
        typecodes = cls.__encode_parameters(parameter)
        if typecodes:
            return '$O${:d}_{:08x}${:s}$o$'.format(arity, checksum, typecodes)
        return '$O${:d}_{:08x}$o$'.format(arity, checksum)

    @classmethod
    def __type_groups(cls, tree, string, range=(), groups='()'):
        '''Return a list of the segments from the given `range` of `string` and parsed `tree` that are cuddled by the specified `groups`.'''
        start, stop = range if isinstance(range, tuple) and range else (None, len(string))
        result, groups = [], set(groups) if isinstance(groups, types.unordered) else {groups}
        for left, right in tree.get(start, []):
            if string[left : left + 1] + string[right - 1 : right] in groups:
                result.append((left, right))
            continue
        return sorted(result)

    @classmethod
    def __type_split(cls, tree, string, range=(), separators=','):
        '''Use the given `tree` to split the segments from the given `range` of `string` with the specified `separators`.'''
        start, stop = range if isinstance(range, tuple) and range else (None, len(string))
        left, right = (0, stop) if start is None else (1 + start, stop - 1)
        separators = set(separators) if isinstance(separators, types.unordered) else {separators}

        # split the range into its segments and collect each as a substring.
        result = []
        for (left, right), _ in token.split(string, (left, right), tree.get(start, []), separators):
            result.append(string[left : right])
        return result

    @classmethod
    def __encode_qualified_name(cls, name):
        '''Encode a qualified `name`, structurally encoding any component that is a template-id.'''
        encoded = cls.__encode_prototype(name)
        if encoded:
            return encoded

        # not a named prototype, so split it into its scope-separated parts.
        _, tree, _ = token.parse(name, cls._TOKENS)
        components = cls.__split_namespace(tree, name, ())
        if not components:
            return cls.encode(name)

        # encode each component, structurally encoding any that is a template.
        result = []
        for component in components:
            encoded = cls.encode(component)
            code = cls.__encode_general_type(component.strip()) if '<' in component else ''
            result.append(code or encoded)
        return '::'.join(result)

    @classmethod
    def __encode_parameter_type(cls, text):
        '''Encode the parameter type specified by `text` into its corresponding code.'''
        return cls.__encode_general_type(text, False)

    @classmethod
    def __encode_template_type(cls, text):
        '''Encode the template type specified by `text` into its corresponding code.'''
        return cls.__encode_general_type(text, True)

    @classmethod
    def __encode_general_type(cls, text, template=False):
        '''Encode the general type specified by `text` into its corresponding code, as a template argument if `template` is true.'''
        Fsafe_characters = functools.partial(operator.contains, cls._SAFE | {':'})
        normalized = ' '.join(text.split())

        # first split out the worthless tokens using a regex.
        normalized = ' '.join(cls._ELABORATED.sub('', normalized).split())
        if not normalized:
            return '$_$' if template else ''
        elif normalized == '...':
            return '$___$'
        elif template and cls._INTEGER_LITERAL.match(normalized):
            value = int(normalized)
            if value < 0:
                return "$nt{:s}$".format("m{:d}".format(-value))
            return "$nt{:s}$".format("{:d}".format(+value))
        elif template and normalized == 'nullptr':
            return '$np$'

        # next we'll parse the normalized string and split out all the groups.
        _, tree, _ = token.parse(normalized, cls._TYPE_TOKENS)
        parentheses = cls.__type_groups(tree, normalized, groups='()')
        arrays = cls.__type_groups(tree, normalized, groups='[]')
        angles = cls.__type_groups(tree, normalized, groups='<>')

        # if we found any arrays, then we need to extract their dimensions.
        if arrays:
            dimensions, (start, stop) = [], arrays[0]
            for left, right in arrays:
                inner = normalized[left + 1 : right - 1]
                if not inner.isdigit():
                    return ''
                dimensions.append(int(inner))

            # first check for any declarations from the array.
            declarators = [(left, right) for left, right in parentheses if right <= start]
            if declarators:
                left, right = declarators[-1]
                declarator = normalized[left + 1 : right - 1]

                # count the asterisks for the number of pointers, and determine
                # the reference type that we will use for encoding the array.
                pointers = declarator.count('*')
                if '&&' in declarator:
                    reference = 'r'
                elif '&' in declarator:
                    reference = 'l'
                else:
                    reference = ''
                point = left

            # if there were no declarators, then start at the very beginning.
            else:
                point, reference, pointers = start, '', 0

            # strip the normalized string and encode the element type.
            stripped = normalized[:point].strip()
            element = cls.__encode_parameter_type(stripped) if stripped else None
            if not element:
                return ''

            # connect all of the code components into the final encoded array.
            prefix = itertools.chain('P' * pointers, {'': '', 'l': 'R', 'r': 'RR'}[reference])
            arraycodes = ("$ar{:d}$".format(dimension) for dimension in dimensions)
            refcode = {'': '', 'l': 'R', 'r': 'RR'}[reference]
            return ''.join(itertools.chain(['P' * pointers, refcode], arraycodes, [element]))

        # if we found any parentheses, then we have a function of some sort.
        if parentheses:
            encoded = cls.__encode_prototype(normalized)
            if encoded:
                return encoded
            start, stop = parentheses[-1]

            # get the declarator from the segment for tracking the parentheses.
            range = left, right = parentheses[-2] if len(parentheses) >= 2 else (start, start)
            declarator = '' if operator.eq(*range) else normalized[1 + left : right - 1]

            # if there is any asterisks or ampersands in the declarator, then
            # grab the numbers so that we can map them into actual codes.
            if '*' in declarator or '&' in declarator:
                reference = 'r' if '&&' in declarator else ('l' if '&' in declarator else '')
                const = 1 if re.search(r'\bconst\b', declarator) else 0
                pointer = declarator.count('*')
                point = left

            # otherwise, use some empty defaults for the parameters.
            else:
                reference = ''
                const = 0
                pointer = 0
                point = start

            # fold the calling convention and the method's trailing qualifiers.
            match = cls._PROTOTYPE_CONVENTION.search(declarator)
            convention = cls._CONVENTION_SPELL.get(match.group(0), '') if match else ''
            trailing = normalized[stop:]

            # map the cv-qualifiers to codes.
            cvrefcodes = []
            if re.search(r'\bconst\b', trailing):
                cvrefcodes.append('K')
            if re.search(r'\bvolatile\b', trailing):
                cvrefcodes.append('V')

            # map the ref-qualifiers to codes.
            if trailing.rstrip().endswith('&&'):
                cvrefcodes.append('RR')
            elif trailing.rstrip().endswith('&'):
                cvrefcodes.append('R')

            # then we can collect them.
            methodcvref = ''.join(cvrefcodes)

            # strip the normalized string and encode it as a parameter type.
            stripped = normalized[:point].strip()
            result = cls.__encode_parameter_type(normalized[:point]) if stripped else ''
            if not result:
                return ''

            # grab the string inside the parentheses, and then split each
            # parameter out of it so that we can access its individual pieces.
            parameters, last = [], parentheses[-1]
            pieces = cls.__type_split(tree, normalized, last, separators=',')

            # if there is only one element and it's a void, then emit its code.
            if len(pieces) == 1 and pieces[0] in {'', 'void'}:
                refcode = {'': '', 'l': 'R', 'r': 'RR'}[reference]
                prefix = itertools.chain('K' if const else '', ['P' * pointer, refcode])
                fncodes = "$fn{:d}{:s}{:s}$".format(1, convention, methodcvref)
                return ''.join(itertools.chain(prefix, [fncodes], result, parameters, ['$FN$']))

            # gather all the parameters, encoding each one, and appending it.
            parameters = []
            for piece in pieces:
                code = cls.__encode_parameter_type(piece)
                if not code:
                    return ''
                parameters.append(code)

            # now we can combine all the parameters into an encoded function.
            refcode = {'': '', 'l': 'R', 'r': 'RR'}[reference]
            prefix = itertools.chain('K' if const else '', 'P' * pointer, [refcode])
            fncode = "$fn{:d}{:s}{:s}$".format(1 + len(parameters), convention, methodcvref)
            return ''.join(itertools.chain(prefix, [fncode], result, parameters, ['$FN$']))

        # if we found any angles, then we have a template specifier to do.
        if angles:
            start, stop = angles[0]
            name, parameters, post = normalized[:start], normalized[start + 1 : stop - 1], normalized[stop:]
            if re.sub(r'[*&\s]', '', cls._TYPECODE_QUALIFIERS.sub('', post)):
                return ''

            qualifiers = ' '.join([name, post])
            const = 1 if re.search(r'\bconst\b', qualifiers) else 0
            volatile = 1 if re.search(r'\bvolatile\b', qualifiers) else 0

            # strip the whitespace from the text following our templates, and
            # then use it to figure out what type of reference it is, if any.
            stripped = post.rstrip()
            if stripped.endswith('&&'):
                reference = 'r'
            elif stripped.endswith('&'):
                reference = 'l'
            else:
                reference = ''

            # now we'll go ahead and count the pointers.
            pointer = post.count('*')
            name = ' '.join(cls._TYPECODE_QUALIFIERS.sub(' ', name).split())

            # if there is no name or it has invalid characters, then abort.
            if not name:
                return ''
            elif not all(map(Fsafe_characters, name)):
                return ''

            # gather all of the arguments, encoding each one, and appending it.
            arguments, first = [], angles[0]
            for argument in cls.__type_split(tree, normalized, first, separators=','):
                if not argument.strip():
                    continue

                # encode each template-argument, aborting the type if any fail.
                code = cls.__encode_template_type(argument) if argument.strip() else '$_$'
                if not code:
                    return ''
                arguments.append(code)

            # now we can combine all the arguments into an encoded template.
            refcode = {'': '', 'l': 'R', 'r': 'RR'}[reference]
            prefix = itertools.chain('K' if const else '', 'V' if volatile else '', ['P' * pointer, refcode])
            namecode = ['$tn$', cls.encode(name)]
            anglecode = "$tp{:d}$".format(len(arguments))
            closing = ['$TN$'] if not arguments else ['$TP$', '$TN$']
            return ''.join(itertools.chain(prefix, namecode, [anglecode], arguments, closing))

        # otherwise, we got a scalar or a name and just need to extract it. we
        # take the trailing decorations, and extract the individual segments.
        declaration, decorations = extract.pointer(normalized, (), tree.get(None, []))
        (start, stop), _ = declaration
        decoration = [normalized[left : right] for left, right in decorations]

        # now we can count the qualifiers, pointers, and references.
        const = 1 if 'const' in decoration else 0
        volatile = 1 if 'volatile' in decoration else 0
        pointer = decoration.count('*')
        ampersand = decoration.count('&')

        # use the ampersand count to figure out what type of reference it is.
        if ampersand >= 2:
            reference = 'r'
        elif ampersand == 1:
            reference = 'l'
        else:
            reference = ''

        # split the qualifiers and then join it back together with spaces.
        scalar = normalized[start : stop]
        base = ' '.join(cls._TYPECODE_QUALIFIERS.sub(' ', scalar).split())

        # calculate the reference code and the scalar prefix.
        refcode = {'': '', 'l': 'R', 'r': 'RR'}[reference]
        prefix = itertools.chain('K' if const else '', 'V' if volatile else '', ['P' * pointer, refcode])

        # if the type can map directly to a type code, then do it.
        if base in cls._TYPECODE_SPELL:
            return ''.join(itertools.chain(prefix, [cls._TYPECODE_SPELL[base]]))

        # otherwise, if the name has valid characters, use the name markers.
        elif base and all(map(Fsafe_characters, base)):
            return ''.join(itertools.chain(prefix, ['$tn$', cls.encode(base), '$TN$']))
        return ''

    @classmethod
    def __encode_parameters(cls, parameter):
        '''Encode the parameter types in the raw inner `parameter` text into typecodes.'''
        stripped = parameter.strip()
        if not stripped:
            return ''
        elif stripped == 'void':
            return ''

        # split the parameter string into its ","-separated components, and
        # then encode the type of each parameter into the correct type code.
        result, (_, tree, _) = [], token.parse(parameter, cls._TYPE_TOKENS)
        for piece in cls.__type_split(tree, parameter, separators=','):
            code = cls.__encode_parameter_type(piece)
            if not code:
                return ''
            result.append(code)
        return ''.join(result)

    @classmethod
    def __encode_displacements(cls, numbers):
        '''Encode a sequence of integer `numbers` as a compact, parser-safe displacement group.'''
        fields = []
        for number in numbers:
            if number < 0:
                fields.append('m{:d}'.format(-number))
            else:
                fields.append("{:d}".format(+number))
            continue
        return '$P$' + '_'.join(fields) + '$p$'

    @classmethod
    def __decode_marker(cls, codes, index):
        '''Find the marker in the specified `codes` from the given `index`.'''
        close = codes.find('$', index + 1)
        if close < 0:
            return '', len(codes)
        return codes[index + 1 : close], close + 1

    @classmethod
    def __decode_qualifiers(cls, codes, index):
        '''Decode the qualifiers from the specified type `codes` at the given `index`.'''
        length = len(codes)
        const = 1 if index < length and codes[index] == 'K' else 0
        index = index + const
        volatile = 1 if index < length and codes[index] == 'V' else 0
        index = index + volatile

        # count the number of pointers that were encoded.
        pointer = 0
        while index < length and codes[index] == 'P':
            pointer, index = pointer + 1, index + 1

        # figure out the reference type, then return everything we've decoded.
        if codes[index : index + 2] == 'RR':
            reference, index = '&&', index + 2
        elif index < length and codes[index] == 'R':
            reference, index = '&', index + 1
        else:
            reference = ''
        return (const, volatile, pointer, reference), index

    @classmethod
    def __decode_parameter_type(cls, codes, index):
        '''Decode the parameter type in `codes` from the given `index`.'''
        return cls.__decode_general_type(codes, index, False)

    @classmethod
    def __decode_template_type(cls, codes, index):
        '''Decode the template type in `codes` from the given `index`.'''
        return cls.__decode_general_type(codes, index, True)

    @classmethod
    def __decode_general_type(cls, codes, index=0, template=False):
        '''Decode the general type in `codes` from the given `index`.'''
        length = len(codes)

        # decode an ellipsis, an empty template slot, or a literal argument.
        if codes[index : index + 5] == '$___$':
            return '...', index + 5
        elif codes[index : index + 4] == '$__$':
            return '...', index + 4
        elif codes[index : index + 3] == '$_$':
            return '', index + 3
        elif codes[index : index + 4] == '$np$':
            return 'nullptr', index + 4
        elif codes[index : index + 3] == '$nt':
            marker, index = cls.__decode_marker(codes, index)
            body = marker[2:]
            value = -int(body[1:]) if body[:1] == 'm' else int(body)
            return "{:d}".format(value), index

        # read the leading qualifiers before we figure out the core type.
        (const, volatile, pointer, reference), index = cls.__decode_qualifiers(codes, index)
        decoration = ['*' * pointer, reference]
        prefix = ['const ' if const else '', 'volatile ' if volatile else '']
        suffix = " {:s}".format(''.join(decoration)) if any(decoration) else ''

        # if nothing follows the qualifiers, then there is no type to decode.
        if index >= length:
            return '', index

        # check if it's a regular type, and then go ahead and decode it.
        elif codes[index] != '$':
            width = 2 if codes[index] in {'_', 's', 'u', 'c'} else 1
            if codes[index : index + width] in cls._TYPECODE_UNSPELL:
                coded = codes[index : index + width]
                spelled = cls._TYPECODE_UNSPELL[coded]
                return ''.join(itertools.chain(prefix, spelled, [suffix])), index + width
            return '', index + width

        # otherwise, read the marker so that we can figure it out.
        marker, index = cls.__decode_marker(codes, index)

        # the "$tn$" marker is an arbitrary name that could include a template
        # specifier, so scan for both its template marker and trailing marker.
        if marker == 'tn':
            templateposition = codes.find('$tp', index)
            nameposition = codes.find('$TN$', index)
            if nameposition < 0 and templateposition < 0:
                return '', length
            elif templateposition < 0:
                name = cls.decode(codes[index : nameposition])
                index = nameposition + len('$TN$')
                return ''.join(itertools.chain(prefix, [name, suffix])), index
            elif 0 <= nameposition < templateposition:
                name = cls.decode(codes[index : nameposition])
                index = nameposition + len('$TN$')
                return ''.join(itertools.chain(prefix, [name, suffix])), index

            name = cls.decode(codes[index : templateposition])
            marker, index = cls.__decode_marker(codes, templateposition)
            count = int(marker[2:]) if marker[2:].isdigit() else 0

            # decode each of the template arguments.
            arguments = []
            for item in range(count):
                argument, index = cls.__decode_template_type(codes, index)
                if not argument:
                    return '', index
                arguments.append(argument)

            # consume the closing "$TP$", then the name envelope's "$TN$".
            if count > 0:
                marker, index = cls.__decode_marker(codes, index)
            if codes[index : index + len('$TN$')] == '$TN$':
                index += len('$TN$')
            name = "{:s}<{:s}>".format(name, ', '.join(arguments))
            return ''.join(itertools.chain(prefix, [name, suffix])), index

        # if we got the "$fn" marker, then this is just a function type, and
        # the marker holds the number of parameters that we'll need to decode.
        elif marker[:2] == 'fn':
            body = marker[2:]

            # consume the integers so we can decode the number of parameters.
            digits = 0
            while digits < len(body) and body[digits].isdigit():
                digits += 1
            count = int(body[:digits]) if digits else 0
            trailer = body[digits:]
            convention = trailer[:1] if trailer[:1].islower() else ''
            cvref = trailer[len(convention):]

            # a function type always has a result that comes first.
            result, index = cls.__decode_parameter_type(codes, index)
            if not result:
                return '', index

            # then we can decode each of the parameters that follow it.
            parameters = []
            for item in range(count - 1):
                parameter, index = cls.__decode_parameter_type(codes, index)
                if not parameter:
                    return '', index
                parameters.append(parameter)

            # scan for the next marker within the specified codes.
            marker, index = cls.__decode_marker(codes, index)

            # glue the parameter types back together and return them.
            keyword = cls._CONVENTION_UNSPELL.get(convention, '')
            declarator = []
            declarator.append("{:s} ".format(keyword) if keyword else '')
            declarator.append('*' * pointer)
            declarator.append(' const' if const else '')
            declarator.append(reference)
            wrapped = "({:s})".format(''.join(declarator)) if any(declarator) else ''

            # now we get the cv-qualifiers and ref-qualifiers.
            suffixes = []
            if 'K' in cvref:
                suffixes.append(' const')
            if 'V' in cvref:
                suffixes.append(' volatile')
            if 'RR' in cvref:
                suffixes.append(' &&')
            elif 'R' in cvref:
                suffixes.append(' &')
            return "{:s} {:s}({:s}){:s}".format(result, wrapped, ', '.join(parameters), str().join(suffixes)), index

        # if we encounter the "$ar" marker, then we have a multidimensional
        # array that we'll need to extract the dimensions from, one per marker.
        elif marker[:2] == 'ar':
            dimensions = [marker[2:]]
            while codes[index : index + 3] == '$ar':
                marker, index = cls.__decode_marker(codes, index)
                dimensions.append(marker[2:])

            # decode the element type that follows the array dimensions.
            element, index = cls.__decode_parameter_type(codes, index)
            if not element:
                return '', index

            # the qualifiers are for the declarator that is cuddling the array.
            declarator = ['*' * pointer, reference]
            wrapped = "({:s})".format(''.join(declarator)) if any(declarator) else ''
            brackets = ''.join("[{:s}]".format(dimension) for dimension in dimensions)
            return "{:s} {:s}{:s}".format(element, wrapped, brackets), index
        return '', index

    @classmethod
    def __decode_parameters(cls, codes):
        '''Decode the specified type `codes` into a list of parameter types.'''
        result, index, length = [], 0, len(codes)
        while index < length:
            piece, index = cls.__decode_parameter_type(codes, index)
            if not piece:
                return ''
            result.append(piece)
        return result

    @classmethod
    def __decode_displacements(cls, text):
        '''Decode the displacement group in `text` that was produced by ``__encode_displacements``.'''
        if text.startswith('$P$') and text.endswith('$p$'):
            fields = text[len('$P$') : -len('$p$')].split('_')
        else:
            fields = []
        return tuple(-int(field[1:]) if field[:1] == 'm' else int(field) for field in fields)

    @classmethod
    def __degrade_encoding(cls, encoded, discriminator, size):
        '''Collapse the `encoded` string and `discriminator` if larger than the specified `size`.'''
        format, tail = "H{:08x}".format, discriminator

        # define a closure for encoding a matched template group.
        def Fmatch(match):
            '''Encode the template group in the specified `match` into a CRC32.'''
            matched = match.group(1).encode()
            res = zlib.crc32(matched) & 0xFFFFFFFF
            return '$V${:08x}$v$'.format(res)

        # recursively collapse a template group by encoding it with `Fmatch`.
        def Fcollapse(text):
            '''Collapse the template groups in the specified `text` by recursively culling them.'''
            pattern = re.compile(r'\$tp\d*\$((?:(?!\$tp\d*\$|\$TP\$).)*)\$TP\$')
            while pattern.search(text):
                text = pattern.sub(Fmatch, text)
            return text

        # if we're within the given size, then we can just return it.
        if len(encoded) + len(tail) <= size:
            return ''.join([encoded, tail])

        # now we can go and strip out the typecodes to try and meet the size.
        tail = cls._STRIP_TYPECODES.sub(r'\1$o$', tail)
        if len(encoded) + len(tail) <= size:
            return ''.join([encoded, tail])

        # we're not within the size, so we need to collapse the encoding.
        length, encoded = len(format(0)), Fcollapse(encoded)
        room = size - len(tail)
        if room >= len(encoded):
            return encoded + tail
        elif room >= length:
            res = zlib.crc32(encoded.encode()) & 0xFFFFFFFF
            suffix = encoded[length - room:]
            return ''.join([format(res), suffix if room > length else '', tail])
        elif room > 0:
            suffix = encoded[-room:]
            return suffix + tail
        return tail

    __demangle_name_flags__ = functools.reduce(operator.or_, (getattr(idaapi, attribute, 0) for attribute in ['MNG_IGN_JMP' , 'MNG_NODEFINIT' , 'MNG_ZPT_SPACE' , 'MNG_SHORT_S' , 'MNG_SHORT_U']), 0)
    __demangle_declaration_flags__ = {
        'microsoft': functools.reduce(operator.or_, (getattr(idaapi, attribute, 0) for attribute in ['MNG_ZPT_SPACE', 'MNG_NOCLOSUR', 'MNG_NOUNALG', 'MNG_NOMANAGE', 'MNG_NOPTRTYP']), 0),
        'itanium':   idaapi.MNG_ZPT_SPACE,
    }
    __demangle_declaration_flags__['msvc'] = __demangle_declaration_flags__['microsoft']

    @classmethod
    def parsable(cls, symbol, size=0):
        '''Transform the given `symbol` to the required characters up to the maximum `size` for it to be parsable without complaints.'''
        scheme = name.scheme(symbol) if symbol else None
        is_mangled = scheme in {'microsoft', 'msvc', 'itanium'}

        # Select the demangle flags for this symbol's mangling scheme so that
        # we can encode it predictably, regardless of how it is displayed.
        name_flags = cls.__demangle_name_flags__
        declaration_flags = cls.__demangle_declaration_flags__.get(scheme, cls.__demangle_declaration_flags__['microsoft'])

        # Unmangle the symbol to get its name, and figure out whether it's an
        # operator and the kind of operator that it is, along with its label.
        unmangled_name = name.demangle(symbol, name_flags) if is_mangled else None
        decoded = name.operator(symbol) if is_mangled else ()
        kind, label = decoded if decoded else ('', None)
        operator_info = (kind, cls.__operators__.get(label)) if decoded else ()

        # Now that we have the unmangled name and we know if the symbol is
        # mangled, we figure out the signature for the symbol and parse it.
        res = name.demangle(symbol, declaration_flags) if is_mangled else None
        signature = res or symbol or ''
        _, tree = name.parse(signature, cls._TOKENS)

        # Extract the trailing parameters if we found any. We need to exclude
        # any exception specification that might otherwise get in the way.
        range = extract.enclosure(signature, (), tree.get(None, []), group='()', exclude=cls._EXCEPTION_SPECIFICATION) if signature else (0, 0)
        left, right = range
        parameters = '' if operator.eq(*range) else signature[1 + left : right - 1]

        # If we couldn't demangle a name, we need to fall back to something.
        if not unmangled_name:
            stripped = signature[:left].rstrip() if parameters else signature
            unmangled_name = cls.__isolate_prototype_name(stripped)
        if not unmangled_name:
            unmangled_name = name.stripped(symbol) if is_mangled else (symbol or '')

        # Now we can encode the fully-qualified name including the transformed
        # operator, falling back to the specified symbol if nothing else works.
        encoded = cls.__qualified_name(unmangled_name, operator_info, scheme, symbol)
        local = cls.local(symbol) if is_mangled else ()

        # A thunk adornment has displacement offsets that the demangler drops,
        # so we append them as a reversible displacement group to avoid it.
        adjustment = cls.thunk_adjustment(symbol) if is_mangled else ()
        if adjustment and adjustment[0] in cls.__backtick_templates__:
            encoded = '::'.join([encoded, '${:s}$'.format(adjustment[0]) + cls.__encode_displacements(adjustment[1])])

        # Encode a discriminator for a parameter list to distinguish its arity.
        if parameters and not local:
            arity = cls.__parameter_arity(tree, signature, range)
            discriminator = cls.__discriminator(parameters, arity)
            prototype = cls.__prototype(symbol, scheme, encoded, parameters, arity)
        else:
            discriminator = prototype = ''

        # If the encoded result is larger than the requested size, then go
        # ahead and degrade the encoding to make sure that it actually fits.
        result = prototype or encoded + discriminator
        if 0 < size < len(result):
            result = cls.__degrade_encoding(encoded, discriminator, size)
        return result

    @classmethod
    def __encode_prototype_flags(cls, access, storage):
        if not access:
            return ''
        return "{:s}{:s}".format(cls.__ACCESS_CODE.get(access, '0'), cls.__STORAGE_CODE.get(storage, '0'))

    @classmethod
    def __encode_convention(cls, convention):
        return cls._CONVENTION_SPELL.get(convention, '')

    @classmethod
    def __encode_cvref_qualifiers(cls, qualifiers):
        codes = []
        if 'const' in qualifiers:
            codes.append('K')
        if 'volatile' in qualifiers:
            codes.append('V')
        if '&' in qualifiers:
            codes.append('R')
        elif '&&' in qualifiers:
            codes.append('R')
        return ''.join(codes)

    @classmethod
    def __encode_result(cls, mangled, symbol):
        text = mangled.result_type(symbol)
        if not text:
            return (cls._BLANK_RETURN, True) if mangled is cls.itanium else ('', False)
        code = cls.__encode_parameter_type(text)
        return (code, True) if code else ('', False)

    @classmethod
    def __prototype(cls, symbol, scheme, encoded, parameters, arity):
        if scheme not in {'microsoft', 'msvc', 'itanium'}:
            return ''
        namespace = cls.microsoft if scheme in {'microsoft', 'msvc'} else cls.itanium

        # encode the access and storage flags, bailing if the symbol has none.
        flags = cls.__encode_prototype_flags(namespace.access(symbol), namespace.storage(symbol))
        if not flags:
            return ''

        # encode the calling-convention, cv/ref-qualifiers, and result type.
        convention = cls.__encode_convention(namespace.convention(symbol))
        cvref = cls.__encode_cvref_qualifiers(namespace.qualifiers(symbol))
        result_code, encodable = cls.__encode_result(namespace, symbol)

        # encode the parameter types, bailing when an expected one is missing.
        parameter_codes = cls.__encode_parameters(parameters) if encodable else ''
        if not parameter_codes and arity:
            return ''

        # assemble the structural prototype markers around the encoded name.
        count = 1 + arity
        marker = "$fn{:d}{:s}{:s}$".format(count, convention, cvref)
        body = ''.join([marker, result_code, parameter_codes, '$FN$'])
        return ''.join(['$pr{:s}$'.format(flags), encoded, body, '$PR$'])

    @classmethod
    def __split_function_marker(cls, marker):
        matched = cls._FN_MARKER.match(marker)
        if not matched:
            return ()
        return int(matched.group(1)), matched.group(2), matched.group(3)

    @classmethod
    def __find_prototype_function_marker(cls, codes, index):
        depth, index, length = 0, index, len(codes)
        while index < length:
            if codes[index] != '$':
                index += 1
                continue

            # return the outermost function marker, tracking the nesting depth.
            elif codes[index : index + 3] == '$fn' and index + 3 < length and codes[index + 3].isdigit():
                if depth == 0:
                    return index
                depth += 1
                index = codes.find('$', index + 3)

            # descend into a nested general-type marker.
            elif codes[index : index + 4] == '$tn$':
                depth += 1
                index += 3

            # ascend out of a nested general-type marker.
            elif codes[index : index + 4] == '$TN$':
                depth -= 1
                index += 3

            # ascend out of a nested function marker.
            elif codes[index : index + 4] == '$FN$':
                depth -= 1
                index += 3

            # ascend out of a nested template marker.
            elif codes[index : index + 4] == '$TP$':
                depth -= 1
                index += 3

            # skip past an empty-template marker without changing depth.
            elif codes[index : index + 5] == '$tp0$':
                index += 4

            # descend into a nested template marker.
            elif codes[index : index + 3] == '$tp':
                depth += 1
                index = codes.find('$', index + 3)

            # bail out when a marker was left unterminated.
            if index < 0:
                return -1
            index += 1
        return -1

    @classmethod
    def __decode_prototype(cls, codes, index=0):
        if codes[index : index + 3] != '$pr':
            return '', index

        # locate the end of the prototype's flag field.
        close = codes.find('$', index + 3)
        if close < 0:
            return '', index

        # read the encoded flags and advance past them.
        flags = codes[index + 3 : close]
        index = close + 1

        # locate the function marker that begins the signature.
        fn_position = cls.__find_prototype_function_marker(codes, index)
        if fn_position < 0:
            return '', index

        # find the end of the function marker.
        fn_boundary = codes.find('$', fn_position + 3)
        if fn_boundary < 0:
            return '', index

        # split the marker into parameter-count, convention, and qualifiers.
        decoded = cls.__split_function_marker(codes[fn_position + 3 : fn_boundary])
        if not decoded:
            return '', index

        # decode the name that precedes the function marker.
        symbol = cls.decode(codes[index : fn_position])
        count, convention, cvref = decoded
        index = fn_boundary + 1

        # decode the result type unless it was encoded as blank.
        blank = codes[index : index + len(cls._BLANK_RETURN)] == cls._BLANK_RETURN
        result, index = ('', index + len(cls._BLANK_RETURN)) if blank else cls.__decode_parameter_type(codes, index)
        if not blank and not result:
            return '', index

        # decode each parameter type in turn.
        parameter_types = []
        for _ in range(count - 1):
            item, index = cls.__decode_parameter_type(codes, index)
            if not item:
                return '', index
            parameter_types.append(item)

        # consume the closing function and prototype markers.
        index += 4 if codes[index : index + 4] == '$FN$' else 0
        index += 4 if codes[index : index + 4] == '$PR$' else 0

        # render the decoded prototype back into a readable declaration.
        iterable = filter(None, ['const' if 'K' in cvref else '', 'volatile' if 'V' in cvref else ''])
        filtered = [qualifier for qualifier in iterable]
        cvtext = " {:s}".format(' '.join(filtered)) if filtered else ''
        readable = "{:s}({:s}){:s}".format(symbol, ', '.join(parameter_types), cvtext)
        if result and result not in {'void', ''}:
            readable = "{:s} {:s}".format(result, readable)
        return readable, index

    @classmethod
    def unparsable(cls, identifier):
        '''Transform the specified `identifier` back to a readable but completely unparsable string.'''
        length = len(identifier)

        # decode an embedded prototype and splice its readable form in place.
        pr = identifier.find('$pr')
        readable, resume = ('', -1) if pr < 0 else cls.__decode_prototype(identifier, pr)
        if readable:
            rest = cls.unparsable(identifier[resume:]) if 0 <= resume < length else ''
            return identifier[:pr] + readable + rest

        # fall back to a plain decode when there is no operator marker.
        Fmarker = identifier.find('$O$')
        if Fmarker < 0:
            return cls.decode(identifier)

        # decode the name that precedes the operator marker.
        close = identifier.find('$o$', Fmarker + 3)
        symbol = cls.decode(identifier[:Fmarker])

        # decode the operator's parameters and attach them to the name.
        match = cls._DECODE_TYPECODES.search(identifier[Fmarker : close + 3]) if close >= 0 else ()
        parameters = cls.__decode_parameters(match.group(1)) if match else ()
        named = "{:s}({:s})".format(symbol, ', '.join(parameters)) if parameters else symbol

        # recurse over whatever follows once the operator marker is closed.
        if close < 0:
            return ''
        elif close + 3 < length:
            return ''.join([named, cls.unparsable(identifier[close + 3:])])
        return named
