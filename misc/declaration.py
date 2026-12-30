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
    This namespace interacts with a mangled string in various ways. It's primary
    purpose, however, is to support encoding and encoding an unmangled symbol so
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

    # This is our operator table that is used for mapping unparsable operators
    # into ones that take. We try to preserve the semantics for the user.
    __operators__ = {
        'constructor': 'constructor',
        'destructor': 'destructor',

        'string': 'string',
        'typeof': 'typeof',
        'vftable': 'vftable',
        'vbtable': 'vbtable',
        'vtable': 'vftable',
        'vtt': 'vtt',
        'vcall': 'vcall',
        'co_await': 'co_await',

        'RTTI': 'rtti',
        'RTTI Type Descriptor': 'rtti_type_descriptor',
        'RTTI Base Class Array': 'rtti_base_array',
        'RTTI Class Hierarchy Descriptor': 'rtti_hierarchy',
        'RTTI Complete Object Locator': 'rtti_locator',

        'typeinfo': 'typeinfo',
        'typeinfo-name': 'typeinfo_name',
        'guard-variable': 'guard_variable',
        'reference-temporary': 'reference_temporary',
        'construction-vtable': 'construction_vtable',

        'operator new': 'new',
        'operator new[]': 'new_array',
        'operator delete': 'delete',
        'operator delete[]': 'delete_array',
        'placement delete closure': 'placement_delete_closure',
        'placement delete[] closure': 'placement_delete_array_closure',

        'udt returning': 'udt_returning',
        'virtual displacement map': 'vdispmap',
        'copy constructor closure': 'copy_constructor_closure',
        'default constructor closure': 'default_constructor_closure',
        'dynamic atexit destructor for': 'dynamic_atexit_',
        'dynamic initializer for': 'initializer_',
        'scalar deleting destructor': 'scalar_deleting_destructor',
        'vbase destructor': 'vbase_destructor',
        'vector constructor iterator': '__vec_ctor_iter',
        'vector copy constructor iterator': '__vec_copy',
        'vector deleting destructor': '__vec_dtor',
        'vector destructor iterator': '__vec_dtor_iter',
        'vector vbase constructor iterator': '__vec_vbase_ctor_iter',
        'vector vbase copy constructor iterator': '__vec_copy_vb',

        'operator+': 'add',
        'operator+=': 'add_assign',
        'operator&&': 'and',
        'operator=': 'assign',
        'operator&': 'band',
        'operator&=': 'band_assign',
        'operator~': 'bnot',
        'operator|': 'bor',
        'operator|=': 'bor_assign',
        'operator^': 'bxor',
        'operator^=': 'bxor_assign',
        'operator()': 'call',
        'operator<cast>': 'cast',
        'operator,': 'comma',
        'operator--': 'decrement',
        'operator/': 'divide',
        'operator/=': 'divide_assign',
        'operator==': 'equal',
        'operator>': 'greater',
        'operator>=': 'greaterequal',
        'operator++': 'increment',
        'operator<': 'less',
        'operator<=': 'lessequal',
        'operator ""': 'literal',
        'operator""': 'literal',
        'operator*': 'multiply',
        'operator*=': 'multiply_assign',
        'operator!': 'not',
        'operator!=': 'notequal',
        'operator||': 'or',
        'operator->': 'pointer',
        'operator->*': 'pointer_member',
        'operator%': 'remainder',
        'operator%=': 'remainer_assign',
        'operator<<': 'shiftleft',
        'operator<<=': 'shiftleft_assign',
        'operator>>': 'shiftright',
        'operator>>=': 'shiftright_assign',
        'operator<=>': 'spaceship',
        'operator[]': 'subscript',
        'operator-': 'subtract',
        'operator-=': 'subtract_assign',
        'operator?': 'ternary',

        'eh vector constructor iterator': 'eh::__vec_ctor_iter',
        'eh vector copy constructor iterator': 'eh::__vec_copy',
        'eh vector destructor iterator': 'eh::__vec_dtor_iter',
        'eh vector vbase constructor iterator': 'eh::__vec_base_ctor_iter',
        'eh vector vbase copy constructor iterator': 'eh::__vec_copy_vb',

        'local static guard': 'local::static_guard',
        'local static thread guard': 'local::static_thread_guard',
        'local vftable': 'local::vftable',
        'local vftable constructor closure': 'local::vftable_constructor_closure',

        'managed vector constructor iterator': 'managed::__vec_ctor',
        'managed vector copy constructor iterator': 'managed::__vec_copy',
        'managed vector destructor iterator': 'managed::__vec_dtor',
    }

    # A list of tokens to parse out segments from an unmangled name.
    _TOKENS = ['()', '<>', '[]', '{}', "`'", ',', ['::']]
    _TYPE_TOKENS = ['()', '<>', '[]', '{}', "`'", ' ', ',', '*', '&', ['::']]

    # Regular expressions and tables for fixing unparsable operators.
    _ITANIUM_SPECIAL = re.compile(r"^\s*`[^`']* for'(.*)$", re.DOTALL)
    _OPERATOR_GLYPH = re.compile(r"\b({:s})({:s})".format(r'operator\s*', '|'.join(['<=>', '<<=', '>>=', r'->\*', '<<', '>>', '<=', '>=', '->', '<', '>'])))
    _GLYPH_SWAP = {ord('<'): 0x01, ord('>'): 0x02}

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
        'const', 'volatile', '__ptr32', '__ptr64', '__restrict', '__unaligned',
        '__sptr', '__uptr', '__cdecl', '__stdcall', '__thiscall', '__fastcall',
        '__vectorcall', '__clrcall',
    ]
    _TYPECODE_QUALIFIERS = re.compile(r"\b(?:{:s})\b".format('|'.join(__typecode_qualifiers)))

    # strip or decode the matching codes from a mangled name.
    _STRIP_TYPECODES = re.compile(r'^(\$O\$\d+_[0-9a-f]{8})\$.*\$o\$$', re.S)
    _DECODE_TYPECODES = re.compile(r'\$O\$\d+_[0-9a-f]{8}\$(.*)\$o\$\Z', re.S)

    @classmethod
    def encode(cls, text):
        '''Encode the unmangled string from the specified `text` into a parsable identifier.'''
        text = cls._ELABORATED.sub('', text)
        result, index, length = [], 0, len(text)
        tokens = {'<': '$tp$', '>': '$pt$', ',': '$C$', '$': '$S$'}
        while index < length:
            character = text[index]
            if character in cls._SAFE:
                input = output = character
            elif text[index:index + 2] == '::':
                input = output = '::'
            elif character in tokens:
                input, output = character, tokens[character]
            else:
                input, output = character, '$H{:02x}$'.format(ord(character) & 0xff)
            index, _ = index + len(input), result.append(output)
        return ''.join(result)

    @classmethod
    def decode(cls, identifier):
        '''Decode the encoded string specified by `identifier` back to its unmangled name.'''
        result, index, length = [], 0, len(identifier)
        tokens = {'tp': '<', 'pt': '>', 'A': '<', 'a': '>', 'C': ',', 'S': '$'}
        while index < length:
            if identifier[index] != '$':
                index, _ = index + 1, result.append(identifier[index])
                continue
            close = identifier.find('$', index + 1)
            code = identifier[index + 1 : close]
            if close <= index:
                next, output = index + 1, '$'
            elif code in tokens:
                next, output = close + 1, tokens[code]
            elif code[:1] == 'H' and len(code) == 3:
                selected = code[1:]
                if selected.translate(cls._HEXDIGITS) == selected:
                    next_output = close + 1, chr(int(selected, 16))
                else:
                    next_output = index + 1, '$'
                next, output = next_output
            else:
                next, output = index + 1, '$'
            index, _ = next, result.append(output)
        return ''.join(result)

    @classmethod
    def __split_namespace(cls, tree, string, range=()):
        '''Split the given "::"-delimited string using the specified parse `tree`.'''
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
    def __operator_map(cls, operator, terminal):
        '''Return the label for the specified `operator` or `terminal` if no operator was provided.'''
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
            return cls.__rtti_map(terminal)
        elif kind in {'special'}:
            base = identifier or cls.encode(terminal)
            match = re.search(r'\{[^{}]*\}', terminal) or re.search(r"'[^']+'", terminal)
            matched = terminal[1 + match.start() : match.end() - 1] if match else ''
            result = "{:s}{:s}".format(base, cls.encode(matched))
        else:
            result = None
        return result

    @classmethod
    def __rtti_map(cls, terminal):
        '''Return the encoded identifier for the specified RTTI terminal.'''
        match = re.search(r"`([^`']*)'", terminal)
        prefix = terminal[:match.start()].strip() if match else ''
        label = match.group(1) if match else terminal
        offset = re.search(r'[Bb]ase [Cc]lass [Dd]escriptor at \(([^)]*)\)', label)
        if offset:
            res = 'rtti_base_descriptor_' + re.sub(r'[^0-9a-z]+', '_', offset.group(1)).strip('_')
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
        '''Return the encoded qualified `name` and `operator` for the specified `scheme` targetting the given `mangled` symbol.'''
        if not operator:
            return cls.encode(name)

        # figure out how to process the qualified name for the given operator.
        kind, label = operator
        if kind in ('plain', 'template-function'):
            return cls.encode(name)

        # if it's a special itanium operator, then we're in the wrong function.
        elif (scheme, kind) == ('itanium', 'special'):
            return cls.__itanium_special_map(label, name, mangled)

        # otherwise, we go ahead and parse the name out.
        _, tree, _ = token.parse(name, cls._TOKENS)
        names = cls.__split_namespace(tree, name, ())
        terminal = names[-1] if names else name

        # then we map it into a label that can be parsed.
        label = cls.__operator_map(operator, terminal)
        if label is None:
            return cls.encode(name)

        # if there aren't any name components, then return just the label.
        elif not names[:-1]:
            return label

        # select out the trailing name from our names, and sub it for the label.
        iterable = map(cls.encode, names[:-1])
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
        '''Return a list of the segments from the given `string` and parsed `tree` that are cuddled by the specified `groups`.'''
        start, stop = range if isinstance(range, tuple) and range else (None, len(string))
        result, groups = [], frozenset(groups) if isinstance(groups, types.unordered) else {groups}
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
        result, separators = [], frozenset(separators) if isinstance(separators, types.unordered) else {separators}
        for (left, right), _ in token.split(string, (left, right), tree.get(start, []), separators):
            result.append(string[left : right])
        return result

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
        '''Encode the general type specified by `text` into its corresponding code.'''
        Fsafe_characters = functools.partial(operator.contains, cls._SAFE | {':'})
        normalized = ' '.join(text.split())

        # first split out the worthless tokens using a regex.
        normalized = ' '.join(cls._ELABORATED.sub('', normalized).split())
        if not normalized:
            return '__' if template else None
        elif normalized == '...':
            return '__'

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
                    return None
                dimensions.append(int(inner))

            # first check for any declarations from the array.
            declarators = [(left, right) for left, right in parentheses if right <= start]
            if declarators:
                left, right = declarators[-1]
                declarator = normalized[left + 1 : right - 1]

                # count the asterisks for the number of pointers, and figure out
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
            if element is None:
                return None

            # connect all of the code components into the final encoded array.
            prefix = itertools.chain('P' * pointers, {'': '', 'l': 'R', 'r': 'RR'}[reference])
            arraycodes = ("$ar{:d}$".format(dimension) for dimension in dimensions)
            refcode = {'': '', 'l': 'R', 'r': 'RR'}[reference]
            return ''.join(itertools.chain(['P' * pointers, refcode], arraycodes, [element]))

        # if we found any parentheses, then we have a function of some sort.
        if parentheses:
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

            # strip the normalized string and encode it as a parameter type.
            stripped = normalized[:point].strip()
            result = cls.__encode_parameter_type(normalized[:point]) if stripped else None
            if result is None:
                return None

            # grab the string inside the parentheses, and then split each
            # parameter so that we can access its individual pieces.
            parameters, last = [], parentheses[-1]
            pieces = cls.__type_split(tree, normalized, last, separators=',')

            # if there is only one element and it's a void, then emit its code.
            if len(pieces) == 1 and pieces[0] in {'', 'void'}:
                refcode = {'': '', 'l': 'R', 'r': 'RR'}[reference]
                prefix = itertools.chain('K' if const else '', ['P' * pointer, refcode])
                fncodes = "$fn{:d}$".format(1)
                return ''.join(itertools.chain(prefix, [fncodes], result, parameters, ['$nf$']))

            # gather all of the parameters, encoding each one, and appending it.
            parameters = []
            for piece in pieces:
                code = cls.__encode_parameter_type(piece)
                if code is None:
                    return None
                parameters.append(code)

            # now we can combine all the parameters into an encoded function.
            refcode = {'': '', 'l': 'R', 'r': 'RR'}[reference]
            prefix = itertools.chain('K' if const else '', 'P' * pointer, [refcode])
            fncode = "$fn{:d}$".format(1 + len(parameters))
            return ''.join(itertools.chain(prefix, [fncode], result, parameters, ['$nf$']))

        # if we found any angles, then we have a template specifier to do.
        if angles:
            start, stop = angles[0]
            name, parameters, post = normalized[:start], normalized[start + 1 : stop - 1], normalized[stop:]
            if re.sub(r'[*&\s]', '', cls._TYPECODE_QUALIFIERS.sub('', post)):
                return None

            qualifiers = ' '.join([name, post])
            const = 1 if re.search(r'\bconst\b', qualifiers) else 0
            volatile = 1 if re.search(r'\bvolatile\b', qualifiers) else 0

            # strip the whitespace from the text following our templates, and
            # then use it to figure out what type of reference it is.. if any.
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
                return None
            elif not all(map(Fsafe_characters, name)):
                return None

            # gather all of the arguments, encoding each one, and appending it.
            arguments, first = [], angles[0]
            for argument in cls.__type_split(tree, normalized, first, separators=','):
                code = cls.__encode_template_type(argument) if argument.strip() else '__'
                if code is None:
                    return None
                arguments.append(code)

            # now we can combine all the arguments into an encoded template.
            refcode = {'': '', 'l': 'R', 'r': 'RR'}[reference]
            prefix = itertools.chain('K' if const else '', 'V' if volatile else '', ['P' * pointer, refcode])
            namecode = ['$n$', cls.encode(name), '$N$']
            anglecode = "$tp{:d}$".format(len(arguments))
            return ''.join(itertools.chain(prefix, namecode, [anglecode], arguments, ['$pt$']))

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

        # otherwise, if the name has valid characters then use the name markers.
        elif base and all(map(Fsafe_characters, base)):
            return ''.join(itertools.chain(prefix, ['$n$', cls.encode(base), '$N$']))
        return None

    @classmethod
    def __encode_parameters(cls, parameter):
        '''Encode the raw inner parameter text into typecodes, or '' if any parameter can't be encoded.'''
        stripped = parameter.strip()
        if not stripped:
            return ''
        elif stripped == 'void':
            return ''

        # split the parameter string into its ","-separated components, and then
        # encode the type of each parameter into the correct type code.
        result, (_, tree, _) = [], token.parse(parameter, cls._TYPE_TOKENS)
        for piece in cls.__type_split(tree, parameter, separators=','):
            code = cls.__encode_parameter_type(piece)
            if code is None:
                return ''
            result.append(code)
        return ''.join(result)

    @classmethod
    def __decode_marker(cls, codes, index):
        '''Find the marker in the specified `codes` from the given index and then return them.'''
        close = codes.find('$', index + 1)
        if close < 0:
            return '', len(codes)
        return codes[index + 1 : close], close + 1

    @classmethod
    def __decode_qualifiers(cls, codes, index):
        '''Decode the qualifiers from the specified type `codes` at the given index.'''
        length = len(codes)
        const = 1 if index < length and codes[index] == 'K' else 0
        index = index + const
        volatile = 1 if index < length and codes[index] == 'V' else 0
        index = index + volatile

        # count the number of pointers that were encoded.
        pointer = 0
        while index < length and codes[index] == 'P':
            pointer, index = pointer + 1, index + 1

        # now we need to figure out the reference type and then return
        # everything that we've successfully decoded.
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

        # if we encountered an empty template slot, then this is an ellipsis.
        if codes[index : index + 2] == '__':
            return ('' if template else '...'), index + 2

        # read the leading qualifiers before we figure out what the core type is.
        (const, volatile, pointer, reference), index = cls.__decode_qualifiers(codes, index)
        decoration = ['*' * pointer, reference]
        prefix = ['const ' if const else '', 'volatile ' if volatile else '']
        suffix = " {:s}".format(''.join(decoration)) if any(decoration) else ''

        # if we couldn't find a marker, then it's just a regular scalar type.
        if index >= length:
            return None, index

        # check if it's a regular type, and then go ahead and decode it.
        elif codes[index] != '$':
            width = 2 if codes[index] in {'_', 's', 'u', 'c'} else 1
            if codes[index : index + width] in cls._TYPECODE_UNSPELL:
                coded = codes[index : index + width]
                spelled = cls._TYPECODE_UNSPELL[coded]
                return ''.join(itertools.chain(prefix, spelled, [suffix])), index + width
            return None, index + width

        # otherwise, read the marker so that we can figure it out.
        marker, index = cls.__decode_marker(codes, index)

        # the "$n$" marker is arbitrary name that could include a potential
        # template specifier that we'll need to check for. once we find the
        # starting marker, we need to scan for the trailing marker.
        if marker == 'n':
            close = codes.find('$N$', index)
            if close < 0:
                return None, length

            # now we can try and decode the name out of it.
            name = cls.decode(codes[index : close])
            index = close + len('$N$')

            # if our next marker is "$tp", then this is a template specifier and
            # we will need to decode our template arguments out of it.
            if codes[index : index + 3] == '$tp':
                marker, index = cls.__decode_marker(codes, index)
                count = int(marker[2:]) if marker[2:].isdigit() else 0

                # decode each of the template arguments.
                arguments = []
                for item in range(count):
                    argument, index = cls.__decode_template_type(codes, index)
                    if argument is None:
                        return None, index
                    arguments.append(argument)

                # now we decode the marker and format it back into a template.
                marker, index = cls.__decode_marker(codes, index)
                name = "{:s}<{:s}>".format(name, ', '.join(arguments))
            return ''.join(itertools.chain(prefix, [name, suffix])), index

        # if we got the "$fn" marker, then this is just a function type with the
        # number of parameters that we'll need to decode.
        elif marker[:2] == 'fn':
            count = int(marker[2:]) if marker[2:].isdigit() else 0

            # a function type always has a result that comes first.
            result, index = cls.__decode_parameter_type(codes, index)
            if result is None:
                return None, index

            # then we can decode each of the parameters that follow it.
            parameters = []
            for item in range(count - 1):
                parameter, index = cls.__decode_parameter_type(codes, index)
                if parameter is None:
                    return None, index
                parameters.append(parameter)

            # scan for the next marker within the specified codes.
            marker, index = cls.__decode_marker(codes, index)

            # glue the parameter types back together and return them.
            declarator = ['*' * pointer, ' const' if const else '', reference]
            wrapped = "({:s})".format(''.join(declarator)) if any(declarator) else ''
            return "{:s} {:s}({:s})".format(result, wrapped, ', '.join(parameters)), index

        # if we encounter the "$ar" marker, then we have a multidimensional
        # array that we'll need to extract the dimensions from.
        elif marker[:2] == 'ar':
            dimensions = [marker[2:]]
            while codes[index : index + 3] == '$ar':
                marker, index = cls.__decode_marker(codes, index)
                dimensions.append(marker[2:])

            # decode the element type that follows the array dimensions.
            element, index = cls.__decode_parameter_type(codes, index)
            if element is None:
                return None, index

            # the qualifiers are for the declaration that is cuddling the array.
            declarator = ['*' * pointer, reference]
            wrapped = "({:s})".format(''.join(declarator)) if any(declarator) else ''
            brackets = ''.join("[{:s}]".format(dimension) for dimension in dimensions)
            return "{:s} {:s}{:s}".format(element, wrapped, brackets), index
        return None, index

    @classmethod
    def __decode_parameters(cls, codes):
        '''Decode the specified type `codes` into a list of parameter types.'''
        result, index, length = [], 0, len(codes)
        while index < length:
            piece, index = cls.__decode_parameter_type(codes, index)
            if piece is None:
                return None
            result.append(piece)
        return result

    @classmethod
    def __degrade_encoding(cls, encoded, discriminator, size):
        '''Collapse the `encoded` string and `discriminator` if larger than the specified `size`.'''
        format, tail = "H{:08x}".format, discriminator

        # define a closure for encoding a matched template group.
        def Fmatch(match):
            '''Encode each matching template group into a CRC32.'''
            matched = match.group(1).encode()
            res = zlib.crc32(matched) & 0xFFFFFFFF
            return '$V${:08x}$v$'.format(res)

        # recursively collapse a template group by encoding it with `Fmatch`.
        def Fcollapse(text):
            '''Collapse each template group by recursively culling them.'''
            pattern = re.compile(r'\$tp\d*\$((?:(?!\$tp\d*\$|\$pt\$).)*)\$pt\$')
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

    @classmethod
    def parsable(cls, symbol, size=0):
        '''Transform the given `symbol` to the required characters up to the maximum `size` for it to be parseable without complaints.'''
        scheme = name.scheme(symbol) if symbol else None
        is_mangled = scheme in {'microsoft', 'msvc', 'itanium'}
        Funglyph = lambda match: ''.join([match.group(1), match.group(2).translate(cls._GLYPH_SWAP)])

        # Unmangle the symbol to get its name, and figure out whether it's an
        # operator and the kind of operator that it is.
        unmangled_name = name.demangle(symbol, False) if is_mangled else None
        decoded = name.operator(symbol) if is_mangled else ()
        kind, label = decoded if decoded else ('', None)
        operator_info = (kind, cls.__operators__.get(label)) if decoded else ()

        # Now that we have the unmangled name and we know if the symbol is
        # mangled, then we figure out the signature for the symbol and parse it.
        res = name.demangle(symbol, True) if is_mangled else None
        signature = res or symbol or ''
        unglyphed = cls._OPERATOR_GLYPH.sub(Funglyph, signature) if signature else ''
        _, tree, _ = token.parse(unglyphed, cls._TOKENS) if unglyphed else (None, {}, None)

        # Extract the trailing parameters if we found any. We need to exclude
        # any exception-like things that might get in the way.
        range = left, right = extract.enclosure(unglyphed, (), tree.get(None, []), group='()', exclude=cls._EXCEPTION_SPECIFICATION) if unglyphed else (0, 0)
        parameters = None if operator.eq(*range) else unglyphed[1 + left : right - 1]

        # If we couldn't demangle a name, then we need to fall back to somethin.
        if not unmangled_name:
            unmangled_name = signature[:left].rstrip() if parameters else signature
        if not unmangled_name:
            unmangled_name = name.stripped(symbol) if is_mangled else (symbol or '')

        # Now we can encode the fully-qualified name including the transformed
        # operator, and falling back to the specified symbol if nothing else
        encoded = cls.__qualified_name(unmangled_name, operator_info, scheme, symbol)

        # If there was a parameter list, then encode a discriminator so that the
        # number of parameters can be distinguished.
        if parameters:
            discriminator = cls.__discriminator(parameters, cls.__parameter_arity(tree, unglyphed, range))
        else:
            discriminator = ''

        # Last thing is to verify that the encoded symbol fits within the size.
        result = encoded + discriminator
        if size > 0 and len(result) > size:
            result = cls.__degrade_encoding(encoded, discriminator, size)
        return result

    @classmethod
    def unparsable(cls, identifier):
        '''Transform the specified `identifier` back to a readable but completely unparsable string.'''
        Fmarker = identifier.find('$O$')
        encoded = identifier[:Fmarker] if Fmarker >= 0 else identifier
        symbol = cls.decode(encoded)
        match = cls._DECODE_TYPECODES.search(identifier)
        parameters = cls.__decode_parameters(match.group(1)) if match else None
        if parameters:
            return "{:s}({:s})".format(symbol, ', '.join(parameters))
        return symbol
