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

@utils.string.decorate_arguments('string')
def demangle(string='', *flags):
    '''Return the typed declaration for the specified mangled or demangled `string` rendered with the given `flags`.'''
    if isinstance(string, types.integer):
        ea, encoded = string, internal.interface.name.get(string) or ''
    else:
        ea, encoded = idaapi.BADADDR, string

    # First we need to figure out the encoding. If it is "unknown", then we need
    # to probe and categorize it to figure out the right class to instantiate.
    scheme = name.scheme(encoded)
    if scheme == 'unknown':
        probe = common(string, *flags)
        scheme, ms_cls, label = probe.category()
        if ms_cls == idaapi.FF_CODE:
            return function(string, *flags)
        elif ms_cls == idaapi.FF_DATA:
            return symbol(string, *flags)
        return probe

    # Otherwise we can just classify the encoded string and use the class to
    # figure out which of the classes we need to instantiate to decode it.
    scheme, ms_cls, label = mangled.classify(ea, encoded)
    if ms_cls == idaapi.FF_CODE:
        return function(encoded, *flags)
    elif ms_cls == idaapi.FF_DATA:
        return symbol(encoded, *flags)
    return common(encoded, *flags)

def mangledQ(string):
    '''Return true if the provided `string` has been mangled.'''
    return any(string.startswith(item) for item in ['?', '__'])

class extract(object):
    """
    This namespace is responsible for extracting specific parts of an
    unmangled C++ name using the tree that has been parsed and created
    by either the `nested` or `token` namespace. The functions within
    the namespace do not return strings directly, but rather a tuple
    that contains the slice of the string that is being acted upon.
    """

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
    def exception(cls, tree, string, range, segments):
        '''Use the given `tree` with `range` and `segments` on `string` to return the exception specification and a selection for the thrown types.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))

        # first scan the segments looking for the exception specification.
        specification = ()
        for left, right in segments[::-1]:
            if not (start <= left and right <= stop):
                continue
            elif string[left : left + 1] + string[right - 1 : right] != '()':
                continue

            # trim trailing whitespace to find the word's end, then trim the naming
            # characters to find its start -- no reverse character-scan required.
            prefix = string[start : left].rstrip(' ')
            end = start + len(prefix)
            point = start + len(prefix.rstrip(str().join(cls.__exception_characters)))

            # select the segment if we found an exception-related word.
            specification = (point, (left, right)) if string[point : end] in {'throw', 'noexcept'} else specification
            break

        # if we didn't find an exception specification in a segment, then just
        # check the selected string to see if the specification is at the end.
        trimmed = string[start : stop].rstrip()
        if not specification and trimmed.endswith('noexcept'):
            point = start + len(trimmed) - len('noexcept')
            specification = (point, (stop, stop)) if point == start or string[point - 1] not in cls.__exception_characters else specification

        # include any whitespace before the exception word, and use the group to
        # build a selection over the thrown types so they remain parsable. the
        # group's interior segments are keyed in the tree by its opening position.
        point, group = specification if specification else (stop, (stop, stop))
        point = start + len(string[start : point].rstrip(' ')) if specification else stop
        left, right = group
        return (point, stop), ((left, right), tree.get(left, []))

    @classmethod
    def prototype(cls, tree, string, range=None):
        '''Use the given `tree` with `range` on the prototype in `string` to return the result type, convention, name, parameters segment, and a list of segments for the qualifiers.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        ignored, symbols = {'', ' '}, {' ', '*', '&'}

        # start by extracting away the qualifiers, access, and storage from the
        # declaration that we will need to interpret.
        selection, qualifiers = cls.declaration(string, range, tree.get(start or None, []))
        _, selection = cls.access(string, *selection)
        _, selection = cls.storage(string, *selection)

        # use the remaining selection to extract the exception information.
        (start, stop), segments = selection
        specification, selection = cls.exception(tree, string, *selection)

        # now that we've extracted all of that information, we use the final
        # selection as a pivot point to select all the segments in front of it.
        point, _ = specification
        segments = [(left, right) for (left, right) in segments if right <= point]

        # normally the last segment of our declaration is our parameters.
        left, right = segments[-1] if segments else (len(string), len(string))
        if string[left : left + 1] + string[right - 1 : right] == '()':
            parameters_range = stop, _ = segments.pop() if segments else (len(string), len(string))
            left, right = segments[-2] if len(segments) >= 2 else (start, start)
            backticked = True if segments else False
            backticked = backticked and string[slice(*segments[-1])] == ' '
            backticked = backticked and string[left : left + 1] + string[right - 1 : right] == "`'"
            segments.pop() if backticked else segments

        # otherwise, the function was declared inside a result and its
        # parameters are nested. so we locate the parameters with a best-effort.
        else:
            parameters_range, (start, stop), segments = cls.__locate_parameters(tree, string, (start, stop), segments)

        # if it's an operator, specifically a conversion operator, it can
        # contain whitespace which means we can't make any assumptions. so, we
        # instead take the name from the start of the qualified scope.
        operator_left, operator_right = cls.operator(tree, string, (start, stop))
        if operator_left < operator_right:
            point = max((right for left, right in segments if right <= operator_left and string[left : right] in {'', ' '}), default=start)
            name = (point, stop), [(left, right) for left, right in segments if point <= left and right <= stop]
            beginning = (start, point), [(left, right) for left, right in segments if right <= point]

        # otherwise, we can safely assume that everything up to the first
        # whitespace is the actual name.
        else:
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
    def access(cls, string, range, segments, access={'public', 'protected', 'private'}):
        '''Use the given `string` with `range` and `segments` to extract the access specifier.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))

        # an access specifier is the very first whitespace-delimited token and always ends
        # with a colon. scan for the first space and check the token in front of it.
        iterable = (index for index, (left, right) in enumerate(segments) if string[left : right] == ' ')
        index = next(iterable, len(segments))
        point, _ = segments[index] if index < len(segments) else (stop, stop)
        if string[start : point] in {item + ':' for item in access}:
            _, resume = segments[index] if index < len(segments) else (stop, stop)
            return (start, point), ((resume, stop), segments[index + 1:])

        # otherwise there's no access specifier, so its interval is empty.
        return (start, start), ((start, stop), segments)

    @classmethod
    def storage(cls, string, range, segments, keywords={'static', 'virtual'}):
        '''Use the given `string` with `range` and `segments` to extract the storage or function specifier.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))

        # use `extract.keyword` to get exactly one leading storage specifier.
        keyword, ((resume, stop), segments) = cls.keyword(string, (start, stop), segments, delimiters={' '}, keywords=keywords)
        interval = (start, start + len(keyword)) if keyword else (start, start)
        return interval, ((resume, stop), segments)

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
            tail = point, _ = tail if item[:1] + item[-1:] == template else (right, right)
            yield (left, point), tail
        return

    @classmethod
    def function_pointer(cls, string, range, segments):
        '''Use the given `range` on the trimmed `string` with `segments` to return a tuple containing the result, and the segments for the convention and parameters.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        ignored, symbols = {'', ' '}, {' ', '*', '&'}

        # first we strip out any exception information that is being referenced.
        (point, _), _ = cls.exception({}, string, (start, stop), segments)
        segments, stop = [(left, right) for left, right in segments if right <= point], point

        # then we should be good to go and find the parameters.
        iterable = (1 + index for index, (left, right) in enumerate(segments[::-1]) if string[left] + string[left : right][-1] == '()')
        parameters_index = next(iterable, 0)
        if not parameters_index:
            raise internal.exceptions.InvalidFormatError(u"{:s}.function_pointer({!r}, {!s}, {!r}) : Unable to locate a parameter list due to the string not containing a parameter pair \"{:s}\".".format('.'.join([__name__, cls.__name__]), string, "{:d}..{:d}".format(*range) if range else range, segments, '()'))
        elif not(all(string[left : right] in ignored for left, right in segments[-parameters_index:][1:])):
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

    @classmethod
    def operator(cls, tree, string, range=()):
        '''Use the given `tree` and `range` to return the segment for the operator component from the specified `string`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        keyword, toplevel = 'operator', tree.get(None, [])

        # grab the toplevel slices that are types of groups.
        groups = [(left, right) for left, right in toplevel if left in tree]
        boundaries = {right for left, right in toplevel if string[left : right] in {' ', '::'}}
        anchors = boundaries | {0}

        # look for keyword at the specified index of `string`.
        def Fkeyword(index, keyword=keyword):
            '''Look for the given keyword at the specified `index` of the captured `string`.'''
            following = string[index + len(keyword)] if 0 <= index + len(keyword) < len(string) else ''
            if string[index : index + len(keyword)] != keyword:
                return False
            elif index > 0 and index not in boundaries:
                return False
            elif index + len(keyword) >= len(string):
                return True
            elif following.isalnum():
                return False
            elif following == '_':
                return False
            return True

        # write a closure for checking if the specified index is in a group.
        def Fenclosed(index):
            '''Return whether the `specified` index is within one of the captured `groups`.'''
            return any(left < index < right for left, right in groups)

        def Fgroup(range, character):
            '''Return whether a captured group that opens with `character` begins within the given `range`.'''
            start, stop = range
            return any(start <= left < stop and string[left] == character for left, right in groups)

        # the calling conventions that can lead a pointer or reference declarator,
        # so a parameter type such as "__int64" is not mistaken for one when
        # deciding whether a group is a declarator.
        conventions = {'__cdecl', '__clrcall', '__stdcall', '__fastcall', '__thiscall', '__vectorcall', '__regcall'}
        def Fpointer(range):
            '''Return whether the group at the given `range` matches a pointer, member-pointer, or reference declarator such as "(*)", "(host::*)", "(&)", or "(__cdecl *)".'''
            left, right = range
            if string[left : left + 1] + string[right - 1 : right] != '()':
                return False

            # grab the text being cuddled by the parentheses and split it for
            # its convention. if so, then strip it to get at the decoration.
            cuddled = string[left + 1 : right - 1].strip()
            convention, _, _ = cuddled.partition(' ')
            if convention in conventions:
                cuddled = cuddled[len(convention):].strip()

            # if its a pointer decoration or a member-pointer, then we found it.
            if cuddled and cuddled[0] in {'*', '&'}:
                return True
            elif re.match(r'[^()]*::\*', cuddled):
                return True
            return False

        def Fend(range):
            '''Return the end of the operator token at the given `range`, clamped to where its parameter list begins.'''
            index, stop = range
            pointer, previous = False, None
            for left, right in sorted(groups):
                if left <= index:
                    continue
                elif left >= stop:
                    break

                # an "[N]" array shape belongs to a declarator target, so keep
                # scanning past it rather than treating it as a parameter list.
                elif string[left : left + 1] + string[right - 1 : right] != '()':
                    pointer, previous = False, right
                    continue

                # the call operator's "()" is no parameter list to clamp at.
                elif string[index : left].rstrip().endswith(keyword):
                    pointer, previous = False, right
                    continue

                # a "(*)"/"(&)"/"(__cdecl *)" declarator introduces a pointer
                # or reference target whose own shape group follows it.
                elif Fpointer((left, right)):
                    pointer, previous = True, right
                    continue

                # the shape groups "()", "(int)" that're immediately following a
                # declarator belongs to the target, not to the operator.
                elif pointer and previous is not None and not string[previous : left].strip():
                    pointer, previous = False, right
                    continue

                return left
            return stop

        # find the first anchor that is a keyword, and is not within a pair.
        for index in sorted(index for index in anchors if start <= index < stop):
            if not Fkeyword(index):
                continue
            elif Fenclosed(index):
                continue
            return index, Fend((index, stop))

        # find the nearest operator anchor before the `start` index.
        indices = {index for index in anchors if index < start}
        for index in sorted(indices)[::-1]:
            if not Fkeyword(index):
                continue
            elif index + len(keyword) >= len(string):
                continue
            elif string[index + len(keyword)] != ' ':
                continue
            elif Fenclosed(index):
                continue
            elif Fgroup((index, stop), '('):
                continue
            return index, Fend((index, stop))
        return stop, stop

    # the modifiers that precede the pointer that they modify, the qualifiers
    # that follow a pointer, and the qualifiers that follow a parameter list.
    __declarator_modifiers = frozenset({'near', 'far', 'huge'})
    __declarator_qualifiers = frozenset({'const', 'volatile', '__restrict', 'restrict', '__unaligned', '__ptr64', '__ptr32', '__sptr', '__uptr'})
    __declarator_function_qualifiers = frozenset({'const', 'volatile', 'noexcept', 'throw', '__ptr64', '__ptr32', '__restrict', '__unaligned', 'restrict'})
    __declarator_conventions = frozenset({'__cdecl', '__stdcall', '__thiscall', '__fastcall', '__pascal', '__vectorcall', '__regcall', '__saveregs', '__clrcall', '__eabi'})
    __declarator_glyphs = frozenset({'*', '&', '&&'})
    __declarator_groups = frozenset({'()', '[]', '<>', '{}', "`'"})
    __declarator_pointee = frozenset({'const', 'volatile'})
    __declarator_callables = frozenset({'decltype', 'typeof', '__typeof', '__typeof__', 'sizeof', 'alignof', '__alignof', '__alignof__', '__declspec', '__attribute__', 'throw', 'noexcept'})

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
        '''Return whether the token at the `index` of the specified `tokens` is one of the `modifiers` for the pointer operator that follows it.'''
        kind = cls.__declarator_kind(string, tokens, index)
        [(left, right)] = tokens[index : index + 1] if kind else [(0, 0)]
        if kind == 'word' and string[left : right] in modifiers:
            if cls.__declarator_kind(string, tokens, index + 1) in cls.__declarator_glyphs:
                return True
            elif cls.__declarator_member(string, tokens, index + 1):
                return True
            return False
        return False

    @classmethod
    def __declarator_cuddled(cls, string, tokens, index):
        '''Return whether the group at `index` of `tokens` belongs to a name instead of a declarator, which is the argument of a word such as "decltype", or the parameters of a function that a "::" follows, since that function is the scope of a local entity.'''
        start, stop = tokens[index]
        kind = cls.__declarator_kind(string, tokens, index - 1)
        [(tleft, tright)] = tokens[index - 1 : index] if index > 0 else [(-1, -1)]

        # a function that is the scope of a local entity is followed by "::".
        following = index + 1
        while following < len(tokens):
            ikind = cls.__declarator_kind(string, tokens, following)
            left, right = tokens[following]
            if ikind in {'&', '&&'}:
                following += 1
            elif ikind == 'word' and string[left : right] in cls.__declarator_qualifiers:
                following += 1
            else:
                break
            continue

        # otherwise, the group is cuddled to a word that takes an argument.
        if cls.__declarator_kind(string, tokens, following) == '::':
            return True
        return tright == start and kind == 'word' and string[tleft : tright] in cls.__declarator_callables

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
        cores, parameters = [], {item for item in []}
        for index, _ in enumerate(tokens):
            kind, following = (cls.__declarator_kind(string, tokens, item) for item in [index, index + 1])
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

        # the declarator starts at a pointer operator, at a member pointer, or
        # at a group that is not cuddled to its own name.
        first = len(tokens)
        for index, _ in enumerate(tokens):
            kind = cls.__declarator_kind(string, tokens, index)
            if kind in cls.__declarator_glyphs:
                first = index if index > anchor else anchor
                break
            elif cls.__declarator_modifier(string, tokens, index, cls.__declarator_modifiers):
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
        modifier = cls.__declarator_modifier(string, tokens, 0, modifiers)
        member = cls.__declarator_member(string, tokens, 1 if modifier else 0)
        kind = cls.__declarator_kind(string, tokens, 1 if modifier else 0)

        # the glyph is the "::*" of a member pointer after its host.
        if member:
            host, glyph, cursor = member
        elif kind in cls.__declarator_glyphs:
            [(left, right)] = tokens[1 : 2] if modifier else tokens[:1]
            host, glyph, cursor = (left, left), (left, right), 2 if modifier else 1
        else:
            return [], (start, start), ((start, stop), segments)

        # the qualifiers of the pointer follow whatever its glyph is.
        decorations = tokens[:1] if modifier else []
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
        selection = cls.level(tree, string, (start, stop), *index)

        # the top level starts with its base, and the conventions that lead an
        # inner level belong to the function of the level that encloses it.
        base, selection = cls.base(string, *selection, scheme=scheme) if top else ((start, start), selection)
        conventions, selection = cls.keywords(string, *selection, keywords=cls.__declarator_conventions)
        leading, conventions = ([], conventions) if top else (conventions, [])

        # the cv-qualifiers that lead an inner level are the pointee that its
        # first operator holds, such as for "(const *)", when one follows.
        pointee, held = ([], selection) if top else cls.keywords(string, *selection, keywords=cls.__declarator_pointee)
        decorations, host, following = cls.indirection(string, *held) if pointee else ([], (start, start), held)
        operators, selection = ([(decorations, host)], following) if decorations else ([], selection)

        # each pointer operator has its modifier, glyph, and qualifiers, and
        # the conventions after them belong to the function of the level.
        decorations, host, following = cls.indirection(string, *selection)
        while decorations:
            operators.append((decorations, host))
            selection = following
            decorations, host, following = cls.indirection(string, *selection)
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

    @classmethod
    def subrange(cls, string, tree, range, *index):
        '''Return the substring and subtree from the specified `range` at the given `index` of `tree`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        if not(start <= stop):
            raise internal.exceptions.InvalidParameterError(u"{:s}.subrange({!r}, {!s}, {!s}{!s}) : An invalid range {!s} was specified as a parameter.".format('.'.join([__name__, cls.__name__]), string, "{!s}".format(tree or {}), "{:d}..{:d}".format(*range), ", {:d}".format(*index) if index else '', "{:d}..{:d}".format(*range)))
        substring = string[start : stop]

        # calculate the new root and how to translate indices.
        [root] = index or [None]
        Ftranslate = functools.partial(operator.add, -start)

        # iterate through all of the nodes that were selected.
        translated, nodes = {}, [index for index in index] or [None]
        while nodes:
            key, segments = nodes.pop(), []

            # translate each in-range segment. if a branch is opened up, then
            # add it to our queue of branches to process.
            for left, right in tree.get(key, []):
                if start <= left and right <= stop:
                    segments.append(tuple(map(Ftranslate, [left, right])))
                    if left in tree:
                        nodes.append(left)
                    continue
                continue

            # figure out whether we're at the root of the new tree, or if we're
            # just a translation of one of its branches.
            translated[None if key == root else Ftranslate(key)] = segments
        return substring, translated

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

    # suffixes to strip that are appended after a mangled name.
    __suffixes__ = [
        'part',
        'cold',
        'isra',
        'constprop',
        'lto_priv',
        'llvm',
        '__uniq',
        'hot',
        'clone'
    ]

    # suffixes that the disassembler appends to the name of a slot that refers
    # to a symbol, such as the entry for an import in the global offset table.
    __slot_suffixes__ = ['_ptr', '_tlsind']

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
    __operator_glyphs__ = ['<=>', '<<=', '>>=', r'->\*', '<<', '>>', '<=', '>=', '->', '<', '>']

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
    __regex_operator_glyphs = re.compile(r"\b({:s})({:s})".format(r'operator\s*', '|'.join(__operator_glyphs__)))
    __regex_operator_spaces = re.compile(r'\boperator\s*""\s+(?=[A-Za-z_])')
    __neutralize_angles__ = {ord('<'): 0x01, ord('>'): 0x02}
    __neutralize_spaces__ = {ord(' '): 0x03, ord('\t'): 0x03, ord('\n'): 0x03}

    @classmethod
    def parse(cls, unmangled, tokens=__unmangled_tokens__):
        '''Return a tuple containing the specified `unmangled` string and the token tree parsed from it with the given `tokens`.'''
        string = unmangled

        # First we define some functions for matching "operator" with their
        # glyphs so that we can replace their angle-brackets with something we
        # can ignore when parsing. Then we do the same for any whitespace found.
        Funglyph = lambda match: ''.join([match.group(1), match.group(2).translate(cls.__neutralize_angles__)])
        Funspace = lambda match: match.group().translate(cls.__neutralize_spaces__)

        # Start by unglyphing the unmangled string and then we can unspace it.
        unglyphed = cls.__regex_operator_glyphs.sub(Funglyph, string)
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

        # strip the numeric suffix added by the disassembler to make it unique,
        # unless it is consumed by the encoding of an itanium-mangled name.
        trimmed = string.rstrip('0123456789')
        if trimmed != string and trimmed[-1:] == '_':
            itanium = string.startswith(('_Z', '__Z'))
            consumed = itanium and cls.__skip_itanium_mangled(string, len(trimmed) - 1) == len(string)
            string = string if consumed else trimmed[:-1]

        # strip the suffix that the disassembler adds to name the slot of a
        # symbol, unless it is consumed by the encoding of an itanium name.
        slot = next((suffix for suffix in cls.__slot_suffixes__ if string.endswith(suffix)), '')
        if slot and string.startswith(('_Z', '__Z')):
            consumed = cls.__skip_itanium_mangled(string, len(string) - len(slot)) == len(string)
            string = string if consumed else string[:-len(slot)]

        # if we're processing an itanium-mangled name, there's a chance that it
        # has a vendor suffix that we need to strip to get at the mangled name.
        if string.startswith(('_Z', '__Z')):
            changed = True
            while changed and '.' in string:
                changed = False
                head, separator, suffix = string.rpartition('.')
                if not head:
                    continue
                elif suffix in cls.__suffixes__ or suffix.isdigit():
                    string, changed = head, True
                continue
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

        # a recognized data or thunk prefix maps its spelling to the fine slug.
        if label is not None:
            return 'itanium', flag, cls.__operators__.get(label, label)

        # an operator or structor leaf identifies a code symbol regardless of
        # the address, so decode it and map its spelling to the fine slug.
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
        if undecorated.startswith('??'):
            kind, operator = cls.__microsoft_operator(string)

            # map an operator, conversion, or special-name spelling to its fine
            # slug, keeping the hyphenated spelling when the table lacks it.
            key = 'operator<cast>' if kind == 'cast' else operator
            if key is None:
                slug = None
            else:
                spelling = operator.replace(' ', '-') if operator else 'cast'
                slug = cls.__operators__.get(key, spelling)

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
            elif not undecorated.endswith('Z'):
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
        elif undecorated.endswith('Z'):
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
        index, terminal_only = (1, False) if body.startswith('N') else (0, True)
        while body[index : index + 1] in {'r', 'V', 'K', 'R', 'O'}:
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
            elif character == 'U' and body[index + 1 : index + 2] == 'l':
                index, extent = cls.__skip_closure(body, index), ()
                if terminal_only:
                    break
                continue
            elif body[index : index + 2] in cls.__operator_itanium__:
                following = cls.__skip_itanium_abi_tags(body, index + 2)
            elif character in {'C', 'D'} and body[index + 1 : index + 2] and (body[index + 1] in cls.__numeric_characters__ or body[index + 1] == 'I'):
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
        while nested[:1] in {'r', 'V', 'K', 'R', 'O'}:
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
                following = cls.__skip_itanium_abi_tags(body, index + 2)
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
            skip = cls.__skip_argument(body, index)
            index = index + 1 if skip <= index else skip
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
    def __skip_nested(cls, body, index):
        '''Skip the nested name in the specified `body` from the given `index`.'''
        length, index = len(body), index + 1
        while index < length and body[index] in {'r', 'V', 'K', 'R', 'O'}:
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
            elif character == 'C' and body[index + 1 : index + 2] and body[index + 1] in ({'I'} | cls.__numeric_characters__):
                index += 2
            elif character == 'D' and body[index + 1 : index + 2] in cls.__numeric_characters__:
                index += 2
            elif body[index : index + 2] in cls.__operator_itanium__:
                index += 2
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
        if character == '' or character == 'E':
            return index
        elif character in {'P', 'R', 'O', 'K', 'V', 'r', 'C', 'G'}:
            return cls.__skip_argument(body, index + 1)
        elif character in cls.__numeric_characters__:
            return cls.__skip_template_group(body, cls.__skip_source_name(body, index))
        elif character == 'N':
            return cls.__skip_nested(body, index)
        elif character == 'S':
            return cls.__skip_template_group(body, cls.__skip_substitution(body, index))
        elif character == 'I':
            return cls.__skip_template_group(body, index)
        elif character == 'Z':
            return cls.__skip_local_name(body, index)
        elif character == 'U' and body[index + 1 : index + 2] == 'l':
            return cls.__skip_closure(body, index)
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
            return cls.__skip_to_expression_sentinel(body, index + 1)
        elif character == 'J':
            return cls.__skip_to_expression_sentinel(body, index + 1)
        elif character == 'F':
            index += 1
            if body[index : index + 1] == 'Y':
                index += 1
            return cls.__skip_to_expression_sentinel(body, index)
        elif character == 'A':
            index += 1
            while index < length and body[index] != '_':
                index += 1
            return cls.__skip_argument(body, index + 1)
        elif character == 'M':
            return cls.__skip_argument(body, cls.__skip_argument(body, index + 1))
        elif character == 'U':
            return cls.__skip_argument(body, cls.__skip_source_name(body, index + 1))
        elif character == 'D' and body[index + 1 : index + 2] == 'p':
            return cls.__skip_argument(body, index + 2)
        elif character == 'D' and body[index + 1 : index + 2] in 'tT':
            return cls.__skip_to_expression_sentinel(body, index + 2)
        elif character == 'D' and body[index + 1 : index + 2] == 'v':
            index += 2
            if body[index : index + 1] == '_':
                index = cls.__skip_argument(body, index + 1)
                index += 1 if body[index : index + 1] == '_' else 0
                return cls.__skip_argument(body, index)

            # scan past things until we get to a potential argument.
            while index < length and body[index] != '_':
                index += 1
            return cls.__skip_argument(body, index + 1)
        elif character == 'D' and body[index + 1 : index + 2] == 'F':
            index += 2

            # an extended floating-point type is a number and "_", "x", or "b".
            while index < length and body[index] in cls.__numeric_characters__:
                index += 1
            return index + 1 if body[index : index + 1] in {'_', 'x', 'b'} else index
        elif character == 'D':
            return index + 2
        return index + 1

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
            index += 2
        elif character == 'D' and body[index + 1 : index + 2] in cls.__numeric_characters__:
            index += 2
        elif body[index : index + 2] in cls.__operator_itanium__:
            index += 2
        else:
            return index
        return cls.__skip_template_group(body, index)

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

        # if we start with a "$" then this is a template-function.
        elif remaining.startswith('$'):
            return 'template-function', None

        # if it's underscore-prefixed, then this is a special-name.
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
    def _declarator_qualified(cls, position, qualifiers):
        '''Return the declarator `position` with each of the `qualifiers` that it lacks added to its own, where those of an array are given to its element.'''
        # an array has no qualifiers of its own, so they go to its element.
        if position.kind == 'array' and position.target:
            target = cls._declarator_qualified(position.target, qualifiers)
            return position._replace(target=target)

        # every qualifier is added once, after the ones that it already has.
        iterable = (qualifier for qualifier in qualifiers if qualifier not in position.qualifiers)
        return position._replace(qualifiers=tuple(itertools.chain(position.qualifiers, iterable)))

    @classmethod
    def recompose(cls, scheme, reference, symbol):
        '''Return the pieces wrapping the given `reference` into a mangled name for the specified `scheme` and sample `symbol` name.'''
        namespace = getattr(cls, scheme, object)

        # a normalized reference record carries its locator in a named field,
        # so unwrap that record and recompose the reference from its locator.
        if isinstance(reference, cls.reference):
            return cls.recompose(scheme, reference.locator, symbol)

        # if the reference is a 3-tuple, then unpack the kind, locator, and
        # arguments from it and then recurse to recompose only the locator.
        elif isinstance(reference, tuple) and len(reference) == 3:
            kind, reference, args = reference
            return cls.recompose(scheme, reference, symbol)

        # if the reference is a 2-tuple, containing the domain and the encoded
        # string, then use the scheme to figure out the right recompose.
        elif isinstance(reference, tuple) and len(reference) == 2:
            if scheme in {'itanium', 'microsoft'}:
                return namespace.recompose(reference, symbol)
            return ()
        return ()

    @classmethod
    def resolve(cls, string, range):
        '''Return the encoding from the mangled `string` that the back-references within the given `range` resolve to.'''
        undecorated = name.stripped(string)
        if not undecorated:
            return ''
        elif undecorated.startswith('?'):
            return cls.microsoft.resolve(undecorated, range)
        elif undecorated.startswith(('_Z', '__Z')):
            return cls.itanium.resolve(undecorated, range)
        return ''

    @classmethod
    def access(cls, string):
        '''Decode the member access-scope from the specified mangled `string`.'''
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
        '''Decode the member storage-class from the specified mangled `string`.'''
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
    def substitution_references(cls, string):
        '''Return the range, type, and resolved locator for every back-reference in the specified mangled `string`.'''
        undecorated = name.stripped(string)
        if undecorated.startswith('?'):
            references, resolved = cls.microsoft.substitution_references(undecorated), cls.microsoft.resolved(undecorated)
            kinds = {'type': 'type-backref', 'scope': 'backref'}
        elif undecorated.startswith(('_Z', '__Z')):
            references, resolved = cls.itanium.substitution_references(undecorated), cls.itanium.resolved(undecorated)
            kinds = {'type': 'substitution'}
        else:
            references, resolved, kinds = [], {}, {}

        # grab the resolved antecedent from each back-reference as a contained
        # locator for the domain and encoding, or capture it as a raw token.
        iterable = [(kind, resolved.get(interval, ('type', token)), (), interval) for interval, kind, token in references]

        # the resolver also covers back-references nested in types and in name
        # scopes that the decoder does not list, so surface those as well.
        extra, listed = [], {interval for interval, _, _ in references}
        for range, (domain, encoding) in sorted(resolved.items()):
            if range not in listed:
                extra.append((kinds.get(domain, 'substitution'), (domain, encoding), (), range))
            continue
        return [cls.reference(*reference) for reference in itertools.chain(iterable, extra)]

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
        if undecorated.startswith('?'):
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
        '''Decompose the member access-scope and its branch from the specified mangled `string`.'''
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
        '''Decompose the member storage-class and its branch from the specified mangled `string`.'''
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
            'S': 'typeinfo name for'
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
        __declarator_specifications = {'noexcept': 'noexcept', 'computed-noexcept': 'noexcept', 'exception-spec': 'throw'}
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

            # a reference temporary backs a reference-bound temporary.
            elif encoding[:2] == 'GR':
                object_name, separator, discriminator = encoding[2:].rpartition('_')
                entity = object_name if separator else encoding[2:]
                kind = 'reference temporary for'
                discriminator_span = (entity_start + len(entity), stop) if separator else ()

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

                # a host nests its owning type when the walker recognizes it.
                if encoding[2:]:
                    value = kind, ('type', encoding[2:]), ()
                    type_branch = cls._skip_encoding_name_(encoding[2:], 0)
                    left, right = type_branch.range if type_branch else (len(string), len(string))
                    branch = mangled.branch((base, base + right), 'type', encoding[2 : 2 + right], ())
                    if type_branch:
                        return value, mangled.branch((prefix, len(undecorated)), 'host', value, tuple([branch]))
                    return value, mangled.branch((prefix, len(undecorated)), 'host', value, ())

                # otherwise the host applies to no type.
                value = kind, (), ()
                return value, mangled.branch((prefix, prefix + 2), 'host', value, ())

            # the name is not a recognized host-family special name.
            return (), nullbranch

        @classmethod
        def host(cls, string):
            '''Decode the special-name kind and owning-type reference from the specified Itanium-mangled `string`.'''
            value, branch = cls._host_(string)
            return value

        @classmethod
        def recompose(cls, reference, symbol):
            '''Return the pieces wrapping the given Itanium `reference` into a mangled name or type carrier for the sample `symbol` name.'''
            domain, encoded = reference if reference else ('', '')
            if domain in {'name', 'symbol'}:
                return '_Z', encoded, '', ''
            elif domain == 'type' and not encoded:
                return '', '', '', ''
            elif domain == 'type':
                prefix = "_Z{:d}{:s}".format(len(symbol), symbol)
                return prefix, encoded, '', symbol
            return ()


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
        def cast(cls, string):
            '''Decode the target-type for a cast operator from the specified Itanium-mangled `string`.'''
            kind, label, encoding, index = cls.__itanium_unqualified_name(name.stripped(string))
            target = encoding[index + 2 : cls.__skip_argument(encoding, index + 2)]
            if kind == 'cast' and target:
                return 'cast', ('type', target), ()
            return ()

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

        @classmethod
        def __itanium_entity_encoding(cls, string):
            '''Return the described-entity encoding from the specified Itanium-mangled `string`.'''
            encoding = string[3:] if string.startswith('__Z') else string[2:]
            if encoding[:1] == 'T' and encoding[1 : 2] in {'V', 'T', 'I', 'S', 'C'}:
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
            elif character == 'S' or character in cls.__numeric_characters or encoding[index : index + 2] in cls.__operator_itanium:
                return cls.__skip_encoding_name(encoding, index)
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
                elif encoding[index : index + 2] in cls.__operator_itanium:
                    index += 2
                else:
                    index += 1
                continue
            return result

        @classmethod
        def __function_type(cls, branch):
            '''Return the function type that the Itanium `branch` holds under any cv-qualifiers, or an empty tuple when it holds none.'''
            kind, children = (branch.kind, branch.children) if branch else ('', ())
            if kind == 'function-type':
                return branch
            elif kind == 'qualified-argument' and len(children) == 2:
                qualifier, target = children
                return cls.__function_type(target) if qualifier.value in cls.__declarator_cv_qualifiers else ()
            return ()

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

                # a pointer to a function is a function pointer, and any other
                # code is a pointer, reference, or cv-qualifier of the type.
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

            # a pointer to a member is hosted by its class, and it points to a
            # member function when its member type is itself a function type.
            elif kind == 'pointer-to-member' and len(children) == 3:
                _, host, member = children
                target, host = map(cls.declarator, [member, host])
                if cls.__function_type(member):
                    return empty._replace(kind='function-pointer', convention=target.convention, target=target, host=host, result=target.result, parameters=target.parameters)
                return empty._replace(kind='member-pointer', target=target, host=host)

            # an array holds its element and the bound of every dimension, and
            # an array that it directly holds is one more dimension of itself.
            elif kind == 'array-type' and len(children) == 2:
                dimensions, node = [], branch
                while node and node.kind == 'array-type' and len(node.children) == 2:
                    prefix, element = node.children
                    bound = prefix.value[1 : -1]
                    dimensions.append(int(bound) if bound.isdigit() else Ellipsis)
                    node = element
                return empty._replace(kind='array', target=cls.declarator(node), dimensions=tuple(dimensions))

            # a function type with an exception specification wraps the plain
            # function type, which then carries the specification as its own.
            elif kind == 'function-type' and any(child.kind in cls.__declarator_specifications for child in children):
                specifications = [cls.__declarator_specifications[child.kind] for child in children if child.kind in cls.__declarator_specifications]
                functions = [child for child in children if child.kind == 'function-type']
                [function] = functions if functions else [()]
                position = cls.declarator(function) if function else empty._replace(kind='function')
                return position._replace(branch=branch, qualifiers=tuple(itertools.chain(position.qualifiers, specifications)))

            # a function type has its result, its parameters (none for a lone
            # "v"), and a ref-qualifier as the only qualifier of its own.
            elif kind == 'function-type':
                results = [inner for child in children if child.kind == 'result' for inner in child.children]
                parameters = [inner for child in children if child.kind == 'parameter' for inner in child.children]
                [result] = results if results else [()]
                void = [(parameter.kind, parameter.value) for parameter in parameters] == [('builtin', 'v')]
                qualifiers = tuple(cls.__ref_qualifiers[child.value] for child in children if child.kind == 'ref-qualifier')
                iterable = () if void else map(cls.declarator, parameters)
                return empty._replace(kind='function', qualifiers=qualifiers, result=cls.declarator(result) if result else (), parameters=tuple(iterable))

            # a numbered substitution, which ends with "_" unlike a standard
            # abbreviation, refers to an earlier type that is not followed.
            elif kind == 'substitution-type' and len(children) < 2 and branch.value.endswith('_'):
                return empty._replace(kind='back-reference')

            # a template parameter also refers to a type that is not followed.
            elif kind == 'template-parameter-type' and len(children) < 2:
                return empty._replace(kind='back-reference')

            # the "z" builtin stands for the ellipsis of a function.
            elif kind == 'builtin' and branch.value == 'z':
                return empty._replace(kind='ellipsis')

            # the expansion of a pack has the structure of what it expands.
            elif kind == 'pack-expansion' and len(children) == 2:
                _, pattern = children
                return cls.declarator(pattern)._replace(branch=branch)

            # a "std" type names the type that follows the prefix of it.
            elif kind == 'std-type' and len(children) == 2:
                _, inner = children
                return cls.declarator(inner)._replace(branch=branch)

            # a vendor qualifier, named by its source name, qualifies its type.
            elif kind == 'vendor-type' and len(children) == 3:
                _, source, inner = children
                position = mangled._declarator_qualified(cls.declarator(inner), [source.value.lstrip(_string.digits)])
                return position._replace(branch=branch)

            # a named type has the template arguments of its leaf, which is the
            # last component of a nested name or else the type's own group.
            components = [child for child in children if child.kind == 'component'] if kind == 'nested-name' else [branch]
            [leaf] = components[-1:] if components else [()]
            groups = [child for child in leaf.children if child.kind == 'template-arguments'] if leaf else []
            [group] = groups[-1:] if groups else [()]
            iterable = (argument for argument in group.children if argument.kind == 'template-argument') if group else ()
            arguments = [inner for argument in iterable for inner in argument.children]
            return empty._replace(kind='named', arguments=tuple(map(cls.declarator, arguments)))

        @classmethod
        def substitution_references(cls, string):
            '''Return the range, type, and token of each substitution reference in the specified Itanium-mangled `string`.'''
            tags = {'substitution', 'backref', 'type-backref'}
            encoding = cls.__itanium_entity_encoding(string)
            offset = len(string) - len(encoding)

            # lex the encoding-name and gather the substitutions in the name
            # and in any of the template arguments that the name carries.
            branch = cls._skip_encoding_name_(encoding, 0)
            if not branch:
                return []
            result = mangled._collect_leaves(branch, tags, offset)

            # walk each argument of the bare-function-type that follows the
            # name, gathering any substitutions used by the parameter list.
            _, cursor = branch.range
            while 0 <= cursor < len(encoding):
                skip, argument = cls._skip_argument_(encoding, cursor)
                if not argument or skip <= cursor:
                    break
                result.extend(mangled._collect_leaves(argument, tags, offset))
                cursor = skip
            return result

        @classmethod
        def __resolve_sequence(cls, value):
            '''Return the antecedent-table index that the back-reference `value` names.'''
            center = value[+1 : -1]

            # check if we should uncuddle the given back-reference index.
            if value[:1] == 'S':
                body = center
            elif value[-1:] == '_':
                body = center
            else:
                return -1

            # a bare "S_" is zero, otherwise the base-36 number plus one.
            if not body:
                return 0
            elif all(character in cls.__resolve_sequence_digits for character in body):
                return int(body, 36) + 1
            return -1

        @classmethod
        def __resolve_antecedent(cls, table, index):
            '''Return the type-form and prefix-form encodings for the antecedent `table` entry at the given `index`.'''
            if 0 <= index < len(table):
                _, type_form, prefix_form = table[index]
            else:
                _, type_form, prefix_form = (), '', ''

            # a prefix-only antecedent uses its prefix form, and a nested type
            # unwraps its nested-name delimiters to recover the inner encoding.
            if prefix_form:
                return type_form, prefix_form
            elif type_form[:1] == 'N' and type_form[-1:] == 'E':
                return type_form, type_form[1 : -1]
            return type_form, type_form

        @classmethod
        def __resolve_group(cls, encoding, group, table, sites, resolved):
            '''Resolve the template-argument `group` of `encoding`, registering antecedents in `table`, usages in `sites`, and the `resolved` forms.'''
            if group and group.kind == 'template-arguments':
                pass
            else:
                return ''

            # resolve each argument of the group into its own piece, then wrap
            # the joined pieces as the group once every one of them resolved.
            pieces = []
            for argument in group.children:
                inner = argument.children[0] if argument.children else ()
                pieces.append(cls.__resolve_type(encoding, inner, table, sites, resolved) if inner else '')
            return "I{:s}E".format(''.join(pieces)) if all(pieces) else ''

        @classmethod
        def __resolve_component(cls, encoding, component, position, table, sites):
            '''Resolve the nested-name `component` at the given `position` of `encoding`, resolving any back-reference against `table` and recording its usage in `sites`.'''
            start, stop = component.range
            lead, following = encoding[start : start + 2]

            # the optional template-argument group is the second child, whose
            # start bounds the name part of the component when it is present.
            group, children = (), component.children
            if len(children) > 1:
                group = children[1]
            left, _ = group.range if group else (stop, stop)

            # the name part ends at the template-argument group start, or at
            # the first child's stop, or at the component end when it has none.
            _, head = children[0].range if children else (stop, stop)
            point = left if group else head

            # a first-position back-reference resolves against the table in its
            # prefix form, so the next component skips its registration.
            if position == 0 and lead == 'S' and following not in cls.__resolve_standard_abbreviations:
                type_form, prefix_form = cls.__resolve_antecedent(table, cls.__resolve_sequence(encoding[start : point]))
                sites[(start, point)] = type_form
                return prefix_form, True, group

            # a leading template-parameter is out of scope but still consumes a
            # lexer slot, so register an empty placeholder to stay aligned.
            elif position == 0 and lead == 'T':
                table.append(((start, point), '', ''))
                return '', True, group

            # a first-position standard-abbreviation such as "St" or "Sa" is
            # itself a verbatim back-reference that registers no antecedent.
            elif position == 0 and lead == 'S':
                return encoding[start : point], True, group
            return encoding[start : point], False, group

        @classmethod
        def __resolve_nested(cls, encoding, node, table, sites, resolved):
            '''Resolve the nested-name `node` of `encoding`, registering its component prefixes in `table`, usages in `sites`, and the `resolved` forms.'''
            components = node.children
            if not components:
                return ''

            # the first component start anchors each nested-name prefix span.
            content_start, _ = components[0].range
            pieces, position, back_reference = [], 0, False
            for component in components:
                start, stop = component.range

                # skip the leading internal-linkage "L" the walker split off,
                # since the lexer folds it onto the name that follows it.
                if not component.children and encoding[start : stop] == 'L':
                    continue

                # the walker splits a template-argument group off a constructor
                # or operator, registering the base prefix before the group.
                if len(component.children) == 1 and component.children[0].kind == 'template-arguments':
                    if position > 0 and not back_reference:
                        prefix = ''.join(pieces)
                        table.append(((content_start, start), "N{:s}E".format(prefix), prefix))

                    # resolve the template-argument group the walker split off.
                    pieces.append(cls.__resolve_group(encoding, component.children[0], table, sites, resolved))
                    back_reference, position = False, position + 1
                    continue

                # register the accumulated prefix before each later component.
                if position > 0 and not back_reference:
                    prefix = ''.join(pieces)
                    table.append(((content_start, start), "N{:s}E".format(prefix), prefix))

                # resolve the component to its piece, learning whether it was a
                # back-reference and whether a template group trails it.
                piece, back_reference, group = cls.__resolve_component(encoding, component, position, table, sites)

                # the base prefix registers before its template-argument group,
                # matching the registration order that the lexer itself uses.
                if group:
                    if not back_reference:
                        left, _ = group.range
                        prefix = ''.join(itertools.chain(pieces, [piece]))
                        table.append(((content_start, left), "N{:s}E".format(prefix), prefix))

                    # resolve the trailing template-argument group now.
                    arguments = cls.__resolve_group(encoding, group, table, sites, resolved)
                    piece = "{:s}{:s}".format(piece, arguments) if piece and arguments else ''
                    back_reference = False

                # append the finished piece and advance the component position.
                pieces.append(piece)
                position += 1
            return "N{:s}E".format(''.join(pieces)) if all(pieces) else ''

        @classmethod
        def __resolve_qualified(cls, encoding, node, table, sites, resolved):
            '''Resolve the cv, reference, or pointer qualified-argument `node` of `encoding`, coalescing cv-runs as the lexer does and registering antecedents in `table`, usages in `sites`, and the `resolved` forms.'''
            children = node.children
            qualifier = children[0].value
            inner = children[1] if len(children) > 1 else ()
            start, stop = node.range

            # a run of cv-qualifiers registers once, so descend the nested cv
            # wrappers down to the first non-cv base before registering it.
            if qualifier in cls.__cv_qualifier_characters:
                base = inner
                while base and base.kind == 'qualified-argument' and base.children[0].value in cls.__cv_qualifier_characters:
                    base = base.children[1] if len(base.children) > 1 else ()

                # resolve the first non-cv base the run descended to.
                inner = cls.__resolve_type(encoding, base, table, sites, resolved)
                left, _ = base.range if base else (stop, stop)
                form = "{:s}{:s}".format(encoding[start : left], inner) if inner else ''
                table.append((node.range, form, ''))
                return form

            # a pointer or a reference each registers once, and a reference
            # placed over another reference collapses into a single reference.
            inner_form = cls.__resolve_type(encoding, inner, table, sites, resolved)
            if not inner_form:
                table.append((node.range, '', ''))
                return ''

            # build the qualifier form, collapsing a reference placed over
            # another reference into one, as the mangling rules require.
            if qualifier == 'P':
                form = "P{:s}".format(inner_form)
            elif qualifier in cls.__ref_qualifiers and inner_form[:1] in cls.__ref_qualifiers:
                form = "{:s}{:s}".format('R' if qualifier == 'R' or inner_form[:1] == 'R' else 'O', inner_form[1:])
            else:
                form = "{:s}{:s}".format(qualifier, inner_form)

            # register the completed qualifier form as the antecedent.
            table.append((node.range, form, ''))
            return form

        @classmethod
        def __resolve_named(cls, encoding, node, table, sites, resolved):
            '''Resolve the named-type `node` of `encoding` (a source-name with an optional template-argument group), registering antecedents in `table`, usages in `sites`, and the `resolved` forms.'''
            children = node.children

            # the base source-name is the component's first child.
            node = children[0]
            left, right = node.range
            if len(children) < 2:
                table.append((node.range, node.value, node.value))
                return node.value

            # the base registers first, then the whole template-id registers.
            start, stop = node.range
            table.append(((start, right), node.value, node.value))
            arguments = cls.__resolve_group(encoding, children[1], table, sites, resolved)
            form = "{:s}{:s}".format(node.value, arguments) if arguments else ''
            table.append((node.range, form, ''))
            return form

        @classmethod
        def __resolve_standard(cls, encoding, node, table, sites, resolved):
            '''Resolve the "St" std-type `node` of `encoding`, registering antecedents in `table`, usages in `sites`, and the `resolved` forms.'''
            start, stop = node.range

            # a std-type carries an optional named-type whose base combines the
            # "St" abbreviation with the source-name that immediately follows.
            children = node.children
            named = children[1] if len(children) > 1 else ()

            # a std-abbreviation with no decomposable name is self-contained.
            if not named or named.kind != 'named-type':
                form = encoding[start : stop]
                table.append((node.range, form, form))
                return form

            # the std base, which is the "St" abbreviation and then a
            # source-name, registers before the whole template-id does.
            node = named.children[0]
            left, right = node.range
            base = encoding[start : right]
            if len(named.children) < 2:
                table.append((node.range, base, base))
                return base

            # register the std base before its template-argument group.
            table.append(((start, right), base, base))
            arguments = cls.__resolve_group(encoding, named.children[1], table, sites, resolved)
            form = "{:s}{:s}".format(base, arguments) if arguments else ''
            table.append((node.range, form, ''))
            return form

        @classmethod
        def __resolve_substitution(cls, encoding, node, table, sites, resolved):
            '''Resolve the substitution-type `node` of `encoding` (a numbered back-reference or a standard-abbreviation), registering antecedents in `table`, usages in `sites`, and the `resolved` forms.'''
            children = node.children
            leaf = children[0]
            start, stop = node.range

            # a standard-abbreviation is predefined, so a bare one registers
            # nothing while an instantiation of it registers exactly once.
            if leaf.value[:1] == 'S' and leaf.value[1 : 2] in cls.__resolve_standard_abbreviations:
                sites[leaf.range] = leaf.value
                if len(children) < 2:
                    return leaf.value

                # resolve the std-abbreviation's template-argument group.
                arguments = cls.__resolve_group(encoding, children[1], table, sites, resolved)
                form = "{:s}{:s}".format(leaf.value, arguments) if arguments else ''
                table.append((node.range, form, ''))
                return form

            # a numbered back-reference resolves against the table-so-far.
            type_form, prefix_form = cls.__resolve_antecedent(table, cls.__resolve_sequence(leaf.value))
            sites[leaf.range] = type_form

            # a bare substitution reuses its antecedent and registers nothing.
            if len(children) < 2:
                return type_form

            # a substitution used as a template name wraps itself as a nested
            # template-id and registers that whole wrapped form exactly once.
            arguments = cls.__resolve_group(encoding, children[1], table, sites, resolved)
            form = "N{:s}{:s}E".format(prefix_form, arguments) if prefix_form and arguments else ''
            table.append((node.range, form, "{:s}{:s}".format(prefix_form, arguments) if form else ''))
            return form

        @classmethod
        def __resolve_member(cls, encoding, node, table, sites, resolved):
            '''Resolve the pointer-to-member `node` of `encoding`, registering antecedents in `table`, usages in `sites`, and the `resolved` forms.'''
            children = node.children
            klass = cls.__resolve_type(encoding, children[1], table, sites, resolved) if len(children) > 1 else ''
            member = cls.__resolve_type(encoding, children[2], table, sites, resolved) if len(children) > 2 else ''
            form = "M{:s}{:s}".format(klass, member) if klass and member else ''
            table.append((node.range, form, ''))
            return form

        @classmethod
        def __resolve_vendor(cls, encoding, node, table, sites, resolved):
            '''Resolve the vendor-extended type `node` of `encoding`, registering antecedents in `table`, usages in `sites`, and the `resolved` forms.'''
            children = node.children
            source = children[1] if len(children) > 1 else ()
            inner = cls.__resolve_type(encoding, children[2], table, sites, resolved) if len(children) > 2 else ''
            start, stop = source.range if source else (0, 0)
            source = encoding[start : stop] if source else ''
            form = "U{:s}{:s}".format(source, inner) if source and inner else ''
            table.append((node.range, form, ''))
            return form

        @classmethod
        def __resolve_array(cls, encoding, node, table, sites, resolved):
            '''Resolve the array-type `node` of `encoding`, registering antecedents in `table`, usages in `sites`, and the `resolved` forms.'''
            children = node.children
            element = cls.__resolve_type(encoding, children[1], table, sites, resolved) if len(children) > 1 else ''
            start, stop = children[0].range
            form = "{:s}{:s}".format(encoding[start : stop], element) if element else ''
            table.append((node.range, form, ''))
            return form

        @classmethod
        def __resolve_function(cls, encoding, node, table, sites, resolved):
            '''Resolve the function-type leaf `node` of `encoding` by re-driving the argument walker, registering antecedents in `table`, usages in `sites`, and the `resolved` forms.'''
            start, stop = node.range

            # start walking the function-type just past its "F" marker.
            cursor, pieces = start + 1, ['F']
            if encoding[cursor : cursor + 1] == 'Y':
                pieces.append('Y')
                cursor += 1

            # decode the return type and each parameter type by re-driving the
            # per-argument walker once for every type that the function lists.
            while cursor < stop and not {encoding[cursor], encoding[cursor : cursor + 2]} & {'E', 'RE', 'OE'}:
                inner_stop, inner = cls._skip_argument_(encoding, cursor)
                if not inner or inner_stop <= cursor:
                    raise internal.exceptions.UnsupportedCapability(u"{:s}.resolve({!r}, {:d}) : The \"{:s}\" construct could not be resolved due to it being unsupported.".format('.'.join([__name__, cls.__name__]), encoding, cursor, 'function-inner'))

                # resolve each decoded return or parameter type into a piece.
                pieces.append(cls.__resolve_type(encoding, inner, table, sites, resolved))
                cursor = inner_stop

            # copy any trailing ref-qualifier, then require the terminator.
            while cursor < stop and encoding[cursor] in cls.__ref_qualifiers:
                pieces.append(encoding[cursor])
                cursor += 1

            # the function-type leaf must close with its "E" terminator.
            if encoding[cursor : cursor + 1] != 'E':
                raise internal.exceptions.UnsupportedCapability(u"{:s}.resolve({!r}, {:d}) : The \"{:s}\" construct could not be resolved due to it being unsupported.".format('.'.join([__name__, cls.__name__]), encoding, cursor, 'function-terminator'))

            # append the terminator and join the pieces into the form.
            pieces.append('E')
            form = ''.join(pieces) if all(pieces) else ''
            table.append((node.range, form, ''))
            return form

        @classmethod
        def __resolve_pack(cls, encoding, node, table, sites, resolved):
            '''Resolve the pack-expansion `node` of `encoding`, registering antecedents in `table`, usages in `sites`, and the `resolved` forms.'''
            children = node.children
            if len(children) > 1:
                inner = cls.__resolve_type(encoding, children[1], table, sites, resolved)
                return "Dp{:s}".format(inner) if inner else ''
            return ''

        @classmethod
        def __resolve_argument_pack(cls, encoding, node, table, sites, resolved):
            '''Resolve the argument-pack `node` of `encoding`, registering antecedents in `table`, usages in `sites`, and the `resolved` forms.'''
            pieces = []
            for member in node.children:
                inner = member.children[0] if member.children else ()
                pieces.append(cls.__resolve_type(encoding, inner, table, sites, resolved) if inner else '')
            return "J{:s}E".format(''.join(pieces)) if all(pieces) else ''

        @classmethod
        def __resolve_literal(cls, encoding, node, table, sites, resolved):
            '''Resolve the literal `node` of `encoding`, registering antecedents in `table`, usages in `sites`, and the `resolved` forms.'''
            start, stop = node.range

            # a builtin-typed or child-less literal is self-contained.
            children = node.children
            if not children or children[0].kind in {'builtin', 'builtin2'}:
                return encoding[start : stop]

            # an external-name literal threads its substitutions into the outer
            # table, which this walk cannot replay, so abort the symbol.
            if children[0].kind == 'mangled-name':
                raise internal.exceptions.UnsupportedCapability(u"{:s}.resolve({!r}, {:d}) : The \"{:s}\" construct could not be resolved due to it being unsupported.".format('.'.join([__name__, cls.__name__]), encoding, start, 'external-name-literal'))

            # resolve the literal's type, keeping the trailing value text.
            node = children[0]
            form = cls.__resolve_type(encoding, node, table, sites, resolved)
            if form:
                left, right = node.range
                return "L{:s}{:s}".format(form, encoding[right : stop])
            return ''

        @classmethod
        def __resolve_template_parameter(cls, encoding, node, table, sites, resolved):
            '''Register in `table` the lexer substitution slots that the template-parameter `node` of `encoding` occupies, threading `sites` and `resolved` through its template arguments.'''
            children = node.children
            if len(children) > 1:
                table.append((children[0].range, '', ''))
                cls.__resolve_group(encoding, children[1], table, sites, resolved)
                table.append((node.range, '', ''))

            # a lone template-parameter with no arguments still occupies one
            # lexer slot, so register a single empty placeholder in the table.
            else:
                table.append((node.range, '', ''))
            return ''

        @classmethod
        def __resolve_type(cls, encoding, node, table, sites, resolved):
            '''Resolve the type `node` of `encoding`, registering antecedents in `table`, back-reference usages in `sites`, and the `resolved` forms.'''
            if not node:
                return ''

            # a builtin registers nothing and is already self-contained.
            kind = node.kind
            if kind in {'builtin', 'builtin2'}:
                return node.value
            elif kind == 'qualified-argument':
                form = cls.__resolve_qualified(encoding, node, table, sites, resolved)
            elif kind == 'named-type':
                form = cls.__resolve_named(encoding, node, table, sites, resolved)
            elif kind == 'std-type':
                form = cls.__resolve_standard(encoding, node, table, sites, resolved)
            elif kind == 'substitution-type':
                form = cls.__resolve_substitution(encoding, node, table, sites, resolved)
            elif kind == 'nested-name':
                form = cls.__resolve_nested(encoding, node, table, sites, resolved)
                prefix_form = form[1 : -1] if form[:1] == 'N' and form[-1:] == 'E' else ''
                table.append((node.range, form, prefix_form))
            elif kind == 'pointer-to-member':
                form = cls.__resolve_member(encoding, node, table, sites, resolved)
            elif kind == 'vendor-type':
                form = cls.__resolve_vendor(encoding, node, table, sites, resolved)
            elif kind == 'array-type':
                form = cls.__resolve_array(encoding, node, table, sites, resolved)
            elif kind == 'function-type':
                form = cls.__resolve_function(encoding, node, table, sites, resolved)
            elif kind == 'pack-expansion':
                form = cls.__resolve_pack(encoding, node, table, sites, resolved)
            elif kind == 'argument-pack':
                form = cls.__resolve_argument_pack(encoding, node, table, sites, resolved)
            elif kind == 'literal':
                form = cls.__resolve_literal(encoding, node, table, sites, resolved)
            elif kind == 'template-parameter-type':
                form = cls.__resolve_template_parameter(encoding, node, table, sites, resolved)

            # a local-name, expression, or other opaque leaf cannot be
            # decomposed for its own substitutions, so abort the symbol.
            else:
                start, stop = node.range
                raise internal.exceptions.UnsupportedCapability(u"{:s}.resolve({!r}, {:d}) : The \"{:s}\" construct could not be resolved due to it being unsupported.".format('.'.join([__name__, cls.__name__]), encoding, start, "type:{:s}".format(kind)))

            # record every resolved form under its node interval so that a
            # later back-reference to that same type can recover the form.
            if form:
                resolved[node.range] = form
            return form

        @classmethod
        def __resolve_build(cls, encoding):
            '''Build the ordered antecedent table over the itanium `encoding` for its encoding-name and signature arguments.'''
            table, sites, resolved = [], {}, {}

            # skip a leading internal-linkage "L", then locate the
            # encoding-name so its end is known even if resolution aborts.
            offset = 1 if encoding[:1] == 'L' else 0
            name = cls._skip_encoding_name_(encoding, offset)
            if not name:
                return {}, {}, [], -1, 0
            _, point = name.range

            # replay the encoding-name registrations, then resolve each
            # signature argument, aborting when an opaque construct raises.
            forms, cursor = [], offset
            try:
                children = name.children
                if children and children[0].kind == 'nested-name':
                    cls.__resolve_nested(encoding, children[0], table, sites, resolved)

                # a bare template-id standing as the encoding-name registers
                # its base name first, then resolves its argument group.
                elif len(children) > 1 and children[1].kind == 'template-arguments':
                    node = children[0]
                    left, right = node.range
                    base = encoding[left : right]
                    table.append((node.range, base, base))
                    cls.__resolve_group(encoding, children[1], table, sites, resolved)

                # a local-name encoding, marked by a leading "Z", hides
                # substitutions this walk cannot replay, so abort the symbol.
                elif not children and encoding[offset : offset + 1] == 'Z':
                    raise internal.exceptions.UnsupportedCapability(u"{:s}.resolve({!r}, {:d}) : The \"{:s}\" construct could not be resolved due to it being unsupported.".format('.'.join([__name__, cls.__name__]), encoding, offset, 'local-name'))

                # walk the signature arguments after the encoding-name.
                cursor = point
                while 0 <= cursor < len(encoding) and encoding[cursor] != 'E':
                    stop, argument = cls._skip_argument_(encoding, cursor)

                    # stop at an argument that cannot be walked or advance,
                    # pushing the cursor past the encoding to end the walk.
                    if argument and stop > cursor:
                        forms.append(((cursor, stop), cls.__resolve_type(encoding, argument, table, sites, resolved)))
                        cursor = stop
                    else:
                        cursor = len(encoding)
                    continue
                return resolved, sites, forms, point, len(encoding)

            # an unalignable construct stops the walk, but each use-site before
            # it only refers backwards, so keep them and report how far it got.
            except internal.exceptions.UnsupportedCapability:
                iterable = itertools.chain(sites, resolved)
                iterable = (itertools.chain([cursor], (right for _, right in iterable)))
                return resolved, sites, forms, point, max(iterable)
            return resolved, sites, forms, point, len(encoding)

        @classmethod
        def resolve(cls, string, range):
            '''Return the self-contained encoding that the back-references within `range` of the Itanium-mangled `string` resolve to.'''
            start, stop = range if isinstance(range, tuple) and range else (0, len(string))
            _, encoding = cls.resolved(string).get((start, stop), ('', ''))
            return encoding

        @classmethod
        def resolved(cls, string):
            '''Return the resolved locator of every back-reference usage in the Itanium-mangled `string`, keyed by interval as ``substitution_references`` emits them.'''
            result, encoding = {}, cls.__itanium_entity_encoding(string)
            if encoding:
                _, sites, _, _, _ = cls.__resolve_build(encoding)
            else:
                sites = {}

            # shift each resolved usage from encoding coordinates back to
            # whole-string coordinates, tagging it with the "type" domain.
            Ftranslate = functools.partial(operator.add, len(string) - len(encoding))
            for range, form in sites.items():
                if form:
                    result[tuple(map(Ftranslate, range))] = ('type', form)
                continue
            return result

        __regex_substitution_pattern = re.compile(r'S[0-9A-Z]*_')
        @classmethod
        def contained(cls, string, range=()):
            '''Return the fragment within the given `range` of the specified Itanium-mangled `string` with its back-references made self-contained, or an empty string when one of them cannot be.'''
            start, stop = range if isinstance(range, tuple) and range else (0, len(string))
            Ffilterwith = lambda left, right: lambda range: (lambda minimum, maximum: left <= minimum and maximum <= right)(*range)

            # gather the fragment of the string and its entity encoding,
            # returning the fragment if no itanium encoding was found in it.
            fragment, encoding = string[start : stop], cls.__itanium_entity_encoding(string)
            if not encoding:
                return fragment

            # resolve the encoding, then shift the range into the coordinates
            # that each use-site and resolved node of the walk is recorded in.
            offset = len(string) - len(encoding)
            resolved, sites, _, _, visited = cls.__resolve_build(encoding)
            start, stop = map(functools.partial(operator.add, -offset), [start, stop])

            # a walk that stopped before the end of the range never reached the
            # rest, so a back-reference there cannot be made self-contained.
            unvisited = fragment[max(visited - start, 0):] if stop > visited else ''
            if cls.__regex_substitution_pattern.search(unvisited):
                return ''

            # gather each use-site in the range, refuse the range when one was
            # never resolved, and sort the others so they splice right to left.
            Fsorted = lambda range: tuple(itertools.chain(range, [sites[range]]))
            insides = sorted(filter(Ffilterwith(start, stop), sites), key=Fsorted)
            if not all(sites[range] for range in insides):
                return ''
            elif not insides:
                return fragment

            # gather the resolved nodes and sort them to get every use-site.
            Fsorted = lambda node: tuple(itertools.chain(node[:1], node[1], node[-1:]))
            Fnode = lambda range: (operator.sub(*range[::-1]), range, resolved[range])
            nodes = sorted(map(Fnode, filter(Ffilterwith(start, stop), resolved)), key=Fsorted)

            # splice every use-site or innermost node to its resolved encoding.
            edits, unique = [], {item for item in []}
            for range in insides:
                enclosing = [(span, node) for _, span, node in nodes if Ffilterwith(*span)(range)]

                # check the form to figure out which key to use.
                form = sites[range]
                if form[:1] != 'N':
                    key = range, form
                elif form[-1:] != 'E':
                    key = range, form
                elif range in resolved:
                    key = range, form
                elif enclosing:
                    key = next(node for node in enclosing)
                else:
                    return ''

                # keep each edit once, since several use-sites can share the
                # innermost resolved node that encloses all of them at once.
                if key not in unique:
                    unique.add(key)
                    edits.append(key)
                continue

            # keep the outermost edits, the longest first at each start, and
            # drop every edit that sits nested inside a longer one before it.
            Fsorted = lambda edit: (lambda range, *_: (min(range), operator.sub(*range)))(*edit)
            outermost, point = [], start
            for range, form in sorted(edits, key=Fsorted):
                left, right = range
                if left >= point:
                    outermost.append((range, form))
                    point = right
                continue

            # splice every edit to its resolved encoding, right to left, so the
            # earlier offsets stay valid while the later ones are replaced.
            Ftranslate = functools.partial(operator.add, -start)
            for range, form in outermost[::-1]:
                left, right = map(Ftranslate, range)
                fragment = ''.join([fragment[:left], form, fragment[right:]])
            return fragment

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

            # when there is no discriminator, report the entity with no index.
            if encoding[entity : entity + 1] != '_':
                value = 0, enclosing, leaf
                return value, mangled.branch((prefix, prefix + entity), 'local', value, ())

            # scan across the digits for the local-entity discriminator index.
            scan = entity + 1
            while scan < len(encoding) and encoding[scan] in cls.__numeric_characters:
                scan += 1
            digits = encoding[entity + 1 : scan]
            value = (1 + int(digits) if digits else 0), enclosing, leaf
            return value, mangled.branch((prefix, prefix + scan), 'local', value, ())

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

            # the entity encoding is the name followed by its argument types.
            encoding = cls.__itanium_entity_encoding(stripped)
            if not encoding:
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

            # the type is made self-contained so that the reference to it can
            # still be materialized on its own, and the value is kept signed.
            value = -int(number) if negative else +int(number)
            contained = cls.contained(string, typed.range)
            return 'literal', ('type', contained), tuple([value]), path

        @classmethod
        def template_references(cls, string):
            '''Return the type and integer references within the top-level template arguments in the name of the specified Itanium-mangled `string`.'''
            stripped = name.stripped(string)
            value, branch = cls._template_(stripped)
            references, children = [], branch.children if branch else []
            for argument, child in enumerate(children or []):
                inner = child.children[0] if getattr(child, 'children', []) else child
                record = cls.__integer_reference(stripped, inner, tuple([argument]))

                # an integer literal is referenced with its value, while any
                # other literal only references the type that it is spelled by.
                if record:
                    references.append(record)
                elif inner.kind == 'literal':
                    typed = inner.children[0] if getattr(inner, 'children', []) else None
                    if typed and typed.kind not in {'literal-value', 'mangled-name'}:
                        contained = cls.contained(stripped, typed.range)
                        references.append(('type', ('type', contained), (), (argument, 0)))
                    continue
                elif inner.kind == 'expression':
                    continue
                elif inner.kind == 'argument-pack':
                    for index, member in enumerate(inner.children or ()):
                        element = member.children[0] if getattr(member, 'children', []) else member
                        record = cls.__integer_reference(stripped, element, (argument, index))

                        # if we couldn't get an integer reference then just add
                        # a reference to the member as a contained type.
                        if not record:
                            contained = cls.contained(stripped, member.range)
                            record = ('type', ('type', contained), (), (argument, index))
                        references.append(record)
                    continue
                else:
                    contained = cls.contained(stripped, child.range)
                    references.append(('type', ('type', contained), (), tuple([argument])))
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

            # a recognized data or thunk prefix maps its spelling to the slug.
            if label:
                return 'itanium', flag, cls.__operators__.get(label, label)

            # decode the operator and figure out what slug it should be.
            kind, operator = cls.operator(original)
            if kind == 'cast':
                slug = cls.__operators__.get('operator<cast>', 'function')
                return 'itanium', idaapi.FF_CODE, slug

            # decode the structor and map its spelling to the correct slug.
            elif kind in {'operator', 'constructor', 'destructor', 'template-operator'}:
                slug = cls.__operators__.get(operator, 'function')
                return 'itanium', idaapi.FF_CODE, slug

            # otherwise fall back to a plain function or data item.
            else:
                encoding = remaining[1:] if remaining[:1] == 'L' else remaining

            # anything left after the name marks a function, otherwise data.
            index = cls.__skip_encoding_name(encoding, 0)
            if encoding[index:].strip('E'):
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

            # a transactional clone is followed by the encoding that it clones.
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
            while encoding[index : index + 1] in {'r', 'V', 'K', 'R', 'O'}:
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

                # an operator name is a two-char code with optional abi tags.
                elif encoding[index : index + 2] in cls.__operator_itanium:
                    following = cls.__skip_abi_tags(encoding, index + 2)
                elif character in {'C', 'D'} and encoding[index + 1 : index + 2] in cls.__numeric_characters:
                    following = index + 2
                elif character in {'C', 'D'} and encoding[index + 1 : index + 2] == 'I':
                    following = index + 2
                elif character == 'I':
                    index, extent = cls.__skip_template_group(encoding, index), ()
                    continue

                # an unrecognized component advances a single character.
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
            while nested[:1] in {'r', 'V', 'K', 'R', 'O'}:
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
                    following = cls.__skip_abi_tags(encoding, index + 2)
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
                skip = cls.__skip_argument(encoding, index)
                index = index + 1 if skip <= index else skip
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
        def __skip_nested(cls, encoding, index):
            '''Skip the nested name in the specified `encoding` from the given `index`.'''
            length, index = len(encoding), index + 1
            while index < length and encoding[index] in {'r', 'V', 'K', 'R', 'O'}:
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
                elif character == 'C' and encoding[index + 1 : index + 2] and encoding[index + 1] in ({'I'} | cls.__numeric_characters):
                    index += 2
                elif character == 'D' and encoding[index + 1 : index + 2] in cls.__numeric_characters:
                    index += 2
                elif encoding[index : index + 2] in cls.__operator_itanium:
                    index += 2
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

            # then each parameter type up to the closure terminator.
            cursor = start + 2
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

            # the enclosing scope sits between the "Z" and its "E".
            left, right = start + 1, boundary - 1
            enclosing = encoding[left : right]
            entity = encoding[boundary : stop]
            children = [
                mangled.branch((left, right), 'enclosing', enclosing, ()),
                mangled.branch((boundary, stop), 'entity', entity, ()),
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
            else:
                index = cls.__skip_argument(encoding, index)

            # if we do not have a discriminator, then we're done.
            if encoding[index : index + 1] != '_':
                return index

            # otherwise, we need to skip past the numeric discriminator.
            index += 1
            while index < length and encoding[index] in cls.__numeric_characters:
                index += 1
            return index

        @classmethod
        def __skip_array_dimension(cls, encoding, index):
            '''Skip the dimension of an array type in the specified `encoding` from the given `index`, and return the index of the separator that ends it.'''
            length = len(encoding)
            if encoding[index : index + 1] in {'T', 'L'}:
                index = cls.__skip_argument(encoding, index)
            while index < length and encoding[index] != '_':
                index += 1
            return index

        @classmethod
        def __skip_argument(cls, encoding, index):
            '''Skip the template-argument in the specified `encoding` from the given `index`.'''
            length, character = len(encoding), encoding[index : index + 1]

            # an exhausted or terminated encoding has no argument to skip.
            if character == '':
                return index
            elif character == 'E':
                return index
            elif character in {'P', 'R', 'O', 'K', 'V', 'r', 'C', 'G'}:
                return cls.__skip_argument(encoding, index + 1)
            elif character in cls.__numeric_characters:
                return cls.__skip_template_group(encoding, cls.__skip_source_name(encoding, index))
            elif character == 'N':
                return cls.__skip_nested(encoding, index)
            elif character == 'S':
                return cls.__skip_template_group(encoding, cls.__skip_substitution(encoding, index))
            elif character == 'I':
                return cls.__skip_template_group(encoding, index)
            elif character == 'Z':
                return cls.__skip_local_name(encoding, index)
            elif character == 'U' and encoding[index + 1 : index + 2] == 'l':
                return cls.__skip_closure(encoding, index)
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
                return cls.__skip_to_expression_sentinel(encoding, index + 1)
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
                return cls.__skip_argument(encoding, cls.__skip_source_name(encoding, index + 1))
            elif character == 'D' and encoding[index + 1 : index + 2] == 'p':
                return cls.__skip_argument(encoding, index + 2)
            elif character == 'D' and encoding[index + 1 : index + 2] in 'tT':
                return cls.__skip_to_expression_sentinel(encoding, index + 2)
            elif character == 'D' and encoding[index + 1 : index + 2] == 'v':
                index += 2
                if encoding[index : index + 1] == '_':
                    index = cls.__skip_argument(encoding, index + 1)
                    index += 1 if encoding[index : index + 1] == '_' else 0
                    return cls.__skip_argument(encoding, index)

                # skip the element count for the vector up to its separator.
                while index < length and encoding[index] != '_':
                    index += 1
                return cls.__skip_argument(encoding, index + 1)
            elif character == 'D' and encoding[index + 1 : index + 2] == 'o':
                return cls.__skip_argument(encoding, index + 2)
            elif character == 'D' and encoding[index + 1 : index + 2] in {'O', 'w'}:
                return cls.__skip_argument(encoding, cls.__skip_to_expression_sentinel(encoding, index + 2))
            elif character == 'D':
                return index + 2
            return index + 1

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
                index += 2
            elif character == 'D' and encoding[index + 1 : index + 2] in cls.__numeric_characters:
                index += 2
            elif encoding[index : index + 2] == 'li':
                index = cls.__skip_source_name(encoding, index + 2)
            elif encoding[index : index + 2] in cls.__operator_itanium:
                index = cls.__skip_abi_tags(encoding, index + 2)
            else:
                return index
            return cls.__skip_template_group(encoding, index)

        @classmethod
        def _skip_argument_(cls, encoding, index):
            '''Skip an argument in the specified Itanium-mangled `encoding` at the given `index`.'''
            start, length, nullbranch = index, len(encoding), ()
            character = encoding[index : index + 1]
            if not character:
                return index, ()
            elif character == 'E':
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

                left = cls.__skip_substitution(encoding, index)
                right = cls.__skip_template_group(encoding, left)
                children = [
                    mangled.branch((start, left), 'substitution', encoding[start : left], ()),
                ]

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
                prefix = mangled.branch((start, point), 'array-prefix', encoding[start : point], ())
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

            # a vendor extended type is a vendor name followed by its type.
            elif character == 'U':
                source = cls.__skip_source_name(encoding, index + 1)
                stop, type_branch = cls._skip_argument_(encoding, source)
                key = mangled.branch((start, start + 1), 'vendor-key', encoding[start : start + 1], ())
                extent = start + 1, source
                source_name = mangled.branch(extent, 'source-name', encoding[start + 1 : source], ())
                children = [key, source_name, type_branch] if type_branch else [key, source_name]
                return stop, mangled.branch((start, stop), 'vendor-type', encoding[start : stop], tuple(children))

            # a pack expansion prefixes the argument that it expands.
            elif character == 'D' and encoding[index + 1 : index + 2] == 'p':
                stop, inner = cls._skip_argument_(encoding, index + 2)
                prefix = mangled.branch((start, start + 2), 'pack-prefix', encoding[start : start + 2], ())
                children = [prefix, inner] if inner else [prefix]
                return stop, mangled.branch((start, stop), 'pack-expansion', encoding[start : stop], tuple(children))

            # an exception specification prefixes the function it applies to.
            elif character == 'D' and encoding[index + 1 : index + 2] in {'o', 'O', 'w'}:
                marker, thrown, cursor = encoding[index + 1], [], index + 2

                # only a computed noexcept or a dynamic exception specification
                # encloses an expression or type list closed by its terminator.
                if marker in {'O', 'w'}:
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

            # the remaining forms are faithful leaves from the argument walker.
            stop = cls.__skip_argument(encoding, index)
            if stop <= index:
                return stop, nullbranch

            # label the leaf by the form its introducer selects.
            elif character == 'X':
                kind = 'expression'
            elif character == 'D' and encoding[index + 1 : index + 2] in 'tT':
                kind = 'decltype'
            elif character == 'D' and encoding[index + 1 : index + 2] == 'v':
                kind = 'vector-type'
            elif character == 'D':
                kind = 'builtin2'

            # anything else is a plain builtin type.
            else:
                kind = 'builtin'

            # report the labeled leaf spanning the whole argument.
            return stop, mangled.branch((start, stop), kind, encoding[start : stop], ())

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
                stop, branch = cls._skip_argument_(encoding, cursor)
                index = cursor + 1 if stop <= cursor else stop
                iterable = [branch] if branch else []
                extent = cursor, index
                node = mangled.branch(extent, 'template-argument', encoding[cursor : index], tuple(iterable))
                children.append(node)
                cursor = index

            # the terminator or the end of the encoding closes the span.
            stop = cursor + 1 if cursor < length else cursor
            return mangled.branch((start, stop), 'template-arguments', encoding[start : stop], tuple(children))

        @classmethod
        def _skip_nested_(cls, encoding, index):
            '''Skip a nested-name in the specified Itanium-mangled `encoding` at the given `index`.'''
            length, nullbranch = len(encoding), ()
            if encoding[index : index + 1] != 'N':
                return nullbranch

            # set the cursor past "N" and start a child list for the
            # nested-name components, then skip any leading cv-ref qualifiers.
            start, cursor, children = index, index + 1, []
            while cursor < length and encoding[cursor] in cls.__cvref_qualifiers:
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
                elif character == 'C' and encoding[cursor + 1 : cursor + 2] and encoding[cursor + 1] in ({'I'} | cls.__numeric_characters):
                    cursor += 2
                    branch = mangled.branch((component_start, cursor), 'component', encoding[component_start : cursor], ())
                elif character == 'D' and encoding[cursor + 1 : cursor + 2] in cls.__numeric_characters:
                    cursor += 2
                    branch = mangled.branch((component_start, cursor), 'component', encoding[component_start : cursor], ())
                elif encoding[cursor : cursor + 2] in cls.__operator_itanium:
                    cursor += 2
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
                component = [mangled.branch((component_start, cursor), 'name', encoding[component_start : cursor], ()), group] if group else []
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

            # a local name is a faithful leaf.
            elif character == 'Z':
                stop = cls.__skip_local_name(encoding, index)
                return mangled.branch((index, stop), 'encoding-name', encoding[index : stop], ())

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
                following = index + 2
            elif character == 'D' and encoding[index + 1 : index + 2] in cls.__numeric_characters:
                following = index + 2
            elif encoding[index : index + 2] in cls.__operator_itanium:
                following = index + 2

            # an unrecognized introducer has no name body, so use a leaf.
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
            length = len(encoding)

            # scan to the underscore that ends the dimension.
            scan = index + 1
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

            # a vendor extended type names a vendor and the type it qualifies.
            else:
                name, cursor = cls.__parse_source_name(encoding, index + 1)
                parsed = cls.__parse_type(encoding, arguments, substitutions, declarators, steps, cursor)
                inner, cursor, substitutions, declarators, steps = parsed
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

                # render the signed or unsigned "_BitInt" type.
                keyword = 'unsigned _BitInt' if code == 'U' else '_BitInt'
                text = '{:s}({:s})'.format(keyword, encoding[index + 2 : scan])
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

            # any templated function spells its return type before parameters.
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

            # a lone "void" parameter spells an empty parameter list.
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

            # a lone "void" parameter spells an empty list, and the trailing
            # digits select the ordinal within the scope of the lambda.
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

            # a "sizeof" over a captured pack spells each of its elements.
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

                # a typed initializer spells its type before the braces.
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

            # an unresolved operator name spells the operator as an id.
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
                spelled = '{:s} {:s}'.format(result, signature) if result else signature
                return spelled, cursor + 1, substitutions, declarators, steps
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

            # read the name, spelling an anonymous namespace as IDA does it.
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

                # skip any ABI tags that trail the operator name.
                index = index + 2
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
            '''Render the integer `value` of type `kind` as a C constant that is cast to `kind` when `cast` is true and the constant cannot spell its type.'''
            [casted] = cast if cast else [False]
            number = '{:d}'.format(value) if isinstance(value, types.integer) else value

            # a boolean is spelled by its keyword and a suffixed type by its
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
            while encoding[index : index + 1] in cls.__cvref_qualifiers:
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

                # any other function keeps them after its parameters.
                elif group == 2:
                    iterable = itertools.chain([right], qualifiers)
                    right = ' '.join(iterable)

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

                # append the specification to the inner function declarator.
                parsed = cls.__parse_type_declarator(encoding, arguments, substitutions, declarators, steps, cursor)
                left, right, group, cursor, substitutions, declarators, steps = parsed
                right = ''.join([right, specification])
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
        }

        __data_prefixes = {'??_R', '??_7', '??_8', '??_9', '??_C', '??_D'}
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
        __reference_suffix = {'l': '&', 'r': '&&'}
        __data_storage_classes = frozenset('012345')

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
        __function_pointer_introducers = frozenset('678')
        __member_pointer_introducers = frozenset('QRST')
        __storageless_function_classes = frozenset('YZ')
        __special_name_prefixes = frozenset('$A')

        # the special names of a function that are spelled in backticks, and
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

                # a "$1" argument is the address of an embedded symbol.
                elif following == '1':
                    point = cls.__skip_embedded_symbol(string, index + 2)

                    # a symbol is the embedded symbol that follows its tag.
                    if point >= 0:
                        node = cls.__nttp_symbol(string, (start, point))
                        return point, node
                    return -1, ()

                # a "$2" argument is an embedded symbol with a trailing number.
                elif following == '2':
                    symbol = cls.__skip_embedded_symbol(string, index + 2)

                    # a numbered symbol is an embedded symbol and its number.
                    if symbol >= 0:
                        number = cls.__skip_number(string, symbol)
                        stop = symbol if number < 0 else number
                        node = cls.__nttp_symbol(string, (start, stop))
                        return stop, node
                    return -1, ()

                # a doubled dollar sign introduces an extended parameter kind.
                elif following == '$':
                    extension = string[index + 2 : index + 3]
                    if extension in 'VT':
                        return index + 3, mangled.branch((start, start + 3), 'nttp-empty', string[start : start + 3], ())
                    elif extension in 'QRSC':
                        cursor = index + 3

                        # skip the pointer modifiers before the cv-class.
                        while cursor < length and string[cursor] in cls.__pointer_modifiers:
                            cursor += 1

                        # a cv-class character introduces what is referenced.
                        if cursor >= length:
                            return -1, ()
                        elif string[cursor] not in cls.__cv_class:
                            return -1, ()
                        stop, inner = cls._skip_type_(string, cursor + 1)

                        # a referenced type must be skipped.
                        if stop >= 0:
                            extent = start, cursor + 1
                            child = mangled.branch(extent, 'nttp-reference-tag', string[start : cursor + 1], ())
                            iterable = [child, inner] if inner else [child]
                            node = mangled.branch((start, stop), 'nttp-reference', string[start : stop], tuple(iterable))
                            return stop, node
                        return -1, ()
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

            # a primitive type is spelled with a single character.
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
                    node = mangled.branch((cursor, point), 'template-argument', string[cursor : point], tuple(iterable))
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

            # decode the declarator that spells the cast target type.
            boundary, names, types, localscope = cls.__register_function_name(encoded)
            decoded = cls.__decode_function_class(encoded, boundary)
            isdata = True if decoded and decoded.get('data', False) else False
            start = cls.__skip_function_class(encoded, boundary) if 0 <= boundary < len(encoded) else -1
            parseable = not isdata and 0 <= start < len(encoded) and encoded[start] != '@'

            # only a parseable declarator can spell the cast target type.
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
        def recompose(cls, reference, symbol):
            '''Return the pieces wrapping the given Microsoft `reference` into a mangled name or type carrier for the sample `symbol` name.'''
            domain, encoded = reference if reference else ('', '')
            if domain == 'name':
                return "?{:s}@".format(symbol), encoded, '3HA', symbol
            elif domain == 'symbol':
                return '', encoded, '', ''
            elif domain == 'type':
                return "?{:s}@@3".format(symbol), encoded, 'A', symbol
            elif domain == 'scope':
                return "?{:s}@@3".format(symbol), 'V' + encoded, 'A', symbol
            return ()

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
            if string.startswith('??'):
                kind, operator = cls.operator(original)

                # map the operator spelling to its fine slug, keeping the
                # hyphenated spelling when the table has no entry for it.
                key = 'operator<cast>' if kind == 'cast' else operator
                spelling = operator.replace(' ', '-') if operator else 'cast'
                slug = cls.__operators__.get(key, spelling) if key else None

                # an RTTI structure refines its coarse slug using the subtype.
                if operator == 'RTTI':
                    subtype, _, _ = cls.rtti(original) or ('', (), ())
                    slug = cls.__operators__.get(subtype, slug)

                # otherwise we go and classify all of the remaining kinds.
                if kind == 'special' and operator in cls.__microsoft_data_kinds:
                    return 'microsoft', idaapi.FF_DATA, slug or 'special'
                elif kind == 'special' and operator in cls.__microsoft_code_kinds:
                    return 'microsoft', idaapi.FF_CODE, slug or 'special'
                elif not string.endswith('Z'):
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
            elif string.endswith('Z'):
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

            # skip the operator code and qualified-name to reach the
            # type-section boundary.
            index = cls.__skip_operator(string)
            if string[1 : 2] == '?' and index < 0:
                return -1
            elif string[1 : 2] == '?':
                return cls.__skip_qualified_name(string, index, frames)
            return cls.__skip_qualified_name(string, 1, frames)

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
            elif decoded.get('data'):
                return 'data', undecorated, decoded, None, {}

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
            '''Decode the access of the method and the function-attribute branch from the microsoft encoding in the specified mangled `string`.'''
            status, undecorated, decoded, section, leaves = cls._function_class_(string)
            if status == 'ok':
                return decoded['access'], leaves['access']
            return '', ()

        @classmethod
        def _storage_(cls, string):
            '''Decode the storage-class of the method and the function-attribute branch shared with access from the microsoft encoding in the specified mangled `string`.'''
            status, undecorated, decoded, section, leaves = cls._function_class_(string)
            if status == 'ok':
                return decoded['storage'], leaves['storage']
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
            '''Return the access of the method from the specified Microsoft-mangled `string`.'''
            decoded = cls.__function_class(string)
            if not decoded:
                return ''
            elif decoded.get('data'):
                return ''
            return decoded['access']

        @classmethod
        def storage(cls, string):
            '''Return the storage-class of the method from the specified Microsoft-mangled `string`.'''
            decoded = cls.__function_class(string)
            if not decoded:
                return ''
            elif decoded.get('data'):
                return ''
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

            # decode the declarator that spells the function's return type.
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

            # an RTTI type-descriptor spells its described type right after the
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

            # a data-symbol spells its type after its storage-class digit, and
            # its keyword is rendered first for a global or a local static.
            elif decoded.get('data', False):
                if encoded[boundary : boundary + 1] in {'3', '4'}:
                    _, branch = cls._skip_type_(encoded, boundary + 1)
                    return cls.__tag_from_type(branch)
                return ''

            # a function spells its leading type as its return-type, whose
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

            if index < len(stripped) and stripped[index] in cls.__cv_class:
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

            # a tag is followed by its cv-class and the type that it qualifies.
            elif kind == 'nttp-reference' and len(children) == 2:
                tag, inner = children
                target = mangled._declarator_qualified(cls.declarator(inner), cls.__qualifier_map.get(tag.value[-1:], ()))

                # a tag for a qualified type adds nothing but its qualifiers.
                if tag.value[:3] == '$$C':
                    return target._replace(branch=branch)

                # any other tag is an rvalue reference, which its code can make
                # volatile, with the modifiers between its code and cv-class.
                modifiers = (cls.__pointer_modifiers[modifier] for modifier in tag.value[3:-1] if modifier in cls.__pointer_modifiers)
                qualifiers = tuple(itertools.chain(['volatile'] if tag.value[:3] == '$$R' else [], modifiers))
                return empty._replace(kind='rvalue-reference', qualifiers=qualifiers, target=target)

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
        def substitution_references(cls, string):
            '''Return the range, type, and token of each back-reference in the specified Microsoft-mangled `string`.'''
            tags = {'substitution', 'backref', 'type-backref'}
            length = len(string)

            # the qualified name carries the name back-references, so lex it
            # from just past the operator code or from the leading "?".
            start = cls.__skip_operator(string) if string[1 : 2] == '?' else 1
            result = []
            if 0 <= start:
                qualified = cls._skip_qualified_name_(string, start)
                iterable = mangled._collect_leaves(qualified, tags) if qualified else []
                result.extend(iterable)

            # the function type information carries the type back-references,
            # so we need to walk each type until the parameter terminator.
            boundary = cls.__boundary(string)
            if 0 <= boundary < length:
                cursor = cls.__skip_function_class(string, boundary)
                while 0 <= cursor < length and string[cursor] not in {'@', 'Z'}:
                    skip, decoded = cls._skip_type_(string, cursor)
                    if decoded and cursor < skip:
                        result.extend(mangled._collect_leaves(decoded, tags))
                    else:
                        break
                    cursor = skip
                return result
            return result

        @classmethod
        def contained(cls, string, range):
            '''Return the fragment within the given `range` of the specified Microsoft-mangled `string` with each inner back-reference spliced into its contained encoding.'''
            start, stop = range if isinstance(range, tuple) and range else (0, len(string))
            fragment, undecorated = string[start : stop], name.stripped(string)
            if not undecorated.startswith('?'):
                return fragment

            # gather each inner back-reference use-site that falls within the
            # range, sorted so that the splicing runs from right to left.
            _, sites, _, _, _, visited = cls.__resolve_build(undecorated)
            iterable = ((bounds, domain, form) for bounds, (domain, form) in sites.items())
            filtered = ((left, right, domain, form) for (left, right), domain, form in iterable if left >= start and right <= stop)
            insides = sorted(filtered)

            # a walk that stopped inside the range never resolved what follows,
            # so the range is refused when a back-reference might be there.
            if stop > visited and cls.__unresolved(string, (start, stop), visited, insides):
                return ''

            # a scope back-reference shares the fragment's chain terminator, so
            # splice its component without the resolved form's terminator.
            Ftranslate = functools.partial(operator.add, -start)
            for left, right, domain, form in insides[::-1]:
                left, right = map(Ftranslate, [left, right])
                piece = form[:-1] if domain == 'scope' else form
                lfragment, rfragment = fragment[:left], fragment[right:]
                fragment = ''.join([lfragment, piece, rfragment])
            return fragment

        @classmethod
        def __unresolved(cls, string, range, visited, spliced):
            '''Return whether the given `range` of the Microsoft-mangled `string` holds a back-reference that a walk which stopped at the index `visited` could not have resolved, and that would not resolve the same within a carrier when the use-sites in `spliced` are spliced into it.'''
            start, stop = range
            point, node = cls._skip_type_(string, start)

            # a range that is not one type cannot be lexed into its leaves, so
            # any digit in the part that the walk never visited refuses it.
            if point != stop or not node:
                iterable = string[max(start, visited) : stop]
                return any(character in cls.__numeric_characters for character in iterable)

            # a template in the range scopes the back-references of its own
            # arguments, so only the ones outside of it can refer elsewhere.
            complete, exposed, queue = True, [], [node]
            while queue:
                item = queue.pop()
                _, right = item.range
                if item.kind == 'template' or right <= visited:
                    continue

                # a symbol enclosing a local scope shares the tables around it,
                # so its own back-references are gathered along with the rest.
                elif item.kind in {'backref', 'type-backref'}:
                    exposed.append((item.kind, item.value))
                elif item.kind == 'enclosing':
                    lexed, references = cls.__exposed(item.value)
                    complete, exposed = complete and lexed, exposed + references
                queue.extend(item.children)

            # a splice registers a name that the scope never held, which shifts
            # every back-reference after it, so only an unspliced range aligns.
            if not exposed:
                return not complete
            elif not complete or spliced:
                return True
            return not cls.__aligned(string, range, exposed)

        @classmethod
        def __exposed(cls, string):
            '''Return whether the Microsoft-mangled `string` lexes completely as a symbol, and the kind and token for each of its back-references that is not scoped by one of its templates.'''
            length = len(string)
            point = cls.__skip_operator(string) if string[1 : 2] == '?' else 1
            qualified = cls._skip_qualified_name_(string, point) if 0 <= point else ()
            trees = [qualified] if qualified else []

            # walk each type of the signature until the parameter terminator.
            boundary = cls.__boundary(string)
            cursor = cls.__skip_function_class(string, boundary) if 0 <= boundary < length else -1
            while 0 <= cursor < length and string[cursor] not in {'@', 'Z'}:
                skip, decoded = cls._skip_type_(string, cursor)
                if not decoded or skip <= cursor:
                    break
                trees.append(decoded)
                cursor = skip

            # the symbol is lexed completely only when its signature walk ended
            # at the terminator of the parameters rather than at a failure.
            complete = bool(qualified) and string[cursor : cursor + 1] in {'@', 'Z'}

            # collect each back-reference that no template of it scopes, with
            # those of any symbol that encloses one of the local scopes in it.
            exposed, queue = [], trees[:]
            while queue:
                item = queue.pop()
                if item.kind == 'template':
                    continue
                elif item.kind in {'backref', 'type-backref'}:
                    exposed.append((item.kind, item.value))
                elif item.kind == 'enclosing':
                    lexed, references = cls.__exposed(item.value)
                    complete, exposed = complete and lexed, exposed + references
                queue.extend(item.children)
            return complete, exposed

        @classmethod
        def __aligned(cls, string, range, references):
            '''Return whether the back-references in `references` resolve the same within a carrier as within the scope around the template argument at the specified `range` of the Microsoft-mangled `string`.'''
            indices = [cls.__numeric_characters[token] for kind, token in references if kind == 'backref']
            typed = any(kind == 'type-backref' for kind, _ in references)
            scope = cls.__argument_scope(string, range)
            names, types = scope if scope else (-1, -1)

            # the carrier holds its own name and no types before the range, so
            # the scope can only hold its basename, which nothing may refer to.
            if indices and names != 1:
                return False
            elif indices and min(indices) < 1:
                return False
            return not typed or types == 0

        @classmethod
        def __argument_lists(cls, string, index):
            '''Return the seed and the arguments of each template argument list of the symbol at the given `index` of the Microsoft-mangled `string`.'''
            symbol, lists = string[index:], []

            # the leaf template opens its scope empty for an operator, and with
            # its basename otherwise, which is how every other template opens.
            if symbol.startswith('??$'):
                _, branch = cls._template_(symbol)
                children = branch.children if branch else ()
                iterable = (cls._skip_type_(string, index + left) for left, _ in (child.range for child in children))
                lists.append((0 if symbol[3 : 4] == '?' else 1, [node for _, node in iterable]))

            # gather the arguments of every other template in the name, and the
            # lists of each symbol that encloses one of the local scopes in it.
            point = cls.__skip_operator(symbol) if symbol[1 : 2] == '?' else 1
            qualified = cls._skip_qualified_name_(string, index + point) if 0 <= point else ()
            queue = list(itertools.chain([qualified] if qualified else [], *(arguments for _, arguments in lists)))
            while queue:
                item = queue.pop()
                if not item:
                    continue
                elif item.kind == 'template':
                    lists.append((1, [argument.children[0] if argument.children else () for argument in item.children[1:]]))
                elif item.kind == 'enclosing':
                    left, _ = item.range
                    lists.extend(cls.__argument_lists(string, left))
                queue.extend(item.children)
            return lists

        @classmethod
        def __argument_scope(cls, string, range=()):
            '''Return the number of names and types that the scope has before the template argument at the given `range` of the Microsoft-mangled `string`.'''
            start, stop = range if isinstance(range, tuple) and range else (0, len(string))

            # count what each earlier argument registers into the shared scope.
            for seed, arguments in cls.__argument_lists(string, 0):
                intervals = [argument.range if argument else () for argument in arguments]
                if (start, stop) not in intervals:
                    continue

                # only the arguments before the range fill its scope, so every
                # one of them must have been lexed before its scope is counted.
                index = intervals.index((start, stop))
                if not all(arguments[:index]):
                    return ()

                # count the names registered by each earlier argument, refusing
                # any scope where one of them has names that cannot be counted.
                counts = [cls.__registered(argument) for argument in arguments[:index]]
                if any(count < 0 for count in counts):
                    return ()

                # the scope holds the seed with the earlier names, and one type
                # per multi-character argument, both capped like their tables.
                iterable = (argument.range for argument in arguments[:index])
                names = seed + sum(counts)
                types = sum(1 for left, right in iterable if right - left > 1)
                return tuple(min(items, cls.__backref_cap) for items in [names, types])
            return ()

        @classmethod
        def __registered(cls, node):
            '''Return the number of names that the type `node` registers into the scope that it is decoded in.'''
            count, queue = 0, [node]

            # a fragment or a template registers one name, while a local scope
            # or a function type registers some that cannot be told apart here.
            while queue:
                item = queue.pop()
                if item.kind in {'fragment', 'template', 'anonymous'}:
                    count += 1
                elif item.kind == 'local-scope' or 'function' in item.kind:
                    return -1
                elif item.kind == 'template':
                    pass
                else:
                    queue.extend(item.children)
                continue
            return count

        @classmethod
        def __resolve_template(cls, string, node, resolved, sites):
            '''Resolve the template `node` of `string` in a fresh back-reference scope, registering usages in `sites` and the `resolved` forms.'''
            children = node.children
            start, stop = children[0].range
            basename = string[start : stop]

            # template arguments decode in a scope of their own that begins
            # with the basename, which leaves the tables around them alone.
            names, types = ["{:s}@".format(basename)], []
            pieces = ['?$', basename, '@']
            for argument in children[1:]:
                inner = argument.children[0] if argument.children else ()
                piece = cls.__resolve_type(string, inner, names, types, resolved, sites) if inner else ''

                # register each multi-character template argument as a type.
                start, stop = argument.range
                if piece and stop - start > 1 and len(types) < cls.__backref_cap:
                    types.append(piece)
                pieces.append(piece)
            return ''.join(pieces) if all(pieces) else ''

        @classmethod
        def __resolve_qualified(cls, string, node, names, types, resolved, sites):
            '''Resolve the qualified-name `node` of `string`, registering name fragments in `names`, types in `types`, usages in `sites`, and the `resolved` forms.'''
            pieces = []
            for component in node.children:
                start, stop = component.range
                kind = component.kind
                if kind == 'backref':
                    index = int(string[start : stop])

                    # decline when the name back-reference is out of range.
                    if not 0 <= index < len(names):
                        return ''
                    sites[component.range] = ('scope', "{:s}@".format(names[index]))
                    pieces.append(names[index])

                # a name fragment registers and contributes its own text.
                elif kind == 'fragment':
                    fragment = string[start : stop + 1]
                    if len(names) < cls.__backref_cap:
                        names.append(fragment)
                    pieces.append(fragment)

                # a template component resolves and registers as one name.
                elif kind == 'template':
                    template = cls.__resolve_template(string, component, resolved, sites)
                    if not template:
                        return ''

                    # register the resolved template name for later reuse.
                    if len(names) < cls.__backref_cap:
                        names.append("{:s}@".format(template))
                    pieces.append("{:s}@".format(template))

                # an anonymous name keeps its literal text and any trailing
                # marker, then registers like an ordinary fragment.
                elif kind == 'anonymous':
                    fragment = string[start : stop + 1] if string[stop : stop + 1] == '@' else string[start : stop]
                    if len(names) < cls.__backref_cap:
                        names.append(fragment)
                    pieces.append(fragment)

                # a local scope embeds a nested function whose fragments
                # register into the outer table, unreplayable here, so abort.
                elif kind == 'local-scope':
                    raise internal.exceptions.UnsupportedCapability(u"{:s}.resolve({!r}, {:d}) : The \"{:s}\" construct could not be made self-contained due to it being unsupported.".format('.'.join([__name__, cls.__name__]), string, start, 'local-scope'))
                else:
                    raise internal.exceptions.UnsupportedCapability(u"{:s}.resolve({!r}, {:d}) : The \"{:s}\" construct could not be made self-contained due to it being unsupported.".format('.'.join([__name__, cls.__name__]), string, start, "qualified:{:s}".format(kind)))
                continue

            # the resolved name ends with the qualified-name terminator.
            return "{:s}@".format(''.join(pieces))

        @classmethod
        def __resolve_cv(cls, string, node, names, types, resolved, sites):
            '''Resolve the cv-qualified type `node` of `string` against the `names` and `types` tables, recording usages in `sites` and the `resolved` forms.'''
            children = node.children
            start, stop = node.range
            if len(children) > 1:
                inner = cls.__resolve_type(string, children[1], names, types, resolved, sites)
                return "{:s}{:s}".format(string[start : start + 2], inner)
            return ''

        @classmethod
        def __resolve_named(cls, string, node, names, types, resolved, sites):
            '''Resolve the class, struct, union, or enum type `node` of `string` against the `names` and `types` tables, recording usages in `sites` and the `resolved` forms.'''
            children = node.children
            key, name_node = children[0], children[1] if len(children) > 1 else ()
            start, stop = key.range
            if name_node and name_node.kind == 'qualified-name':
                chain = cls.__resolve_qualified(string, name_node, names, types, resolved, sites)
                return "{:s}{:s}".format(string[start : stop], chain) if chain else ''
            return ''

        @classmethod
        def __resolve_pointer(cls, string, node, names, types, resolved, sites):
            '''Resolve the data pointer type `node` of `string` against the `names` and `types` tables, recording usages in `sites` and the `resolved` forms.'''
            children = node.children
            start, stop = children[0].range
            if len(children) >= 3 and children[1].kind == 'cv-class':
                cv_start, cv_stop = children[1].range
                pointee = cls.__resolve_type(string, children[2], names, types, resolved, sites)
                return "{:s}{:s}{:s}".format(string[start : stop], string[cv_start : cv_stop], pointee) if pointee else ''
            raise internal.exceptions.UnsupportedCapability(u"{:s}.resolve({!r}, {:d}) : The \"{:s}\" construct could not be made self-contained due to it being unsupported.".format('.'.join([__name__, cls.__name__]), string, start, 'function-pointer'))

        @classmethod
        def __resolve_array(cls, string, node, names, types, resolved, sites):
            '''Resolve the array type `node` of `string` against the `names` and `types` tables, recording usages in `sites` and the `resolved` forms.'''
            children = node.children
            start, stop = children[0].range
            if len(children) > 1:
                element = cls.__resolve_type(string, children[1], names, types, resolved, sites)
                return "{:s}{:s}".format(string[start : stop], element) if element else ''
            return ''

        @classmethod
        def __resolve_nttp(cls, string, node, names, types, resolved, sites):
            '''Resolve the non-type template-parameter `node` of `string` against the `names` and `types` tables, recording usages in `sites` and the `resolved` forms.'''
            start, stop = node.range

            # an integer, empty, or embedded-symbol NTTP is self-contained.
            if node.kind in {'nttp-integer', 'nttp-empty', 'nttp-symbol'}:
                return string[start : stop]

            # an abstract-function-type NTTP, marked by "$$A6", registers its
            # own signature's names and types into the surrounding tables, and
            # this walk cannot replay them, so abort the symbol.
            if node.kind == 'nttp-function-pointer':
                raise internal.exceptions.UnsupportedCapability(u"{:s}.resolve({!r}, {:d}) : The \"{:s}\" construct could not be made self-contained due to it being unsupported.".format('.'.join([__name__, cls.__name__]), string, start, 'nttp-function-pointer'))

            # a reference or modified NTTP pairs a leading tag with an optional
            # inner value that is resolved and appended after the tag.
            iterable = (child for child in node.children)
            tag, rest = next(iterable), tuple(iterable)
            inner = rest[0] if rest else ()

            # slice the tag text, then resolve the inner value.
            left, right = tag.range if tag else (start, start)
            inner_form = cls.__resolve_type(string, inner, names, types, resolved, sites) if inner else ''
            if inner_form:
                return "{:s}{:s}".format(string[left : right], inner_form)
            raise internal.exceptions.UnsupportedCapability(u"{:s}.resolve({!r}, {:d}) : The \"{:s}\" construct could not be made self-contained due to it being unsupported.".format('.'.join([__name__, cls.__name__]), string, start, 'nttp'))

        @classmethod
        def __resolve_type(cls, string, node, names, types, resolved, sites):
            '''Resolve the type `node` of `string` against the `names` and `types` tables, recording usages in `sites` and the `resolved` forms.'''
            if not node:
                return ''

            # dispatch each type node by its kind to a resolver.
            kind = node.kind
            start, stop = node.range
            if kind == 'type-backref':
                index = int(string[start : stop])
                if not 0 <= index < len(types):
                    return ''
                sites[node.range] = ('type', types[index])
                form = types[index]
            elif kind in {'primitive', 'extended-primitive'}:
                form = node.value
            elif kind == 'cv-type':
                form = cls.__resolve_cv(string, node, names, types, resolved, sites)
            elif kind in {'class-type', 'enum-type'}:
                form = cls.__resolve_named(string, node, names, types, resolved, sites)
            elif kind == 'pointer-type':
                form = cls.__resolve_pointer(string, node, names, types, resolved, sites)
            elif kind == 'array-type':
                form = cls.__resolve_array(string, node, names, types, resolved, sites)
            elif kind.startswith('nttp'):
                form = cls.__resolve_nttp(string, node, names, types, resolved, sites)
            elif kind == 'member-pointer-type':
                raise internal.exceptions.UnsupportedCapability(u"{:s}.resolve({!r}, {:d}) : The \"{:s}\" construct could not be made self-contained due to it being unsupported.".format('.'.join([__name__, cls.__name__]), string, start, 'member-pointer'))
            else:
                raise internal.exceptions.UnsupportedCapability(u"{:s}.resolve({!r}, {:d}) : The \"{:s}\" construct could not be made self-contained due to it being unsupported.".format('.'.join([__name__, cls.__name__]), string, start, "type:{:s}".format(kind)))

            # record each resolved type form under its node interval.
            if form:
                resolved[node.range] = form
            return form

        @classmethod
        def __resolve_leaf(cls, string, resolved, sites):
            '''Resolve the arguments of the template from the Microsoft-mangled `string` naming the leaf symbol in a back-reference scope of their own, registering usages in `sites` and the `resolved` forms.'''
            _, branch = cls._template_(string)
            operator = string[3 : 4] == '?'

            # the arguments are only located for a named template, or for an
            # operator template whose operator code is a single character.
            if not branch or operator and string[4 : 5] == '_':
                raise internal.exceptions.UnsupportedCapability(u"{:s}.resolve({!r}, {:d}) : The \"{:s}\" construct could not be made self-contained due to it being unsupported.".format('.'.join([__name__, cls.__name__]), string, 3, 'leaf-template'))

            # an operator code is never memorized, so only a named template
            # seeds the fresh scope of its arguments with its own basename.
            separator = string.find('@', 3)
            basename = '' if operator else string[3 : separator]
            names, types = ["{:s}@".format(basename)] if basename else [], []

            # walk each argument with the type walker, refusing one that the
            # walker does not end at the same place as the template ends it.
            for argument in branch.children:
                start, stop = argument.range
                point, node = cls._skip_type_(string, start)
                if point != stop or not node:
                    raise internal.exceptions.UnsupportedCapability(u"{:s}.resolve({!r}, {:d}) : The \"{:s}\" construct could not be made self-contained due to it being unsupported.".format('.'.join([__name__, cls.__name__]), string, start, 'leaf-argument'))

                # resolve the argument, registering it as a type when longer
                # than one character in the same way a scope template does.
                form = cls.__resolve_type(string, node, names, types, resolved, sites)
                if form and stop - start > 1 and len(types) < cls.__backref_cap:
                    types.append(form)
                continue

        @classmethod
        def __resolve_build(cls, string):
            '''Build the two MSVC back-reference tables over the qualified name and signature of `string`.'''
            names, types, resolved, sites = [], [], {}, {}

            # reject a symbol that does not begin with the microsoft "?".
            if not string.startswith('?'):
                return {}, {}, [], -1, -1, 0

            # skip past a leading operator name when the symbol opens with a
            # second "?", otherwise begin just after the first.
            start = cls.__skip_operator(string) if string[1 : 2] == '?' else 1
            if start < 0:
                return {}, {}, [], -1, -1, 0

            # locate the qualified name that follows the operator.
            name_node = cls._skip_qualified_name_(string, start)
            if not name_node:
                return {}, {}, [], -1, -1, 0
            _, after = name_node.range
            length = len(string)

            # a walk that stops early reports how far it got, which is the end
            # of the furthest use-site or resolved type that it has recorded.
            Fvisited = lambda: max(itertools.chain([0], (right for _, right in itertools.chain(sites, resolved))))

            # resolve the qualified name, then the signature, where an opaque
            # construct raises UnsupportedCapability to abort the whole symbol.
            forms, sig_start, cursor = [], -1, -1
            try:
                # the arguments of a template naming the symbol have a scope of
                # their own, and the template is never memorized as a name.
                if string.startswith('??$'):
                    cls.__resolve_leaf(string, resolved, sites)
                cls.__resolve_qualified(string, name_node, names, types, resolved, sites)

                # a data symbol is a storage-class digit then a single type.
                if string[after : after + 1] in cls.__data_storage_classes:
                    stop, type_node = cls._skip_type_(string, after + 1)
                    form = cls.__resolve_type(string, type_node, names, types, resolved, sites) if type_node and stop > after + 1 else ''
                    return resolved, sites, [((after + 1, stop), form)], after + 1, stop, length if form else Fvisited()

                # a function symbol skips past the function-class to its return
                # type or the "@" terminator.
                cursor = cls.__skip_function_class(string, after)
                if cursor < 0:
                    return resolved, sites, [], -1, -1, Fvisited()
                sig_start = cursor

                # a constructor or destructor keeps its "@" no-return marker.
                if string[cursor : cursor + 1] == '@':
                    cursor += 1
                    sig_start = cursor

                # any other return type is resolved and emitted but never
                # registered as a back-reference.
                else:
                    stop, type_node = cls._skip_type_(string, cursor)
                    form = cls.__resolve_type(string, type_node, names, types, resolved, sites) if type_node and stop > cursor else ''
                    forms.append(((cursor, stop), form))
                    cursor = stop if stop > cursor else length

                # each parameter type registers into the type table when it is
                # longer than a single back-reference.
                while 0 <= cursor < length and string[cursor] not in {'@', 'Z'}:
                    stop, type_node = cls._skip_type_(string, cursor)
                    if stop <= cursor or not type_node:
                        break

                    # resolve the parameter type, registering it as a
                    # back-reference when it is longer than a single character.
                    form = cls.__resolve_type(string, type_node, names, types, resolved, sites)
                    if stop - cursor > 1 and form and len(types) < cls.__backref_cap:
                        types.append(form)

                    # record the parameter's interval with its resolved form.
                    forms.append(((cursor, stop), form))
                    cursor = stop

            # an unalignable construct stops the walk, but each use-site before
            # it only refers backwards, so keep them and report how far it got.
            except internal.exceptions.UnsupportedCapability:
                return resolved, sites, [], -1, -1, Fvisited()

            # the walk got through the whole signature only if every form was
            # resolved and it stopped at the terminator of the parameters.
            if all(form for _, form in forms) and string[cursor : cursor + 1] in {'@', 'Z'}:
                return resolved, sites, forms, sig_start, cursor, length
            return resolved, sites, forms, sig_start, cursor, Fvisited()

        @classmethod
        def resolve(cls, string, range):
            '''Return the encoding that the back-reference within the given `range` of the Microsoft-mangled `string` resolves to.'''
            start, stop = range if isinstance(range, tuple) and range else (0, len(string))
            _, encoding = cls.resolved(string).get((start, stop), ('', ''))
            return encoding

        @classmethod
        def resolved(cls, string):
            '''Return the resolved locator of every back-reference usage in the Microsoft-mangled `string` as a substitution reference.'''
            undecorated = name.stripped(string)
            if undecorated and undecorated.startswith('?'):
                _, sites, _, _, _, _ = cls.__resolve_build(undecorated)
                return {interval: locator for interval, locator in sites.items()}
            return {}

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
                elif string[point : point + 1] == '?' and following in cls.__numeric_characters:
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
                marker = pair[:1] == '?' and index + 1 < stop and pair[1:] in cls.__numeric_characters
                frame = cls.__decode_local_scope(string, index) if marker else ()
                number, enclosing = frame or (None, (-1, -1))
                enclosing_start, enclosing_stop = enclosing

                # a frame within the range is the outermost one.
                if frame and enclosing_stop <= stop:
                    result = number + 1, (enclosing_start, enclosing_stop)
                    index = stop
                    continue
                index += 1
            return result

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

            # only a deduced integer encodes the type that it is cast to, which
            # is made self-contained so its back-references resolve in place.
            typed = cls.contained(string, (start + 2, point)) if deduced else ''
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
                record = ('type', ('type', cls.contained(string, (start, stop))), (), path)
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
                    number, enclosing = cls.__decode_local_scope(stripped, start)
                    left, right = enclosing
                    locator = 'symbol', stripped[left : right]
                    references.append(('scope', locator, tuple([number + 1]), tuple([index])))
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
            index = boundary + 1 if decoded.get('data', False) else -1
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
            for index, child in enumerate(children):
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
                start = 5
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
                elif undecorated[index] in cls.__class_keys:
                    inner = cls._skip_qualified_name_(undecorated, index + 1)
                else:
                    inner = ()

                # reuse the qualified-name when its span matches, otherwise
                # record the argument as a leaf that spans the whole type.
                branch = [inner] if inner and inner.range == (index + 1, following) else []
                node = mangled.branch((index, following), 'template-argument', undecorated[index : following], tuple(branch))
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
            index = 5 if character == '?' else separator + 1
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
            elif character == '?':
                return cls.__skip_type(string, index + 2) if index + 2 <= length else -1

            # this is for the whole family of non-type template-parameters.
            elif character == '$':
                following = string[index + 1 : index + 2]
                if following in {'0', '1', '7', 'A', 'B', 'E'}:
                    return cls.__skip_nttp_value(string, index + 1)
                elif following == '2' and string[index + 2 : index + 3] in cls.__class_keys:
                    return cls.__skip_nttp_value(string, index + 1)
                elif following == '2':
                    symbol = cls.__skip_embedded_symbol(string, index + 2)
                    if symbol >= 0:
                        displacement = cls.__skip_number(string, symbol)
                        return symbol if displacement < 0 else displacement
                    return -1
                elif following == 'M':
                    cursor = cls.__skip_type(string, index + 2)
                    return -1 if cursor < 0 else cls.__skip_nttp_value(string, cursor)
                elif following == 'S':
                    return index + 2
                elif following == '$':
                    extended = string[index + 2 : index + 3]
                    if extended in 'VTZ':
                        return index + 3

                    # a pointer or reference skips the pointer modifiers.
                    elif extended in 'QRSC':
                        index += 3
                        while index < length and string[index] in cls.__pointer_modifiers:
                            index += 1

                        # a reference or pointer template-parameter must be
                        # followed by a cv-class before its pointee type.
                        if index >= length:
                            return -1
                        elif string[index] not in cls.__cv_class:
                            return -1
                        return cls.__skip_type(string, index + 1)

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
        def __skip_nttp_value(cls, string, index):
            '''Skip the value of a non-type template-parameter at the given `index` of the specified Microsoft-mangled `string`.'''
            length, code = len(string), string[index : index + 1]

            # an integer or floating-point value is a number, and a missing
            # value is only the terminator that would have followed it.
            if code in {'0', 'A', 'B'}:
                return cls.__skip_number(string, index + 1)
            elif code == '@':
                return index + 1

            # the thunk of a virtual call names its class, its offset, a flat
            # marker, and then the calling convention that the thunk uses.
            elif code == '1' and string[index + 1 : index + 5] == '??_9':
                cursor = cls.__skip_qualified_name(string, index + 5)
                if 0 <= cursor and string[cursor : cursor + 2] == '$B':
                    cursor = cls.__skip_number(string, cursor + 2)
                else:
                    cursor = -1
                return cursor + 2 if 0 <= cursor and string[cursor : cursor + 1] == 'A' else -1

            # a pointer or reference names the symbol that it addresses.
            elif code in {'1', 'E'}:
                return cls.__skip_embedded_symbol(string, index + 1)

            # the address of an array element is the address of the array with
            # an integer subscript and its terminator for each "C" prefix.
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

            # figure out if we're done, or there is a throw specification,
            # where a function type without a terminator ends at "noexcept".
            if index < length and string[index] == 'Z':
                return index + 1
            elif string[index : index + 2] in {'_E', '_F'} and string[index + 2 : index + 3] == 'Z':
                return index + 3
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

            # a single "X" spells an empty parameter list, otherwise each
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

            # consume the terminator, allowing for a throw specification.
            specification = []
            if 0 <= index < length and string[index] == 'Z':
                index += 1
            elif string[index : index + 2] in {'_E', '_F'} and string[index + 2 : index + 3] == 'Z':
                index += 3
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
            boundary = cls.__skip_embedded_symbol(string, start + 2)
            if boundary < 0:
                value = string[start : stop]
                return mangled.branch((start, stop), 'nttp-symbol', value, ())

            # first the tag and the embedded symbol that follows it.
            marker = string[start : start + 2]
            text = string[start + 2 : boundary]
            children = [
                mangled.branch((start, start + 2), 'nttp-tag', marker, ()),
                mangled.branch((start + 2, boundary), 'symbol', text, ()),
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
        def __skip_embedded_symbol(cls, string, index):
            '''Skip a completely nested and mangled symbol at the given `index` of the specified Microsoft-mangled `string`.'''
            boundary = cls.__boundary(string[index:]) if string[index : index + 1] == '?' else -1
            if boundary < 0:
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

            # the data-symbol closes with a cv-class.
            if index < length and string[index] in cls.__cv_class:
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
            else:
                value, start = cls.__decode_number(string, index + 1)
                start = -1 if value is None else start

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
                    spelling = '&{:s}' if code == '1' else '{:s}'
                    return spelling.format(text), cursor, names, types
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

            # a negative mantissa is spelled with its sign.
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
            # caller appends, and a coroutine operator spells its keyword.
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
            # where a function type without a terminator ends at "noexcept".
            if index < length and encoded[index] == 'Z':
                index += 1
            elif encoded[index : index + 2] in {'_E', '_F'} and encoded[index + 2 : index + 3] == 'Z':
                return parameters, 1 + len(parameters), index + 3, names, types, ''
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

                    # only the qualifiers that are present spell the level.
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

            # a bare array spells its bounds right after the element type.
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

        # spell the decoded prototype back into a readable declaration.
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

class unmangled(object):
    """
    This namespace interacts with an unmangled string using the parse tree
    returned by the `token.parse` function. Unlike `mangled, which is responsible
    for decoding semantics from a mangled string, this namespace is intended
    to extract positional and segment information from an unmangled string. This
    namespace depends heavily upon `extract` for its functionality.

    This was mostly written by Claude with a few tweaks here and there.
    """

    # calling conventions.
    __conventions__ = frozenset({
        '__cdecl',
        '__stdcall',
        '__thiscall',
        '__fastcall',
        '__pascal',
        '__vectorcall',
        '__regcall',
        '__saveregs',
        '__clrcall',
    })

    # trailing qualifiers that follow a function prototype.
    __qualifiers__ = frozenset({
        'const',
        'volatile',
        'throw()',
        'throw(void)',
        'noexcept',
        '[clone]',
    })

    # leading declaration keywords for a typed symbol.
    __keywords__ = frozenset({
        'class',
        'struct',
        'union',
        'enum',
    })

    # the leading type-specifiers (an elaborated keyword or a sign) and the
    # qualifier and pointer-target modifiers that decorate a type.
    __type_keywords = frozenset({
        'class', 'struct', 'union', 'enum', 'signed', 'unsigned',
    })
    __type_qualifiers = frozenset({
        'const', 'volatile', 'restrict', '__restrict',
        'near', 'far', '__ptr64', '__ptr32', '__unaligned',
    })
    __pointer_kinds = {'*': 'pointer', '&': 'reference', '&&': 'reference'}
    __empty_function_pointer = ((0, 0), (0, 0), (0, 0), [], [])

    # canonical backtick kinds. should correspond to kinds from `mangled.guard`.
    __backtick_kinds = frozenset({
        'dynamic atexit destructor for',
        'dynamic initializer for',
        'guard variable for',
        'local static guard',
        'local static thread guard',
        'reference temporary for',
        'thread-local initialization routine for',
        'thread-local wrapper routine for',
    })

    # map a leading backtick phrase to its backtick kind, where the protected
    # entity follows the phrase in the demangled text and may be wrapped in
    # quotes.
    __backtick_map = {
        "`guard variable for'": 'guard variable for',
        "`dynamic initializer for '": 'dynamic initializer for',
        "`dynamic atexit destructor for '": 'dynamic atexit destructor for',
    }

    # map a leaf backtick phrase to its backtick kind.
    __backtick_leaf = {
        "`local static guard'": 'local static guard',
        "`local static thread guard'": 'local static thread guard',
    }

    # the demangled spellings of the space-separated operators that are not
    # conversions, used to tell a conversion apart from an allocation.
    __operator_keywords = frozenset({'new', 'delete', 'new[]', 'delete[]'})

    @classmethod
    def __trim_segment(cls, string, range=()):
        '''Use the given `string` to return the `range` with its surrounding whitespace excluded.'''
        left, right = range if isinstance(range, tuple) and range else (0, len(string))
        segment = string[left : right]
        right -= len(segment) - len(segment.rstrip(' \t\n'))
        segment = string[left : right]
        left += len(segment) - len(segment.lstrip(' \t\n'))
        return left, right

    @classmethod
    def __full_name_and_template(cls, component):
        '''Return the span of the name and template for the given `component`.'''
        name, template = component
        left, right = name
        if template != (right, right):
            _, right = template
        return left, right

    @classmethod
    def __span_name_component(cls, components):
        '''Return the span of the given list of `components`.'''
        if not components:
            return 0, 0

        # the span begins at the first component name and ends at the last
        # component name and template.
        (left, _), _ = components[0]
        _, right = cls.__full_name_and_template(components[-1])
        return left, right

    @classmethod
    def __declarator_parentheses(cls, string, range, segments):
        '''Use the given `string` and `segments` to return a segment for the parentheses of a top-level declarator.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))

        # A parenthesized declarator is always followed by the array or
        # parameter group that give it its shape.
        for index, (left, right) in enumerate(segments):
            iterable = (item for item in segments[index + 1:] if string[slice(*item)].strip())
            groupleft, groupright = next(iterable, (right, right))

            # Skip over anything that is not a parenthesized group.
            if string[left : left + 1] + string[right - 1 : right] != '()':
                continue

            # A group that follows the word operator is a call operator and
            # names a function rather than wrapping a declarator.
            elif string[:left].rstrip().endswith('operator'):
                continue

            # if we found a group with content, then we can just return it.
            elif groupleft < groupright and string[groupleft : groupleft + 1] + string[groupright - 1 : groupright] in {'()', '[]'}:
                return left, right
            continue
        return stop, stop

    @classmethod
    def buried_name(cls, string, tree, range=(), scheme=''):
        '''Use the given `string` and `tree` to return the range of an identifier buried inside a parenthesized declarator in the dialect of `scheme`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))

        # the name that is buried in the deepest core of a declarator wins.
        _, levels = cls.__declarator_chain(string, tree, (start, stop), scheme)
        names = cls.__declarator_names(levels)
        if names:
            [(_, name)] = names[-1:]
            return name

        # check if the declarator has a "__declspec" at the beginning of it.
        resume, _ = cls.__leading_declspec(string, tree, (start, stop))
        if resume > 0:
            inner, subtree = token.subrange(string, tree, (resume, len(string)))
            left, right = cls.buried_name(inner, subtree, (), scheme)
            return (left + resume, right + resume) if left < right else (resume, resume)

        # now we can return the declarator that contains the interval.
        interval, _ = cls.__declarator_selection(string, tree, tree.get(None, []))
        return interval

    @classmethod
    def __declarator_selection(cls, string, tree, segments):
        '''Use the given `string` and `tree` with `segments` to return the selection isolating the identifier inside a parenthesized declarator.'''
        left, right = cls.__declarator_parentheses(string, (), segments)
        if not (left < right):
            return (left, left), []

        # Descend through nested parentheses to those that hold the identifier.
        while True:
            (interior_left, interior_right), inner = (left + 1, right - 1), tree.get(left, [])

            # The identifier begins just after the rightmost pointer or
            # reference operator that is found inside of these parentheses.
            point = interior_left
            for cleft, cright in inner:
                if string[cleft : cright] in {'*', '&'}:
                    point = cright
                continue

            # after that operator is a nested declarator to descend into. when
            # a name comes before it, then it is a parameter list instead.
            nested = [(cleft, cright) for cleft, cright in inner if cleft >= point and string[cleft : cleft + 1] + string[cright - 1 : cright] == '()']
            left, right = nested[0] if nested else (right, left)
            if left > right:
                break
            elif string[point : left].strip():
                return (point, point), []
            continue

        # the identifier runs from the rightmost pointer or reference operator
        # to the innermost ")", so trim that range and keep its segments.
        start, stop = cls.__trim_segment(string, (point, interior_right))
        inner = [(cleft, cright) for cleft, cright in inner if start <= cleft and cright <= stop]
        return (start, stop), inner

    @classmethod
    def __pointer_declarator(cls, string, tree, range):
        '''Use the given `string` and `tree` to return whether the selection contains a pinter or reference declarator within the specified `range`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        left, right = range
        if string[left : left + 1] + string[right - 1 : right] == '()':
            inner = string[left + 1 : right - 1].strip()
            parts = inner.split(' ', 1)
            leading = parts[0]
            inner = inner[len(leading):].strip() if leading in cls.__conventions__ else inner
            return inner[:1] in {'*', '&'}
        return False

    @classmethod
    def __name_selection(cls, string, tree, range):
        '''Use the given `string` and `tree` to return the selection isolating the qualified name within `range`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        segments = tree.get(None, [])

        # extract the parenthesized declarator and try resolve the shape.
        (left, right), inner = cls.__declarator_selection(string, tree, segments)
        if left < right:
            return (left, right), inner

        # a conversion operator whose target is a pointer or reference to a
        # function carries a trailing "()" owned by that target.
        groups = [(left, right) for left, right in segments if string[left : left + 1] in {'(', '['}]
        extracted = extract.operator(tree, string, (start, stop))
        iterable = (cls.__pointer_declarator(string, tree, group) and group != groups[-1] for group in groups)
        if operator.lt(*extracted) and any(iterable):
            selection, _ = extract.declaration(string, (start, stop), tree.get(start or None, []))
            _, selection = extract.access(string, *selection)
            _, selection = extract.storage(string, *selection)
            specification, _ = extract.exception(tree, string, *selection)

            # now we can just return the range and the corresponding segments.
            (start, stop), _ = selection
            stop, _ = specification
            inner = [(left, right) for left, right in segments if start <= left and right <= stop]
            return (start, stop), inner

        # gather the parenthesized groups so the last one can be classified as
        # a parameter list or a call operator before deciding the name's role.
        parentheses = [(left, right) for left, right in segments if string[left : left + 1] + string[right - 1 : right] == '()']

        # a function-local static "scope::func(args)::leaf" has a top-level
        # "()" that is a scope component, not a prototype, so keep the name.
        _, parentheses_stop = parentheses[-1] if parentheses else (stop, stop)
        scoped = [right for left, right in segments if left >= parentheses_stop and string[left : right] == '::']
        trailing = string[scoped[-1] : stop] if scoped else ''
        local_entity = len(parentheses) == 1 and bool(trailing) and all(character.isalnum() or character == '_' for character in trailing)

        # the last "()" is a genuine prototype parameter list unless it is a
        # call operator or the sole group of a function-local static scope.
        prototype = False
        if parentheses and not local_entity:
            left, right = parentheses[-1]
            call_operator = string[left : left + 1] + string[right - 1 : right] == '()' and string[:left].rstrip().endswith('operator')
            prototype = not call_operator

        # if it is a prototype, then we can just go ahead and extract it.
        if prototype:
            _, selection, _, _ = extract.prototype(tree, string, (start, stop))
            return selection

        # otherwise go ahead and strip any leading type.
        _, name = extract.declaration_and_name(string, (start, stop), segments)
        left, right = name
        if left < right:
            start, stop = left, right

        # finally, collect the top-level segments that fall within the
        # resolved name range and return them together as the selection.
        inner = [(left, right) for left, right in segments if start <= left and right <= stop]
        return (start, stop), inner

    class branch(internal.interface.namedtypedtuple):
        '''A node exposing the demangled-string extent (`range`), its role (`kind`), text (`value`), and nesting (`children`).'''
        _fields = ('range', 'kind', 'value', 'children')
        _types  = (types.tuple, types.string, types.object, types.tuple)

    @classmethod
    def __companion_for(cls, kind, string, tree):
        '''Return the companion function that decomposes the node specified by `kind` from the given `string` and `tree`.'''
        typed = {'template-argument', 'parameter', 'result', 'type', 'pointer-target', 'declaration-type', 'host-type', 'array-element'}
        return cls._type_ if kind in typed else cls._name_

    @classmethod
    def __child_branch(cls, string, tree, range, key, kind, base=0, scheme=''):
        '''Use the specified `string` and `tree` to return the child branch for the component spanning the `range` sliced from layer `key`, recursed with the companion for `kind` in the given `scheme`.'''
        left, right = range if isinstance(range, tuple) and range else (0, len(string))

        # an empty component is a terminal leaf without any nesting.
        if operator.ge(left, right):
            return cls.branch((left - base, right - base), kind, string[left : right], ())

        # grab a subrange so that we can recurse with the role's companion.
        index = [key] if key else []
        substring, subtree = nested.subrange(string, tree, (left, right), *index)
        _, child = cls.__companion_for(kind, substring, subtree)(substring, subtree, (), scheme)
        return cls.branch((left - base, right - base), kind, string[left : right], child.children)

    @classmethod
    def __child_leaf(cls, string, range, kind):
        '''Use the specified `range` in `string` to return a terminal `branch` of the given `kind`.'''
        left, right = range if isinstance(range, tuple) and range else (0, len(string))
        return cls.branch((left, right), kind, string[left : right], ())

    @classmethod
    def __name_component_branch(cls, string, tree, component, scheme=''):
        '''Use the `tree` to return the branch decomposing a single `component` from the specified `string` into its template arguments with the given `scheme`.'''
        name, template = component
        start, stop = cls.__full_name_and_template(component)
        nleft, nright = name

        # if we have a template, then extract and create a branch for each.
        children, (left, right) = [], template
        if template != (nright, nright) and string[left : left + 1] + string[right - 1 : right] == '<>':
            iterable = extract.parameters(tree, string, template, assertion={'<>'})
            arguments = [cls.__trim_segment(string, argument) for argument, _ in iterable]
            children = [cls.__child_branch(string, tree, argument, left, 'template-argument', base=start, scheme=scheme) for argument in arguments]

        # a function-scope treats parentheses like templates, so do the same.
        iterable = ((left, right) for left, right in tree.get(None, []))
        filtered = ((left, right) for left, right in iterable if nleft <= left and right <= nright)
        cuddled = ((left, right) for left, right in filtered if string[left : left + 1] + string[right - 1 : right] == '()')
        groups = [(left, right) for left, right in cuddled if not string[nleft : left].rstrip(' ').endswith('operator')]

        # resolve the parentheses if there's no children, but there are groups.
        parameters = []
        if not children and groups:
            _, _, range, _ = extract.prototype(tree, string, name)
            parameters = cls.__parameters(string, tree, name) if operator.lt(*range) else []

        # branch each parameter from the parameter list start.
        if parameters:
            _, _, range, _ = extract.prototype(tree, string, name)
            left, _ = range
            children = [cls.__child_branch(string, tree, parameter, left, 'parameter', base=start, scheme=scheme) for parameter in parameters]
        return cls.branch((start, stop), 'name-component', string[start : stop], tuple(children))

    @classmethod
    def _name_(cls, string, tree, range=(), scheme=''):
        '''Use the `tree` to return the name-and-template components of its qualified-name the branch from the specified `string` and that decomposes them in the given `scheme`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        components = cls.__qualified_components(string, tree, (start, stop))
        iterable = (cls.__name_component_branch(string, tree, component, scheme) for component in components)
        return components, cls.branch((start, stop), 'name', string[start : stop], tuple(iterable))

    @classmethod
    def _template_(cls, string, tree, range=(), scheme=''):
        '''Use the `tree` to return the template-argument intervals of its leaf and the branch from the specified `string` decomposing them with the given `scheme`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        intervals = cls.__template(string, tree, (start, stop))
        if not intervals:
            return intervals, cls.branch((start, stop), 'template', string[start : stop], ())

        # the template parameters are in the innermost "<>" cuddled component.
        # so, we extract that group and create a branch for each argument.
        selection = cls.__name_selection(string, tree, range if isinstance(range, tuple) and range else (0, len(string)))
        components = [component for component in extract.name_and_template(string, *selection)]
        _, (group_left, group_right) = components[-1]
        iterable = (cls.__child_branch(string, tree, interval, group_left, 'template-argument', scheme=scheme) for interval in intervals)
        return intervals, cls.branch((start, stop), 'template', string[start : stop], tuple(iterable))

    @classmethod
    def _prototype_(cls, string, tree, range=(), scheme=''):
        '''Use the `tree` to return its prototype and the branch from the specified `string` decomposing it with the given `scheme`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        result, convention, components, parameters, qualifiers, exception = value = cls.__prototype(string, tree, (start, stop))

        # a prototype with its name buried in a declarator has a result that is
        # not a slice, and the parameters of the function the name declares.
        buried = cls.__buried_prototype(string, tree, (start, stop), scheme)
        if buried:
            return value, cls.branch((start, stop), 'prototype', string[start : stop], tuple(buried))

        # add a branch for the prototype result.
        children = []
        if operator.lt(*result):
            children.append(cls.__child_branch(string, tree, result, None, 'result', scheme=scheme))

        # next we add the branch for the calling convention.
        if operator.lt(*convention):
            children.append(cls.__child_leaf(string, convention, 'convention'))

        # the parameters live under the parameter-list group, whose open
        # bracket is the extractor's parameter-range left edge.
        children.extend(cls.__name_component_branch(string, tree, component, scheme) for component in components)
        if parameters:
            _, _, range, _ = extract.prototype(tree, string, (start, stop))
            left, _ = range
            children.extend(cls.__child_branch(string, tree, interval, left, 'parameter', scheme=scheme) for interval in parameters)

        # now we follow up with any qualifiers or the exception trailer.
        children.extend(cls.__child_leaf(string, interval, 'qualifier') for interval in qualifiers)
        if operator.lt(*exception):
            children.append(cls.__child_leaf(string, exception, 'exception'))
        return value, cls.branch((start, stop), 'prototype', string[start : stop], tuple(children))

    @classmethod
    def _parameters_(cls, string, tree, range=(), scheme=''):
        '''Use the `tree` to return its parameter intervals and the branch from the specified `string` decomposing them with the given `scheme`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        value = cls.__parameters(string, tree, (start, stop))
        if not value:
            return value, cls.branch((start, stop), 'parameters', string[start : stop], ())

        # extract the parameters to create a branch for every one of them.
        _, _, parameters, _ = extract.prototype(tree, string, (start, stop))
        index, _ = parameters
        iterable = (cls.__child_branch(string, tree, interval, index, 'parameter', scheme=scheme) for interval in value)
        return value, cls.branch((start, stop), 'parameters', string[start : stop], tuple(iterable))

    @classmethod
    def _function_pointer_(cls, string, tree, range=(), scheme=''):
        '''Use the `tree` to return its function-pointer tuple and the branch from the specified `string` decomposing it with the given `scheme`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        value = cls.function_pointer(string, tree, (start, stop), scheme)
        _, branch = cls._type_(string, tree, (start, stop), scheme)
        return value, branch

    @classmethod
    def _operator_(cls, string, tree, range=(), scheme=''):
        '''Use the `tree` with `range` to return the operator interval and the branch from the specified `string` decomposing its conversion target with the given `scheme`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        left, right = interval = cls.__operator(string, tree, (start, stop))

        # a conversion operator target is the type right after the keyword.
        children = ()
        if right >= left:
            return interval, cls.branch((start, stop), 'operator', string[start : stop], ())
        elif not string[left : right].startswith('operator'):
            return interval, cls.branch((start, stop), 'operator', string[start : stop], ())

        # skip past the "operator" token which is really just a substring.
        targetrange = cls.__trim_segment(string, (left + len('operator'), right))
        if operator.gt(*targetrange):
            return interval, cls.branch((start, stop), 'operator', string[start : stop], ())

        # now we recurse into the operator target and return a branch for it.
        child = cls.__child_branch(string, tree, targetrange, None, 'type', scheme=scheme)
        return interval, cls.branch((start, stop), 'operator', string[start : stop], tuple([child]))

    @classmethod
    def _host_(cls, string, tree, range=(), scheme=''):
        '''Use the `tree` to return its special-name host interval and the branch from the specified `string` decomposing it with the given `scheme`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        host = cls.__host(string, tree, (start, stop))
        children = [cls.__child_branch(string, tree, host, None, 'host-type', scheme=scheme)] if operator.lt(*host) else []
        return host, cls.branch((start, stop), 'host', string[start : stop], tuple(children))

    @classmethod
    def _pointer_(cls, string, tree, range=(), scheme=''):
        '''Use the `tree` to return its pointer and the branch from the specified `string` decomposing its type with the given `scheme`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        value = cls.__pointer(string, tree, (start, stop))
        _, branch = cls._type_(string, tree, (start, stop), scheme)
        return value, branch

    @classmethod
    def _declaration_(cls, string, tree, range=(), scheme=''):
        '''Use the `tree` to return its data-declaration and the branch from the specified `string` decomposing its type and name with the given `scheme`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        type, name = value = cls.__declaration(string, tree, (start, stop))

        # decompose the type from the buried name in the declarator.
        buried = cls.__buried_declaration(string, tree, (start, stop), scheme)
        if buried:
            branch, name = buried
            children = [branch, cls.__declarator_contiguous(string, tree, name, 'name', scheme)]
            return value, cls.branch((start, stop), 'declaration', string[start : stop], tuple(children))

        # recursive to add the declaration-type as a branch.
        children = []
        if operator.lt(*type):
            children.append(cls.__child_branch(string, tree, type, None, 'declaration-type', scheme=scheme))

        # then we can add the the segment for the name as a leaf.
        if operator.lt(*name):
            children.append(cls.__child_branch(string, tree, name, None, 'name', scheme=scheme))
        return value, cls.branch((start, stop), 'declaration', string[start : stop], tuple(children))

    @classmethod
    def _array_(cls, string, tree, range=(), scheme=''):
        '''Use the `tree` with `range` to return its array dimensions and the branch from the specified `string` decomposing its element type with the given`scheme`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        value = cls.__array(string, tree, (start, stop))

        # the branch is the one that the declarator of the type decomposes to.
        _, branch = cls._type_(string, tree, (start, stop), scheme)
        return value, branch

    # the conventions joined to a parameter list, the cv-qualifiers that a
    # core keeps for its pointee, and the glyphs of each pointer operator.
    __declarator_conventions = frozenset(__conventions__ | {'__eabi'})
    __declarator_cv = frozenset({'const', 'volatile'})
    __declarator_glyphs = frozenset({'*', '&', '&&', '::*'})

    class position(internal.interface.namedtypedtuple):
        '''A declarator position of a type: its neutral `kind`, the `branch` that was viewed, its own `qualifiers` and `convention`, the position of the `target` that it refers to or holds, of the `host` class of a member, of the `result` and `parameters` of a function, and of the template `arguments` of a named type, and the `dimensions` of an array.'''
        _fields = ('kind', 'branch', 'qualifiers', 'convention', 'target', 'host', 'result', 'parameters', 'arguments', 'dimensions')
        _types  = (types.string, types.tuple, types.tuple, types.string, types.tuple, types.tuple, types.tuple, types.tuple, types.tuple, types.tuple)

    @classmethod
    def __declarator_kind(cls, value, children):
        '''Return the kind of the type with the given `value` from the role of each of its `children`.'''
        kinds = {child.kind for child in children}
        glyphs = [child.value for child in children if child.kind == 'decoration' and child.value in cls.__declarator_glyphs]
        targets = [child for child in children if child.kind == 'pointer-target']
        [glyph] = glyphs[-1:] if glyphs else ['']
        [target] = targets[:1] if targets else [()]

        # an empty type has no kind, and a type that is irregular is no other.
        if not value.strip():
            return ''

        elif 'irregular' in kinds:
            return 'irregular'

        # an ellipsis stands for any number of the parameters of a function.
        elif value.strip() == '...':
            return 'ellipsis'

        # an array has an element and the bound of each of its dimensions.
        elif kinds & {'array-element', 'dimension'}:
            return 'array'

        # the glyph of a reference tells whether it refers to an rvalue, but a
        # glyph without a target is an expression such as "&f" in a template.
        elif glyph in {'&', '&&'} and target:
            return 'reference' if glyph == '&' else 'rvalue-reference'

        # a pointer or a member pointer whose target is a function is a pointer
        # to that function, or else it is the pointer that its glyph spells.
        elif glyph and target and cls.__declarator_kind(target.value, target.children) == 'function':
            return 'function-pointer'

        elif glyph and target:
            return 'member-pointer' if glyph == '::*' else 'pointer'

        # a function has a result, and anything else is a type that is named.
        elif 'result' in kinds:
            return 'function'
        return 'named'

    @classmethod
    def declarator(cls, branch):
        '''Return the declarator position of the type at the given `branch` with the position of what it refers to or holds.'''
        children = branch.children if branch else ()
        kind = cls.__declarator_kind(branch.value, children) if branch else ''
        empty = cls.position(kind, branch or (), (), '', (), (), (), (), (), ())
        targets = [cls.declarator(child) for child in children if child.kind in {'pointer-target', 'array-element'}]
        hosts = [cls.declarator(child) for child in children if child.kind == 'host']
        [target] = targets[:1] if targets else [()]
        [host] = hosts[:1] if hosts else [()]

        # a pointer, a reference, or a member pointer has the qualifiers that
        # decorate its glyph, and the target that it refers to or points to.
        if kind in {'pointer', 'reference', 'rvalue-reference', 'member-pointer'}:
            qualifiers = tuple(child.value for child in children if child.kind == 'decoration' and child.value not in cls.__declarator_glyphs)
            return empty._replace(qualifiers=qualifiers, target=target, host=host)

        # a function pointer also has the result, the parameters, and the
        # convention of the function that is the target that it points to.
        elif kind == 'function-pointer':
            qualifiers = tuple(child.value for child in children if child.kind == 'decoration' and child.value not in cls.__declarator_glyphs)
            return empty._replace(qualifiers=qualifiers, convention=target.convention, target=target, host=host, result=target.result, parameters=target.parameters)

        # an array has the bound of each dimension, which may not be a number.
        elif kind == 'array':
            dimensions = tuple(int(child.value) if child.value.isdigit() else Ellipsis for child in children if child.kind == 'dimension')
            return empty._replace(target=target, dimensions=dimensions)

        # a function has its result, convention, parameters, and qualifiers.
        elif kind == 'function':
            results = [cls.declarator(child) for child in children if child.kind == 'result']
            conventions = [child.value for child in children if child.kind == 'convention']
            [result] = results[:1] if results else [()]
            [convention] = conventions[-1:] if conventions else ['']
            qualifiers = tuple(child.value for child in children if child.kind == 'qualifier')
            parameters = tuple(cls.declarator(child) for child in children if child.kind == 'parameter')
            return empty._replace(qualifiers=qualifiers, convention=convention, result=result, parameters=parameters)

        # a named type has its decorations as its qualifiers, and the template
        # arguments of the leaf of its name, while any other kind has neither.
        elif kind != 'named':
            return empty
        names = [child for child in children if child.kind == 'name']
        [name] = names[-1:] if names else [()]
        components = [child for child in itertools.chain(children, name.children if name else ()) if child.kind == 'name-component']
        [leaf] = components[-1:] if components else [()]
        arguments = tuple(cls.declarator(child) for child in (leaf.children if leaf else ()) if child.kind == 'template-argument')
        qualifiers = tuple(child.value for child in children if child.kind == 'decoration' and child.value not in cls.__declarator_glyphs)
        return empty._replace(qualifiers=qualifiers, arguments=arguments)

    @classmethod
    def __declarator_levels(cls, string, tree, range, scheme=''):
        '''Use the `tree` to return the key and layout of each level from the specified `string` within `range` for the given `scheme`.'''
        levels = [(None, extract.declarator(tree, string, range, scheme))]
        while True:
            _, layout = levels[-1]
            _, middle, _ = layout
            (left, right), _ = middle
            if left >= right:
                break
            levels.append((left, extract.declarator(tree, string, (left + 1, right - 1), scheme, left)))
        return levels

    @classmethod
    def __declarator_names(cls, levels):
        '''Return the index and the range of the name from the `levels` that bury a name.'''
        result = []
        for index, (_, layout) in enumerate(levels):
            _, middle, _ = layout
            _, (left, right) = middle
            if left < right:
                result.append((index, (left, right)))
            continue
        return result

    @classmethod
    def __declarator_called(cls, string, level, levels):
        '''Return whether the first suffix from the specified `level` of `levels` is a list of parameters in `string`.'''
        _, layout = levels[level]
        _, _, suffix = layout
        suffixes, _, _, _ = suffix
        [((left, _), _)] = suffixes[:1] if suffixes else [((-1, -1), [])]
        return left >= 0 and string[left : left + 1] == '('

    @classmethod
    def __declarator_outermost(cls, string, levels):
        '''Return the level of the outermost operator of the declarator in `string` described by `levels`.'''
        _, top = levels[0]
        _, _, suffix = top
        suffixes, trailing, _, _ = suffix
        kinds = [string[left : left + 1] for (left, _), _ in suffixes]
        function = kinds.index('(') if '(' in kinds else len(kinds)

        # an operator that the Itanium prefix style appends to a whole type is
        # outermost, and so is an array of that style that follows its element.
        if trailing:
            [pointer] = trailing[-1:]
            return 0, pointer, []

        elif '[' in kinds[function:]:
            return 0, (), suffixes[kinds.index('[', function):]

        # the innermost suffix binds before the innermost pointer, and a level
        # without any operator defers to the level that encloses it instead.
        for index in range(len(levels) - 1, -1, -1):
            _, layout = levels[index]
            prefix, _, suffix = layout
            (_, _, operators, _), (suffixes, _, _, _) = prefix, suffix
            [pointer] = operators[-1:] if operators else [()]
            if suffixes:
                return index, (), suffixes
            elif pointer:
                return index, pointer, []
            continue
        return ()

    @classmethod
    def __declarator_delete(cls, string, spans, range):
        '''Return the `string` within the given `range` without the specified `spans`.'''
        start, stop = range if isinstance(range, types.tuple) and range else (0, len(string))
        merged = []
        for left, right in sorted(spans):
            begin, previous = merged[-1] if merged else (-1, -1)
            if merged and not string[previous : left].strip():
                merged[-1:] = [(begin, right)]
            else:
                merged.append((left, right))
            continue

        # join what is left and then collapse its spacing.
        pieces, cursor = [], start
        for left, right in merged:
            pieces.append(string[cursor : left])
            cursor = right

        pieces.append(string[cursor : stop])
        text = re.sub(r'\s+', ' ', ''.join(pieces)).replace('( ', '(').replace(' )', ')')
        text = re.sub(r"\b({:s}) \(".format('|'.join(sorted(cls.__declarator_conventions))), r'\1(', text)
        return text.strip()

    @classmethod
    def __declarator_emptied(cls, string, tree, level, levels, spans, scheme=''):
        '''Return the `spans` with parentheses at the specified `level` of `levels` when every token in `string` is removed for the given `scheme`.'''
        if level < 1:
            return spans

        (key, layout), (_, enclosing) = levels[level], levels[level - 1]
        (prefix, _, _), (_, middle, _) = layout, enclosing
        (_, leading, _, conventions), ((left, right), _) = prefix, middle
        tokens = extract.tokens(string, *extract.level(tree, string, (left + 1, right - 1), key))
        iterable = ((tleft, tright) for tleft, tright in tokens if (tleft, tright) not in leading + conventions and string[tleft : tright] not in cls.__declarator_cv)
        remaining = [(tleft, tright) for tleft, tright in iterable if not any(begin <= tleft and tright <= end for begin, end in spans)]
        if remaining:
            return spans

        # the prefix style of Itanium keeps the empty core of a function type.
        if scheme == 'itanium' and cls.__declarator_called(string, level - 1, levels):
            return spans
        return spans + [(left, left + 1), (right - 1, right)]

    @classmethod
    def __declarator_layer(cls, string, tree, range=None):
        '''Return the index of the innermost group of `tree` that holds the given `range` of the specified `string`.'''
        left, right = range if isinstance(range, types.tuple) and range else (0, len(string))
        ends = {}
        for key, segments in tree.items():
            ends.update((start, stop) for start, stop in segments if string[start : start + 1] in '([<{`' and stop - start >= 2)
        holders = [key for key in tree if key is not None and key < left and ends.get(key, -1) >= right]
        return max(holders) if holders else None

    @classmethod
    def __declarator_contiguous(cls, string, tree, range, kind, scheme=''):
        '''Use the `tree` to return the branch for the given `kind` that is sliced at `range` for the given `scheme`.'''
        left, right = cls.__trim_segment(string, range)
        layer = cls.__declarator_layer(string, tree, (left, right))
        return cls.__child_branch(string, tree, (left, right), layer, kind, scheme=scheme)

    @classmethod
    def __declarator_peeled(cls, text, kind, scheme=''):
        '''Return the branch for the specified `kind` of the type `text` that is not a slice of its parent for the given `scheme`.'''
        string, tree = name.parse(text)
        _, node = cls._type_(string, tree, (), scheme)
        return cls.branch((), kind, string, node.children if node else ())

    @classmethod
    def __declarator_items(cls, string, tree, group):
        '''Use the `tree` to return the span of each parameter in `group` from the specified `string`.'''
        left, right = group if isinstance(group, types.tuple) and group else (0, len(string))
        if not string[left + 1 : right - 1].strip():
            return []

        items = [cls.__trim_segment(string, item) for item, _ in extract.parameters(tree, string, (left, right), assertion={'()'})]
        [only] = items if len(items) == 1 else [()]
        if only and string[slice(*only)] == 'void':
            return []
        return items

    @classmethod
    def __declarator_parameters(cls, string, tree, group, scheme=''):
        '''Use the `tree` to return a branch from the specified `string` with the given `scheme` for each parameter in `group`.'''
        left, right = group if isinstance(group, types.tuple) and group else (0, len(string))
        branches = []
        for item in cls.__declarator_items(string, tree, group):
            child = cls.__child_branch(string, tree, item, left, 'parameter', scheme=scheme)
            branches.append(child)
        return branches

    @classmethod
    def __declarator_remainder(cls, string, tree, level, levels, spans, range, kind, scheme=''):
        '''Use the `tree` to return a list with the branch specified by `kind` for the type in `range` from the given `string` without the `spans` for a declarator at the specified `level` of `levels` in the given `scheme`.'''
        start, stop = range if isinstance(range, types.tuple) and range else (0, len(string))
        spans = cls.__declarator_emptied(string, tree, level, levels, spans, scheme)
        first, last = min(left for left, right in spans), max(right for left, right in spans)

        # the spans that end the top level leave a slice of the type, and any
        # others leave the text of the type with each of the spans deleted.
        if level == 0 and not string[last : stop].strip():
            return [cls.__declarator_contiguous(string, tree, (start, first), kind, scheme)] if string[start : first].strip() else []
        return [cls.__declarator_peeled(cls.__declarator_delete(string, spans, range), kind, scheme)]

    @classmethod
    def __declarator_operator(cls, string, tree, level, levels, pointer, range, scheme=''):
        '''Use the `tree` to return the children of the `pointer` operator from the `string` at the specified `level` of `levels` in the given `scheme`.'''
        (key, _), (_, top) = levels[level], levels[0]
        decorations, host = pointer
        _, _, suffix = top
        _, _, appended, _ = suffix

        # the cv-qualifiers that the prefix style appends to the whole type are
        # those of the outermost operator, which is the one being decomposed.
        decorations = decorations + appended if level > 0 else decorations
        hleft, hright = host

        # the target is the type without the operator but with its pointee cv,
        # the host of a member pointer is a type, and the rest are decorations.
        spans = decorations + [host] if hleft < hright else decorations
        children = cls.__declarator_remainder(string, tree, level, levels, spans, range, 'pointer-target', scheme)
        children.extend([cls.__child_branch(string, tree, host, key, 'host', scheme=scheme)] if hleft < hright else [])
        children.extend(cls.__child_leaf(string, (left, right), 'decoration') for left, right in decorations)
        return children

    @classmethod
    def __declarator_array(cls, string, tree, index, levels, groups, range, scheme=''):
        '''Use the `tree` to return the children of the array with each bound in `groups` from the `string` at the specified `level` of `levels` in the given `scheme`.'''
        children = cls.__declarator_remainder(string, tree, index, levels, groups, range, 'array-element', scheme)
        children.extend(cls.__child_leaf(string, (left + 1, right - 1), 'dimension') for left, right in groups)
        return children

    @classmethod
    def __declarator_function(cls, string, tree, level, levels, suffix, range, scheme=''):
        '''Use the `tree` to return the children of the function with the parameters in `suffix` from the `string` at the specified `level` of `levels` in the given `scheme`.'''
        (_, layout), (_, top) = levels[level], levels[0]
        (prefix, middle, _), (_, _, ending) = layout, top
        (_, _, _, conventions), (core, name) = prefix, middle
        group, qualifiers = suffix
        conventions = [item for item in conventions]

        # the cv-qualifiers that are appended to a function type are its own.
        _, _, appended, _ = ending
        appended = appended if level == 0 else []

        # a core emptied of all but conventions is removed.
        (cleft, cright), cores = core, []
        if level + 1 < len(levels):
            _, inner = levels[level + 1]
            (_, leading, _, others), _, _ = inner
            tokens = extract.tokens(string, *extract.level(tree, string, (cleft + 1, cright - 1), cleft))
            emptied = all(item in leading + others for item in tokens)

        else:
            leading, others, emptied = [], [], False

        if emptied:
            conventions.extend(leading + others)
            cores = [(cleft, cleft + 1), (cright - 1, cright)]

        # the result is the text without the parameter list and its qualifiers.
        nleft, nright = name
        spans = [group] + qualifiers + conventions + appended + cores + ([name] if nleft < nright else [])
        children = cls.__declarator_remainder(string, tree, level, levels, spans, range, 'result', scheme)

        # the conventions, parameters, and qualifiers are slices of the text.
        children.extend(cls.__child_leaf(string, item, 'convention') for item in conventions)
        children.extend(cls.__declarator_parameters(string, tree, group, scheme))
        children.extend(cls.__child_leaf(string, item, 'qualifier') for item in itertools.chain(qualifiers, appended))
        return children

    @classmethod
    def __declarator_type(cls, string, tree, range, scheme=''):
        '''Use the `tree` to return the children decomposing the declarator type within `range` of the specified `string` in the given `scheme`.'''
        start, stop = range if isinstance(range, types.tuple) and range else (0, len(string))
        levels = cls.__declarator_levels(string, tree, range, scheme)
        found = cls.__declarator_outermost(string, levels)
        layouts = [layout for _, layout in levels]
        residues = [residue for _, _, (_, _, _, residue) in layouts]

        # a type that leaves a residue is not one that the grammar can read.
        if any(residues):
            return [cls.__child_leaf(string, (start, stop), 'irregular')]
        elif not found:
            return []

        # the outermost operator is a pointer or the first of the suffixes.
        index, pointer, suffixes = found
        if pointer:
            return cls.__declarator_operator(string, tree, index, levels, pointer, range, scheme)
        [first] = suffixes[:1]
        (left, _), _ = first
        if string[left : left + 1] == '(':
            return cls.__declarator_function(string, tree, index, levels, first, range, scheme)

        # the bounds of an array are each array suffix up to the first one.
        groups = []
        for (left, right), _ in suffixes:
            if string[left : left + 1] != '[':
                break
            groups.append((left, right))
        return cls.__declarator_array(string, tree, index, levels, groups, range, scheme)

    @classmethod
    def __declarator_specified(cls, string, tree, range=None):
        '''Use the `tree` to return the `range` from the given `string` without the access and storage specifiers.'''
        start, stop = range if isinstance(range, types.tuple) and range else (0, len(string))
        segments = [(left, right) for left, right in tree.get(None, []) if start <= left and right <= stop]
        _, ((resume, _), segments) = extract.access(string, (start, stop), segments)
        _, ((resume, _), segments) = extract.storage(string, (resume, stop), segments)
        return resume, stop

    @classmethod
    def __declarator_chain(cls, string, tree, range, scheme=''):
        '''Use the given `string` and `tree` to return the start of `range` after its specifiers and the levels of its declarator in the dialect of `scheme`, which are empty when it has no core.'''
        start, stop = cls.__declarator_specified(string, tree, range)
        levels = cls.__declarator_levels(string, tree, (start, stop), scheme)
        return start, levels if len(levels) > 1 else []

    @classmethod
    def __declarator_exceptional(cls, string, range):
        '''Return whether the qualifier at `range` of a parameter list in `string` is its exception specification.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        return string[start : stop].startswith(('throw', 'noexcept'))

    @classmethod
    def __buried_declaration(cls, string, tree, range, scheme=''):
        '''Use the `tree` to return the branch and the range of the declaration name within `range` from the `string` whose name is buried in a declarator for the given `scheme`.'''
        range = cls.__declarator_specified(string, tree, range)
        levels = cls.__declarator_levels(string, tree, range, scheme)
        names = cls.__declarator_names(levels)
        if names:
            [(index, name)] = names[-1:]
            [branch] = cls.__declarator_remainder(string, tree, index, levels, [name], range, 'declaration-type', scheme)
            return branch, name
        return ()

    @classmethod
    def __buried_prototype(cls, string, tree, range, scheme=''):
        '''Use the `tree` to return the prototype children within the `range` of the specified `string` whose name is buried in a declarator for the given `scheme`.'''
        range = cls.__declarator_specified(string, tree, range)
        levels = cls.__declarator_levels(string, tree, range, scheme)
        names = [(index, name) for index, name in cls.__declarator_names(levels) if cls.__declarator_called(string, index, levels)]
        if not names:
            return []

        [(index, name)] = names[-1:]
        key, layout = levels[index]
        (_, _, _, conventions), _, (suffixes, _, _, _) = layout
        [(group, qualifiers)] = suffixes[:1]

        # the result is the text without the name, its parameter list, and the
        # qualifiers and conventions of the function that the name declares.
        spans = [name, group] + qualifiers + conventions
        children = cls.__declarator_remainder(string, tree, index, levels, spans, range, 'result', scheme)
        children.extend(cls.__child_leaf(string, item, 'convention') for item in conventions)

        # the components of the buried name are decomposed in their own text.
        nleft, nright = name
        substring, subtree = nested.subrange(string, tree, (nleft, nright), key)
        components = cls.__qualified_components(substring, subtree, (0, len(substring)))
        branches = (cls.__name_component_branch(substring, subtree, component, scheme) for component in components)
        children.extend(branch._replace(range=tuple(point + nleft for point in branch.range)) for branch in branches)
        children.extend(cls.__declarator_parameters(string, tree, group, scheme))
        children.extend(cls.__child_leaf(string, item, 'qualifier') for item in qualifiers)
        return children

    @classmethod
    def __leading_declspec(cls, string, tree, range=()):
        '''Use the given `string` and `tree` to return the position after a leading "__declspec" specifier.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        opening = start + len('__declspec')
        if string[start : opening] != '__declspec':
            return start, (start, start)

        # the top-level segments record the parenthesized argument as a group
        # beginning at the opening parenthesis, whose close ends the specifier.
        openings = ((left, right) for left, right in tree.get(None, []) if left == opening)
        iterable = ((left, right) for left, right in openings if string[left : left + 1] == '(')
        groups = [candidate for candidate in iterable]
        if not groups:
            return start, (start, start)
        _, closed = groups[0]

        # advance past a single space separating it from the next specifier.
        resume = closed + 1 if string[closed : closed + 1] == ' ' else closed
        return resume, (start, closed)

    @classmethod
    def __qualified_components(cls, string, tree, range=()):
        '''Use the given `string` and `tree` to return a list containing the name and template selection for each component of its qualified name.'''
        if not string:
            return []

        # normalize the range to the whole string when none was given, then
        # isolate the qualified-name selection to work from its name interval.
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))

        # parse the remainder after a leading "__declspec" specifier, shifting
        # each recovered component back to its place in the original string.
        resume, _ = cls.__leading_declspec(string, tree, (start, stop))
        if resume > start:
            inner, subtree = token.subrange(string, tree, (resume, stop))
            components = cls.__qualified_components(inner, subtree)

            # shift an interval forward by the amount the remainder began past
            # the start so that it refers back to the original string again.
            def shift(interval):
                '''Return the `interval` advanced to its position in the whole string.'''
                left, right = interval
                return left + resume, right + resume

            # translate each interval to the correct position.
            iterable = (map(shift, component) for component in components)
            return [tuple(component) for component in iterable]

        selection = cls.__name_selection(string, tree, range)
        name, _ = selection

        # first try to extract the operator. if we couldn't get it from the
        # segment, then we try again with the whole range.
        operatorrange = extract.operator(tree, string, name)
        if operator.ge(*operatorrange):
            operatorrange = extract.operator(tree, string, (start, stop))

        # if we still didn't get it, then we decompose the qualified name so
        # that we preserve the entirety of the conversion operator's target.
        if operator.ge(*operatorrange):
            iterable = extract.name_and_template(string, *selection)
            return cls.__recover_buried_name(string, tree, [(name, parameters) for name, parameters in iterable])

        # step back over each delimiter abutting the keyword to reach the scope's end.
        segments, (point, _) = tree.get(None, []), operatorrange
        while True:
            iterable = ((left, right) for left, right in segments if right == point)
            boundaries = [(left, right) for left, right in iterable if string[left : right] in {'::', ' ', ''}]
            if not boundaries:
                break
            point, _ = boundaries[0]

        # bound the scope on the left by the selection's own left edge (a prototype already
        # stripped the result type) so an unscoped global operator gains no phantom leading "::".
        result, (start, _) = [], name
        if point > start:
            scope = [(left, right) for left, right in segments if start <= left and right <= point]
            result.extend(extract.name_and_template(string, (start, point), scope))

        # the operator keyword itself is the innermost component, so trim it
        # and append it with an empty template before returning the list.
        left, right = cls.__trim_segment(string, operatorrange)
        result.append(((left, right), (right, right)))
        return result

    @classmethod
    def __recover_buried_name(cls, string, tree, components):
        '''Return the qualified name buried inside a declarator from the specified `string` and `tree` using the given `components`.'''
        if len(components) != 1:
            return components

        # if the first component doesn't start with a "(", then it's not it.
        (left, right), _ = components[0]
        if string[left : left + 1] != '(':
            return components

        # first we skip the leading declarator operators.
        point, depth = left + 1, 0
        while point < right and string[point] in '*& ':
            point += 1

        # now we can scan until getting to the "(" parameter following the name.
        start, scan = point, point
        while scan < right:
            character = string[scan]
            if character == '<':
                depth += 1
            elif character == '>':
                depth -= 1
            elif character == '(' and depth == 0:
                break
            scan += 1

        # bail unless a non-declarator identifier run precedes the parameter.
        usable = start < scan < right and string[start : start + 1] not in '(*&' and string[start : scan].strip()
        if not usable:
            return components

        # pivot the existing tree onto the buried name rather than re-parse it,
        # then shift each recovered component back into the original string.
        inner, subtree = token.subrange(string, tree, (start, scan), left)
        recovered = cls.__qualified_components(inner, subtree)
        def shift(interval):
            '''Return the `interval` advanced to its position in the whole string.'''
            left, right = interval
            return left + start, right + start
        return [(shift(name), shift(template)) for name, template in recovered]

    @classmethod
    def qualified(cls, string, tree, range=()):
        '''Use the given `string` and `tree` to return the span for its fully-qualified name.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        return cls.__span_name_component(cls.__qualified_components(string, tree, (start, stop)))

    @classmethod
    def scope(cls, string, tree, range=()):
        '''Use the given `string` and `tree` to return the span for the scope enclosing its name.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        components = cls.__qualified_components(string, tree, (start, stop))
        if len(components) > 1:
            return cls.__span_name_component(components[:-1])

        # a name with no components has no scope, so return an empty interval.
        elif not components:
            return start, start

        # a single component has no enclosing scope, so return an empty
        # interval anchored at the start of that component.
        (left, _), _ = components[0]
        return left, left

    @classmethod
    def guard(cls, string, tree, range=()):
        '''Use the given `string` and `tree` with `range` to return the guard kind and the span for the entity that it protects.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        text = string[start : stop]

        # a leaf guard renders the phrase as the innermost component, with the
        # protected entity that precedes it rendered as its enclosing scope.
        for phrase, kind in cls.__backtick_leaf.items():
            anchor = text.find('::' + phrase)
            if anchor >= 0:
                return kind, cls.__trim_segment(string, (start, start + anchor))
            elif phrase in text:
                return kind, (start, start)
            continue

        # a leading guard introduces the entity that follows the phrase.
        for phrase, kind in cls.__backtick_map.items():
            anchor = text.find(phrase)
            if anchor < 0:
                continue

            # the entity runs to its closing quote, or to the end if unquoted.
            left = start + anchor + len(phrase)
            closing = string.find("'", left, stop)
            right = closing if closing >= 0 else stop
            return kind, cls.__trim_segment(string, (left, right))
        return ()

    @classmethod
    def leaf(cls, string, tree, range=()):
        '''Use the given `string` and `tree` to return the span for the innermost component of its name.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        components = cls.__qualified_components(string, tree, (start, stop))
        if components:
            return cls.__full_name_and_template(components[-1])
        return start, start

    @classmethod
    def __result_and_convention(cls, string, selection):
        '''Use the given `string` to split its result-and-convention `selection` into a tuple containing the result and convention.'''
        result_untrimmed, candidate = extract.ending(string, *selection)
        (left, right), segments = candidate

        # rip out the trailing token if it's a known calling convention.
        if not segments and string[left : right] in cls.__conventions__:
            result, _ = extract.trimmed(string, *result_untrimmed)
            return result, (left, right)

        # otherwise the whole selection is the result with no convention.
        (start, stop), _ = selection
        return cls.__trim_segment(string, (start, stop)), (stop, stop)

    @classmethod
    def __special_name(cls, string, range, segments):
        '''Use `string` with `range` and `segments` to return the span of a leading backtick-quoted compiler special name and its parameters.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))

        # a compiler special name is rendered as `...' and may nest a '...'.
        marks = [left for left, right in segments if string[left : left + 1] == '`']
        if not marks:
            return (start, start), -1
        mark = marks[0]

        # genuine parameters are a top-level '()' segment that begins after.
        iterable = ((left, right) for left, right in segments if left > mark)
        cuddled = ((left, right) for left, right in iterable if string[left] + string[left : right][-1] == '()')
        parameters = [point for point, _ in cuddled]
        following = min(parameters) if parameters else None

        # if we have some parameters, then scan up to the last apostrophe.
        if parameters:
            close = string.rfind("'", mark, min(parameters))
            return (mark, min(parameters) if close < 0 else close + 1), min(parameters)

        # the special name ends at the last apostrophe before that list.
        close = string.rfind("'", mark, stop)
        return (mark, stop if close < 0 else close + 1), -1

    @classmethod
    def has_prototype(cls, string, tree, range=()):
        '''Use the given `string` and `tree` to return whether they describe a prototype.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        return cls.__has_prototype(string, (start, stop), tree.get(None, []), tree)

    @classmethod
    def __has_prototype(cls, string, range, segments, tree):
        '''Use the given `string` with `range` and `segments` to return whether they describe a prototype.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))

        # if we found a leading declspec, then slice it away and then recurse.
        resume, _ = cls.__leading_declspec(string, tree, (start, stop))
        if resume > start:
            inner, subtree = token.subrange(string, tree, (resume, stop))
            return cls.__has_prototype(inner, (0, len(inner)), subtree.get(None, []), subtree)

        # strip trailing exception information first since the exception can
        # contain a parentheses that is not a parameter list.
        (point, _), _ = extract.exception({}, string, (start, stop), segments)
        segments = [(left, right) for left, right in segments if right <= point]

        # a trailing "[clone ...]" is a compiler-emitted decoration and not us.
        cstop = -1
        for left, right in segments:
            if string[left : left + len('[clone')] == '[clone':
                cstop = left
            continue

        # if we found it, then take the subrange and recurse to try it again.
        if cstop >= 0:
            while cstop > start and string[cstop - 1 : cstop] == ' ':
                cstop -= 1
            inner, subtree = token.subrange(string, tree, (start, cstop))
            return cls.__has_prototype(inner, (0, len(inner)), subtree.get(None, []), subtree)

        # select the identifier inside the declarator.
        (left, right), _ = cls.__declarator_selection(string, tree, segments)
        if left < right:
            return False

        # a compiler special name with no parameter list after it is data, so
        # it cannot have a prototype anyways.
        (mark, close), following = cls.__special_name(string, (start, stop), segments)
        if mark < close and following < 0:
            return False

        # a prototype needs a top-level '()' remaining to serve as its parameter list.
        return any(string[left] + string[left : right][-1] == '()' for left, right in segments)

    @classmethod
    def access(cls, string, tree, range=()):
        '''Use the given `string` and `tree` to return the span for its leading access specifier.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        access, remaining = extract.access(string, (start, stop), tree.get(None, []))
        return access

    @classmethod
    def storage(cls, string, tree, range=()):
        '''Use the given `string` and `tree` to return the span for the storage or function specifier.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))

        # a leading "__declspec" is a storage specifier, so recognize it and
        # read the remaining specifiers from the segments that follow it.
        resume, declspec = cls.__leading_declspec(string, tree, (start, stop))
        remaining = [(left, right) for left, right in tree.get(None, []) if left >= resume]
        _, selection = extract.access(string, (resume, stop), remaining)
        storage, _ = extract.storage(string, *selection)

        # extend a leading "__declspec" to cover any storage keyword after it.
        left, right = declspec
        if operator.lt(*declspec):
            _, point = storage if operator.lt(*storage) else declspec
            return left, point
        return storage

    @classmethod
    def __coalesce_reference(cls, string, intervals):
        '''Coalesce a contiguous pair of reference qualifiers into a single qualifier.'''
        result = []
        for start, stop in intervals:
            left, right = result[-1] if result else (0, 0)
            if result and right == start and string[left : right] == '&' and string[start : stop] == '&':
                result[-1] = left, stop
            else:
                result.append((start, stop))
            continue
        return result

    @classmethod
    def __prototype(cls, string, tree, range=()):
        '''Use the given `string` and `tree` to return the result, convention, name, parameters, qualifiers, and exception of its prototype.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))

        # a leading "__declspec" specifier precedes the prototype, so parse the
        # remainder on its own and shift the recovered intervals back.
        resume, _ = cls.__leading_declspec(string, tree, (start, stop))
        if resume > start:
            inner, subtree = token.subrange(string, tree, (resume, stop))
            result, convention, name, parameters, qualifiers, exception = cls.__prototype(inner, subtree)
            def shift(interval):
                '''Return the `interval` advanced to its position in the whole string.'''
                left, right = interval
                return left + resume, right + resume
            iterable = (map(shift, component) for component in name)
            [shifted_result, shifted_convention, shifted_exception] = map(shift, [result, convention, exception])
            shifted_name = [tuple(component) for component in iterable]
            shifted_parameters = [parameter for parameter in map(shift, parameters)]
            shifted_qualifiers = [qualifier for qualifier in map(shift, qualifiers)]
            return shifted_result, shifted_convention, shifted_name, shifted_parameters, shifted_qualifiers, shifted_exception

        empty = (0, 0), (0, 0), [], [], [], (0, 0)
        segments = tree.get(None, [])

        # only a genuine prototype will decompose without any issues.
        if not string:
            return empty
        elif not cls.__has_prototype(string, (start, stop), segments, tree):
            return empty

        # decompose the prototype, splitting the leading selection into a
        # result and calling convention and resolving the qualified name.
        result_and_convention, name_selection, parameters_range, qualifier_segments = extract.prototype(tree, string, (start, stop))
        result, convention = cls.__result_and_convention(string, result_and_convention)
        name = cls.__qualified_components(string, tree, (start, stop))

        # a compiler special-name function carries its whole name inside the
        # backticks after the result type.
        (mark, close), following = cls.__special_name(string, (start, stop), segments)
        if start < mark and 0 <= following and not string[close : following].strip() and string[mark - 1 : mark].isspace():
            result = cls.__trim_segment(string, (start, mark))

        # an empty or void parameter means no parameters.
        iterable = extract.parameters(tree, string, parameters_range)
        iterable = (parameter for parameter, _ in iterable)
        parameters = [cls.__trim_segment(string, parameter) for parameter in iterable]

        # if there is a number of parameters not equal 1 to one, then it isn't a
        # "void". so, we just collect the qualifiers and exception to return.
        if len(parameters) != 1:
            (start, stop), _ = extract.exception(tree, string, range, segments)
            exception = cls.__trim_segment(string, (start, stop))
            qualifiers = [(left, right) for left, right in qualifier_segments if string[left : right].strip() and right <= start]
            return result, convention, name, parameters, cls.__coalesce_reference(string, qualifiers), exception

        # there is exactly one parameter, so note its interval and collect
        # the qualifiers before checking whether that parameter is empty.
        left, right = parameters[0]

        # extract the exception specification and trim its whitespace.
        (start, stop), _ = extract.exception(tree, string, range, segments)
        exception = cls.__trim_segment(string, (start, stop))
        iterable = ((left, right) for left, right in qualifier_segments if right <= start)
        filtered = ((left, right) for left, right in iterable if string[left : right].strip())
        qualifiers = cls.__coalesce_reference(string, filtered)

        # a single empty or "void" parameter means the function takes no
        # parameters, so drop it; otherwise keep the parameter as-is.
        if string[left : right] in {'', 'void'}:
            return result, convention, name, [], qualifiers, exception
        return result, convention, name, parameters, qualifiers, exception

    @classmethod
    def result(cls, string, tree, range=(), scheme=''):
        '''Use the given `string` and `tree` to return the span for the result type of its prototype in the dialect of `scheme`.'''
        result, _, _, _, _, _ = cls.prototype(string, tree, range, scheme)
        return result

    @classmethod
    def convention(cls, string, tree, range=(), scheme=''):
        '''Use the given `string` and `tree` to return the span for the calling convention of its prototype in the dialect of `scheme`.'''
        _, convention, _, _, _, _ = cls.prototype(string, tree, range, scheme)
        return convention

    @classmethod
    def __parameters(cls, string, tree, range=()):
        '''Use the given `string` and `tree` to return the list of parameter intervals of its prototype.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        _, _, _, parameters, _, _ = cls.__prototype(string, tree, (start, stop))
        return parameters

    @classmethod
    def qualifiers(cls, string, tree, range=(), scheme=''):
        '''Use the given `string` and `tree` to return the list of trailing qualifier intervals of its prototype in the dialect of `scheme`.'''
        _, _, _, _, qualifiers, _ = cls.prototype(string, tree, range, scheme)
        return qualifiers

    @classmethod
    def exception(cls, string, tree, range=()):
        '''Use the given `string` and `tree` with `range` to return the span of its exception specification.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        segment, selection = extract.exception(tree, string, (start, stop), tree.get(None, []))
        (left, right), inner = group, _ = selection
        specification = cls.__trim_segment(string, segment)
        iterable = extract.parameters(tree, string, group) if string[left : left + 1] + string[right - 1 : right] == '()' else []
        thrown = [cls.__trim_segment(string, (left, right)) for (left, right), _ in iterable]
        return specification, [(left, right) for left, right in thrown if left < right]

    @classmethod
    def __declaration(cls, string, tree, range=()):
        '''Use the given `string` and `tree` with `range` to return the type and name intervals for its data declaration.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        (declaration, _), name = extract.declaration_and_name(string, (start, stop), tree.get(None, []))
        left, right = declaration
        return cls.__trim_segment(string, (left, right)), name

    @classmethod
    def keyword(cls, string, tree, range=()):
        '''Use the given `string` and `tree` to return the span of its leading elaborated-type keyword.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        keyword, _ = extract.keyword(string, (start, stop), tree.get(None, []), keywords=cls.__keywords__)
        return (start, start + len(keyword)) if keyword else (start, start)

    @classmethod
    def __pointer(cls, string, tree, range=()):
        '''Use the given `string` and `tree` with `range` to the type and list of ranges for the decorations of its pointer declaration.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        (declaration, _), decorations = extract.pointer(string, (start, stop), tree.get(None, []), qualifiers=cls.__type_qualifiers)
        left, right = declaration
        return cls.__trim_segment(string, (left, right)), [(left, right) for left, right in decorations]

    @classmethod
    def __array(cls, string, tree, range=()):
        '''Use the given `string` and `tree` to return the spans inside each dimension of its array declarator.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        result = []
        for left, right in extract.elements(string, (start, stop), tree.get(None, [])):
            preceding = string[start : left].rstrip()
            if preceding.endswith(('operator', 'operator new', 'operator delete')):
                continue
            substring = string[left + 1 : right - 1]
            candidates = substring.split()

            # if we find a trailing "[clone ...]" then this is not an array
            # dimension and we need to drop any group that begins with it.
            if candidates[:1] == ['clone']:
                continue
            result.append((left + 1, right - 1))
        return result

    @classmethod
    def __operator(cls, string, tree, range=()):
        '''Use the given `string` and `tree` with `range` to return the span of its operator component.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        selection = cls.__name_selection(string, tree, (start, stop))
        name, _ = selection

        # an operator is anchored on the leaf, but an embedded token character
        # can break the selection, so then we retry over the whole range.
        left, right = extract.operator(tree, string, name)
        if left >= right:
            left, right = extract.operator(tree, string, (start, stop))
        if left >= right:
            return left, left

        # explicitly check for the call-operator so that we can ensure the
        # extraction of any cv-ref qualifier that might be following it.
        left, right = cls.__trim_segment(string, (left, right))
        keyword = 'operator()'
        if string[left : left + len(keyword)] == keyword:
            return left, left + len(keyword)
        return left, right

    @classmethod
    def __template(cls, string, tree, range=()):
        '''Use the given `string` and `tree` with `range` to return the list of template-argument intervals of its leaf.'''
        if not string:
            return []

        # normalize the range, isolate the name selection, and split it into
        # its components, which are the name and its template arguments.
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        selection = cls.__name_selection(string, tree, (start, stop))
        iterable = extract.name_and_template(string, *selection)
        components = [(name, parameters) for name, parameters in iterable]
        if not components:
            return []

        # take the template interval of the innermost component, which owns it.
        _, template = components[-1]
        left, right = template

        # if the interval is a "<>" group, then break it up into its argument
        # intervals. if we can't do that, then there's no template arguments.
        iterable = extract.parameters(tree, string, template, assertion={'<>'})
        if left < right and string[left : left + 1] + string[right - 1 : right] == '<>':
            iterable = (parameter for parameter, _ in iterable)
            return [cls.__trim_segment(string, parameter) for parameter in iterable]
        return []

    @classmethod
    def __host(cls, string, tree, range=()):
        '''Use the given `string` and `tree` with `range` to return the span of the type that owns its special-name.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        segments = tree.get(None, [])

        # scan the segments in reverse for the backticked special-name group
        # whose "::" follows, skipping any "`anonymous namespace'" group.
        iterable = iter(segments[::-1])
        group = ()
        for left, right in iterable:
            if string[left : left + 1] + string[right - 1 : right] != "`'":
                pass
            elif string[left + 1 : right - 1] == 'anonymous namespace':
                pass
            else:
                group = left, right
                break
            continue

        # ...and we didn't find one.
        if not group:
            return start, start

        # distinguish the itanium group from its owning type by looking at the
        # end for a " for" or a " to" tail. the qualified-name will follow it.
        left, right = group
        interior = string[left + 1 : right - 1]
        if interior.endswith(' for'):
            return cls.__trim_segment(string, (right, stop))
        elif interior.endswith(' to'):
            return cls.__trim_segment(string, (right, stop))

        # otherwise we have a microsoft special-name, so continue the same
        # reverse scan for the "::" delimiter that terminates its owning type.
        point, delimited = left, False
        for left, right in iterable:
            if right != point:
                break
            elif string[left : right] not in {'::', ' ', ''}:
                break
            else:
                delimited = delimited or string[left : right] == '::'
            point = left

        # if the special-name has no "::" delimiter, then it is not owned by
        # any specific type and thus has no host class associated with it.
        if not delimited:
            return start, start

        # strip any leading declaration specifiers so that it is just the type.
        start, stop = cls.__trim_segment(string, (start, point))
        for left, right in segments:
            if start <= left and right <= stop and not string[left : right].strip():
                start = right
            continue
        return cls.__trim_segment(string, (start, stop))

    # public accessors for the user of this namespace
    @classmethod
    def name(cls, string, tree, range=()):
        '''Use the given `string` and `tree` to return a list containing the name and template selection for each component of its qualified name.'''
        return cls.__qualified_components(string, tree, range)

    @classmethod
    def template(cls, string, tree, range=()):
        '''Use the given `string` and `tree` to return the list of template-argument intervals of its leaf.'''
        return cls.__template(string, tree, range)

    @classmethod
    def prototype(cls, string, tree, range=(), scheme=''):
        '''Use the given `string` and `tree` to return the result, convention, name, parameters, qualifiers, and exception of its prototype in the dialect of `scheme`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        resume, levels = cls.__declarator_chain(string, tree, (start, stop), scheme)
        names = [(index, name) for index, name in cls.__declarator_names(levels) if cls.__declarator_called(string, index, levels)]
        if not names:
            return cls.__prototype(string, tree, (start, stop))

        # a prototype whose name is buried in the deepest core has a result
        # that is not a slice, so it is empty at the start of the prototype.
        [(index, name)] = names[-1:]
        key, layout = levels[index]
        (_, _, _, conventions), _, (suffixes, _, _, _) = layout
        [(group, qualifiers)] = suffixes[:1]
        (nleft, nright), (_, closing) = name, group
        [(cleft, _)] = conventions[:1] if conventions else [(nleft, nleft)]
        [(_, cright)] = conventions[-1:] if conventions else [(nleft, nleft)]

        # the components of the buried name are decomposed in their own text.
        substring, subtree = nested.subrange(string, tree, (nleft, nright), key)
        components = cls.__qualified_components(substring, subtree, (0, len(substring)))
        shifted = [tuple((left + nleft, right + nleft) for left, right in component) for component in components]

        # the exception specification is not one of the qualifiers.
        exceptions = [item for item in qualifiers if cls.__declarator_exceptional(string, item)]
        others = [item for item in qualifiers if not cls.__declarator_exceptional(string, item)]
        [exception] = exceptions[-1:] if exceptions else [(closing, closing)]
        return (resume, resume), (cleft, cright), shifted, cls.__declarator_items(string, tree, group), others, exception

    @classmethod
    def parameters(cls, string, tree, range=(), scheme=''):
        '''Use the given `string` and `tree` to return the list of parameter intervals of its prototype in the dialect of `scheme`.'''
        _, _, _, parameters, _, _ = cls.prototype(string, tree, range, scheme)
        return parameters

    @classmethod
    def function_pointer(cls, string, tree, range=(), scheme=''):
        '''Use the given `string` and `tree` to return the result, convention, name, parameters, and qualifiers of its function-pointer declaration in the dialect of `scheme`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        resume, levels = cls.__declarator_chain(string, tree, (start, stop), scheme)
        found = cls.__declarator_outermost(string, levels) if levels else ()
        index, pointer, _ = found if found else (0, (), [])
        if index < 1 or not pointer:
            return cls.__empty_function_pointer

        # the pointer must be the only operator of its core, and the level that
        # encloses the core must begin its suffixes with a list of parameters.
        decorations, _ = pointer
        [glyph] = [(left, right) for left, right in decorations if string[left : right] in cls.__declarator_glyphs]
        (_, layout), (_, enclosing) = levels[index], levels[index - 1]
        (prefix, middle, _), (outside, around, ending) = layout, enclosing
        (_, leading, operators, conventions), (_, name) = prefix, middle
        (_, _, _, outer), (core, _), (suffixes, _, _, _) = outside, around, ending
        if string[slice(*glyph)] not in {'*', '::*'} or len(operators) != 1 or not cls.__declarator_called(string, index - 1, levels):
            return cls.__empty_function_pointer
        [(group, fqualifiers)] = suffixes[:1]

        # the result is a slice only when the enclosing level is the top one,
        # and the conventions of the core and its enclosing level are joined.
        _, top = levels[0]
        (base, _, _, _), _, (_, _, appended, _) = top
        cleft, _ = core
        result = base if index == 1 else (resume, resume)
        tokens = sorted(itertools.chain(outer, leading, conventions))
        [(conventionleft, _)] = tokens[:1] if tokens else [(cleft, cleft)]
        [(_, conventionright)] = tokens[-1:] if tokens else [(cleft, cleft)]

        # the qualifiers are those of the pointer, then those of the function.
        pointers = (item for item in decorations if item != glyph)
        iterable = itertools.chain(pointers, appended, (item for item in fqualifiers if not cls.__declarator_exceptional(string, item)))
        qualifiers = [item for item in iterable]
        nleft, nright = name
        name = name if nleft < nright else (cleft, cleft)
        return result, (conventionleft, conventionright), name, cls.__declarator_items(string, tree, group), qualifiers

    @classmethod
    def operator(cls, string, tree, range=()):
        '''Use the given `string` and `tree` to return the span of its operator component.'''
        return cls.__operator(string, tree, range)

    @classmethod
    def cast(cls, string, tree, range=()):
        '''Use the given `string` and `tree` with `range` to return the span for the target type of its conversion operator.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        left, right = cls.__operator(string, tree, (start, stop))
        if left >= right:
            return left, left

        # a conversion operator is demangled as the operator keyword and the
        # target type, so skip the keyword and its whitespace to get the type.
        keyword = 'operator'
        if string[left : left + len(keyword)] != keyword:
            return left, right

        # now we can skip the following whitespace.
        point = left + len(keyword)
        while point < right and string[point : point + 1].isspace():
            point += 1

        # trim whatever is left from the point, or else leave it as it was.
        if point < right:
            return cls.__trim_segment(string, (point, right))
        return left, right

    @classmethod
    def classify(cls, string, tree, range=()):
        '''Use the given `string` and `tree` to classify its leaf as a conversion, operator, constructor, or destructor and return its kind.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        components = cls.__qualified_components(string, tree, (start, stop))
        if not components:
            return ()

        # isolate the leaf component's name and its enclosing component's name.
        (leaf_left, leaf_right), _ = components[-1]
        leaf = string[leaf_left : leaf_right]
        enclosing = ''
        if len(components) >= 2:
            (enclosing_left, enclosing_right), _ = components[-2]
            enclosing = string[enclosing_left : enclosing_right]

        # a destructor leads with a tilde, and a constructor repeats the name
        # of its enclosing type verbatim.
        keyword = 'operator'
        if leaf.startswith('~'):
            return 'destructor', (leaf_left, leaf_right)
        elif enclosing and leaf == enclosing and not leaf.startswith(keyword):
            return 'constructor', (leaf_left, leaf_right)

        # otherwise the leaf is special only when it is an operator. the
        # keyword must end the token or be followed by a glyph or a space so a
        # plain name that merely begins with the keyword is not misread as one.
        elif not leaf.startswith(keyword):
            return ()
        elif leaf[len(keyword):] and leaf[len(keyword)].isalnum():
            return ()

        # a conversion renders as the operator keyword followed by a type. the
        # allocation operators are the only space-separated non-conversions.
        rest = leaf[len(keyword):]
        if rest[:1] == ' ' and rest.strip() not in cls.__operator_keywords:
            return 'cast', cls.cast(string, tree, (start, stop))
        return 'operator', cls.__operator(string, tree, (start, stop))

    @classmethod
    def host(cls, string, tree, range=()):
        '''Use the given `string` and `tree` to return the span of the type that owns its special-name.'''
        return cls.__host(string, tree, range)

    @classmethod
    def pointer(cls, string, tree, range=()):
        '''Use the given `string` and `tree` to return the type interval and list of spans for the decorations of its pointer declaration.'''
        return cls.__pointer(string, tree, range)

    @classmethod
    def declaration(cls, string, tree, range=(), scheme=''):
        '''Use the `tree` to return the type and name spans from the data declaration in the specified `string` for the given `scheme`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        resume, levels = cls.__declarator_chain(string, tree, (start, stop), scheme)
        names = cls.__declarator_names(levels)
        if names:
            [(_, name)] = names[-1:]
            return (resume, resume), name
        return cls.__declaration(string, tree, (start, stop))

    @classmethod
    def array(cls, string, tree, range=(), scheme=''):
        '''Use the `tree` to return the list of spans inside each dimension the array declarator from `string` for the given `scheme`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))
        _, levels = cls.__declarator_chain(string, tree, (start, stop), scheme)
        found = cls.__declarator_outermost(string, levels) if levels else ()
        if not levels:
            return cls.__array(string, tree, (start, stop))
        elif not found:
            return []

        # the bounds are the consecutive array suffixes that are outermost.
        index, pointer, suffixes = found
        bounds = []
        for (left, right), _ in ([] if pointer else suffixes):
            if string[left : left + 1] != '[':
                break
            bounds.append((left + 1, right - 1))
        return bounds

    @classmethod
    def _type_(cls, string, tree, range=(), scheme=''):
        '''Use the `tree` to return the pointer decoration of a type and the branch from the given `string` decomposing it for the given `scheme`.'''
        start, stop = range if isinstance(range, tuple) and range else (0, len(string))

        # the value is what the type has been decoded as.
        function_pointer, array = cls.function_pointer(string, tree, (start, stop), scheme), cls.array(string, tree, (start, stop), scheme)
        (left, right), decorations = pointer = cls.__pointer(string, tree, (start, stop))
        if function_pointer != cls.__empty_function_pointer:
            value = function_pointer
        elif array:
            value = array
        else:
            value = pointer

        # a type with a declarator decomposes by the operator outermost in it.
        children = cls.__declarator_type(string, tree, (start, stop), scheme)
        if children:
            kind = cls.__declarator_kind(string[start : stop], children)
            return value, cls.branch((start, stop), kind, string[start : stop], tuple(children))

        # a named type is its leading elaborated or sign keyword.
        keyword, (name, _) = extract.keyword(string, (left, right), tree.get(None, []), keywords=cls.__type_keywords)
        children = [cls.__child_leaf(string, (left, left + len(keyword)), 'keyword')] if keyword else []
        _, branch = cls._name_(string, tree, name, scheme)
        children.append(branch)
        children.extend(cls.__child_leaf(string, decoration, 'decoration') for decoration in decorations)
        kind = cls.__declarator_kind(string[start : stop], children)
        return value, cls.branch((start, stop), kind, string[start : stop], tuple(children))

    @classmethod
    def literal(cls, payload, codepage='cp437'):
        '''Render a decoded string-literal `payload` to text with the given `codepage`.'''
        if isinstance(payload, (bytes, bytearray)):
            return payload.decode(codepage)
        return payload

class common(object):
    """
    This class represents the declaration of a symbol and is the base that
    ``declaration.symbol`` and ``declaration.function`` are built upon. It can
    be given either a mangled symbol or an already-demangled declaration, and
    presents a single interface for asking information about the symbol. This
    includes the name that it declares, the namespace it belongs to, the scheme
    it was mangled with, and the structural details that apply to it.

    In the class, a mangled symbol is treated as authoritative. Most information
    and text structure is extracted from the mangled name with the readable text
    being extracted from the unmangled name. A name that matches no known
    mangling scheme is assumed to have been already demangled and is described
    by that text alone. In either case the qualified name is presented as its
    individual components, each pairing a bare name with the template that was
    applied to it.

    The flags used to render a mangled symbol may be customized by passing
    `flags` when constructing the instance. By default the verbose declaration
    form is requested so that the calling convention, result, keywords, and
    access specifier that the terse form discards are preserved.

    Most of these classes were written with the help of Claude.
    """

    # Request the verbose full-declaration flags, which keep the convention,
    # result, keywords, and access that the default lossy set would drop.
    __flags_default = True

    def __init__(self, string='', flags=None):
        '''Hold the mangled or demangled `string` with the demangler `flags`.'''
        self.__flags__ = self.__flags_default if flags is None else flags

        # A string that matches a scheme is itself the encoding, while one that
        # matches none is already demangled text that carries no encoding.
        self.__encoded__ = '' if name.scheme(string) == 'unknown' else string

        # Demangle the encoding once, degrading to the raw encoding when
        # the demangler yields nothing. Demangled input is kept as it arrived.
        if self.encoded:
            demangled = name.demangle(self.__encoded__, self.__flags__)
            self.__string__ = demangled or self.__encoded__
        else:
            self.__string__ = string or ''

        # The parse tree and the resolved name source are both cached lazily on
        # their first access rather than computed here.
        self.__parsed__ = None
        self.__name_cache__ = None

        # A demangled-only child such as an enclosing scope inherits its scheme
        # from the parent, since its text alone cannot reveal one.
        self.__inherited_scheme = ''

    @property
    def encoded(self):
        '''Return the raw mangled encoding of the symbol.'''
        return self.__encoded__

    @property
    def string(self):
        '''Return the demangled declaration text.'''
        return self.__string__

    @property
    def flags(self):
        '''Return the demangler flags used to render the string.'''
        return self.__flags__

    @property
    def scheme(self):
        '''Return the mangling scheme for the encoding.'''
        scheme = name.scheme(self.encoded or self.string)
        if scheme == 'unknown':
            return self.__inherited_scheme or scheme
        return scheme

    @property
    def parsed(self):
        '''Return the cached pair of the string and the token tree parsed from it.'''
        if not self.__parsed__:
            self.__parsed__ = name.parse(self.string)
        return self.__parsed__

    def __name_source(self):
        '''Return the cached string and tree pair the name family is parsed from.'''
        if not self.__name_cache__:
            self.__name_cache__ = self.__resolve_name_source()
        return self.__name_cache__

    def __resolve_name_source(self):
        '''Return the string and tree the name family is actually parsed from.'''
        string, tree = self.parsed
        if not self.encoded:
            return string, tree

        # A verbose thunk prototype injects an adjustor or vtordisp annotation
        # into the name. So, we prefer the name-only demangle which omits it.
        if self.__adjustment__():
            thunkonly = name.demangle(self.encoded)
            if thunkonly and name.scheme(thunkonly) == 'unknown':
                return name.parse(thunkonly)
            return string, tree

        # The declaration is unusable when its demangle failed, leaving a
        # recognised scheme, or buried the name inside a declarator.
        if name.scheme(string) == 'unknown':
            _, branch = unmangled._name_(string, tree)
            unusable = any(component.value[:1] == '(' for component in branch.children)
        else:
            unusable = True

        # A name-only demangle recovers a buried identifier, so reparse with it
        # only when it helps and is itself demangled text.
        nameonly = name.demangle(self.encoded) if unusable else ''
        if nameonly and name.scheme(nameonly) == 'unknown':
            return name.parse(nameonly)
        return string, tree

    @staticmethod
    def __buries_name__(type):
        '''Return whether the type-structure `type` nests a function-pointer or an array, either of which makes the demangler bury the name inside the declarator.'''
        pending = [type]
        while pending:
            node = pending.pop()
            if hasattr(node, 'kind') and node.kind in {'function-pointer', 'array-type'}:
                return True

            # Queue the node's children so the search descends the branch.
            children = getattr(node, 'children', ())
            if children:
                pending.extend(children)
            continue
        return False

    def __text__(self, range=()):
        '''Return the slice of the current string for the given `range`.'''
        left, right = range if isinstance(range, tuple) and range else (0, len(self.string))
        return self.string[left : right]

    def __texts__(self, spans):
        '''Return the slices of the current string from the given `spans`.'''
        return [self.string[left : right] for left, right in spans]

    def __adjustment__(self):
        '''Return the thunk adjustment verdict for the encoding.'''
        return mangled.thunk_adjustment(self.encoded)

    def __guided(self, detect, locate):
        '''Return the range `locate` selects from the parsed text, steered by what `detect` reads from the encoding.'''
        fact = detect(self.encoded) if self.encoded else None
        string, tree = self.parsed
        return locate(string, tree, fact)

    def category(self):
        '''Return the scheme, item flavor, and label, from the encoding classifier when there is a detected encoding.'''
        if self.encoded:
            return mangled.classify(idaapi.BADADDR, self.encoded)
        return self.__text_category()

    def __text_category(self):
        '''Return the scheme, item flavor, and label of a demangled-only symbol, classified statelessly from its text.'''
        kind, spelling = name.operator(self.string)

        # Map a structor, operator, or conversion through the shared operator
        # table to its slug, using the cast key when it reports no spelling.
        if kind in {'constructor', 'destructor', 'operator', 'cast'}:
            key = 'operator<cast>' if kind == 'cast' else spelling
            slug = name.__operators__.get(key) or kind
            return self.scheme, idaapi.FF_CODE, slug

        # Any other declaration carrying a prototype is a function, and
        # everything that remains is data.
        elif unmangled.has_prototype(*self.parsed):
            return self.scheme, idaapi.FF_CODE, 'function'
        return self.scheme, idaapi.FF_DATA, 'data'

    @property
    def label(self):
        '''Return the descriptive label of the current symbol.'''
        scheme, flavor, label = self.category()
        return label

    @property
    def tag(self):
        '''Return the elaborated-type keyword the demangler renders for a class, struct, union, or enum.'''
        return mangled.tag(self.encoded)

    @property
    def qualified(self):
        '''Return the fully qualified name of the current symbol.'''
        string, tree = self.__name_source()
        left, right = unmangled.qualified(string, tree)
        return string[left : right]

    @property
    def name(self):
        '''Return the untemplated leaf name of the entity, the bare half of the innermost component.'''
        components = self.__components()
        if components:
            bare, template = components[-1]
            return bare
        return ''

    @property
    def namespace(self):
        '''Return a list of name components for the enclosing scope of the current symbol.'''
        components = self.__components()
        return [bare for bare, template in components[:-1]]

    @property
    def components(self):
        '''Return a list of name and template pairs containing the name components for the qualified name of the current symbol.'''
        return self.__components()

    def __components(self, identifier=None):
        '''Return a list of name and template pairs for the qualified name using the specified `identifier`.'''
        parsed = self.__name_source() if identifier is None else name.parse(identifier)
        _, branch = unmangled._name_(*parsed)

        # Only the name of the symbol has the records that an integer template
        # argument resolves through, so only its templates get the resolver.
        resolver = [self.__literal_argument] if identifier is None else []

        # Each component splits into its bare name and template text, which
        # stays literal until the navigation phase reparses it on demand.
        result, template_labels = [], {'template-arg', 'template-argument'}
        for component in branch.children:
            arguments = [child for child in component.children if child.kind in template_labels]
            if arguments:
                left, right = arguments[0].range
                bare = component.value[:left].rstrip(' \t<')
                text = component.value[len(bare):]
                branch = unmangled.branch((len(bare), len(component.value)), 'template', text, tuple(arguments))
                template = selection.of(branch, None, *resolver)

            # Otherwise the component is a selection that carries no template.
            else:
                bare, template = component.value, selection.of(unmangled.branch((0, 0), 'template', '', ()))
            result.append((bare, template))
        return result

    def __literal_argument(self, argument):
        '''Resolve the template `argument` of the name to the integer constant that it spells, or else to a standalone declaration of its text.'''
        text = argument.strip()

        # An argument spells a literal exactly as its cast form renders, so the
        # first literal rendering as the argument is the constant it spells.
        references = ((record.kind, record) for record in self.template_references())
        filtered = (record for kind, record in references if kind == 'literal')
        for record in filtered:
            constant = self.reference(record)
            if constant.cast == text:
                return constant
            continue

        # If we got an argument, then render to a string and demangle it.
        if argument:
            res = "{!s}".format(argument)
            return demangle(res)
        return ()

    def scope_references(self):
        '''Return a list of local-scope references within the name of the current symbol.'''
        return mangled.locals(self.encoded)

    def template_references(self):
        '''Return a list of template-argument type and integer references within the name of the current symbol.'''
        return mangled.template_references(self.encoded)

    @property
    def host(self):
        '''Return a list of the name and template component pairs for the owning type of a special-name entity.'''

        # Define a closure that honors the mangled verdict and locates the host
        # entity within the same tree.
        def locate(string, tree, verdict):
            '''Return the host text located within `string` and `tree` when the mangled `verdict` confirms a host.'''
            range = unmangled.host(string, tree) if verdict else ()
            if range and operator.lt(*range):
                return self.__text__(range)
            return ''

        # The mangled host verdict steers whether the text selector runs.
        span = self.__guided(mangled.host, locate)
        if span:
            return self.__components(span)
        return []

    def host_reference(self):
        '''Return a reference to the host verdict of the current symbol.'''
        return mangled.host(self.encoded)

    @property
    def guard(self):
        '''Return a list of name and template component pairs for the entity protected by a guard or initializer from the current symbol.'''
        if not self.encoded:
            return []
        elif not mangled.guard(self.encoded):
            return []

        # The mangled verdict confirms a guard, so locate the protected entity
        # in the demangled text and split it into its components.
        verdict = unmangled.guard(*self.parsed)
        if not verdict:
            return []

        # The text verdict pairs the guard phrase with the entity's range.
        marker, entity = verdict
        span = self.__text__(entity)
        if span:
            return self.__components(span)
        return []

    def guard_reference(self):
        '''Return a reference to the mangled guard from the current symbol.'''
        return mangled.guard(self.encoded)

    def anonymous_reference(self):
        '''Return a reference to the outermost anonymous-namespace of the current symbol.'''
        return mangled.anonymous(self.encoded)

    @property
    def access(self):
        '''Return the member access specifier for the current symbol as either public, private, or protected.'''
        if self.__adjustment__():
            return ''

        # A non-thunk carries its access specifier at the head of the demangled
        # prototype, so read and trim the demangler's trailing colon.
        access = unmangled.access(*self.parsed)
        text = self.__text__(access)
        if text.endswith(':'):
            return text[:-1]
        return text

    @property
    def storage(self):
        '''Return the member storage or function specifier for the current symbol.'''
        if not self.__adjustment__():
            storage = unmangled.storage(*self.parsed)
            return self.__text__(storage)
        return ''

    def substitution_references(self):
        '''Return a list of the back-reference and substitution compression tokens of the encoding of the current symbol.'''
        return mangled.substitution_references(self.encoded)

    @property
    def abi(self):
        '''Return a tuple containing the ABI-tags applied to the name of the current symbol.'''
        return tuple(mangled.abi_tags(self.encoded))

    @property
    def displacements(self):
        '''Return a tuple containing the member, vbtable, and vtable displacements of the current symbol.'''
        raw = tuple(mangled.displacements(self.encoded))

        # a base-class descriptor carries the full member, virtual-base table,
        # and virtual function-table triple ahead of its attributes flag. we
        # discard the attributes since that's accessible via "rtti" anyways.
        if self.scheme == 'microsoft' and len(raw) == 4:
            mdisp, pdisp, vdisp, attributes = raw
            return mdisp, pdisp, vdisp

        # a construction-vtable carries only the subobject member displacement.
        elif self.scheme == 'itanium' and len(raw) == 1:
            offset, = raw
            return offset, None, None
        return ()

    def reference(self, record, *identifier):
        '''Return the reference specified by `record` recomposed into a demangled name with the given `identifier`.'''
        [name] = identifier if identifier else ['variable']
        target = self.__reference_instance(record, name)

        # An integer literal resolves to the selection of its constant, written
        # without a cast in the type that its recomposed instance declares.
        if isinstance(record, mangled.reference) and record.kind == 'literal':
            [value] = record.args
            parameters = target.parameters if isinstance(target, function) else []
            declared = target.type if isinstance(target, symbol) else ''
            [kind] = parameters if len(parameters) == 1 else [declared]
            return integer(value, kind)
        return target

    def __reference_instance(self, record, name):
        '''Return the reference specified by `record` recomposed into a demangled name with the given `name`.'''
        if not record:
            return ()
        elif self.scheme not in {'itanium', 'microsoft'}:
            return ()

        # Now we can try to recompose back into a trifecta-class. We join the
        # parts, and if there is nothing left then return an empty reference.
        prefix, core, suffix, sample = mangled.recompose(self.scheme, record, name)
        joined = ''.join([prefix, core, suffix])
        if not joined:
            return ()

        # Use the joined string to classify it into one of the available
        # classes, and then we can instantiate and return it to the caller.
        _, flags, _ = mangled.classify(idaapi.BADADDR, joined)
        if flags == idaapi.FF_CODE:
            result = function(joined)
        elif flags == idaapi.FF_DATA:
            result = symbol(joined)
        else:
            result = common(joined)
        return () if result.string == result.encoded else result

    @property
    def references(self):
        '''Return a list of references for each resolvable reference the current symbol participates in.'''
        empty = {record for record in []}
        return self.__nested_references(empty)

    def __exposed_references(self):
        '''Return the reference-family records that are directly exposed by this symbol across its available accessors.'''
        records = []

        # The singular accessors each contribute at most one record, and the
        # accessor names stay ordered so the references list is deterministic.
        singulars = ['host_reference', 'guard_reference', 'anonymous_reference', 'rtti_reference', 'literal_reference', 'throwable_reference', 'target_reference']
        for accessor in singulars:
            Faccessor = getattr(self, accessor, None)
            record = Faccessor() if callable(Faccessor) else ()

            # If we got a record, then append it to our list.
            if record:
                records.append(record)
            continue

        # The plural accessors each contribute a list of records.
        plurals = ['scope_references', 'template_references', 'signature_references']
        for accessor in plurals:
            produce = getattr(self, accessor, None)
            if callable(produce):
                records.extend(produce())
            continue

        # A thunk forwards to a target that the reference method materializes.
        thunk = mangled.thunk_target(self.encoded)
        if thunk:
            records.append(thunk)

        # Two accessors can expose the same record, such as a host and an rtti
        # verdict for an itanium typeinfo. So, keep the first of each kind and
        # locator while preserving order.
        unique, seen = [], {record for record in []}
        for record in records:
            value = record.args if record.kind == 'literal' else ()
            key = record.kind, record.locator, value
            if key in seen:
                continue
            seen.add(key)
            unique.append(record)
        return unique

    def __nested_references(self, seen):
        '''Return the reference records of the current symbol along with those of each target materialized by each reference.'''
        result = []
        for record in self.__exposed_references():
            result.append(record)
            locator = record.locator
            if locator and locator not in seen:
                seen.add(locator)

                # An integer resolves to the text of its constant, so walk the
                # instance of the type that the constant is cast to instead.
                target = self.__reference_instance(record, 'variable')
                if target:
                    references = target.__nested_references(seen)
                    result.extend(references)
                continue
            continue
        return result

    def __str__(self):
        return self.__string__

    def __repr__(self):
        kind = self.__class__.__name__
        return u"{:s}({!r})".format(kind, self.__string__)

    def __eq__(self, other):
        if isinstance(other, common):
            mine = self.__encoded__, self.__flags__
            theirs = other.__encoded__, other.__flags__
            return mine == theirs
        return False

    def __ne__(self, other):
        return not self.__eq__(other)

    def __hash__(self):
        return hash((self.__encoded__, self.__flags__))

class symbol(common):
    """
    This class represents the declaration of a symbol that names data, such as
    a global or local variable, a run-time type descriptor, or a string
    literal. On top of the characteristics shared by every declaration it
    describes the type that the symbol was declared as, the record referred to
    by a run-time type descriptor, and the contents of a string literal.

    The name, namespace, scheme, and other characteristics come from the base.
    """

    def __declaration(self):
        '''Return a tuple containing the data declaration that is composed of the type and its name.'''
        empty = unmangled.branch((0, 0), 'type', '', ())

        # Only a plain data variable carries the data label; every special-name
        # has a different label and is excluded here.
        if self.label != 'data':
            return selection.of(empty), ''

        # An itanium data mangling encodes only the name, so a type-less
        # encoding has nothing to split and its text is the name alone.
        encoded = self.encoded
        if encoded and not mangled.type(encoded):
            return selection.of(empty), self.qualified

        # A variable typed as a pointer or reference to a function buries its
        # name in the declarator, so prefer that structural split when it fits.
        buried = self.__buried_declaration()
        if buried:
            type, name = buried
            branch = unmangled.branch((0, len(type)), 'type', type, ())
            return selection.of(branch), name

        # Otherwise split the demangled declaration into its type and name, then
        # trim any member access and storage specifier that leaked into the type.
        # Grab the spans for the type and name from the demangled declaration.
        string, tree = parsed = self.parsed
        (start, stop), name = unmangled.declaration(*parsed)

        # Then use the range for the type to extract the text and strip any
        # storage specifiers that leaked into the type.
        text = self.__text__((start, stop))
        stripped = self.__strip_specifiers(text)

        # The stripped type is a suffix of the declaration-type range. So, we
        # recover the range and decompose it into a selection with children.
        left, right = stop - len(stripped), stop
        value, node = unmangled._type_(string, tree, (left, right)) if stripped else ('', ())
        branch = unmangled.branch((left, right), 'type', stripped, node.children if node else node)
        return selection.of(branch, mangled.type(self.encoded)), self.__text__(name)

    def __strip_specifiers(self, text):
        '''Return the specified `text` with any leading member access specifier and storage specifier removed.'''
        access, storage = self.access, self.storage
        stripped = text.lstrip()
        if access and stripped.startswith(access + ':'):
            stripped = stripped[len(access) + 1:].lstrip()
        if storage and stripped.startswith(storage):
            stripped = stripped[len(storage):].lstrip()
        return stripped

    def __buried_declaration(self):
        '''Return the type and name of a data variable that is buried inside a declarator.'''
        if not self.__declarator_buried_type():
            return ()

        # Locate the buried name if we are able to find one.
        string, tree = self.parsed
        left, right = unmangled.qualified(string, tree)
        if right <= left:
            return ()

        # The name is the span, and the type is whatever is left.
        name = string[left : right]
        beginning, ending = string[:left], string[right:]
        joined = ''.join([beginning, ending])

        # Clean the spacing that removing the name span left behind.
        type = joined.replace('  ', ' ')
        type = type.replace('( ', '(')
        type = type.replace(' )', ')')
        return type.strip(), name

    def __declarator_buried_type(self):
        '''Return whether the type of the variable is a pointer or reference to a function that buries the name in the declarator.'''
        if self.encoded:
            type = mangled.type(self.encoded)
            return self.__buries_name__(type) if type else False
        return operator.lt(*unmangled.buried_name(*self.parsed))

    @property
    def type(self):
        '''Return the type of the data for the current symbol.'''
        type, name = self.__declaration()
        return type

    @property
    def qualifiers(self):
        '''Return a list of the leading cv-qualifiers of a data special-name for the type of the current symbol.'''
        qualifiers = mangled.qualifiers(self.encoded)
        return [qualifier for qualifier in qualifiers]

    @property
    def rtti(self):
        '''Return the described type of an RTTI record for the current symbol.'''
        empty = unmangled.branch((0, 0), 'type', '', ())

        # Extract the RTTI subtype and reference from the encoded symbol.
        verdict = mangled.rtti(self.encoded)
        if not verdict:
            return selection.of(empty)

        # A Microsoft type-descriptor names its type in the declaration. Every
        # other subtype and itanium typeinfo names its owning type as the host.
        domain, token = verdict.locator if verdict.locator else ('', '')
        if self.scheme == 'microsoft' and domain == 'type':
            kind, (_, branch) = 'declaration-type', unmangled._declaration_(*self.parsed)
        else:
            kind, (_, branch) = 'host-type', unmangled._host_(*self.parsed)

        # The child is present exactly when the range is valid, so return it.
        children = [child for child in branch.children if child.kind == kind]
        if children:
            return selection.of(children[0])
        return selection.of(empty)

    def rtti_reference(self):
        '''Return a reference for the mangled RTTI verdict of the data for the current symbol.'''
        return mangled.rtti(self.encoded)

    @property
    def literal(self):
        '''Return the decoded string-literal content for the data of the current symbol.'''
        decoded = mangled.literal(self.encoded)
        if decoded:
            domain, content = decoded.locator
            return unmangled.literal(content)
        return ''

    def literal_reference(self):
        '''Return a reference to the mangled literal verdict for the data of the current symbol.'''
        return mangled.literal(self.encoded)

    def throwable_reference(self):
        '''Return a reference to the mangled throwable verdict for the data of the current symbol.'''
        return mangled.throwable(self.encoded)

    @property
    def exceptions(self):
        '''Return a list composed of the thrown or catchable types for the data of the current symbol.'''
        record = self.throwable_reference()
        if not record:
            return []

        # the throwable record locates the described type in the encoding, so
        # recompose it into a carrier whose type is that described type.
        target = self.reference(record)
        type = target.type if target else ''
        return [type] if type else []

    @property
    def dimensions(self):
        '''Return a list of the elements containing the array dimensions for the data of the current symbol.'''
        spans = unmangled.array(*self.parsed)
        texts = self.__texts__(spans)
        return [int(text) if text.isdigit() else Ellipsis for text in texts]

class function(common):
    """
    This class represents the declaration of a symbol that names code, such as
    a member or free function, an overloaded operator, a type conversion, a
    constructor or destructor, or a thunk. On top of the characteristics shared
    by every declaration it describes the components in the prototype of the
    function. This includes its result, parameters, calling convention, and
    qualifiers. This is together with the operator or conversion that it
    implements, whether it is a constructor or a destructor, and including the
    function that it may forward to (thunk).

    The name, namespace, scheme, and other characteristics come from the base.
    """

    def __thunk(self):
        '''Return whether the current function is a thunk.'''
        return True if self.__adjustment__() else False

    def __declarator_buried(self):
        '''Return whether the result type is a pointer or reference to a function that buries the name in the declarator.'''
        if self.encoded:
            result = mangled.result(self.encoded)
            return self.__buries_name__(result) if result else False
        return operator.lt(*unmangled.buried_name(*self.parsed))

    def __buried_prototype(self):
        '''Return the result and parameters for the current function whose name is buried inside a declarator.'''
        if self.__declarator_buried():
            string, tree = self.parsed
        else:
            return ()

        # Split the result and parameters around the name that the demangler
        # buried, which must be present and followed by a parameter list.
        left, right = unmangled.qualified(string, tree)
        if right <= left:
            return ()
        elif string[right : right + 1] != '(':
            return ()

        # The parser already matched the parentheses, so recover the closing
        # position from the bracket group opening just after the name instead
        # of rescanning the string for balance.
        iterable = (layer for _, layer in tree.items())
        groups = [(opening, closing) for (opening, closing) in itertools.chain(*iterable)]
        following = [closing for opening, closing in groups if opening == right]
        if not following:
            return ()
        [point] = following

        # The parser tracked every token inside the group, so its direct comma
        # children are the top-level separators; a comma nested in a template
        # or declarator belongs to that inner group and is skipped here.
        start, stop = right + 1, point - 1
        commas = sorted(point for point, end in tree.get(right, []) if string[point : end] == ',')
        parameters, previous = [], start
        for comma in commas:
            parameter = string[previous : comma]
            parameters.append(parameter.strip())
            previous = comma + 1

        # Append the final parameter, reading a lone void as taking no args.
        trailing = string[previous : stop].strip()
        if trailing == 'void' and not parameters:
            parameters = []
        elif trailing:
            parameters.append(trailing)

        # The result is the declarator with the name and parameters removed,
        # then cleaned of the spacing that the splice introduces.
        beginning, ending = string[:left], string[point:]
        joined = ''.join([beginning, ending])
        result = joined.replace('  ', ' ')
        result = result.replace('( ', '(')
        result = result.replace(' )', ')')
        return result.strip(), parameters

    @property
    def result(self):
        '''Return the result type of the current function prototype.'''
        empty = unmangled.branch((0, 0), 'type', '', ())

        if self.__thunk():
            return selection.of(empty)

        # A buried declarator supplies the result from the structural split.
        buried = self.__buried_prototype()
        if buried:
            result, parameters = buried
            branch = unmangled.branch((0, len(result)), 'type', result, ())
            return selection.of(branch)

        # Otherwise the result comes from the demangled prototype.
        _, branch = unmangled._prototype_(*self.parsed)
        results = [child for child in branch.children if child.kind == 'result']
        if results:
            return selection.of(results[0], mangled.result(self.encoded))

        # A prototype with no result (a structor or conversion) yields none.
        (string, _), (left, right) = self.parsed, unmangled.result(*self.parsed)
        branch = unmangled.branch((left, right), 'type', string[left : right], ())
        return selection.of(branch)

    @property
    def convention(self):
        '''Return the calling convention of the current function prototype.'''
        encoded = self.encoded
        if self.__thunk():
            return ''

        # The encoding is authoritative, since the demangled text omits a
        # default or buried convention, so fall back to the text when missing.
        elif encoded:
            return mangled.convention(encoded)

        # Otherwise read the convention from the demangled prototype text.
        convention = unmangled.convention(*self.parsed)
        return self.__text__(convention)

    @property
    def parameters(self):
        '''Return a list of the parameter types from the current function prototype.'''
        if self.__thunk():
            return []

        # A buried declarator supplies the parameters from the split.
        buried = self.__buried_prototype()
        if buried:
            result, parameters = buried
            iterable = (unmangled.branch((0, len(parameter)), 'type', parameter, ()) for parameter in parameters)
            return [selection.of(branch) for branch in iterable]

        # Otherwise the parameters come from the demangled prototype text.
        _, branch = unmangled._prototype_(*self.parsed)
        parameters = [child for child in branch.children if child.kind == 'parameter']
        encoded = mangled.parameters(self.encoded)
        aligned = encoded if len(encoded) == len(parameters) else []
        iterable = ((index, parameter, aligned[index] if 0 <= index < len(aligned) else ()) for index, parameter in enumerate(parameters))
        return [selection.of(parameter, align) for index, parameter, align in iterable]

    @property
    def qualifiers(self):
        '''Return a list of the trailing cv, ref, and exception-specification qualifiers for the current function prototype.'''
        if self.__thunk():
            return []

        # the encoding is authoritative and consistent with symbol.qualifiers, so
        # read the cv and ref qualifiers from it and fall back to the demangled
        # text only for demangled-only input.
        elif self.encoded:
            qualifiers = [qualifier for qualifier in mangled.qualifiers(self.encoded)]
        else:
            qualifiers = self.__texts__(unmangled.qualifiers(*self.parsed))

        # the exception specification shares the trailing qualifier region, so
        # append whatever the demangler renders there as a single qualifier.
        specification, thrown = unmangled.exception(*self.parsed)
        exception = self.__text__(specification) if specification and operator.lt(*specification) else ''
        if exception and exception not in qualifiers:
            qualifiers.append(exception)
        return qualifiers

    @property
    def operator(self):
        '''Return the spelling of an operator overload such as operator==, or the word constructor or destructor for a structor.'''
        kind, decoded_spelling = name.operator(self.encoded or self.string)
        if kind == 'operator':
            operator = unmangled.operator(*self.parsed)
            return self.__text__(operator)
        elif kind in {'constructor', 'destructor'}:
            return kind
        return ''

    @property
    def target(self):
        '''Return the target type of a conversion operator.'''
        empty = unmangled.branch((0, 0), 'type', '', ())

        kind, decoded_spelling = name.operator(self.encoded or self.string)
        if kind != 'cast':
            return selection.of(empty)

        # The conversion target is a type at the cast range, so decompose it
        # there and wrap it with the exact range text as a selection.
        left, right = unmangled.cast(*self.parsed)
        if left < right:
            value, node = unmangled._type_(*itertools.chain(self.parsed, [(left, right)]))
        else:
            value, node = '', ()
        (string, _), children = self.parsed, node.children if node else ()
        branch = unmangled.branch((left, right), 'type', string[left : right], children)
        return selection.of(branch)

    def target_reference(self):
        '''Return the conversion target type as a ``mangled.reference`` record.'''
        return mangled.cast(self.encoded)

    @property
    def structor(self):
        '''Return the constructor or destructor identity as its label and spelling.'''
        decoded = name.structor(self.encoded or self.string)
        if decoded:
            label, spelling = (string or '' for string in decoded)
            return label, spelling
        return ()

    def __thunk_target(self):
        '''Return a reference to the forwarded target of a thunk.'''
        record = mangled.thunk_target(self.encoded)
        if record:
            return self.reference(record)
        return ()

    @property
    def thunk(self):
        '''Return the thunk as a tuple of the kind, offsets, convention, and its target instance.'''
        adjustment = self.__adjustment__()
        if adjustment:
            kind, offsets, convention = adjustment
            return kind, offsets, convention, self.__thunk_target()
        return ()

    def signature_references(self):
        '''Return the local-scope references within the signature, the result and parameter types.'''
        return mangled.signature_references(self.encoded)

class selection(str):
    """
    This class is the base of the navigable form of a single position within a
    declaration -- a type, a qualified name, or one of their components. Its
    value is the demangled text at that position, so it behaves as that text for
    every string operation and for equality (two positions are equal exactly
    when they render the same type), while also exposing the structure beneath
    it.

    Each navigation kind descends from this base as its own class that exposes
    only the components meaningful for it: a `pointer` or `reference` refers to a
    `target`, an `array` has an `element`, a `function_pointer` has a `result`
    and `parameters`, and a `typename` has a `tag`, `arguments`, and a `name`.
    Construct one through the `of` factory, which selects the class matching the
    neutral kind of the branch. Resolving `reference` returns a standalone
    declaration of the position so it can be queried on its own.
    """

    __type_kinds = frozenset({'pointer', 'reference', 'array', 'function-pointer', 'type'})
    __role_kinds = frozenset({'pointer-target', 'result', 'parameter', 'template-argument', 'declaration-type', 'host-type', 'array-element'})
    __indirection_kinds = frozenset({'pointer', 'pointer-target', 'reference', 'array', 'array-element', 'result', 'function-pointer'})

    def __new__(cls, branch, mangled=None, *resolver):
        '''Wrap the navigable `branch`, and the matching `mangled` branch when available, as the demangled text at its position that `resolver` can resolve.'''
        self = str.__new__(cls, branch.value)
        self.__branch__, self.__mangled__ = branch, mangled
        if resolver:
            [res] = resolver
        else:
            res = ()
        self.__resolver__ = res
        return self

    @staticmethod
    def __derive_kind(branch):
        '''Return the kind of type implied by the components of the specified `branch`.'''
        children = [(child.kind, child.value) for child in branch.children]
        kinds = {kind for kind, value in children}
        glyphs = {value for kind, value in children if kind == 'decoration'}
        if kinds & {'array-element', 'dimension'}:
            return 'array'
        elif 'result' in kinds:
            return 'function-pointer'
        elif glyphs & {'&', '&&'}:
            return 'reference'
        elif glyphs & {'*'}:
            return 'pointer'
        return 'type'

    @classmethod
    def __kind_of(cls, branch):
        '''Return the neutral kind for the specified `branch`.'''
        kind = branch.kind
        if kind in cls.__type_kinds:
            if kind == 'type' and any(child.kind in cls.__indirection_kinds for child in branch.children):
                return cls.__derive_kind(branch)
            return kind
        elif kind in cls.__role_kinds:
            return cls.__derive_kind(branch)
        return kind

    @classmethod
    def of(cls, branch, mangled=None, *resolver):
        '''Return the selection of the class matching the neutral kind for the specified `branch`.'''
        classes = {
            'pointer': pointer,
            'reference': reference,
            'array': array,
            'function-pointer': function_pointer,
            'name-component': name_component
        }
        selected = classes.get(cls.__kind_of(branch), typename)
        return selected(branch, mangled, *resolver)

    @property
    def kind(self):
        '''Return the neutral kind of the current position.'''
        return self.__kind_of(self.__branch__)

    @property
    def range(self):
        '''Return the range spanned by the current position within its declaration.'''
        return self.__branch__.range

    @property
    def encoded(self):
        '''Return the raw encoded segment at the current position.'''
        if self.__mangled__:
            return self.__mangled__.value
        return ''

    @property
    def children(self):
        '''Return every immediate component of the current position as a navigable selection.'''
        children = (child for child in self.__branch__.children)
        return tuple(map(selection.of, children))

    def reference(self):
        '''Resolve the current position to a standalone declaration or the integer constant it represents.'''
        if self.__resolver__:
            return self.__resolver__(self)
        elif self:
            return demangle("{!s}".format(self))
        return ()

class indirection(selection):
    """
    This class is the navigable form of a pointer or a reference. It refers to
    an inner type reached through `target`, and carries the cv-qualifiers
    attached at this level through `qualifiers`; the pointer or reference glyph
    is reflected in the kind rather than repeated among those qualifiers.
    """
    __inner_kinds = frozenset({'pointer-target', 'pointer', 'reference', 'type', 'array', 'function-pointer'})

    @property
    def target(self):
        '''Return the target type that is referred to by the current pointer.'''
        children = ((child.kind, child) for child in self.__branch__.children)
        filtered = (child for kind, child in children if kind in self.__inner_kinds)
        inner = [child for child in filtered]
        if inner:
            return selection.of(inner[0])
        return ()

    @property
    def qualifiers(self):
        '''Return the cv-qualifiers for the current pointer or reference as a list.'''
        decorations, glyphs = {'decoration', 'qualifier'}, {'*', '&', '&&'}
        children = ((child.kind, child.value) for child in self.__branch__.children)
        values = (value for kind, value in children if kind in decorations and value not in glyphs)
        return [value for value in values]

class pointer(indirection):
    '''This class is the navigable form of a pointer type, whose `target` is the type that it points to.'''

class reference(indirection):
    '''This class is the navigable form of a reference type, whose `target` is the type that it refers to.'''

class array(selection):
    """
    This class is the navigable form of an array type. Its `element` is the type
    of each item it contains, and its `dimensions` are the bounds declared for
    it.
    """
    @property
    def element(self):
        '''Return the type for the element declared by this array.'''
        inner = [child for child in self.__branch__.children if child.kind == 'array-element']
        return selection.of(inner[0]) if inner else ()

    @property
    def dimensions(self):
        '''Return the declared bounds of this array as a list for each of its dimensions.'''
        children = ((child.kind, child.value) for child in self.__branch__.children)
        filtered = (value for kind, value in children if kind == 'dimension')
        return [value for value in filtered]

    @property
    def qualifiers(self):
        '''Return the cv-qualifiers attached to this array as a list.'''
        decorations, glyphs = {'decoration', 'qualifier'}, {'*', '&', '&&'}
        children = ((child.kind, child.value) for child in self.__branch__.children)
        filtered = (value for kind, value in children if kind in decorations and value not in glyphs)
        return [value for value in filtered]

class function_pointer(selection):
    """
    This class is the navigable form of a pointer to a function. Its `result` is
    the type the function returns, its `parameters` are the types it accepts,
    its `convention` is the calling convention it uses, and its `qualifiers` are
    the cv and reference qualifiers attached to it.
    """
    @property
    def result(self):
        '''Return the type of the result for this function pointer.'''
        children = ((child.kind, child) for child in self.__branch__.children)
        filtered = (child for kind, child in children if kind == 'result')
        inner = [child for child in filtered]
        if inner:
            return selection.of(inner[0])
        return ()

    @property
    def parameters(self):
        '''Return the parameter types of this function pointer as a list.'''
        children = ((child.kind, child) for child in self.__branch__.children)
        filtered = (child for kind, child in children if kind == 'parameter')
        return [selected for selected in map(selection.of, filtered)]

    @property
    def convention(self):
        '''Return the calling convention of this function pointer as a string.'''
        children = ((child.kind, child.value) for child in self.__branch__.children)
        values = (value for kind, value in children if kind == 'convention')
        conventions = [value for value in values]
        if conventions:
            return conventions[-1]
        return ''

    @property
    def qualifiers(self):
        '''Return both the cv-qualifiers and reference qualifiers attached to this function pointer as a list.'''
        glyphs = {'*'}
        children = ((child.kind, child.value) for child in self.__branch__.children)
        values = (value for kind, value in children if kind in {'decoration', 'qualifier'} and value not in glyphs)
        return [value for value in values]

    @property
    def host(self):
        '''Return the class that is responsible for hosting the current function pointer.'''
        iterable = ((child.kind, child) for child in self.__branch__.children)
        filtered = (child for kind, child in iterable if kind == 'name')
        names = [child for child in filtered]
        if not names:
            return ()

        # a pointer-to-member function declares its owning class with a "::"
        # suffix, so to return the host we need to strip away that crap.
        declarator = names[-1]
        text = declarator.value.rstrip()
        if text.endswith('::'):
            stripped = text[:-2].rstrip()
            left, _ = declarator.range
            range = left, left + len(stripped)
            return selection.of(declarator._replace(range=range, value=stripped))
        return ()

class typename(selection):
    """
    This class is the navigable form of a named or leaf type. Its `tag` is the
    elaborated specifier (class, struct, union, or enum) when one leads it, its
    `arguments` are the template arguments applied to it, and its `name` is the
    type's own name text.
    """
    __tag_pattern = re.compile(r'\s*(class|struct|union|enum)\b')
    __argument_kinds = frozenset({'template-argument', 'template-arg'})

    @property
    def tag(self):
        '''Return the elaborated specifier for the current type.'''
        matched = self.__tag_pattern.match(self)
        return matched.group(1) if matched else ''

    @property
    def arguments(self):
        '''Return the template arguments applied to the current type as a list.'''
        children = ((child.kind, child) for child in self.__branch__.children)
        filtered = (child for kind, child in children if kind in self.__argument_kinds)

        # the template of a name component hands its resolver to its own
        # arguments, so that an integer argument resolves to its constant.
        direct = [child for child in filtered]
        if direct:
            resolver = [self.__resolver__] if self.__resolver__ and self.__branch__.kind == 'template' else []
            return [selection.of(child, None, *resolver) for child in direct]

        # a named type nests its template arguments under the last component of
        # its qualified name, so descend into that component when present.
        children = ((child.kind, child) for child in self.__branch__.children)
        filtered = (child for kind, child in children if kind == 'name')
        names = [child for child in filtered]
        if names:
            children = ((child.kind, child) for child in names[-1].children)
            iterable = (child for kind, child in children if kind == 'name-component')
        else:
            iterable = []
        components = [child for child in iterable]
        source = components[-1].children if components else ()
        return [selection.of(child) for child in source if child.kind in self.__argument_kinds]

    @property
    def name(self):
        '''Return the name of the current type as a string.'''
        children = ((child.kind, child) for child in self.__branch__.children)
        filtered = (child for kind, child in children if kind == 'name')
        names = [child for child in filtered]
        if names:
            children = ((child.kind, child.value) for child in self.__branch__.children)
            values = (value for kind, value in children if kind == 'keyword' and value in {'unsigned', 'signed'})
            sign = next(values, '')
            base = names[-1].value
            return '{:s} {:s}'.format(sign, base) if sign else base
        return "{!s}".format(self)

    @property
    def qualifiers(self):
        '''Return the cv-qualifiers associated with the current type as a list.'''
        decorations, glyphs = {'decoration', 'qualifier'}, {'*', '&', '&&'}
        children = ((child.kind, child.value) for child in self.__branch__.children)
        values = (value for kind, value in children if kind in decorations and value not in glyphs)
        return [value for value in values]

    @property
    def components(self):
        '''Return the components of the qualified name for the current type as a list.'''
        names = [child for child in self.__branch__.children if child.kind == 'name']
        source = names[-1].children if names else self.__branch__.children
        children = ((child.kind, child) for child in source)
        filtered = (child for kind, child in children if kind == 'name-component')
        return [selected for selected in map(selection.of, filtered)]

class name_component(selection):
    """
    This class is the navigable form of a single ``::``-delimited component of a
    qualified name. Its `name` is the component's own identifier without any
    template arguments, and its `arguments` are the template arguments applied
    to this component in particular.
    """
    __argument_kinds = frozenset({'template-argument', 'template-arg'})

    @property
    def arguments(self):
        '''Return the template arguments applied to this component as a list.'''
        children = ((child.kind, child) for child in self.__branch__.children)
        filtered = (child for kind, child in children if kind in self.__argument_kinds)
        return [selected for selected in map(selection.of, filtered)]

    @property
    def name(self):
        '''Return the identifier of this component without its template arguments.'''
        children = ((child.kind, child) for child in self.__branch__.children)
        filtered = (child for kind, child in children if kind in self.__argument_kinds)
        arguments = [child for child in filtered]
        if arguments:
            base, sep, rest = "{!s}".format(self).partition('<')
            return base.rstrip()
        return "{!s}".format(self)

    @property
    def parameters(self):
        '''Return the parameters of this component as a list.'''
        children = ((child.kind, child) for child in self.__branch__.children)
        filtered = (child for kind, child in children if kind == 'parameter')
        return [selected for selected in map(selection.of, filtered)]

class integer(str):
    """
    This class is the navigable form of an integer constant that was passed as a
    template argument within a mangled name. Its value is the constant as it is
    written without a cast, which is the value with the suffix that spells its
    type when it has one, so it behaves as that text. It also exposes the value,
    the type that the constant is cast to, and the constant with its C cast.
    """

    def __new__(cls, value, kind):
        '''Return the integer `value` whose type is the selection `kind`, or an empty string when it has no type.'''
        self = str.__new__(cls, mangled.itanium.integer(kind, value))
        self.__value__, self.__kind__ = value, kind
        return self

    @property
    def value(self):
        '''Return the value of the constant as an integer.'''
        return self.__value__

    @property
    def target(self):
        '''Return the type that the constant is cast to as a navigable selection, or an empty tuple when it has none.'''
        return self.__kind__ if self.__kind__ else ()

    @property
    def cast(self):
        '''Return the integer constant casted or suffixed with its held type applied.'''
        return mangled.itanium.integer(self.__kind__, self.__value__, True)
