"""Small, evidence-preserving models; object extent is not a struct-field bound."""
import re


def strip_casts(expression):
    expression = expression.strip()
    while True:
        match = re.match(r'^\(\s*(?:(?:const|unsigned|signed|struct)\s+)*(?:char|int|void|long|short|size_t|_BYTE|_DWORD|_WORD)(?:\s*\*)*\s*\)\s*', expression)
        if not match:
            return expression
        expression = expression[match.end():].strip()


def reference(expression):
    """Only simple byte-buffer bases and constant offsets; reject computed aliases."""
    expression = strip_casts(expression)
    if '[' in expression and not expression.startswith('&'):
        return None  # out[n] is a value; &out[n] is an address.
    match = re.fullmatch(r'&?\s*([A-Za-z_]\w*)(?:\s*\+\s*(0x[\da-fA-F]+|\d+)|\s*\[\s*(0x[\da-fA-F]+|\d+)\s*\])?', expression)
    if not match:
        return None
    literal = match[2] or match[3] or '0'
    return match[1], int(literal, 16 if literal.lower().startswith('0x') else 10)


_FIELD_REFERENCE = re.compile(
    r'&?\s*([A-Za-z_]\w*)\s*(?:->|\.)\s*([A-Za-z_]\w*)'
    r'(?:\s*\[\s*(0x[\da-fA-F]+|\d+)\s*\])?'
    r'(?:\s*\+\s*(0x[\da-fA-F]+|\d+))?')


def field_reference(expression):
    """Parse struct-field destinations; capacity still needs a struct layout."""
    expression = strip_casts(expression)
    match = _FIELD_REFERENCE.fullmatch(expression)
    if not match:
        return None
    literal = match[3] or match[4] or '0'
    return {'base': match[1], 'field': match[2],
            'offset_bytes': int(literal, 16 if literal.lower().startswith('0x') else 10),
            'field_reference': f'{match[1]}->{match[2]}'}


def destination(expression, buffers):
    ref = reference(expression)
    if ref and ref[0] in buffers:
        record = buffers[ref[0]]
        offset = ref[1]
        capacity = record['capacity_bytes']
        return {'expression': expression, 'base': ref[0], 'offset_bytes': offset,
                'capacity_bytes': max(0, capacity - offset),
                'capacity_status': 'object_extent_only', 'field_capacity_status': 'unverified',
                'declaration': record['declaration'],
                'binding': record.get('binding', []), 'offset_within_object': offset <= capacity}
    field = field_reference(expression)
    if field:
        return {'expression': expression, **field,
                'capacity_status': 'unknown', 'field_capacity_status': 'unverified'}
    return {'expression': expression, 'capacity_status': 'unknown'}


def scanf_fields(format_expression):
    """Parse standard conversion positions, including suppression and scansets."""
    if not re.fullmatch(r'"(?:\\.|[^"\\])*"', format_expression.strip()):
        return None
    text = format_expression.strip()[1:-1]
    fields = []
    position = 0
    while position < len(text):
        if text[position] != '%':
            position += 1
            continue
        if text[position:position + 2] == '%%':
            position += 2
            continue
        match = re.match(r'%([*]?)(\d*)(hh|ll|[hljztL])?([diouxXaAeEfFgGcsnp\[])', text[position:])
        if not match:
            return None
        position += match.end()
        conversion = match[4]
        if conversion == '[':
            if position < len(text) and text[position] == '^':
                position += 1
            if position < len(text) and text[position] == ']':
                position += 1
            close = text.find(']', position)
            if close < 0:
                return None
            position = close + 1
        if match[1]:
            continue
        width = int(match[2]) if match[2] else None
        fields.append({'conversion': conversion, 'width': width,
                       'terminator_bytes': 1 if conversion in {'s', '['} and not match[3] else 0,
                       'length_modifier': match[3],
                       'storage_bytes_status': 'unknown' if match[3] or conversion not in {'s', '[', 'c'} else 'byte',
                       'maximum_write_bytes': (width + (1 if conversion in {'s', '['} else 0)) if width and not match[3] and conversion in {'s', '[', 'c'} else (1 if conversion == 'c' and not match[3] else None),
                       'byte_string': conversion in {'s', '['} and not match[3],
                       'unbounded_string': conversion in {'s', '['} and not match[2]})
    return fields


def _direction(destination_expression, source_expressions, buffers):
    target = reference(destination_expression)
    if not target or target[0] in buffers:
        return 'into_local_buffer'
    for expression in source_expressions:
        source = reference(expression)
        if source and source[0] in buffers:
            return 'local_to_parameter'
    return 'destination_not_local_buffer'


def describe(api, args, buffers):
    if api == 'sscanf' and len(args) > 1:
        fields = scanf_fields(args[1])
        return {'api': api, 'format_status': 'parsed' if fields is not None else 'unknown',
                'outputs': [dict(field, destination=destination(arg, buffers),
                                 capacity_comparison=('maximum_fits_object' if field['maximum_write_bytes'] is not None
                                   and destination(arg, buffers).get('capacity_bytes') is not None
                                   and field['maximum_write_bytes'] <= destination(arg, buffers)['capacity_bytes']
                                   else 'requires_input_length_and_path_evidence'))
                            for field, arg in zip(fields or [], args[2:])],
                'argument_count_matches': fields is not None and len(fields) == len(args[2:]),
                'bounds_verdict': 'unverified'}
    if api in {'strcpy', 'cmsUtl_strcpy', 'strncpy', 'strcat', 'strncat',
               'sprintf', 'vsprintf', 'memcpy', 'gets'} and args:
        return {'api': api, 'destination': destination(args[0], buffers),
                'direction': _direction(args[0], args[1:], buffers),
                'length_expression': args[2] if api in {'strncpy', 'strncat', 'memcpy'} and len(args) > 2 else None,
                'bounds_verdict': 'unverified'}
    return None
