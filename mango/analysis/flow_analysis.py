"""Conservative candidate-flow extraction from IDA pseudocode, not vulnerability proof.

Method inspired by hhd-yry/fwmap m3flow.py (MIT, pinned in fwmap_scan/UPSTREAM.md).
This implementation is independent and retains statement/evidence provenance for IDA.
"""
import json
import re
from fnmatch import fnmatchcase
from mango.core import chain_schema
from mango.core.memory_model import field_reference, reference, destination, describe, scanf_fields

IDENT = re.compile(r'\b[A-Za-z_]\w*\b')
RETURN_SOURCES = {
    # Common GoAhead/Tenda/Realtek form and request accessors (fwmap taint catalog).
    'websGetVar', 'webGetVar', 'j_websGetVar', 'websGetVarN', 'websGetVarInt',
    'webGetVarString', 'websHeader', 'websGetCookie', 'websDecodeUrl',
    'get_cgi', 'get_cgi_var', 'cgiFormString', 'cgiFormStringNoNewlines',
    'cgiFormInteger', 'cgiFormFileSize', 'cgiFormFileName',
    'web_get_param', 'web_get_para', 'tpi_web_get_param', 'get_web_param',
    'json_object_get_string', 'json_object_get_string_len', 'json_string_value',
    # Environment/config reads are retained as candidates and explicitly marked unknown.
    'getenv', 'nvram_get', 'nvram_safe_get', 'acosNvramConfig_get', 'apmib_get',
}
OUT_SOURCES = {'GetValue': 1, 'read': 1, 'recv': 1, 'recvfrom': 1, 'fgets': 0,
               'cgiFormString': 1}
# Some getter APIs also write through a caller-owned buffer.  When the
# library implementation is known to copy an unbounded value into that
# buffer, the same call is both a source of the value and an out-param sink.
# This is a firmware-specific API fact, not a universal libc semantic: the
# same symbol name may be safe (or absent) on another firmware.  Reviewed
# entries therefore live in a per-firmware API profile's ``out_sinks``;
# the global default is intentionally empty.
OUT_SINKS = {}
SINKS = {'system': [0], '_system': [0], 'popen': [0], 'FCGI_popen': [0],
         'doSystemCmd': None, 'doSystem': None, 'CsteSystem': None,
         'twsystem': None, 'rut_doSystemAction': None,
         'execv': [0, 1], 'execve': [0, 1], 'execvp': [0, 1],
         'strcpy': [1], 'cmsUtl_strcpy': [1], 'strcat': [1], 'strncat': [1], 'strncpy': [1],
         'sprintf': None, 'vsprintf': [2], 'memcpy': [1], 'sscanf': None,
         'printf': [0], 'fprintf': [1], 'gets': [0]}
COPIES = {'strcpy': 1, 'strncpy': 1, 'strcat': 1, 'strncat': 1, 'memcpy': 1,
          'sprintf': 1, 'snprintf': 2, 'vsprintf': 1, 'vsnprintf': 2}
RETURNS_ARG = {'strdup': 0, 'bstrdup': 0, 'strchr': 0, 'strrchr': 0, 'strtok': 0, 'strstr': 0}
CONFIG = {'GetValue', 'nvram_get', 'nvram_safe_get', 'acosNvramConfig_get', 'apmib_get'}
DIRECT_SOURCES = {'websGetVar', 'websGetVarEx', 'cgiFormString', 'web_get_param',
                  'web_get_para', 'tpi_web_get_param', 'get_web_param', 'GetUrlValue',
                  'HTTP_QUERY_STRING', 'HTTP_COOKIE'}
WEAK_SOURCES = {'web_get_param', 'web_get_para', 'tpi_web_get_param', 'get_web_param',
                'read', 'recv', 'recvfrom', 'recvmsg', 'fgets'}
CONTROL_WORDS = re.compile(r'\b(if|else|for|while|do|switch|goto|return)\b')

FIELD_REF = re.compile(r'\b([A-Za-z_]\w*)\s*(?:->|\.)\s*([A-Za-z_]\w*)')

EXTERNAL_STUBS = frozenset({'memset', 'memmove', 'strlen', 'strcmp', 'strncmp', 'strcasecmp',
                            'printf', 'fprintf', 'puts', 'perror', 'malloc', 'calloc', 'realloc',
                            'free', 'atoi', 'strtol', 'strtoul', 'time', 'open', 'close'})
NON_SOURCE_NAMES = EXTERNAL_STUBS | frozenset({'strcpy', 'strncpy', 'strcat', 'strncat', 'sprintf',
                                               'snprintf', 'vsprintf', 'memcpy', 'memcmp',
                                               'stat', 'fopen', 'fclose', 'strstr', 'strchr',
                                               'strrchr', 'strtok', 'strcasestr'})
CONFIG_KEY_HINTS = frozenset({'user', 'password', 'passconf', 'group', 'enabled', 'ok',
                              'username', 'pwd', 'oldpwd', 'newpwd', 'admin'})


def target_key(expression):
    """Return a propagation key for a simple buffer or struct-field destination."""
    ref = reference(expression)
    if ref:
        return ref[0]
    field = field_reference(expression)
    return field['field_reference'] if field else None

FATAL_GAP_REASONS = frozenset({'missing_or_unparsed_body', 'missing_function_body',
                               'unresolved_parameter_binding', 'parameter_arity_mismatch',
                               'unknown_call_effect', 'recursive_call'})
BACKGROUND_GAP_REASONS = frozenset({'environment_controllability_unverified', 'configuration_writer_unresolved',
                                    'caller_context_unavailable', 'caller_function_unresolved',
                                    'caller_context_limit', 'caller_context_analysis_failed',
                                    'private_source_inference_budget', 'private_source_callers_unavailable',
                                    'field_capacity_unverified', 'external_function_skipped',
                                    'indirect_call_untainted'})


def gap_severity(reason):
    """Stable reason-to-severity mapping, including gaps loaded from older reports."""
    if reason in FATAL_GAP_REASONS:
        return 'fatal'
    if reason in BACKGROUND_GAP_REASONS:
        return 'background'
    return 'blocking'

REQUEST_ENV_KEYS = {'REQUEST_URI', 'QUERY_STRING', 'PATH_INFO', 'PATH_TRANSLATED',
                    'CONTENT_TYPE', 'HTTP_COOKIE', 'HTTP_USER_AGENT', 'HTTP_REFERER',
                    'HTTP_HOST', 'HTTP_ACCEPT', 'HTTP_ORIGIN'}


def _source_kind(name, args, config_sources=CONFIG, weak_sources=WEAK_SOURCES):
    """Separate request-shaped getenv keys from ordinary process configuration."""
    if name in config_sources:
        return 'configuration_unverified'
    if name == 'getenv':
        key = ''
        if args:
            match = re.search(r'''["']([^"']+)["']''', args[0])
            key = match.group(1).upper() if match else ''
        if key.startswith('HTTP_') or key in REQUEST_ENV_KEYS:
            return 'external_input_candidate'
        return 'configuration_unverified'
    if name in weak_sources:
        return 'controllability_unverified'
    return 'external_input_candidate'


def split_args(text):
    result, buf, depth, quote, escaped = [], [], 0, None, False
    for char in text:
        if quote:
            buf.append(char)
            if escaped:
                escaped = False
            elif char == '\\':
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in '\"\'':
            quote = char
        elif char in '([{':
            depth += 1
        elif char in ')]}':
            depth -= 1
        elif char == ',' and depth == 0:
            result.append(''.join(buf).strip()); buf = []; continue
        buf.append(char)
    if buf:
        result.append(''.join(buf).strip())
    return result


def masked(text):
    """Blank strings/comments without changing offsets; literals never become variable names."""
    return re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|/\*.*?\*/|//[^\n]*',
                  lambda m: ''.join('\n' if c == '\n' else ' ' for c in m[0]), text, flags=re.S)


def statements(text):
    # Remove only IDA presentation comments, retaining their line/address provenance separately.
    clean = re.sub(r'/\*\s*line:.*?\*/', lambda m: ' ' * len(m[0]), text)
    mask = masked(clean)
    brace = mask.find('{')
    if brace < 0:
        raise ValueError('Missing function body')
    start, depth, rows = brace + 1, 0, []
    for i in range(start, len(mask)):
        c = mask[i]
        if c == '(':
            depth += 1
        elif c == ')':
            depth -= 1
        if (c == ';' and depth == 0) or c in '{}':
            chunk = clean[start:i].strip()
            if chunk:
                rows.append({'index': len(rows), 'code': chunk,
                             'line': clean.count('\n', 0, start) + 1,
                             'offset': start, 'end_offset': i})
            start = i + 1
    return clean[:brace], rows


def parameters(signature):
    # Last outer pair in a normal Hex-Rays signature; complex declarators remain unsupported.
    match = re.search(r'([A-Za-z_]\w*)\s*\((.*)\)\s*$', masked(signature).strip(), re.S)
    if not match:
        return []
    out = []
    for arg in split_args(match[2]):
        names = IDENT.findall(re.sub(r'\[[^]]*\]', '', arg))
        out.append(names[-1] if names and names[-1] != 'void' else None)
    return out


class Extractor:
    def __init__(self, resolver, max_depth=3, max_functions=24, max_statements=4000,
                 max_chains=256, api_profile=None):
        if type(max_depth) is not int or not 0 <= max_depth <= 5:
            raise ValueError('max_depth must be in 0..5')
        for value in (max_functions, max_statements, max_chains):
            if type(value) is not int or value < 1:
                raise ValueError('Resource limits must be positive integers')
        self.resolve = resolver
        self.return_sources = set(RETURN_SOURCES)
        self.out_sources = dict(OUT_SOURCES)
        self.out_sinks = dict(OUT_SINKS)
        self.config_sources = set(CONFIG)
        self.configuration_writable_keys = {}
        self.weak_sources = set(WEAK_SOURCES)
        self.conditional_sources = set()
        self.external_fields = frozenset()
        self.sinks = dict(SINKS)
        self.copies = dict(COPIES)
        self.returns_arg = dict(RETURNS_ARG)
        self._load_api_profile(api_profile or {})
        self.depth = max_depth
        self.limit = max_functions
        self.statement_limit = max_statements
        self.chain_limit = max_chains
        self.visits = 0
        self.chains, self.breaks, self.functions = [], [], []

    def _load_api_profile(self, profile):
        """Merge a data-only vendor API profile; profiles cannot execute code."""
        if not isinstance(profile, dict):
            raise ValueError('flow API profile must be an object')
        for key in ('return_sources', 'configuration_sources', 'weak_sources'):
            values = profile.get(key, [])
            if not isinstance(values, list) or any(not isinstance(v, str) or not re.fullmatch(r'[A-Za-z_]\w*', v) for v in values):
                raise ValueError(f'invalid flow API profile field: {key}')
        for name in profile.get('return_sources', []):
            if name in NON_SOURCE_NAMES or name in SINKS or name in COPIES:
                continue
            self.return_sources.add(name)
            if name not in RETURN_SOURCES and name not in OUT_SOURCES:
                self.conditional_sources.add(name)
        self.config_sources.update(profile.get('configuration_sources', []))
        inferred_sources = {item.get('function') for item in profile.get('inferred_sources', [])
                            if isinstance(item, dict) and isinstance(item.get('function'), str)}
        # Keep explicit weak overrides, but do not let inferred hints override built-in models.
        known_sources = (RETURN_SOURCES | OUT_SOURCES.keys()) - WEAK_SOURCES
        self.weak_sources.update(set(profile.get('weak_sources', [])) - (inferred_sources & known_sources))
        # A profile may list the same function as both a source and weak hint.
        # Conditional sources decide per call site; weak must not pre-empt them.
        self.weak_sources.difference_update(self.conditional_sources)

        mappings = (('out_sources', self.out_sources, False),
                    ('sinks', self.sinks, True), ('copies', self.copies, False),
                    ('returns_argument', self.returns_arg, False))
        for field, target, nullable in mappings:
            values = profile.get(field, {})
            if not isinstance(values, dict):
                raise ValueError(f'invalid flow API profile field: {field}')
            for name, index in values.items():
                if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z_]\w*', name):
                    raise ValueError(f'invalid API name in flow profile: {name!r}')
                if nullable and index is None:
                    target[name] = None
                elif type(index) is int and 0 <= index <= 32:
                    target[name] = index
                elif nullable and isinstance(index, list) and all(type(i) is int and 0 <= i <= 32 for i in index):
                    target[name] = list(index)
                else:
                    raise ValueError(f'invalid argument index for {field}.{name}')
        out_sinks = profile.get('out_sinks', {})
        if not isinstance(out_sinks, dict):
            raise ValueError('invalid flow API profile field: out_sinks')
        for name, index in out_sinks.items():
            if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z_]\w*', name):
                raise ValueError(f'invalid API name in flow profile: {name!r}')
            if type(index) is not int or not 0 <= index <= 32:
                raise ValueError(f'invalid argument index for out_sinks.{name}')
            self.out_sinks[name] = index
            # A profile may declare a function that writes through an out
            # parameter without also listing it in out_sources.
            self.out_sources.setdefault(name, index)
        writable = profile.get('configuration_writable_keys', {})
        if not isinstance(writable, dict):
            raise ValueError('invalid flow API profile field: configuration_writable_keys')
        for name, keys in writable.items():
            if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z_]\w*', name):
                raise ValueError(f'invalid API name in flow profile: {name!r}')
            if not isinstance(keys, list) or any(not isinstance(key, str) or not key for key in keys):
                raise ValueError(f'invalid configuration_writable_keys.{name}')
            self.configuration_writable_keys[name] = tuple(keys)

    @staticmethod
    def _literal_fields(args):
        values = set()
        for argument in args:
            for value in re.findall(r'''["']([^"'\r\n]+)["']''', str(argument)):
                values.add(value.casefold())
        return values

    def source_kind(self, name, args, caller=''):
        """Classify a source; vendor getters depend on call site and caller."""
        if name in self.config_sources:
            patterns = self.configuration_writable_keys.get(name)
            if patterns and args:
                match = re.search(r'''["']([^"']+)["']''', str(args[0]))
                key = match.group(1) if match else ''
                if key and any(fnmatchcase(key, pattern) for pattern in patterns):
                    return 'external_input_candidate'
            return 'configuration_unverified'
        if name == 'getenv':
            key = ''
            if args:
                match = re.search(r'''["']([^"']+)["']''', args[0])
                key = match.group(1).upper() if match else ''
            if key.startswith('HTTP_') or key in REQUEST_ENV_KEYS:
                return 'external_input_candidate'
            return 'configuration_unverified'
        if name in self.weak_sources:
            return 'controllability_unverified'
        if name in self.conditional_sources:
            fields = self._literal_fields(args)
            if fields & self.external_fields:
                return 'external_input_candidate'
            low = str(caller).lower()
            handler_like = low.startswith(('from', 'form', 'web', 'cgi', 'goform',
                                           'get', 'set', 'save', 'del', 'add', 'edit'))
            if handler_like and not (fields & CONFIG_KEY_HINTS) and not any('.' in f for f in fields):
                return 'external_input_candidate'
            return 'controllability_unverified'
        return 'external_input_candidate'

    def gap(self, reason, location, detail=''):
        item = {'reason': reason, 'location': location, 'detail': detail,
                'severity': gap_severity(reason)}
        if item not in self.breaks:
            self.breaks.append(item)

    def union(self, traces):
        out = []
        for trace in traces:
            if trace not in out:
                out.append(trace)
        if len(out) > 32:
            self.gap('trace_limit', {}, 'Only first 32 alternatives retained')
        return out[:32]

    def step(self, traces, location, kind):
        return [dict(t, steps=t['steps'] + [dict(location, kind=kind)]) for t in traces]

    def analyze(self, function, seeds=None, depth=0, stack=(), output_effects=None, buffer_context=None):
        address = function['address']
        location = {'function': function.get('name', address), 'function_address': address,
                    'evidence_id': function.get('evidence_id')}
        if address in stack:
            self.gap('recursive_call', location); return []
        if self.visits >= self.limit:
            self.gap('function_budget', location); return []
        self.visits += 1
        self.functions.append(location)
        try:
            signature, rows = statements(function['code'])
        except ValueError as exc:
            self.gap('missing_or_unparsed_body', location, str(exc)); return []
        env, returned = {}, []
        formal_names = parameters(signature)
        rebound_parameters = set()
        if seeds and any(index >= len(formal_names) for index in seeds):
            self.gap('parameter_arity_mismatch', location)
        buffers = {}
        for index, record in (buffer_context or {}).items():
            if index < len(formal_names) and formal_names[index]:
                buffers[formal_names[index]] = record
        for row in rows:
            declaration = re.search(r'\b(?:char|_BYTE|unsigned\s+char)\s+(\w+)\s*\[\s*(0x[0-9a-fA-F]+|\d+)\s*\]', masked(row['code']))
            if declaration:
                literal = declaration[2]
                buffers[declaration[1]] = {'capacity_bytes': int(literal, 16 if literal.lower().startswith('0x') else 10),
                                         'declaration': dict(location, **row)}

        def write_buffer(target, traces, write_location, kind):
            written = self.step(traces, write_location, kind)
            for trace in written:
                trace['via'] = target
            if '->' in target:
                self.gap('field_capacity_unverified', write_location, target)
            env[target] = self.union(env.get(target, []) + written)
            if output_effects is not None:
                # A modeled memory write establishes pointer use even when Hex-Rays
                # recovered the parameter as int. Local parameter assignment does not.
                for index in range(len(formal_names)):
                    if formal_names[index] == target and index not in rebound_parameters and written:
                        output_effects[index] = self.union(output_effects.get(index, []) + written)
        for index, name in enumerate(parameters(signature)):
            if name and seeds and index in seeds:
                env[name] = [dict(trace, via=name)
                             for trace in self.step(seeds[index], location, 'parameter_binding')]
        if seeds and not env:
            self.gap('unresolved_parameter_binding', location)
        if len(rows) > self.statement_limit:
            self.gap('statement_budget', location)
        # A later goto can jump back into the prefix. Without jump analysis, keep
        # alternate values throughout such bodies. Other branches affect only the
        # statements from the first control statement onward in this approximation.
        control_seen = bool(re.search(r'\bgoto\b', masked(function['code'])))
        guard_lines = []

        def guard_text(trace):
            steps = trace.get('steps') or []
            start = steps[0].get('index', 0) if steps else 0
            return '\x00'.join(code for index, code in guard_lines if index >= start)

        # May-flow approximation: branches/loops are not proven feasible; retain alternative writes.
        for row in rows[:self.statement_limit]:
            loc = dict(location, **row)
            code = row['code']
            plain = masked(code)
            control = CONTROL_WORDS.search(plain)
            if control or 'strlen' in plain:
                guard_lines.append((row.get('index', 0), code))
                if len(guard_lines) > 40:
                    guard_lines = guard_lines[-40:]
            if control:
                control_seen = True
                if control[1] != 'return':
                    self.gap('control_flow_not_proven', loc)
            if re.search(r'\(\s*\*|\b(?:v\d+|a\d+)\s*\(', plain):
                if any(env.get(name) for name in IDENT.findall(plain)):
                    self.gap('indirect_call', loc)
                else:
                    # Without a tainted argument this call cannot carry the
                    # current chain's value; keep it visible but non-blocking.
                    self.gap('indirect_call_untainted', loc)
            def values(expr):
                clean = masked(expr)
                found = []
                for match in FIELD_REF.finditer(clean):
                    key = f'{match[1]}->{match[2]}'
                    found += [dict(t, via=key) for t in env.get(key, [])]
                for name in IDENT.findall(clean):
                    found += [dict(t, via=name) for t in env.get(name, [])]
                return self.union(found)

            def evaluate(expr):
                result = []
                mask = masked(expr)
                pos = 0
                while pos < len(mask):
                    match = re.search(r'\b([A-Za-z_]\w*)\s*\(', mask[pos:])
                    if not match:
                        result = self.union(result + values(expr[pos:]))
                        break
                    name = match[1]
                    result = self.union(result + values(expr[pos:pos + match.start()]))
                    begin = pos + match.end()
                    end, nesting = begin, 1
                    while end < len(mask) and nesting:
                        nesting += (mask[end] == '(') - (mask[end] == ')')
                        end += 1
                    if nesting:
                        self.gap('unbalanced_call', loc); break
                    args = split_args(expr[begin:end - 1])
                    pos = end
                    if name in {'if', 'while', 'for', 'sizeof', 'switch', 'return'}:
                        
                        if name != 'sizeof':
                            for argument in args:
                                evaluate(argument)
                        continue
                    incoming = [evaluate(arg) for arg in args]
                    flat = self.union([t for group in incoming for t in group])
                    if name in self.return_sources or name in self.out_sources:
                        source = {'api': name, 'arguments': args,
                                  'kind': self.source_kind(name, args, loc.get('function', '')),
                                  'confidence': ('direct' if name in DIRECT_SOURCES
                                                 else 'config' if name in CONFIG else 'inferred'),
                                  'location': loc}
                        traces = [{'source': source, 'steps': [dict(loc, kind='source')]}]
                        if name in self.return_sources and name not in self.out_sources:
                            result = self.union(result + traces)
                        if name in self.out_sources:
                            index = self.out_sources[name]
                            target = target_key(args[index]) if len(args) > index else None
                            if target:
                                write_buffer(target, traces, loc, 'source_output_write')
                            else:
                                self.gap('source_output_alias_unresolved', loc, name)
                        if name == 'getenv':
                            self.gap('environment_controllability_unverified', loc)
                        if name in CONFIG:
                            self.gap('configuration_writer_unresolved', loc)
                        # Only a reviewed writable config key (or an
                        # externally classified source) justifies turning
                        # an out-param write into a candidate chain.  Emitting
                        # it for every ordinary config read would flood the
                        # chain ledger and could mask earlier review chains.
                        if (name in self.out_sinks and traces
                                and traces[0]['source'].get('kind') !=
                                'configuration_unverified'):
                            index = self.out_sinks[name]
                            if index < len(args) and traces:
                                target = target_key(args[index])
                                if target:
                                    dest = destination(args[index], buffers)
                                    write = {'api': name, 'destination': dest,
                                             'direction': ('into_local_buffer'
                                                           if dest.get('capacity_status') ==
                                                           'object_extent_only'
                                                           else 'destination_not_local_buffer'),
                                             'length_expression': None,
                                             'bounds_verdict': 'unverified'}
                                    if len(self.chains) < self.chain_limit:
                                        self.chains.append({
                                            'source': traces[0]['source'],
                                            'propagation': traces[0]['steps'],
                                            'sink': dict(loc, api=name, argument_index=index,
                                                         arguments=args, via=target,
                                                         sink_category='bof',
                                                         out_param_sink=True,
                                                         straight_line_prefix=not control_seen),
                                            'buffer_declarations': buffers.copy(),
                                            'guard': guard_text(traces[0]),
                                            'memory_write': write,
                                            'status': 'candidate_only',
                                            'path_feasibility': 'unverified',
                                            'protection': 'unverified',
                                            'execution_semantics': 'unverified'})
                                    else:
                                        self.gap('chain_budget', loc)
                                else:
                                    self.gap('destination_alias_unresolved', loc, name)
                    if name in self.sinks:
                        if name == 'sscanf' and len(args) >= 3 and incoming:
                            for index in range(2, len(args)):
                                write = describe(name, args, buffers)
                                outputs = (write or {}).get('outputs') or []
                                field = outputs[index - 2] if index - 2 < len(outputs) else None
                                if field and not field.get('byte_string') and field.get('conversion') not in {'s', '['}:
                                    continue
                                for trace in incoming[0]:
                                    if len(self.chains) >= self.chain_limit:
                                        self.gap('chain_budget', loc); break
                                    self.chains.append({'source': trace['source'], 'propagation': trace['steps'],
                                        'sink': dict(loc, api=name, argument_index=index, arguments=args,
                                                     via=trace.get('via', ''),
                                                     sink_category='bof',
                                                     straight_line_prefix=not control_seen),
                                        'buffer_declarations': buffers.copy(),
                                        'guard': guard_text(trace),
                                        'memory_write': write,
                                        'status': 'candidate_only', 'path_feasibility': 'unverified',
                                        'protection': 'unverified', 'execution_semantics': 'unverified'})
                                    target = target_key(args[index])
                                    if target:
                                        write_buffer(target, incoming[0], loc, 'formatted_output_write')
                            continue
                        indices = self.sinks[name]
                        if indices is None:
                            indices = list(range(2 if name in {'sprintf', 'sscanf'} else 0, len(args)))
                        for index in indices:
                            if index >= len(incoming):
                                continue
                            if name == 'sprintf' and len(args) > 1:
                                fmt = args[1].strip()
                                if (re.fullmatch(r'"(?:\\.|[^"\\])*"', fmt)
                                        and not re.search(r'%[^%]*[ns\[]', fmt)):
                                    continue
                            for trace in incoming[index]:
                                if len(self.chains) >= self.chain_limit:
                                    self.gap('chain_budget', loc); break
                                self.chains.append({'source': trace['source'], 'propagation': trace['steps'],
                                    'sink': dict(loc, api=name, argument_index=index, arguments=args,
                                                 via=trace.get('via', ''),
                                                 sink_category=('ci' if name in {'system', 'doSystemCmd', 'doSystem', 'popen'}
                                                                else 'fmt' if name in {'printf', 'fprintf', 'sprintf', 'vsprintf'}
                                                                else 'bof'),
                                                 straight_line_prefix=not control_seen),
                                    'buffer_declarations': buffers.copy(),
                                    'guard': guard_text(trace),
                                    'memory_write': describe(name, args, buffers),
                                    'status': 'candidate_only', 'path_feasibility': 'unverified',
                                    'protection': 'unverified', 'execution_semantics': 'unverified'})
                    if name in self.copies and args:
                        first = self.copies[name]
                        copied = self.union([t for group in incoming[first:] for t in group])
                        target = target_key(args[0])
                        if target:
                            write_buffer(target, copied, loc, 'string_or_buffer_write')
                        else:
                            self.gap('destination_alias_unresolved', loc, name)
                    elif name in self.returns_arg and incoming:
                        result = self.union(result + self.step(incoming[self.returns_arg[name]], loc, 'string_return'))
                    elif name not in self.sinks and name not in self.return_sources and name not in self.out_sources:
                        if name.startswith('__imp_') or name in EXTERNAL_STUBS:
                            self.gap('external_function_skipped', loc, name)
                        elif depth >= self.depth:
                            self.gap('depth_limit', loc, name)
                        else:
                            try:
                                child = self.resolve(name)
                            except Exception as exc:
                                child = None
                                self.gap('missing_function_body', loc, name + ': ' + str(exc))
                            if name in self.return_sources:
                                source = {'api': name, 'arguments': args,
                                          'kind': self.source_kind(name, args, loc.get('function', '')),
                                          'location': loc,
                                          'inference': 'bounded_callsite_diversity'}
                                induced = [{'source': source,
                                            'steps': [dict(loc, kind='inferred_source_call')]}]
                                result = self.union(result + induced)
                            if child:
                                bound = {i: self.step(group, loc, 'call_argument') for i, group in enumerate(incoming) if group}
                                effects = {}
                                context = {}
                                for i, argument in enumerate(args):
                                    dest = destination(argument, buffers)
                                    if dest.get('capacity_status') == 'object_extent_only':
                                        context[i] = {'capacity_bytes': dest['capacity_bytes'],
                                                      'declaration': dest['declaration'],
                                                      'binding': dest.get('binding', []) + [dict(loc, argument_index=i, argument=argument)]}
                                ret = self.analyze(child, bound, depth + 1, stack + (address,), effects, context)
                                result = self.union(result + self.step(ret, loc, 'call_return'))
                                for index, traces in effects.items():
                                    ref = reference(args[index]) if index < len(args) else None
                                    target = target_key(args[index]) if index < len(args) else None
                                    if target:
                                        write_buffer(target, traces, loc, 'call_output_write')
                                        if ref and ref[1]:
                                            self.gap('partial_output_write', loc, args[index])
                                    else:
                                        self.gap('call_output_alias_unresolved', loc, name)
                            elif flat:
                                self.gap('unknown_call_effect', loc, name)
                    if name == 'sscanf' and incoming:
                        # Conservative data dependence only. Format widths, destination
                        # capacity and successful conversions still need verification.
                        conversions = scanf_fields(args[1]) if len(args) > 1 else None
                        for argument in args[2:2 + len(conversions)] if conversions is not None else []:
                            target = target_key(argument)
                            if target:
                                write_buffer(target, incoming[0], loc, 'formatted_output_write')
                            elif incoming[0]:
                                self.gap('formatted_output_alias_unresolved', loc, argument)
                        if incoming[0]:
                            self.gap('formatted_output_bounds_unverified', loc, name)
                    # Calling an unknown helper must not be assumed to return its input.
                return result

            assignment = re.search(r'(?<![=!<>])\b([A-Za-z_]\w*)\s*=(?!=)(.*)$', plain, re.S)
            if assignment:
                start = assignment.start(2)
                traces = evaluate(code[start:])
                name = assignment[1]
                if re.match(r'\s*\*\s*' + re.escape(name) + r'\s*=', plain):
                    self.gap('pointer_write_unresolved', loc)
                else:
                    if name in formal_names:
                        rebound_parameters.add(formal_names.index(name))
                        buffers.pop(name, None)
                        self.gap('parameter_rebound', loc, name)
                    if env.get(name) and not traces:
                        self.gap('reassignment_may_kill_taint', loc, name)
                    direct_assignment = re.fullmatch(r'[\w\s*]*', plain[:assignment.start(1)])
                    previous = env.get(name, []) if control_seen or not direct_assignment else []
                    assigned = [dict(trace, via=name)
                                for trace in self.step(traces, loc, 'assignment')]
                    env[name] = self.union(previous + assigned)
            elif re.match(r'\s*return\b', plain):
                returned = self.union(returned + self.step(evaluate(code[plain.find('return') + 6:]), loc, 'return_value'))
            else:
                evaluate(code)
            simple_field = bool(FIELD_REF.search(plain)) and not re.search(r'->\s*\w+\s*\[\s*[A-Za-z_]', plain)
            indexed = re.findall(r'\b([A-Za-z_]\w*)\s*\[\s*([^\]]*)\]', plain)
            unsafe_index = any(base not in buffers or not re.fullmatch(r'\s*(0x[\da-fA-F]+|\d+)\s*', index)
                               for base, index in indexed)
            if (unsafe_index and not simple_field) or re.match(r'\s*\*\s*\w+\s*=', plain):
                self.gap('alias_or_memory_access_unresolved', loc)
        return returned

    def result(self):
        gaps = [dict(gap, id=f'G{i + 1:04d}') for i, gap in enumerate(self.breaks)]
        unique, seen = [], set()
        for chain in self.chains:
            source = chain.get('source', {})
            sink = chain.get('sink', {})
            key = (source.get('api'), tuple(source.get('arguments') or []),
                   sink.get('api'), sink.get('via'),
                   sink.get('evidence_id'), sink.get('index'))
            if key in seen:
                continue
            seen.add(key)
            unique.append(chain)
        unique = [chain_schema.normalize(chain) for chain in unique]
        chains = [dict(chain, evidence_gap_ids=[gap['id'] for gap in gaps],
                       gap_scope='see step-scoped rule filtering; unresolved control scope retained') for chain in unique]
        return {'schema': 'ida-candidate-flow/1', 'chains': chains, 'breakpoints': gaps,
                'functions': self.functions, 'method': 'bounded may-flow over pseudocode text',
                'limitations': ['not CFG/path sensitive', 'no full pointer/heap alias analysis',
                                'no vulnerability or sanitization verdict', 'configuration writers not linked'],
                'coverage_complete': False}
