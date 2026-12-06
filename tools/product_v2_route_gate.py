"""Supported prospective v2 route, denial only; legacy direct paths are not gated.

Use the pinned launcher with python -I -B -S. The launcher and its fixed
source census are the trust boundary, not an OS sandbox or global guard.
"""
import json
import sys

_loader = getattr(__spec__, 'loader', None)
_required = {'product_v2_route_gate', 'product_v2_execution_boundary', 'product_runtime_admission_v2'}
if (__name__ == '__main__' or not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode)
        or type(_loader).__name__ != 'CapturedSources' or _loader not in sys.meta_path
        or not isinstance(getattr(_loader, 'sources', None), dict) or not _required <= _loader.sources.keys()):
    raise ImportError('use the pinned v2 route launcher with python -I -B -S')

import product_v2_execution_boundary as boundary

SCOPE = 'v2 supported prospective route gate; no dispatch'
OPERATIONS = ('resolve', 'adopt', 'edit', 'revoke')
STEPS = {'resolve': (-1,), 'adopt': (0,), 'edit': (1,), 'revoke': (1, 2)}


def route(operation, *, action_bytes, action_sha256, runtime_inputs):
    """Evaluate exact #97 metadata then always raise; no callback or executor."""
    boundary.require(type(operation) is str and operation in OPERATIONS, 'unsupported v2 route')
    a = boundary.action(action_bytes, action_sha256)
    boundary.require(a['operation'] == operation and a['mode'] == 'prospective', 'route action mismatch')
    result = boundary.evaluate(action_bytes=action_bytes, action_sha256=action_sha256,
                               runtime_inputs=runtime_inputs)
    boundary.require(result['operation'] == operation and result['action_sha256'] == action_sha256
                     and result['entrypoint'] == boundary.OPERATIONS[operation]
                     and result['attempt'] == a['attempt'] and result['step'] == a['step']
                     and result['step'] in STEPS[operation] and result['mode'] == 'prospective', 'boundary result mismatch')
    boundary.require(all(result[k] is False for k in ('execution_authorized', 'mutation_authorized',
                     'operation_capability', 'formal_g0_accepted', 'formal_gate', 'freeze', 'freeze_allowed',
                     'actual_runtime_use_verified', 'historical_synthetic_quality_metadata_consistent')),
                     'boundary authority promotion')
    raise PermissionError('G0 blocked: prospective v2 execution denied before dispatch')


def route_bundle(operation, raw, pin):
    """CLI adapter; always nonzero. No legacy CLI arguments are forwarded."""
    out = dict(scope=SCOPE, execution_authorized=False, mutation_authorized=False,
               operation_capability=False, formal_g0_accepted=False, dispatched=False)
    try:
        route(operation, **boundary.unpack(raw, pin))
    except PermissionError:
        out['reason'] = 'G0_blocked_before_dispatch'
    except (ValueError, TypeError, KeyError, AttributeError, OSError, OverflowError, RecursionError):
        out['reason'] = 'invalid_route_or_evidence'
    else:
        # Defensive against an accidental future return from route().
        out['reason'] = 'unexpected_route_return_denied'
    print(json.dumps(out, sort_keys=True, allow_nan=False))
    return 2
