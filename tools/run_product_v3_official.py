"""Fixed public v3 release-route inventory and fail-closed route policy.

Run with python -I -B -S. This is a source/inventory check, NOT an action
admission wrapper, executable distribution manifest, or OS security boundary.
An exact route-policy match never permits execution. The action launcher must
still run #97/#98 admission (and any later joint runtime checks). Old direct
entrypoints remain physically reachable and are not protected by this policy.
"""
import sys

if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
    raise RuntimeError('use python -I -B -S')
if __name__ != '__main__':
    _loader = getattr(__spec__, 'loader', None)
    if (type(_loader).__name__ != 'CapturedSources' or _loader not in sys.meta_path
            or not isinstance(getattr(_loader, 'sources', None), dict)
            or 'run_product_v3_official' not in _loader.sources):
        raise ImportError('use the pinned source launcher')

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
from types import MappingProxyType

ROOT = Path(__file__).absolute().parents[1]
BASE = '17a49acae7d524420def0e8a8768f7afad824a58'
TREE = '5602efc0d337a6b2ab9fd910a892fb025cf8d6ba'
SCOPE = 'public v3 release-route inventory; nonoperational'
SERVICE_ENTRYPOINT = 'tools/run_product_v2_service.py'
OPERATIONS = ('resolve', 'adopt', 'edit', 'revoke')
MAX_SOURCE_BYTES = 2**20

# Exact GitHub main public blobs and their raw SHA-256 digests. This bounded
# census covers known route sources, not every possible binary, library,
# developer script, or distribution artifact. No repository data is scanned.
PINS = MappingProxyType({
    'LICENSE': ('996cc71c5e392751442b279556ffb343e272669f', '31ac8b78b67bd9f77ce5d1644dc1a01ca76853ddbbf06831dcf24ef4d6c89e57'),
    'Cargo.toml': ('f681fde18d75829e365b4e0d0df7380a1aa81441', '3feca513a8ee652d0ac2b22f832daa1f0ea438ef7aacb69b1309498911a6628e'),
    'src/lib.rs': ('997901c939f240bafa87beb4c83c922bb8f4012f', '744d07b0ce61fedcb73bf932ff1d29aab4e3b0559a18939801cdbc1a50978b44'),
    'src/main.rs': ('ccb712890825dc85cee9052e051d326dad41300d', '56b4ba887090a1dbd170e27d67382f9385bfcac2b97bfbd1ed55e227bf2b82e0'),
    'src/store.rs': ('30c27039c2b355726fb66e9bc4e9cd1e65d55d15', 'da12afd6f1787939b396929c0efd426a5a75557e857ce8d7034eae33d7ef1270'),
    'tools/product_native_user_adoption.py': ('f1784b1a1852dbb59f9494c2a4b38e1c7858608c', '4fadc953ae4a435d27e7bb1bd4f6f6f6e43299943856bdb7889f2efa3c4880c9'),
    'tools/product_native_user_adoption.sh': ('4da98eaa2a2f318ddc0767a894d065b4f8643095', '34625812d4116eba77dac09b02e0924807cd6ec79910ed370da74c2f66a34549'),
    'tools/product_native_user_lifecycle.py': ('59f496446a4d2e063dafd833c03e1a07ac47b8b3', '21275818c90b9d1a67149060ab0380c92d9d0fd49c81323f64d0e6aaa8969d1f'),
    'tools/product_native_user_lifecycle.sh': ('ea70e4041e5c4e5bca56dca932f0ae460c5974c9', '6edc71e804244609583ece31332ce2bd5292702ab0e7eaad75dfb2274108b435'),
    'tools/product_runtime_admission_v2.py': ('a5df3586a0d577d22a0e27b4d766e6326708e6e6', '6a951423f993063213c620281f5e4f0964db1b09f77fe4560e9d7e8ba8a547bc'),
    'tools/product_synthetic_recovery_probe_v2.py': ('dd0a8029d604411457901eeac98a666ae724a714', '14fb06c4d081137a622f01c8f89a462c8bebd38da30024e18e0e3c8cf363e80f'),
    'tools/product_synthetic_transaction_v2.py': ('cae6d54e822d07426e1c0f2cee98ccdf06263717', '722f824f02cc12905d4218ef7eb9d5d0c352527a85e9932b2e2a42f25abf1856'),
    'tools/product_user_adoption_v2.py': ('858acdbefdc1fa344657f7f2ec760917d715cf76', '974ec54e38dae59bf4d36159ad237f8f8e7169d1529c64e5b4259da038ca231b'),
    'tools/product_user_adoption_v2.sh': ('1beab1a6cd53c4d4e267c1c791a3694e3e472a86', '7226afa8f78c4ecd2559f4f7022aaa2ddd33e22701c21b8eb889e266915ce6eb'),
    'tools/product_user_lifecycle_v2.py': ('6875428f73e50e4064eb05cf1d03bd23a7609e82', 'dd814258ffd832bc6f3c5b8397f7390377fb07e90fea4dd91324390165329656'),
    'tools/product_user_lifecycle_v2.sh': ('8df3fb072cff38cba9f4c12b3658946a828b37e1', 'f61ae2c8a828fc9802ff5a79739f1e79e308e96c8ee040d95f0efaaa64d35b2d'),
    'tools/product_user_query.py': ('f33e18fe4dd2b85e5cfbe56cbfac04a16cee527c', '8d65d8b8d985f033740450f0870f2dfc981b337aa94694ea480822c214f5cad3'),
    'tools/product_user_query.sh': ('80d80e855f9e60e7dd99af8fbfe2b5142696282d', '1eeda5fff63e35857189329d346139c78dea2ef6c5d48d1f6e428a9cffc20c44'),
    'tools/product_user_query_resolve_v2.py': ('f3a3f5191e31d175a696bffb6d1db2ec06735912', 'cf78a8f016a8929917beb231311e4b2dc604669ae783610b51fe840c191f5e5d'),
    'tools/product_user_query_resolve_v2.sh': ('037aaf447ea49dfa7ec8149edb2715187c473d3b', '9b6e4a7f046631a2fd370a7bc0fb492549fda45067d18625fe175369a03e225d'),
    'tools/product_v2_authorized_service.py': ('b4a30e92279898bc2c1fa634be97ced184eb1490', '7aeb0d4725cae6341c1595d99e1ff193bb421d8fb5a417e245aa7e9fa85d6f51'),
    'tools/product_v2_execution_boundary.py': ('77a7436f22fb0f8f9e35ea310c5017fd473992dc', '30f1a9572b6485e10feebf2e2311a63e04b33ef9b862dff08d8ebb3b63cf0bd5'),
    'tools/product_v2_route_gate.py': ('1475cde634e4b6f12548629967f3c323f0ddb1c9', '4fe5d9eae88494dd75e7720a2b0dfaefcec8e00e18703d7e4ec9a9a69b84db53'),
    'tools/run_pinned_public_quality_v2.py': ('16db20d4ab25bbdff2392c1d029705aeac17a1f3', '12bfd8099b1dc2262fe7327e8a5a4c82a0d5b2e9190218e43143a637bf633b1f'),
    'tools/run_product_v2_boundary.py': ('12f558c4fabdb4548509eff01a802851048c1d42', 'a86f8f00a0a57bb769bfdb6958dabfb5ecf55bb480ef2d9cd1656512191e10c3'),
    SERVICE_ENTRYPOINT: ('c5f127ca9803c676f2842acb8b2aa782d25b5621', 'b6b763413dea03919ff8880681aeb2dbff771866103132f0e0c3825b48a1ff21'),
})

LEGACY_PYTHON = MappingProxyType({
    'tools/product_user_query.py': ('--inspect', '--resolve', '--child'),
    'tools/product_native_user_adoption.py': ('--inspect', '--apply', '--child'),
    'tools/product_native_user_lifecycle.py': ('--inspect', '--apply', '--child'),
    'tools/product_user_query_resolve_v2.py': ('--resolve', '--child'),
    'tools/product_user_adoption_v2.py': ('--inspect', '--apply', '--child'),
    'tools/product_user_lifecycle_v2.py': ('--inspect', '--apply', '--child'),
})
NATIVE_READ = ('lookup', 'propose', 'lookup-resident', 'history', 'export-approved',
               'context-candidates', 'dev-retrieve', 'compose', 'compose-multi',
               'decompose', 'decompose-multi', 'analyze', 'analyze-index',
               'index-input', 'hybrid', 'hybrid-sqlite', 'validate-eval', 'validate-eval-db')
NATIVE_WRITE = ('import', 'approve', 'approve-multi', 'edit-approved', 'revoke-approved', 'build-index')


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _nonlink(info):
    return not stat.S_ISLNK(info.st_mode) and not (getattr(info, 'st_file_attributes', 0) & 0x400)


def _ancestors(path):
    for parent in reversed(path.parents):
        info = parent.lstat()
        require(_nonlink(info) and stat.S_ISDIR(info.st_mode), 'source ancestor not a normal directory')


def _bounded_read(path):
    _ancestors(path)
    link = path.lstat()
    require(_nonlink(link) and stat.S_ISREG(link.st_mode), 'source not a regular file')
    before = path.stat()
    require(_nonlink(link) and _nonlink(before) and stat.S_ISREG(link.st_mode)
            and stat.S_ISREG(before.st_mode) and 0 < before.st_size <= MAX_SOURCE_BYTES
            and os.path.samestat(link, before), 'source not a bounded regular file')
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        opened = os.fstat(stream.fileno())
        require(_nonlink(opened) and stat.S_ISREG(opened.st_mode) and os.path.samestat(before, opened), 'source changed before open')
        data = stream.read(MAX_SOURCE_BYTES + 1)
        after = os.fstat(stream.fileno())
    _ancestors(path)
    final_link = path.lstat()
    require(_nonlink(final_link) and stat.S_ISREG(final_link.st_mode), 'source changed to link')
    final = path.stat()
    for item in (link, opened, after, final_link, final):
        require(_nonlink(item) and stat.S_ISREG(item.st_mode) and os.path.samestat(before, item)
                and before.st_size == item.st_size == len(data)
                and before.st_mtime_ns == item.st_mtime_ns, 'source changed during read')
    # Path/descriptor ctime may differ on Windows: compare like with like.
    require(before.st_ctime_ns == final.st_ctime_ns and link.st_ctime_ns == final_link.st_ctime_ns
            and opened.st_ctime_ns == after.st_ctime_ns, 'source timestamp changed')
    return data


def _audit(root):
    """Private test seam for a caller-owned public source-only fixture."""
    root = Path(root).absolute()
    result = {}
    for relative, pins in PINS.items():
        try:
            data = _bounded_read(root / relative)
            actual = (hashlib.sha1(b'blob ' + str(len(data)).encode('ascii') + b'\0' + data).hexdigest(),
                      hashlib.sha256(data).hexdigest())
            require(actual == pins, 'source pin mismatch')
        except (OSError, ValueError) as exc:
            raise ValueError('fixed source rejected: ' + relative) from exc
        result[relative] = dict(git_blob=actual[0], sha256=actual[1])
    return result


def _flags():
    return dict(production_authorized=False, execution_authorized=False,
                mutation_authorized=False, operation_capability=False,
                formal_g0_accepted=False, dispatched=False,
                global_execution_enforcement=False, distribution_verified=False,
                binary_identity_verified=False, action_admission_evaluated=False)


def inventory():
    """Check fixed sources only. Never import or execute those sources."""
    checked = _audit(ROOT)
    return dict(scope=SCOPE, source_revision=BASE, source_tree=TREE,
                fixed_route_sources=checked, fixed_route_source_count=len(checked),
                source_subset_only=True, supported_prior_entrypoint=SERVICE_ENTRYPOINT,
                supported_route_operations=list(OPERATIONS), supported_route_status='denial-preflight-only',
                action_admission_required=True,
                unsupported_readonly_operations=['lookup', 'lookup-resident', 'history'],
                unsupported_legacy_python={k: list(v) for k, v in LEGACY_PYTHON.items()},
                unsupported_legacy_shell=[k[:-3] + '.sh' for k in LEGACY_PYTHON],
                unsupported_native_cli=dict(read_or_analysis=list(NATIVE_READ), write_or_output=list(NATIVE_WRITE)),
                unsupported_native_library=['src/lib.rs', 'src/store.rs'],
                legacy_direct_execution_remains_reachable=True,
                diagnostic_only=['tools/run_product_v2_boundary.py', 'tools/product_runtime_admission_v2.py', 'tools/run_pinned_public_quality_v2.py'],
                synthetic_only=['tools/product_synthetic_transaction_v2.py', 'tools/product_synthetic_recovery_probe_v2.py'],
                **_flags())


def audit_for_operation(operation):
    """Precheck fixed route policy for a separately pinned future launcher.

    A launcher must itself be pinned independently, and invoke actual action
    admission after this metadata check. No entrypoint identity is inferred.
    """
    require(type(operation) is str and operation in OPERATIONS, 'unsupported route operation')
    result = inventory()
    return dict(result, operation=operation, route_policy_match=True,
                entrypoint_identity_verified=False)


def verify_route(entrypoint, operation):
    """Only the exact historical #98 route string is recognized here."""
    require(type(entrypoint) is str and entrypoint == SERVICE_ENTRYPOINT, 'unsupported route entrypoint')
    return dict(audit_for_operation(operation), requested_entrypoint=entrypoint,
                requested_entrypoint_source_pin_matched=True)


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error('duplicate option')
        setattr(namespace, self.dest, values)


class OnceFlag(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error('duplicate option')
        setattr(namespace, self.dest, True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument('--inventory', action=OnceFlag, nargs=0)
    modes.add_argument('--check-route', choices=OPERATIONS, action=Once)
    parser.add_argument('--entrypoint', action=Once)
    args = parser.parse_args(argv)
    try:
        require((args.entrypoint is None) if args.inventory else (args.entrypoint is not None), 'route arguments')
        result = inventory() if args.inventory else verify_route(args.entrypoint, args.check_route)
        print(json.dumps(result, sort_keys=True, allow_nan=False))
        # Only inventory inspection succeeds. Route checks never return an
        # operational success status, even if source/route metadata matches.
        return 0 if args.inventory else 2
    except (ValueError, OSError):
        print(json.dumps(dict(scope=SCOPE, error='route_or_source_rejected', **_flags()), sort_keys=True))
        return 2


if __name__ == '__main__':
    sys.exit(main())

