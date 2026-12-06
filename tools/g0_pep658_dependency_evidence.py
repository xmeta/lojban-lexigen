"""Public PEP 658 sidecar evidence only; never fetch a distribution payload.

No dependency solver, installation, execution, selected closure or SBOM claim.
Network access is opt-in via collect; verification is offline.
"""
import argparse
import concurrent.futures
import email.parser
import email.policy
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


SOURCE_COMMIT = '44044a7a51112a63ad2bb136a0cee2782e7d35ed'
SOURCE_PATH = 'docs/evidence/g0-35-wheel-public-provenance.json'
SOURCE_BLOB = '430690abe20eed972d489563acac266985cc5463'
SOURCE_SHA256 = '14af355ac1a9ed6a90bf73b3df1805e799c9c14f45494a5126ecaba8db350a41'
LOCK_SHA256 = '22728ba50b9cc6dc0f359742b024feacac251678e1e42660240b5c5d66c1d8ab'
EVIDENCE_SHA256 = 'd200e75ed23c019a9a3ec5248949cb839690b6d17fc53afb016e060f39ef50a0'
EVIDENCE_BLOB = '74162d93dcf4cbe3db7ae5476053849633708e1a'
EVIDENCE_CANONICAL_SHA256 = '6da28eb9250fe6d9913548565db316b3f4afc3956f8a54f88e90d71c9caf6005'
SCOPE = 'public PEP658 sidecar declarations for fixed candidate wheels; no marker/version solving or artifact audit'
ACCEPTANCE_KEYS = {'wheel_payload_accessed','selected_closure_verified','native_linkage_verified','sbom_verified','execution_permission','redistribution_permission','formal_g0_accepted'}
MAX_METADATA_BYTES = 2 * 1024 * 1024
HASH = re.compile(r'[0-9a-f]{64}\Z')
NAME = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?\Z')
DEP_NAME = re.compile(r'^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?=\s|\[|[<>=!~@;(]|$)')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def git_blob(raw):
    return hashlib.sha1(f'blob {len(raw)}\0'.encode('ascii') + raw).hexdigest()


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, f'duplicate JSON key: {key}')
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda x: require(False, f'invalid constant {x}'))


def normalize(name):
    require(isinstance(name, str) and NAME.fullmatch(name), 'invalid project name')
    return re.sub(r'[-_.]+', '-', name).lower()


def validate_pins(pins):
    require(set(pins) == {'source_commit', 'source_path', 'source_blob', 'rows'}, 'pin schema')
    require((pins['source_commit'], pins['source_path'], pins['source_blob']) ==
            (SOURCE_COMMIT, SOURCE_PATH, SOURCE_BLOB), 'provenance source identity')
    rows = pins['rows']
    require(isinstance(rows, list) and len(rows) == 35, 'candidate census')
    seen = set()
    for row in rows:
        require(set(row) == {'name', 'version', 'filename', 'wheel_sha256', 'metadata_url', 'metadata_sha256'}, 'pin row schema')
        name = normalize(row['name'])
        require(name not in seen, 'duplicate project candidate')
        seen.add(name)
        require(isinstance(row['version'], str) and row['version'], 'version missing')
        require(all(isinstance(row[k], str) and HASH.fullmatch(row[k]) for k in ('wheel_sha256','metadata_sha256')), 'invalid digest')
        u = urlsplit(row['metadata_url'])
        require(u.scheme == 'https' and u.netloc in {'files.pythonhosted.org','download-r2.pytorch.org'} and not u.query and not u.fragment, 'metadata host/URL not permitted')
        require(unquote(u.path.rsplit('/',1)[-1]) == row['filename'] + '.metadata' and row['filename'].endswith('.whl'), 'not exact wheel metadata sidecar')
        require((name == 'torch') == (u.netloc == 'download-r2.pytorch.org'), 'index boundary mismatch')
    return rows


def pins_from_source(raw):
    require(git_blob(raw) == SOURCE_BLOB and sha(raw) == SOURCE_SHA256, 'source Git blob/SHA256 mismatch')
    d = strict_json(raw)
    require(d['lock']['sha256'] == LOCK_SHA256, 'lock hash mismatch')
    pins = {'source_commit': SOURCE_COMMIT, 'source_path': SOURCE_PATH, 'source_blob': SOURCE_BLOB,
            'rows': [{'name':x['name'], 'version':x['version'], 'filename':x['filename'],
                      'wheel_sha256':x['lock_sha256'], 'metadata_url':x['previous_pep658_source_url']+'.metadata',
                      'metadata_sha256':x['previous_pep658_sidecar_sha256']} for x in d['rows']]}
    validate_pins(pins)
    return pins


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('metadata redirect refused')


def extract_metadata(raw, pin):
    require(0 < len(raw) <= MAX_METADATA_BYTES, 'metadata size outside bounds')
    require(sha(raw) == pin['metadata_sha256'], 'sidecar SHA256 differs from prior pin')
    require(not raw.startswith(b'PK\x03\x04'), 'ZIP payload forbidden')
    message = email.parser.BytesParser(policy=email.policy.default).parsebytes(raw)
    require(not message.defects, 'malformed metadata headers')
    def values(key):
        result = [str(x) for x in message.get_all(key, [])]
        require(all(x and '\n' not in x and '\r' not in x for x in result), 'malformed metadata field')
        return result
    names, versions, mv, rp = [values(k) for k in ('Name','Version','Metadata-Version','Requires-Python')]
    require(len(names) == len(versions) == len(mv) == 1 and len(rp) <= 1, 'metadata identity cardinality')
    require(normalize(names[0]) == normalize(pin['name']) and versions[0] == pin['version'], 'metadata name/version mismatch')
    require(re.fullmatch(r'\d+\.\d+', mv[0]), 'metadata version malformed')
    return {**pin, 'metadata_bytes':len(raw),'metadata_version':mv[0], 'requires_python':rp[0] if rp else None,
            'provides_extra':values('Provides-Extra'), 'requires_dist':values('Requires-Dist')}


def fetch_metadata(pin):
    request = Request(pin['metadata_url'], headers={'Accept-Encoding':'identity','Accept':'text/plain, application/octet-stream', 'User-Agent':'lexigen-public-metadata-audit/1'})
    with build_opener(NoRedirect()).open(request, timeout=25) as response:
        require(response.status == 200 and response.geturl() == pin['metadata_url'], 'unexpected metadata response')
        require(response.headers.get('Content-Encoding','identity') == 'identity', 'unexpected metadata encoding')
        raw = response.read(MAX_METADATA_BYTES + 1)
    return extract_metadata(raw, pin)


def edge_census(rows):
    candidates = {normalize(x['name']) for x in rows}
    unconditional, conditional = [], []
    for row in rows:
        for requirement in row['requires_dist']:
            match = DEP_NAME.match(requirement)
            require(match is not None, 'cannot identify dependency name')
            dep = normalize(match.group(1))
            target = conditional if ';' in requirement or '@' in requirement else unconditional
            target.append({'from':normalize(row['name']),'to':dep,'requirement':requirement,'in_candidate_lock':dep in candidates})
    return {'unconditional_edges':unconditional,'conditional_or_direct_reference_edges':conditional,
            'unconditional_missing_names':sorted({x['to'] for x in unconditional if not x['in_candidate_lock']}),
            'conditional_or_reference_missing_names':sorted({x['to'] for x in conditional if not x['in_candidate_lock']})}


def collect(pins):
    rows = validate_pins(pins)
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        observed = list(pool.map(fetch_metadata,rows))
    return {'schema':1,'source':{k:pins[k] for k in ('source_commit','source_path','source_blob')},
            'lock_sha256':LOCK_SHA256,'scope':SCOPE,
            'rows':observed,'census':edge_census(observed),
            'acceptance':{'wheel_payload_accessed':False,'selected_closure_verified':False,'native_linkage_verified':False,'sbom_verified':False,'execution_permission':False,'redistribution_permission':False,'formal_g0_accepted':False}}


def validate_document(document, pins):
    rows = validate_pins(pins)
    require(set(document) == {'schema','source','lock_sha256','scope','rows','census','acceptance'}, 'evidence schema')
    require(type(document['schema']) is int and document['schema'] == 1, 'schema version')
    require(document['source'] == {k:pins[k] for k in ('source_commit','source_path','source_blob')}, 'source mismatch')
    require(document['lock_sha256'] == LOCK_SHA256 and document['scope'] == SCOPE, 'scope or lock mismatch')
    acceptance = document['acceptance']
    require(set(acceptance) == ACCEPTANCE_KEYS and all(acceptance[k] is False for k in ACCEPTANCE_KEYS), 'acceptance must stay fail-closed')
    observed = document['rows']
    require(type(observed) is list and len(observed) == len(rows), 'observed census mismatch')
    for pin, row in zip(rows,observed):
        require(set(row) == set(pin)|{'metadata_bytes','metadata_version','requires_python','provides_extra','requires_dist'}, 'metadata row schema')
        require(all(row[k] == pin[k] for k in pin), 'metadata row does not match fixed source')
        require(type(row['metadata_bytes']) is int and 0 < row['metadata_bytes'] <= MAX_METADATA_BYTES, 'metadata byte count invalid')
        require(isinstance(row['metadata_version'],str) and re.fullmatch(r'\d+\.\d+',row['metadata_version']), 'metadata version invalid')
        require(row['requires_python'] is None or isinstance(row['requires_python'],str) and row['requires_python'] and '\n' not in row['requires_python'] and '\r' not in row['requires_python'], 'requires-python invalid')
        for key in ('provides_extra','requires_dist'):
            require(type(row[key]) is list and all(isinstance(x,str) and x and '\n' not in x and '\r' not in x for x in row[key]), 'metadata field invalid')
    expected = edge_census(observed)
    # Canonical comparison rejects bool/int substitution as well as missing edges.
    require(canonical(document['census']) == canonical(expected), 'dependency census mismatch')
    return expected


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')


def verify(raw, source_raw):
    pins = pins_from_source(source_raw)
    require(sha(raw) == EVIDENCE_SHA256 and git_blob(raw) == EVIDENCE_BLOB, 'fixed evidence bytes mismatch')
    document = strict_json(raw)
    require(sha(canonical(document)) == EVIDENCE_CANONICAL_SHA256, 'fixed evidence canonical mismatch')
    return validate_document(document,pins)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    action=p.add_mutually_exclusive_group(required=True)
    action.add_argument('--collect',action='store_true',help='opt-in HTTPS retrieval of exact public metadata sidecars only')
    action.add_argument('--verify',action='store_true',help='offline verification of fixed evidence')
    p.add_argument('--source',type=Path,required=True,help='exact pinned public provenance source JSON')
    p.add_argument('--evidence',type=Path,required=True,help='evidence file; collection refuses overwrite')
    a=p.parse_args()
    source_raw=a.source.read_bytes()
    if a.collect:
        require(not a.evidence.exists(),'refuse overwrite')
        result=collect(pins_from_source(source_raw))
        raw=(json.dumps(result,ensure_ascii=True,sort_keys=True,indent=2)+'\n').encode('ascii')
        verify(raw,source_raw)
        with a.evidence.open('xb') as f:
            f.write(raw)
    census=verify(a.evidence.read_bytes(),source_raw)
    print(json.dumps({'candidates':35,'unconditional_edges':len(census['unconditional_edges']),'conditional_edges':len(census['conditional_or_direct_reference_edges']),'unconditional_missing':census['unconditional_missing_names'],'selected_closure_verified':False},ensure_ascii=True))


if __name__ == '__main__':
    main()
