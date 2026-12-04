"""Stricter receipt validation against the exact pinned supply-v2 edge census."""
from collections import Counter
import copy
import json
import unittest

import native_runtime_audit_receipt as old
import native_runtime_closure_v3 as c

ROOT=old.ROOT
PIN="93f6df2e6fc98e13df7344ab763e997db77b35a24217b561e02504623add226a"
require=old.require
EDGE_FIELDS={"requirement","name","context_extra","requested_extras","active",
             "locked_version","satisfied"}
SUPPLY_FIELDS={"requirement","name","context_extra","requested_extras","active",
               "proposed_version","version_matches"}


def pinned_proposal():
    doc,_=old.read_json(ROOT/".local-slice-o/supply-v2/evidence.json",PIN)
    require(doc["metadata_graph_complete"] is True and doc["wheel_download_bytes"]==0
            and doc["problems"]==[] and doc["target"]==c.TARGET,"fixed supply state")
    rows=doc["rows"]
    lock=doc["lock_proposal"]
    require(lock["schema"]==2 and lock["roots"]==sorted(c.ROOTS) and lock["target"]==c.TARGET
            and lock["wheels"]==sorted([{k:r[k] for k in
            ("name","version","filename","sha256","size")} for r in rows],key=lambda r:r["name"]),
            "fixed supply lock")
    require(len(rows)==35 and sum(r["size"] for r in rows)==241117600,"fixed supply count")
    return rows


def token(x):
    return json.dumps(x,sort_keys=True,allow_nan=False,separators=(",",":"))


def expected_graph(rows,roots):
    """Derive closure from trusted supply edges, checking every context/requirement."""
    names={r["name"]:r for r in rows}
    require(len(names)==len(rows) and set(roots)<=set(names),"supply graph census")
    contexts={k:{""} for k in roots}
    todo=[(k,"") for k in sorted(roots)]
    processed=set()
    expected={k:[] for k in names}
    while todo:
        name,extra=todo.pop()
        if (name,extra) in processed:
            continue
        processed.add((name,extra))
        r=names[name]
        require(isinstance(r["requires_dist"],list) and isinstance(r["edges"],list)
                and isinstance(r["provides_extra"],list),"supply metadata shape")
        require(extra=="" or extra in r["provides_extra"],"undeclared extra")
        edges=[e for e in r["edges"] if e["context_extra"]==extra]
        require(Counter(e["requirement"] for e in edges)==Counter(r["requires_dist"]),
                "supply requirement census")
        for e in edges:
            old.exact(e,SUPPLY_FIELDS,"supply edge schema")
            require(type(e["active"]) is bool and type(e["version_matches"]) is bool
                    and isinstance(e["requested_extras"],list),"supply edge fields")
            dep=e["name"]
            locked=names.get(dep)
            if locked:
                require(e["proposed_version"]==locked["version"],"supply version binding")
            converted={k:e[k] for k in ("requirement","name","context_extra","requested_extras","active")}
            converted.update(locked_version=locked["version"] if locked else None,
                             satisfied=bool(locked and e["version_matches"]))
            expected[name].append(converted)
            if e["active"]:
                require(locked is not None and converted["satisfied"],"active edge missing")
                extras=set(e["requested_extras"])
                require(extras<=set(locked["provides_extra"]) and
                        extras<=c.EXTRAS.get(dep,frozenset()),"active extras refused")
                new={""}|extras
                for x in new-contexts.get(dep,set()):
                    todo.append((dep,x))
                contexts.setdefault(dep,set()).update(new)
    require(set(contexts)==set(names),"unreachable supply package")
    for name,r in names.items():
        require(len(r["edges"])==len(expected[name]) and
                all(e["context_extra"] in contexts[name] for e in r["edges"]),
                "supply context census")
    return expected,sorted(contexts)


def compare_graph(cl,rows,roots):
    expected,reachable=expected_graph(rows,roots)
    require(cl["reachable_packages"]==reachable and cl["unreachable_packages"]==[],
            "reachability mismatch")
    actual=cl["rows"]
    lookup={r["name"]:r for r in rows}
    require(len(actual)==len(lookup) and {r["name"] for r in actual}==set(lookup),
            "closure row census")
    for r in actual:
        name=r["name"]
        require(r["provides_extra"]==lookup[name]["provides_extra"],"provides_extra census")
        require(isinstance(r["requirements"],list),"requirements shape")
        for e in r["requirements"]:
            old.exact(e,EDGE_FIELDS,"closure edge schema")
        require(Counter(map(token,r["requirements"]))==Counter(map(token,expected[name])),
                "complete dependency edge census: "+name)
    return {"edges":sum(map(len,expected.values())),
            "active_edges":sum(e["active"] for edges in expected.values() for e in edges),
            "reachable_packages":len(reachable)}


def required_hashes(g):
    require(all(old.hex64(g.get(k)) for k in ("closure_sha256","private_sbom_sha256")),
            "required child receipt hash")


def validate_success(folder,aggregate_pin,admission_pin,source,proposal):
    pinned=pinned_proposal()
    require(proposal==pinned,"caller proposal differs from pinned source")
    g,_=old.read_json(folder/"aggregate.json",aggregate_pin)
    required_hashes(g)
    cl,_=old.read_json(folder/"closure.json",g["closure_sha256"])
    census=compare_graph(cl,pinned,c.ROOTS)
    require(census=={"edges":744,"active_edges":43,"reachable_packages":35},"fixed graph counts")
    result=old.validate_success(folder,aggregate_pin,admission_pin,source,pinned)
    # Repeat the externally pinned aggregate and graph read after old validation.
    g2,_=old.read_json(folder/"aggregate.json",aggregate_pin)
    require(g2==g,"aggregate changed")
    cl2,_=old.read_json(folder/"closure.json",g["closure_sha256"])
    require(cl2==cl,"closure changed")
    return dict(result,dependency_edge_census=census)


class Tests(unittest.TestCase):
    def fixture(self):
        edge=dict(requirement="b>=1",name="b",context_extra="",requested_extras=[],
                  active=True,proposed_version="1",version_matches=True)
        rows=[dict(name="a",version="1",requires_dist=["b>=1"],provides_extra=[],edges=[edge]),
              dict(name="b",version="1",requires_dist=[],provides_extra=[],edges=[])]
        actual=dict(reachable_packages=["a","b"],unreachable_packages=[],
                    rows=[dict(name="a",provides_extra=[],requirements=[dict(
                        requirement="b>=1",name="b",context_extra="",requested_extras=[],
                        active=True,locked_version="1",satisfied=True)]),
                          dict(name="b",provides_extra=[],requirements=[])])
        return rows,actual

    def test_complete(self):
        rows,actual=self.fixture()
        self.assertEqual(compare_graph(actual,rows,{"a"}),
                         {"edges":1,"active_edges":1,"reachable_packages":2})
        for change in ("empty","duplicate","extra","reachability","active","version"):
            bad=copy.deepcopy(actual)
            if change=="empty":
                bad["rows"][0]["requirements"]=[]
            elif change=="duplicate":
                bad["rows"][0]["requirements"]*=2
            elif change=="extra":
                bad["rows"][0]["provides_extra"]=["fake"]
            elif change=="reachability":
                bad["reachable_packages"]=["a"]
            elif change=="active":
                bad["rows"][0]["requirements"][0]["active"]=False
            else:
                bad["rows"][0]["requirements"][0]["locked_version"]="2"
            with self.subTest(change=change),self.assertRaises(ValueError):
                compare_graph(bad,rows,{"a"})

    def test_hashes(self):
        required_hashes(dict(closure_sha256="a"*64,private_sbom_sha256="b"*64))
        for key in ("closure_sha256","private_sbom_sha256"):
            g=dict(closure_sha256="a"*64,private_sbom_sha256="b"*64)
            for bad in (None,"",False):
                g[key]=bad
                with self.assertRaises(ValueError):
                    required_hashes(g)

class FixedSupplyTests(unittest.TestCase):
    def test_fixed_supply(self):
        rows=pinned_proposal()
        expected,reachable=expected_graph(rows,c.ROOTS)
        actual=dict(reachable_packages=reachable,unreachable_packages=[],
                    rows=[dict(name=r["name"],provides_extra=r["provides_extra"],
                               requirements=expected[r["name"]]) for r in rows])
        self.assertEqual(compare_graph(actual,rows,c.ROOTS),
                         {"edges":744,"active_edges":43,"reachable_packages":35})
        for r in actual["rows"]:
            r["requirements"]=[]
        with self.assertRaises(ValueError):
            compare_graph(actual,rows,c.ROOTS)


if __name__=="__main__":
    import argparse
    p=argparse.ArgumentParser(allow_abbrev=False)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--self-test",action="store_true")
    g.add_argument("--fixed-supply-test",action="store_true")
    args=p.parse_args()
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(
        Tests if args.self_test else FixedSupplyTests)
    raise SystemExit(0 if unittest.TextTestRunner().run(suite).wasSuccessful() else 1)
