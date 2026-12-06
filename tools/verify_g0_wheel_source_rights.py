import argparse, hashlib,json
from pathlib import Path
from datetime import datetime,timezone
base=Path(".g0-wheel-rights-research-20261206")
prev=Path(".g0-public-license-evidence-691bf54c")
projection=json.loads(Path("docs/evidence/g0-fixed-wheel-lock-projection.json").read_bytes())
def source(repo,rev,path,local,blob,classification):
    p=prev/local[1:] if local.startswith("@") else base/local
    if p.is_symlink() or p.parent.is_symlink() or p.resolve().parent != p.parent.absolute():
        raise ValueError("source evidence must be a direct retained public file")
    b=p.read_bytes()
    observed=hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
    if observed!=blob: raise ValueError((p,observed,blob))
    return dict(repository=repo,revision=rev,path=path,source_url=f"https://github.com/{repo}/blob/{rev}/{path}",local_public_evidence_path=p.as_posix(),git_blob_sha1=observed,sha256=hashlib.sha256(b).hexdigest(),bytes=len(b),classification=classification)
primary={}
for line in """annotated_doc|fastapi/annotated-doc|a6b2d3869f24c9c04cd7c024e59ccec3e5422a56|LICENSE|annotated-doc-0.0.4-LICENSE.raw|7a254464cc78ccea32b3ded00513c44c4e4da412|MIT
anyio|agronholm/anyio|a0dccbd78d75886247ae7846b460fd390cc94fbd|LICENSE|anyio-4.12.1-LICENSE.raw|104eebf5a3002fccdaceef3a4cb936173c1c2035|MIT
certifi|certifi/python-certifi|8571a4ba5205675107f9026d0008ad2d7a2778bf|LICENSE|certifi-2026.2.25-LICENSE.raw|62b076cdee58ec8f34034141ba0befd9015b0c7e|MPL-2.0 notice (full text referenced)
click|pallets/click|1d038f270701498433cb432f54db89f95f07a845|LICENSE.txt|click-8.3.1-LICENSE.raw|d12a849186982399c537c5b9a8fd77bf2edd5eab|BSD-3-Clause
filelock|tox-dev/filelock|42b740aa076e81332402a16244c7cea60ac78851|LICENSE|filelock-3.25.2-LICENSE.raw|291919c0b6f41d014767f6c877af9f7595fcff99|MIT
idna|kjd/idna|ad949ee3052c2265c66e3df2dd8871a5832ba327|LICENSE.md|idna-3.11-LICENSE.raw|256ba90cd91190a6c980bd44663dc51c201c14d3|BSD-3-Clause
jinja2|pallets/jinja|15206881c006c79667fe5154fe80c01c65410679|LICENSE.txt|jinja2-3.1.6-LICENSE.raw|c37cae49ec77ad6ebb25568c1605f1fee5313cfb|BSD-3-Clause
markupsafe|pallets/markupsafe|297fc8e356e6836a62087949245d09a28e9f1b13|LICENSE.txt|markupsafe-3.0.3-LICENSE.raw|9d227a0cc43c3268d15722b763bd94ad298645a1|BSD-3-Clause
networkx|networkx/networkx|7530809bfa1ea7ed6fdf918a4d1431488953cb1f|LICENSE.txt|networkx-3.6.1-LICENSE.raw|0bf9a8f3f4922a0b70aac95ac7aab9574975342b|BSD-3-Clause
packaging|pypa/packaging|2b8b9817eef05931f3fba920947cbff2df115d15|LICENSE|packaging-26.0-LICENSE.raw|6f62d44e4ef733c0e713afcd2371fed7f2b3de67|Apache-2.0 OR BSD-2-Clause
sympy|sympy/sympy|16fa855354eb7bcabd3fe10993841e03b1382692|LICENSE|sympy-1.14.0-LICENSE.raw|0744f229d697ca3ed1b1b257bfdb70e3eecf0b9e|BSD-3-Clause plus third-party notices
tqdm|tqdm/tqdm|75bdb6c379bcfc6c592b6342dc791a092b5d6ae0|LICENCE|tqdm-4.67.3-LICENCE.raw|194caf554f8f10ba4cac8a81b631a61d0d81f60d|MPL-2.0 AND MIT (MPL full text referenced)
transformers|huggingface/transformers|049d2bf1220747b6d39e2a978b9f5fe0defa1dca|LICENSE|transformers-5.8.0-LICENSE.raw|68b7d66c97d66c58de883ed0c451af2b3183e6f3|Apache-2.0
typing_extensions|python/typing_extensions|9d1637e264b5c1a6b7acee3e907015f89b20c2c9|LICENSE|typing-extensions-4.15.0-LICENSE.raw|f26bcf4d2de6eb136e31006ca3ab447d5e488adf|PSF-2.0 and historical notices
numpy|numpy/numpy|c3d60fc8393f3ca3306b8ce8b6453d43737e3d90|LICENSE.txt|@numpy-2.3.5-LICENSE.txt|f37a12cc4cccf83af4517809791777e71c1df2a9|BSD-3-Clause
httpx|encode/httpx|26d48e0634e6ee9cdc0533996db289ce4b430177|LICENSE.md|@httpx-0.28.1-LICENSE.md|ab79d16a3f4c6c894c028d1f7431811e8711b42b|BSD-3-Clause
torch|pytorch/pytorch|70d99e998b4955e0049d13a98d77ae1b14db1f45|LICENSE|torch-2.11.0-LICENSE.raw|c23172f7aff0254e4f0f163fb2e6e355cbaec5f4|BSD-3-Clause style and third-party notices
setuptools|pypa/setuptools|5cf2d085186f2c8053940076db99045b826ec22a|LICENSE|setuptools-80.10.2-LICENSE.raw|1bb5a44356f00884a71ceeefd24ded6caaba2418|MIT
fsspec|fsspec/filesystem_spec|e6668a146cd07b9f50530c49ea3916d8ab13e169|LICENSE|fsspec-2026.2.0-LICENSE.raw|67590a5e5be5a5a2dde3fe53a7512e404a896c22|BSD-3-Clause
h11|python-hyper/h11|1c5b07581f058886c8bdd87adababd7d959dc7ca|LICENSE.txt|h11-0.16.0-LICENSE.raw|8f080eae848f759c9173bfc0c79506357ebe5090|MIT
hf_xet|huggingface/xet-core|6ed5a00c8a087a2ade0667f08928cd8f72e98ada|LICENSE|hf-xet-1.5.0-LICENSE.raw|261eeb9e9f8b2b4b0d119366dda99c6fd7d35c64|Apache-2.0
httpcore|encode/httpcore|98209758cc14e1a5f966fe1dfdc1064b94055d8c|LICENSE.md|httpcore-1.0.9-LICENSE.raw|311b2b56c53f678ab95fc0def708c675d521a807|BSD-3-Clause
huggingface_hub|huggingface/huggingface_hub|2ea0c839b8d5ea09a73292e755bf529700a734b9|LICENSE|huggingface-hub-1.14.0-LICENSE.raw|261eeb9e9f8b2b4b0d119366dda99c6fd7d35c64|Apache-2.0
markdown_it_py|executablebooks/markdown-it-py|c62983f1554124391b47170180e6c62df4d476ca|LICENSE|markdown-it-py-4.0.0-LICENSE.raw|582ddf59e08277fe6e78cee924d2c84805fe36fe|MIT
mdurl|executablebooks/mdurl|596bf1c8752de45fa576a52c315d6d8cc5bb1a4e|LICENSE|mdurl-0.1.2-LICENSE.raw|2a920c59d8abdd485a774087915986448495fd7c|MIT and Joyent/Node attribution
mpmath|mpmath/mpmath|b5c04506ef0cd4a1f1213f8389ee21c9c3551582|LICENSE|mpmath-1.3.0-LICENSE.raw|9ecdc7586d08805bc984539f6672476e86e538b6|BSD-3-Clause
psutil|giampaolo/psutil|9eea97dd6f1d16ea33f5144c8925f1ce7a0688e1|LICENSE|psutil-7.2.2-LICENSE.raw|cff5eb74e1badd1c5237ed2654b349530179ad1d|BSD-3-Clause
pygments|pygments/pygments|cfca62e6e95136e48a255e8cbffb0bbe1d98456c|LICENSE|pygments-2.19.2-LICENSE.raw|446a1a805c8a949579fb8a9799f2bec7777349dc|BSD-2-Clause
pyyaml|yaml/pyyaml|49790e73684bebad1df05ef8d828fa12f685bffb|LICENSE|pyyaml-6.0.3-LICENSE.raw|2f1b8e15e5627d92f0521605c9870bc8e5505cb4|MIT
regex|mrabarnett/mrab-regex|df2d5ac9983af6febc0c2f32aff396a06142f8cb|LICENSE.txt|regex-2026.2.28-LICENSE.raw|99c19cf844141395a87c34325da3a537f1e95815|Apache-2.0 AND CNRI-Python heritage (full CNRI text absent)
rich|Textualize/rich|ce0118819d172d134507bcf5982d3faf82bbc43e|LICENSE|rich-14.3.3-LICENSE.raw|4415505566f261c802b671426be529a31f914137|MIT
safetensors|safetensors/safetensors|fa27fa835a466cb50d07696ec20b94f46aed0e31|LICENSE|safetensors-0.7.0-LICENSE.raw|261eeb9e9f8b2b4b0d119366dda99c6fd7d35c64|Apache-2.0
shellingham|sarugaku/shellingham|cba059e7f29f731c2fdf9c8c3ea7921182b7d6c3|LICENSE|shellingham-1.5.4-LICENSE.raw|b9077766e9b9bdcae49ea5c8fced750ed13ec8f7|ISC
tokenizers|huggingface/tokenizers|f383101a26663708484cac0727792aad74f78234|LICENSE|tokenizers-0.22.2-LICENSE.raw|261eeb9e9f8b2b4b0d119366dda99c6fd7d35c64|Apache-2.0
typer|fastapi/typer|d9b46c3404a8e46f79d3ba924146b0c3fd933199|LICENSE|typer-0.21.2-LICENSE.raw|a7694736cf37716aafec14b24aa8d6316ebe07a3|MIT""".splitlines():
    name,repo,rev,path,local,blob,classification=line.split("|")
    primary[name]=source(repo,rev,path,local,blob,classification)
rows=[]
for locked in projection["rows"]:
    name=locked["name"].replace("-","_").lower()
    entry=primary.pop(name)
    status="publisher_certificate_claimed_revision_only" if locked["attestation_expected"] else "public_release_source_candidate_not_build_provenance"
    if name=="numpy": status="public_release_source_candidate; attestation names numpy/numpy-release"
    if name=="torch": status="public_v2.11.0_source_candidate; external_cpu_index_build_revision_unverified"
    rows.append(dict(**locked,primary_source=entry,source_binding_status=status,source_grant_scope="source text classification only; artifact-specific conditions unresolved",actual_archive_notice_verified=False,execution_permission=False,redistribution_permission=False,complete_third_party_notice_census=False))
assert not primary and len(rows)==35
result=dict(schema_version=1,observed_at_utc=datetime.now(timezone.utc).isoformat(),scope="public fixed source files only; no archive or artifact permission",lock_sha256=projection["lock_sha256"],rows=rows,summary=dict(primary_source_file_verified=35,complete_third_party_notice_census=0,actual_archive_notice_verified=0,execution_permission=0,redistribution_permission=0,formal_independent_crypto_verified=0),gold_set_count=0,freeze_allowed=False,formal_gate_passed=False)
extras={}
for line in """numpy|numpy/numpy|c3d60fc8393f3ca3306b8ce8b6453d43737e3d90|LICENSES_bundled.txt|@LICENSES_bundled.txt|b3d8aa8bed06eb259663551a13223bd851771b26|bundled source notice
numpy|numpy/numpy|c3d60fc8393f3ca3306b8ce8b6453d43737e3d90|tools/wheels/LICENSE_linux.txt|@LICENSE_linux.txt|db488c6cff47c30c2504069251d554963e27dfbd|Linux build notice template
numpy|MacPython/openblas-libs|2f333bd4a797eb3fbf1aff77668318ff126d351b|LICENSE.txt|openblas-libs-0.3.30.0.7-LICENSE.txt.raw|b1dbb57acb876439b5b34e0a748403d57d6ef123|OpenBLAS build dependency source license
numpy|MacPython/openblas-libs|2f333bd4a797eb3fbf1aff77668318ff126d351b|tools/LICENSE_linux.txt|openblas-libs-0.3.30.0.7-LICENSE_linux.txt.raw|a7fa0721dddb2800fbb72ca2feb6f58ef95f0b73|OpenBLAS Linux build notice template
numpy|gcc-mirror/gcc|eafe83f2f20ef0c1e7703c361ba314b44574523c|COPYING.LIB|gcc-8.5.0-COPYING.LIB.raw|2d2d780e6014b850ca3b8437452e24eba5f96508|LGPL-2.1 full text; linked runtime version unverified
numpy|gcc-mirror/gcc|eafe83f2f20ef0c1e7703c361ba314b44574523c|COPYING.RUNTIME|gcc-8.5.0-COPYING.RUNTIME.raw|e1b3c69c179dfaff5744ea4bf853e6b0d90c9ef9|GCC Runtime Library Exception 3.1
numpy|gcc-mirror/gcc|eafe83f2f20ef0c1e7703c361ba314b44574523c|COPYING3|gcc-8.5.0-COPYING3.raw|94a9ed024d3859793618152ea559a168bbcbb5e2|GPL-3.0 full text
packaging|pypa/packaging|2b8b9817eef05931f3fba920947cbff2df115d15|LICENSE.APACHE|packaging-26.0-LICENSE.APACHE.raw|f433b1a53f5b830a205fd2df78e2b34974656c7b|Apache-2.0
packaging|pypa/packaging|2b8b9817eef05931f3fba920947cbff2df115d15|LICENSE.BSD|packaging-26.0-LICENSE.BSD.raw|42ce7b75c92fb01a3f6ed17eea363f756b7da582|BSD-2-Clause
sympy|sympy/sympy|16fa855354eb7bcabd3fe10993841e03b1382692|sympy/parsing/latex/LICENSE.txt|sympy-1.14.0-sympy-parsing-latex-LICENSE.txt.raw|6bbfda911b2afada41a568218e31a6502dc68f44|MIT
markdown_it_py|executablebooks/markdown-it-py|c62983f1554124391b47170180e6c62df4d476ca|LICENSE.markdown-it|markdown-it-py-4.0.0-LICENSE.markdown-it.raw|7ffa058cb78f8fb9beb974d9fd429004d2d2e585|MIT
pygments|pygments/pygments|cfca62e6e95136e48a255e8cbffb0bbe1d98456c|AUTHORS|pygments-2.19.2-AUTHORS.raw|811c66ae178b354c0a0eb9bd5e7a9ac63b4b056c|attribution source
torch|pytorch/pytorch|70d99e998b4955e0049d13a98d77ae1b14db1f45|NOTICE|torch-2.11.0-NOTICE.raw|6effb8b5d70709f90835f2f5d646352fd77b6943|multiple third-party notices
torch|pytorch/pytorch|70d99e998b4955e0049d13a98d77ae1b14db1f45|third_party/LICENSES_BUNDLED.txt|torch-2.11.0-LICENSES_BUNDLED.raw|aa3887f702e5fd50ccb76c8d21b76dbd1715aa9e|miniz source bundle notice
setuptools|pypa/setuptools|5cf2d085186f2c8053940076db99045b826ec22a|setuptools/_vendor/autocommand-2.2.2.dist-info/LICENSE|setuptools-80.10.2-vendor-autocommand-LICENSE.raw|b49c3af060ce6326b8d91b9b73e76456ea0d9d2b|LGPL v3 (only/or-later unresolved)
setuptools|pypa/setuptools|5cf2d085186f2c8053940076db99045b826ec22a|setuptools/_vendor/backports.tarfile-1.2.0.dist-info/LICENSE|setuptools-80.10.2-LICENSE.raw|1bb5a44356f00884a71ceeefd24ded6caaba2418|MIT
setuptools|pypa/setuptools|5cf2d085186f2c8053940076db99045b826ec22a|setuptools/_vendor/importlib_metadata-8.7.1.dist-info/licenses/LICENSE|setuptools-80.10.2-vendor-importlib_metadata-LICENSE.raw|5c1d8bbc02a6624cf8e957c40e6f761c1575d180|Apache-2.0
setuptools|pypa/setuptools|5cf2d085186f2c8053940076db99045b826ec22a|setuptools/_vendor/jaraco.text-4.0.0.dist-info/LICENSE|setuptools-80.10.2-LICENSE.raw|1bb5a44356f00884a71ceeefd24ded6caaba2418|MIT
setuptools|pypa/setuptools|5cf2d085186f2c8053940076db99045b826ec22a|setuptools/_vendor/jaraco_context-6.1.0.dist-info/licenses/LICENSE|setuptools-80.10.2-vendor-jaraco_context-LICENSE.raw|c891f411dc44c70ff121531af2ee189d3da4c871|MIT
setuptools|pypa/setuptools|5cf2d085186f2c8053940076db99045b826ec22a|setuptools/_vendor/jaraco_functools-4.4.0.dist-info/licenses/LICENSE|setuptools-80.10.2-vendor-jaraco_functools-LICENSE.raw|f60bd572013c6abcb3a82ba9b50d84935de6394f|MIT
setuptools|pypa/setuptools|5cf2d085186f2c8053940076db99045b826ec22a|setuptools/_vendor/more_itertools-10.8.0.dist-info/licenses/LICENSE|setuptools-80.10.2-vendor-more_itertools-LICENSE.raw|0a523bece3e50519653c4d7a38399baa487fefa1|MIT
setuptools|pypa/setuptools|5cf2d085186f2c8053940076db99045b826ec22a|setuptools/_vendor/packaging-26.0.dist-info/licenses/LICENSE|packaging-26.0-LICENSE.raw|6f62d44e4ef733c0e713afcd2371fed7f2b3de67|Apache-2.0 OR BSD-2-Clause
setuptools|pypa/setuptools|5cf2d085186f2c8053940076db99045b826ec22a|setuptools/_vendor/packaging-26.0.dist-info/licenses/LICENSE.APACHE|packaging-26.0-LICENSE.APACHE.raw|f433b1a53f5b830a205fd2df78e2b34974656c7b|Apache-2.0
setuptools|pypa/setuptools|5cf2d085186f2c8053940076db99045b826ec22a|setuptools/_vendor/packaging-26.0.dist-info/licenses/LICENSE.BSD|packaging-26.0-LICENSE.BSD.raw|42ce7b75c92fb01a3f6ed17eea363f756b7da582|BSD-2-Clause
setuptools|pypa/setuptools|5cf2d085186f2c8053940076db99045b826ec22a|setuptools/_vendor/platformdirs-4.4.0.dist-info/licenses/LICENSE|setuptools-80.10.2-vendor-platformdirs-LICENSE.raw|f35fed9191b1142ddaada8a96de4a9461c5d796c|MIT
setuptools|pypa/setuptools|5cf2d085186f2c8053940076db99045b826ec22a|setuptools/_vendor/tomli-2.4.0.dist-info/licenses/LICENSE|setuptools-80.10.2-vendor-tomli-LICENSE.raw|e859590f886cd78344206af1a8ccb3080d4385e0|MIT
setuptools|pypa/setuptools|5cf2d085186f2c8053940076db99045b826ec22a|setuptools/_vendor/wheel-0.46.3.dist-info/licenses/LICENSE.txt|setuptools-80.10.2-vendor-wheel-LICENSE.txt.raw|a31470f14c5978d5fcc3bc173b8399b6c9a6443f|MIT
setuptools|pypa/setuptools|5cf2d085186f2c8053940076db99045b826ec22a|setuptools/_vendor/zipp-3.23.0.dist-info/licenses/LICENSE|setuptools-80.10.2-vendor-zipp-LICENSE.raw|f60bd572013c6abcb3a82ba9b50d84935de6394f|MIT
setuptools|pypa/setuptools|5cf2d085186f2c8053940076db99045b826ec22a|setuptools/config/NOTICE|setuptools-80.10.2-config-NOTICE.raw|01864511b0f52a6bf944f70b5e15b75364791935|MPL-2.0 schema
setuptools|pypa/setuptools|5cf2d085186f2c8053940076db99045b826ec22a|setuptools/config/_validate_pyproject/NOTICE|setuptools-80.10.2-validate-pyproject-NOTICE.raw|ac5464d88c6f071c18d8eceb1e81d2550573599b|BSD-3-Clause and MPL-2.0
setuptools|pypa/setuptools|5cf2d085186f2c8053940076db99045b826ec22a|MANIFEST.in|setuptools-80.10.2-MANIFEST.in.raw|0643e7ee2d54029d5dd4d9891a6a5bb64824e136|source packaging intent
setuptools|pypa/setuptools|5cf2d085186f2c8053940076db99045b826ec22a|pyproject.toml|setuptools-80.10.2-pyproject.toml.raw|2287812aee3b7b387520fe2d0e680bb939566bbb|source packaging intent""".splitlines():
    name,repo,rev,path,local,blob,classification=line.split("|")
    rec=source(repo,rev,path,local,blob,classification)
    rec["local_bytes_may_match_another_source_path"]=True
    extras.setdefault(name,[]).append(rec)
extras['torch'].append(source('pytorch/pytorch','70d99e998b4955e0049d13a98d77ae1b14db1f45','third_party/miniz-3.0.2/LICENSE','torch-miniz-3.0.2-LICENSE.raw','1982f4bb8f4afa3dcbe803887fb4af7573430e51','miniz source license'))
for row in rows:
    row["additional_source_files"]=extras.get(row["name"].replace("-","_").lower(),[])
    classes = [row["primary_source"]["classification"]] + [f["classification"] for f in row["additional_source_files"]]
    joined = " ".join(classes)
    obligations=[]
    if any(x in joined for x in ("MIT","ISC","BSD")):
        obligations.append("Retain applicable copyright, license and disclaimer notices; observe non-endorsement clauses where applicable.")
    if "Apache-2.0" in joined:
        obligations.append("Retain Apache license and applicable NOTICE/attributions, mark changes, comply with patent terms; packaging offers an alternative BSD license.")
    if "MPL-2.0" in joined:
        obligations.append("Preserve notices and meet covered-file source availability requirements when distributing executable form.")
    if any(x in joined for x in ("LGPL","GPL-3.0","GCC Runtime")):
        obligations.append("Determine exact component/version and linkage; evaluate corresponding source, relinking and runtime exception conditions.")
    if "PSF" in joined or "CNRI" in joined:
        obligations.append("Retain applicable Python license and attribution terms; confirm historical grant text.")
    row["candidate_source_obligations"]=obligations
    row["obligations_complete"]=False
result["summary"]["additional_source_file_records_verified"]=sum(map(len,extras.values()))
result["limitations"]=[
    "Source license grant and applicable artifact obligations must be distinguished. No artifact rights approval is inferred.",
    "MIT/ISC/BSD: preserve applicable copyright, license and disclaimer notices; BSD non-endorsement where applicable.",
    "Apache-2.0: preserve license, applicable NOTICE and attribution, mark modified files; patent terms apply.",
    "MPL-2.0: covered-file source availability and notices on distribution; certifi/tqdm full MPL text not retained in their root notices.",
    "LGPL/GPL/runtime exception: determine actual linkage and exact versions, corresponding source/offer and relinking obligations where applicable; no blanket exception.",
    "PSF/historical Python and CNRI: preserve applicable license/attribution terms; regex full CNRI text not retained.",
    "SymPy AUTHORS retention incomplete. Native source/build scripts and release claims do not prove artifact composition.",
    "Repeated source blobs can be verified by identical retained bytes, not evidence of separately downloaded copies."
]
result["build_intent_evidence"]={
    "numpy":{"revision":"c3d60fc8393f3ca3306b8ce8b6453d43737e3d90","files":[{"path":"tools/wheels/cibw_before_build.sh","blob":"e41e5d37316bdd428b6081d1cfc537f762ac78ff","finding":"appends bundled and Linux notices; copies OpenBLAS libs"},{"path":"requirements/ci_requirements.txt","blob":"37e685fef0cc49e34927985bc97c8d1b3ec284b0","finding":"pins scipy-openblas64==0.3.30.0.7"}],"actual_linkage_verified":False},
    "torch":{"revision":"70d99e998b4955e0049d13a98d77ae1b14db1f45","files":[{"path":"setup.py","blob":"0decaf66ed625ad9e5cd1a4b7f0d85f3591a6d1c","finding":"dynamic concatenation and wheel build"},{"path":"third_party/build_bundled.py","blob":"069f4d16a8a15b5872b7f3854844fc016d61c81f","finding":"recursively selects and aggregates source license files"},{"path":".github/workflows/_binary-build-linux.yml","blob":"c7d55a2e929b86db432913469aa80305b3101624","finding":"recursive submodule checkout"}],"actual_dynamic_aggregate_verified":False},
    "setuptools":{"revision":"5cf2d085186f2c8053940076db99045b826ec22a","finding":"MANIFEST.in recursive vendor include and global LICENSE/NOTICE, pyproject package-data configuration; 14 vendor and 2 NOTICE source paths fixed; actual wheel inclusion unverified","actual_wheel_inclusion_verified":False}
}
parser=argparse.ArgumentParser(description="Recheck exact retained public source files only; no network or archive access")
parser.add_argument("--verify-only",action="store_true")
args=parser.parse_args()
output=Path("docs/evidence/g0-wheel-source-rights.json")
if args.verify_only:
    retained=json.loads(output.read_bytes())
    result["observed_at_utc"]=retained["observed_at_utc"]
    if retained!=result:
        raise ValueError("retained source ledger differs from re-computed evidence")
else:
    output.write_text(json.dumps(result,indent=2,ensure_ascii=True)+"\n",encoding="utf-8",newline="\n")
print("35 fixed source records verified",sum(r["primary_source"]["bytes"] for r in rows))

