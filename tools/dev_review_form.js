"use strict";
/* Development-review authoring UI: no scoring, authentication, or test data. */
const AXES=["morphology","source","meaning","places","syntax"];
const LABELS=["unknown","pass","fail","not_applicable"];
const FIELDS=[
 ["tags","タグ","array"],
 ["optional_context","実際の入力文脈","text"],
 ["gold_sense_ids","正解語義ID（JSON文字列の配列）","array"],
 ["acceptable_alternatives","許容代替語義ID","array"],
 ["hard_negative_sense_ids","対照・誤採用語義ID","array"],
 ["gold_component_sets","許容構成と意味関係","array"],
 ["expected_outcomes","期待する回答種別","array"],
 ["place_rubric","項構造rubric","array"],
 ["evidence_source_ids","出典snapshot SHA256","array"]
];
const DECL=["id","competence_evidence_ref","independence_attestation","blind_attestation"];
function emptyRecord(){return {status:"",reason:"",edits:{},labels:Object.fromEntries(AXES.map(a=>[a,"unknown"]))};}
function buildSubmission(input, reviewer, records) {
  const who={};
  for(const k of DECL){
    if(typeof reviewer[k]!=="string"||!reviewer[k].trim()||reviewer[k].includes("\0"))
      throw Error("評価者欄を記入してください: "+k);
    who[k]=reviewer[k];
  }
  const output=[];
  for(const c of input.cases){
    const d=records[c.case_id];
    if(!d||!d.status)continue;
    if(!["submitted","defer"].includes(d.status)||typeof d.reason!=="string"||!d.reason.trim()||d.reason.includes("\0"))
      throw Error(c.case_id+": 判定状態と理由が必要です");
    const edits={};
    for(const [k,label,kind] of FIELDS){
      const v=d.edits[k]??"";
      if(typeof v!=="string")throw Error(c.case_id+": 入力形式 "+label);
      if(!v.trim())continue; // blank = unknown, never empty gold
      if(kind==="text"){edits[k]=v;continue;}
      let parsed;
      try{parsed=JSON.parse(v);}catch{throw Error(c.case_id+": JSON形式を確認: "+label);}
      if(!Array.isArray(parsed))throw Error(c.case_id+": 配列を入力: "+label);
      edits[k]=parsed;
    }
    const labels={};
    for(const axis of AXES){
      const label=d.labels[axis];
      if(!LABELS.includes(label))throw Error(c.case_id+": 評価軸 "+axis);
      labels[axis]=label;
    }
    output.push({case_id:c.case_id,edits,labels,reason:d.reason,status:d.status});
  }
  if(!output.length)throw Error("提出対象の判定を1件以上記入してください。");
  return {schema:"dev-review-submission-v1",intake_sha256:input.intake_sha256,
    exposures_sha256:input.exposures_sha256,reviewer:who,records:output};
}
if(typeof module!=="undefined")module.exports={AXES,FIELDS,DECL,emptyRecord,buildSubmission};
if(typeof document!=="undefined"){
const input=JSON.parse(document.getElementById("review-data").textContent);
const reviewer=Object.fromEntries(DECL.map(k=>[k,""]));
const records=Object.fromEntries(input.cases.map(c=>[c.case_id,emptyRecord()]));
const $=id=>document.getElementById(id);
let index=0;
function element(tag,txt){const e=document.createElement(tag);if(txt!==undefined)e.textContent=txt;return e;}
function field(parent,label,value,change,multiline=false,placeholder=""){
  const l=element("label",label), e=element(multiline?"textarea":"input");
  e.value=value;e.placeholder=placeholder;if(multiline)e.rows=3;
  e.addEventListener("input",()=>{change(e.value);updateProgress();});
  l.append(e);parent.append(l);return e;
}
function choose(parent,label,options,value,change){
  const l=element("label",label),s=element("select");
  for(const [key,name] of options){const o=element("option",name);o.value=key;s.append(o);}
  s.value=value;s.addEventListener("change",()=>{change(s.value);updateProgress();});l.append(s);parent.append(l);
}
const declNames={id:"評価者ID（独立管理者が割当）",competence_evidence_ref:"能力・経験証拠の参照",independence_attestation:"独立性の申告・証拠参照",blind_attestation:"盲検条件の申告・証拠参照"};
for(const k of DECL)field($("reviewer"),declNames[k],reviewer[k],v=>reviewer[k]=v);
const examples={tags:'["タグ"]',gold_sense_ids:'["[\\"source_id\\",\\"sense_id\\"]"]',acceptable_alternatives:'[]',hard_negative_sense_ids:'[]',
gold_component_sets:'[{"components":["[\\"source_id\\",\\"sense_id\\"]","[\\"source_id\\",\\"sense_id\\"]"],"relation":"関係の説明"}]',
expected_outcomes:'["existing","compose","ambiguous","paraphrase","abstain"] のうち適切なもの',
place_rubric:'[{"index":1,"role":"役割","reason":"根拠","component_sense_id":null,"component_place":null}]',
evidence_source_ids:'["実snapshotのSHA256"]'};
const axisNames={morphology:"形態論",source:"出典",meaning:"意味論",places:"項構造",syntax:"構文"};
function updateProgress(){
  let submitted=0,defer=0;for(const r of Object.values(records)){if(r.status==="submitted")submitted++;if(r.status==="defer")defer++;}
  $("progress").textContent="提出指定 "+submitted+" / 保留指定 "+defer+" / 未指定 "+(input.cases.length-submitted-defer)+"（実際の提出・裁定ではありません）";
  for(let i=0;i<input.cases.length;i++) $("case-select").options[i].textContent=(i+1)+". "+input.cases[i].query+" ["+(records[input.cases[i].case_id].status||"未指定")+"]";
}
for(const c of input.cases){const o=element("option",c.query);o.value=c.case_id;$("case-select").append(o);}
function render(){
  const c=input.cases[index],r=records[c.case_id];
  $("case-select").selectedIndex=index;
  $("case-title").textContent=(index+1)+"/"+input.cases.length+"　"+c.query;
  $("case-meta").textContent=c.case_id+" / "+c.group_id+" / 層 "+c.primary_stratum;
  $("note").textContent=c.note||"";
  const f=$("case-fields");f.replaceChildren();
  choose(f,"記録状態",[["","未指定（出力しない）"],["submitted","提出"],["defer","保留"]],r.status,v=>r.status=v);
  field(f,"判断理由・不足資料・語彙選択／語用論上の注意",r.reason,v=>r.reason=v,true);
  const axes=element("fieldset");axes.append(element("legend","既存dev curationの5評価軸"));
  for(const a of AXES)choose(axes,axisNames[a],LABELS.map(x=>[x,x]),r.labels[a],v=>r.labels[a]=v);
  f.append(axes);
  const ed=element("fieldset");ed.append(element("legend","裁定入力（空欄は未判定、[] は明示的な空集合）"));
  for(const [k,label,kind] of FIELDS)field(ed,label,r.edits[k]??"",v=>r.edits[k]=v,true,examples[k]||"");
  f.append(ed);
  $("prev").disabled=index===0;$("next").disabled=index===input.cases.length-1;updateProgress();
}
$("case-select").addEventListener("change",()=>{index=$("case-select").selectedIndex;render();});
$("prev").addEventListener("click",()=>{if(index>0){index--;render();}});
$("next").addEventListener("click",()=>{if(index+1<input.cases.length){index++;render();}});
function download(name,obj){
  const url=URL.createObjectURL(new Blob([JSON.stringify(obj,null,2)+"\n"],{type:"application/json"}));
  const a=element("a");a.href=url;a.download=name;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
$("export").addEventListener("click",()=>{try{
  const result=buildSubmission(input,reviewer,records);
  download("dev-review-submission.json",result);$("message").textContent="提出用JSONを生成しました。独立管理者が既存のcuration_workflowで照合してください。";
}catch(e){$("message").textContent=e.message;}});
$("save").addEventListener("click",()=>download("dev-review-draft.json",{schema:"dev-review-ui-draft-v1",intake_sha256:input.intake_sha256,exposures_sha256:input.exposures_sha256,reviewer,records}));
$("load").addEventListener("change",async e=>{try{
  const file=e.target.files[0];if(!file)return;if(file.size>4*1024*1024)throw Error("草稿が大きすぎます");
  const d=JSON.parse(await file.text());
  if(d.schema!=="dev-review-ui-draft-v1"||d.intake_sha256!==input.intake_sha256||d.exposures_sha256!==input.exposures_sha256)throw Error("別の評価入力の草稿です");
  if(!d.reviewer||!d.records)throw Error("草稿形式が不正です");
  const staged={};
  for(const c of input.cases){
    const r=d.records[c.case_id];
    if(!r||!["","submitted","defer"].includes(r.status)||typeof r.reason!=="string"||!r.labels||!r.edits)throw Error("草稿形式が不正です");
    const edits={};for(const [k] of FIELDS){const v=r.edits[k]??"";if(typeof v!=="string")throw Error("草稿欄が不正です");edits[k]=v;}
    const labels={};for(const a of AXES){if(!LABELS.includes(r.labels[a]))throw Error("草稿ラベルが不正です");labels[a]=r.labels[a];}
    staged[c.case_id]={status:r.status,reason:r.reason,edits,labels};
  }
  for(const k of DECL)if(typeof d.reviewer[k]!=="string")throw Error("評価者欄が不正です");
  Object.assign(records,staged);for(const k of DECL)reviewer[k]=d.reviewer[k];
  [...$("reviewer").querySelectorAll("input")].forEach((e,i)=>e.value=reviewer[DECL[i]]);
  render();$("message").textContent="草稿を復元しました。";
}catch(err){$("message").textContent=err.message;}finally{e.target.value="";}});
render();
}
