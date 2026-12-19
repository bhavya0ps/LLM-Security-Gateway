"use strict";
const $ = id => document.getElementById(id);
let token = "", role = "";
async function api(path, options={}){
  const headers={"Content-Type":"application/json",...(options.headers||{})};
  if(token) headers.Authorization="Bearer "+token;
  const res = await fetch(path,{...options,headers,cache:"no-store"});
  let data;
  try{data=await res.json();}catch{throw new Error("Invalid API response");}
  if(!res.ok) throw new Error("HTTP "+res.status+": "+(typeof data.detail==="string" ? data.detail:"Request failed"));
  return data;
}
function permissions(){
  $("send").disabled=!["user","admin"].includes(role);
  $("refresh").disabled=!["auditor","admin"].includes(role);
  $("policy-btn").disabled=role!=="admin";
  $("logout").disabled=!token;
}
function reset(){
  token="";role="";permissions();
  $("session").textContent="Not signed in";$("events").replaceChildren();
  $("audit-status").textContent="Sign in as auditor or admin.";
  $("policy").textContent="Administrator access required.";
  $("answer").textContent="The gateway response will appear here.";
  $("decision").textContent="Awaiting request";$("decision").className="tag muted";
  for(const id of ["reason","pii","quota","sources","request-id"])$(id).textContent="—";
}
async function health(){
  try{const d=await api("/health/ready");$("health").textContent=d.mode.toUpperCase()+" · "+d.model_backend+" · READY";}
  catch{$("health").textContent="DEPENDENCY UNAVAILABLE";}
}
$("login-form").addEventListener("submit",async e=>{
  e.preventDefault();reset();$("login").disabled=true;
  try{
    const d=await api("/v1/auth/token",{method:"POST",body:JSON.stringify({username:$("username").value,password:$("password").value})});
    token=d.access_token;role=d.role;$("session").textContent="Signed in as "+role+" · expires in "+d.expires_in+" seconds";permissions();
  }catch(err){$("session").textContent=err.message;}
  finally{$("password").value="";$("login").disabled=false;}
});
$("logout").addEventListener("click",reset);
$("sample").addEventListener("click",()=>{$("prompt").value="What are your support office hours?";});
$("chat-form").addEventListener("submit",async e=>{
  e.preventDefault();$("send").disabled=true;$("answer").textContent="Checking…";
  try{
    const d=await api("/v1/chat",{method:"POST",body:JSON.stringify({prompt:$("prompt").value,use_rag:$("rag").checked})});
    $("answer").textContent=d.answer;$("decision").textContent=d.decision;$("decision").className="tag "+(["allowed","blocked","masked"].includes(d.decision)?d.decision:"muted");
    $("reason").textContent=d.reason;$("pii").textContent=d.pii_count;$("quota").textContent=d.remaining_tokens;$("sources").textContent=d.sources.join(", ")||"—";$("request-id").textContent=d.request_id;
  }catch(err){$("answer").textContent=err.message;$("decision").textContent="Error";$("decision").className="tag blocked";for(const id of ["reason","pii","quota","sources","request-id"])$(id).textContent="—";}
  finally{permissions();}
});
$("refresh").addEventListener("click",async ()=>{
  try{
    const d=await api("/v1/audit?limit=100");const rows=d.events.map(event=>{
      const tr=document.createElement("tr");
      for(const key of ["created_at","principal","action","decision","reason","status","pii_count","latency_ms"]){const td=document.createElement("td");td.textContent=String(event[key]);tr.append(td);}
      return tr;
    });$("events").replaceChildren(...rows);$("audit-status").textContent=rows.length+" recent events";
  }catch(err){$("audit-status").textContent=err.message;}
});
$("policy-btn").addEventListener("click",async ()=>{try{$("policy").textContent=JSON.stringify(await api("/v1/policy"),null,2);}catch(err){$("policy").textContent=err.message;}});
reset();health();
