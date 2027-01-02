const $=id=>document.getElementById(id);let dashboard=null,activeFinding=null,activeGraph=null,activeModule=null,activeModuleData=null,selectedDependency=null,modulesCache=[],moduleRequestId=0,graphRiskIndex={};const esc=v=>String(v??"—").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));const latest=f=>(f.observation_history||[]).slice(-1)[0]||{};async function api(url,options={}){const r=await fetch(url,{...options,headers:{"Content-Type":"application/json",...(options.headers||{})}});if(!r.ok){let m=r.statusText;try{m=(await r.json()).detail||m}catch{}throw new Error(m)}return r.json()}
function showView(name){if(location.hash!=="#"+name)history.replaceState(null,"","#"+name);document.querySelectorAll(".view").forEach(x=>x.classList.toggle("active",x.id===name));document.querySelectorAll(".nav[data-view]").forEach(x=>x.classList.toggle("active",x.dataset.view===name));$("pageTitle").textContent=({overview:"Assurance overview",graph:"Dependency graph explorer",remediation:"Remediation workspace",findings:"Security findings",evidence:"Assessment evidence",inventory:"Canonical package inventory",assessment:"Assessment explorer","assessment-history":"Assessment history",activity:"Assessment activity"})[name];if(name==="findings"){$("findingsRegisterPanel").hidden=false;$("findingProvenancePanel").hidden=true;document.querySelectorAll("[data-findings-tab]").forEach(x=>x.classList.toggle("active",x.dataset.findingsTab==="register"))}if(name==="activity")loadActivity();if(name==="assessment-history")loadAssessmentHistory();if(name==="assessment")loadAssessmentPage();if(name==="graph")loadGraphs();if(name==="inventory")loadInventory();if(name==="evidence")loadEvidence();if(name==="remediation")loadRemediation();if(name==="findings")renderFindings()}document.querySelectorAll(".nav").forEach(b=>b.onclick=()=>showView(b.dataset.view));window.eosaShowView=showView;window.addEventListener("hashchange",()=>{const target=location.hash.slice(1);if(target&&document.getElementById(target)?.classList.contains("view"))showView(target)});const initialView=location.hash.slice(1);if(initialView&&document.getElementById(initialView)?.classList.contains("view"))showView(initialView);document.querySelectorAll("[data-go]").forEach(b=>b.onclick=()=>showView(b.dataset.go));
async function load(){try{const [d,me]=await Promise.all([api("/api/dashboard"),api("/api/me")]);dashboard=d;$("userLabel").textContent=me.email;$("health").textContent="Connected · "+dashboard.assessment_history.length+" assessments";renderOverview();loadAssessmentPriority();if($("findings").classList.contains("active"))renderFindings(true)}catch(e){$("health").textContent="API unavailable";console.error(e)}}
function renderOverview(){const d=dashboard;$("product").textContent=d.product;$("updated").textContent="Register updated "+new Date(d.updated_at).toLocaleString();$("mTotal").textContent=d.total;$("mPriority").textContent=d.critical_high||0;$("mMapped").textContent=d.mapped_count||0;$("mUnresolved").textContent=d.unresolved_count||0;$("assessments").innerHTML=d.assessment_history.slice().reverse().map(a=>'<div class="assessment-item"><div><b>'+esc(a.assessment_id)+'</b><small>'+esc(a.source_commit||"Commit unavailable")+' · '+esc(new Date(a.observed_at).toLocaleString())+'</small></div><span class="tag">'+esc(a.findings_observed)+' findings</span></div>').join("")||'<div class="empty">No assessments ingested.</div>';$("remediationStats").innerHTML=Object.entries(d.remediation||{}).map(([k,v])=>'<div class="stat-row"><span>'+esc(k.replaceAll("_"," "))+'</span><b>'+v+'</b></div>').join("")||'<div class="empty">No remediation events.</div>';$("priorityRows").innerHTML=table(d.priority_findings||[]);bindRows("priorityRows")}
async function loadAssessmentPriority(){
 const host=$("assessmentPriority");if(!host||!dashboard)return;
 const latestAssessment=dashboard.assessment_history.slice().reverse().find(a=>a.assessment_id);
 if(!latestAssessment){host.hidden=true;return}
 try{
  const d=await api("/api/assessments/"+encodeURIComponent(latestAssessment.assessment_id)+"/inventory/summary");
  const s=d.outcome_summary||{},v=s.version_assessment_counts||{};
  $("priorityAssessmentId").textContent="Assessment "+latestAssessment.assessment_id+" · "+(latestAssessment.source_commit||"").slice(0,10);
  $("priorityNoMatch").textContent=s.no_matching_advisories??"—";
  $("priorityMatches").textContent=s.advisory_matches??"—";
  $("priorityUnresolved").textContent=s.identity_unresolved??"—";
  $("priorityUnsupported").textContent=s.unsupported??"—";
  const failed=s.query_failed??0;$("priorityFailed").textContent=failed?failed+" packages had OSV query failures and were not counted as clean.":"";$("priorityFailed").hidden=failed===0;
  $("priorityPairMeta").textContent=(s.matched_package_advisory_pairs??0)+" package-advisory pairs · "+(v.affected??0)+" affected · "+(v.range_undetermined??0)+" range undetermined";
  host.hidden=false;
 }catch(e){host.hidden=true;console.error("Unable to load assessment outcome summary",e)}
}
function table(items){if(!items.length)return'<div class="empty">No matching records.</div>';return'<table><thead><tr><th>Advisory / package</th><th>Version</th><th>Exposure</th><th>Severity</th><th>Impact</th><th>Disposition</th><th>Remediation</th></tr></thead><tbody>'+items.map(f=>'<tr data-id="'+esc(f.finding_id)+'"><td><b>'+esc(f.advisory_id||f.finding_id)+'</b><br>'+esc(f.package_name)+'</td><td>'+esc(f.package_version)+'</td><td>'+esc((f.exposure_status||"unknown").replaceAll("_"," "))+'</td><td><span class="severity">'+esc(latest(f).severity)+'</span></td><td>'+esc(f.latest_module_impact?.status||"not assessed")+'</td><td>'+esc(f.disposition)+'</td><td>'+esc(f.remediation_status)+'</td></tr>').join("")+'</tbody></table>'}function bindRows(id){$(id).querySelectorAll("tbody tr[data-id]").forEach(tr=>tr.onclick=()=>openFinding(tr.dataset.id))}
let findingOffset=0,findingRequest=0,findingsDebounce;
async function renderFindings(reset=true){if(!dashboard)return;if(reset)findingOffset=0;const request=++findingRequest,params=new URLSearchParams({q:$("findingSearch").value,disposition:$("disp").value,severity:$("sev").value,impact:$("impact").value,offset:String(findingOffset),limit:"100"});$("findingCount").textContent="Loading findings…";try{const d=await api("/api/findings?"+params);if(request!==findingRequest)return;const old=$("loadMoreFindings");if(old)old.remove();if(reset)$("findingRows").innerHTML=table(d.findings);else $("findingRows").insertAdjacentHTML("beforeend",table(d.findings));findingOffset+=d.findings.length;$("findingCount").textContent=d.total+" matching · "+dashboard.total+" persistent · showing "+findingOffset;bindRows("findingRows");if(findingOffset<d.total){const more=document.createElement("button");more.id="loadMoreFindings";more.className="btn ghost";more.textContent="Load 100 more";more.onclick=()=>renderFindings(false);$("findingRows").appendChild(more)}}catch(e){$("findingRows").textContent=e.message}}
["findingSearch","disp","sev","impact"].forEach(id=>$(id).oninput=()=>{clearTimeout(findingsDebounce);findingsDebounce=setTimeout(()=>renderFindings(true),250)});
let remediationOffset=0,remediationTotal=0,remediationDebounce;
async function loadRemediation(reset=true){if(reset)remediationOffset=0;try{const params=new URLSearchParams({q:$("remSearch").value,status:$("remStatus").value,severity:$("remSeverity").value,offset:String(remediationOffset),limit:"100"});const d=await api("/api/remediation?"+params);remediationTotal=d.total;$("remCount").textContent=d.total+" work items · showing "+(remediationOffset+d.findings.length);const old=$("loadMoreRemediation");if(old)old.remove();if(reset)$("remRows").innerHTML=table(d.findings);else $("remRows").insertAdjacentHTML("beforeend",table(d.findings));remediationOffset+=d.findings.length;bindRows("remRows");if(remediationOffset<remediationTotal){const more=document.createElement("button");more.id="loadMoreRemediation";more.className="btn ghost";more.textContent="Load 100 more";more.onclick=()=>loadRemediation(false);$("remRows").appendChild(more)}}catch(e){$("remRows").textContent=e.message};loadReleaseProvenance()}["remSearch","remStatus","remSeverity"].forEach(id=>$(id).oninput=()=>{clearTimeout(remediationDebounce);remediationDebounce=setTimeout(()=>loadRemediation(true),250)});
async function loadReleaseProvenance(){
 const host=$("releaseProvenanceRows");if(!host)return;
 try{
  const d=await api("/api/releases/provenance?limit=500"),items=d.assignments||[];
  if(!items.length){host.innerHTML='<div class="empty">No release remediation integrations have been recorded.</div>';return}
  host.innerHTML='<table><thead><tr><th>Package</th><th>Version change</th><th>Original assessment</th><th>Release branch</th><th>Integrated commit</th><th>Advisory verification</th><th>Follow-up assessment</th></tr></thead><tbody>'+
   items.map(a=>{
    const advisories=a.advisories||[];
    const status=advisories.map(v=>esc(v.advisory_id)+': '+esc(v.verification_status||'pending')).join('<br>')||'No advisory evidence';
    const followups=advisories.map(v=>v.latest_assessment_id).filter(Boolean);
    return '<tr><td><b>'+esc(a.package_identity||a.package_purl||'Unknown package')+'</b><br><small>'+esc(a.release_name||'Release')+'</small></td><td>'+esc(a.installed_version||'Unknown')+' → '+esc(a.candidate_version||'Unknown')+'</td><td>'+esc(a.source_assessment_id||'—')+'</td><td>'+esc(a.target_branch||'—')+'</td><td>'+(a.integrated_commit_sha?'<a href="'+esc(a.integration_url||'#')+'" target="_blank" rel="noopener">'+esc(a.integrated_commit_sha.slice(0,12))+'</a>':esc(a.status||'Not integrated'))+'</td><td>'+status+'</td><td>'+esc([...new Set(followups)].join(', ')||'Not yet assessed')+'</td></tr>';
   }).join('')+'</tbody></table>';
 }catch(e){host.innerHTML='<div class="empty">'+esc(e.message)+'</div>'}
}
$("refreshReleaseProvenance").onclick=loadReleaseProvenance;
async function openFinding(id){try{const f=await api("/api/findings/"+encodeURIComponent(id));activeFinding=f;$("dTitle").textContent=f.advisory_id||f.finding_id;$("dSub").textContent=f.package_name+" · "+f.package_version+" · "+f.finding_id;$("dSummary").innerHTML='<div class="detail-kv"><div><small>Exposure</small><b>'+esc(f.exposure_status||"unknown")+'</b></div><div><small>Severity</small><b>'+esc(latest(f).severity)+'</b></div><div><small>Impact</small><b>'+esc(f.latest_module_impact?.status||"Not assessed")+'</b></div><div><small>Disposition</small><b>'+esc(f.disposition)+'</b></div><div><small>Remediation</small><b>'+esc(f.remediation_status)+'</b></div></div>';$("decisionForm").elements.disposition.value=f.disposition;$("remForm").elements.status.value=f.remediation_status;$("dProvenance").innerHTML='<div class="history-event"><b>Scanner observations</b>'+(f.observation_history||[]).map(o=>'<div class="history-event"><b>'+esc(o.assessment_id||"Assessment unavailable")+'</b><span>'+esc(o.observed_at||"Time unavailable")+' · '+esc(o.severity||"Severity unavailable")+'</span><small>Commit: '+esc(o.source_commit||"Not recorded")+' · PURL: '+esc(o.purl||"Not recorded")+'</small></div>').join("")+'</div>'+'<div class="history-event"><b>Module impact evidence</b>'+(f.module_impact_history||[]).map(o=>'<div class="history-event"><b>'+esc(o.assessment_id||"Assessment unavailable")+'</b><span>'+esc(o.status||"Status unavailable")+' · '+esc(o.impacted_module_count??0)+' impacted modules</span><small>Commit: '+esc(o.source_commit||"Not recorded")+'</small></div>').join("")+'</div>'+(f.version_correlations||[]).map(o=>'<div class="history-event"><b>Related version finding</b><span>'+esc(o.related_finding_id)+' · '+esc(o.package_version||"Version unavailable")+'</span><small>'+esc(o.assessment_id||"Assessment unavailable")+'</small></div>').join("")||'<div class="empty">No assessment provenance recorded.</div>';$("dHistory").innerHTML=[...(f.decision_history||[]),...(f.remediation_history||[]),...(f.observation_history||[])].map(x=>'<div class="history-event"><b>'+esc(x.to||x.status||"Observation")+'</b>'+esc(x.rationale||x.observed_at||x.recorded_at||"")+'</div>').join("")||'<div class="empty">No history.</div>';$("drawer").hidden=false}catch(e){alert(e.message)}}$("closeDrawer").onclick=()=>$("drawer").hidden=true;$("drawer").onclick=e=>{if(e.target.id==="drawer")$("drawer").hidden=true};
$("decisionForm").onsubmit=async e=>{e.preventDefault();const f=new FormData(e.target);try{await api("/api/findings/"+encodeURIComponent(activeFinding.finding_id)+"/decision",{method:"POST",body:JSON.stringify({disposition:f.get("disposition"),rationale:f.get("rationale"),evidence_references:[f.get("evidence")],review_by:f.get("review_by")||null})});await load();await openFinding(activeFinding.finding_id)}catch(x){alert(x.message)}};$("remForm").onsubmit=async e=>{e.preventDefault();const f=new FormData(e.target);try{await api("/api/findings/"+encodeURIComponent(activeFinding.finding_id)+"/remediation",{method:"POST",body:JSON.stringify({status:f.get("status"),owner:f.get("owner"),rationale:f.get("rationale"),evidence_references:[f.get("evidence")]})});await load();await openFinding(activeFinding.finding_id)}catch(x){alert(x.message)}};
async function loadGraphs(){try{const d=await api("/api/graphs"),s=$("graphSelect"),old=s.value;s.innerHTML=d.graphs.map(g=>'<option value="'+esc(g.assessment_id)+'">'+esc(g.assessment_id)+' · '+esc(g.source_commit.slice(0,10))+'</option>').join("")||'<option value="">No graph snapshots</option>';if(old&&d.graphs.some(g=>g.assessment_id===old))s.value=old;if(s.value)await selectGraph(s.value);else $("moduleList").innerHTML='<div class="empty">No graph snapshots persisted yet. Enable graph ingestion in the assessment workflow.</div>'}catch(e){$("moduleList").textContent=e.message}}$("graphSelect").onchange=()=>selectGraph($("graphSelect").value);
async function selectGraph(id){if(!id)return;activeGraph=id;activeModule=null;activeModuleData=null;graphRiskIndex={};moduleRequestId++;$("moduleTitle").textContent="Select a module";$("moduleSubtitle").textContent="Module dependency details will appear here.";$("graphCanvas").innerHTML='<div class="empty">Choose a module to inspect its dependencies.</div>';try{const [all,first]=await Promise.all([api("/api/graphs"),api("/api/graphs/"+encodeURIComponent(id)+"/modules?limit=250")]);const g=all.graphs.find(x=>x.assessment_id===id);if(!g)throw new Error("Graph snapshot metadata not found");$("gModules").textContent=g.module_count;$("gNodes").textContent=g.node_count;$("gEdges").textContent=g.edge_count;$("gCommit").textContent=g.source_commit;modulesCache=first.modules;$("moduleCount").textContent=first.total+" modules · showing "+first.modules.length+"; search for others";renderModules()}catch(e){$("moduleList").textContent="Unable to load graph modules: "+e.message;console.error(e)}}
async function searchModules(){if(!activeGraph)return;try{const d=await api("/api/graphs/"+encodeURIComponent(activeGraph)+"/modules?"+new URLSearchParams({q:$("moduleSearch").value.trim(),limit:"250"}));modulesCache=d.modules;$("moduleCount").textContent=d.total+" matching modules · showing "+d.modules.length;renderModules()}catch(e){$("moduleList").textContent=e.message}}
function renderModules(){const items=modulesCache;$("moduleList").innerHTML=items.map(m=>'<button class="module-item '+(activeModule===(m.module_selector||m.module)?"active":"")+'" data-selector="'+esc(m.module_selector||m.module)+'"><b>'+esc(m.module_selector||m.module)+'</b><small>'+m.node_count+' nodes · '+m.edge_count+' edges</small></button>').join("")||'<div class="empty">No modules match.</div>';$("moduleList").querySelectorAll("button").forEach(b=>b.onclick=()=>selectModule(b.dataset.selector))}
let moduleSearchDebounce;$("moduleSearch").oninput=()=>{clearTimeout(moduleSearchDebounce);moduleSearchDebounce=setTimeout(searchModules,250)};
async function selectModule(selector){
 const requestId=++moduleRequestId,graphId=activeGraph;activeModule=selector;renderModules();
 $("moduleTitle").textContent="Loading module…";$("moduleSubtitle").textContent=selector;
 $("dependencySearchResults").innerHTML='<div class="empty">Loading module summary…</div>';
 $("selectedCount").textContent="—";$("omittedCount").textContent="—";
 try{
  const [summary,risk]=await Promise.all([
   api("/api/graphs/"+encodeURIComponent(graphId)+"/dependencies?"+new URLSearchParams({selector})),
   api("/api/graphs/"+encodeURIComponent(graphId)+"/risk-index?selector="+encodeURIComponent(selector))
  ]);
  if(requestId!==moduleRequestId||graphId!==activeGraph||selector!==activeModule)return;
  activeModuleData={module_selector:selector,module:summary.module,nodes:[],edges:[]};
  graphRiskIndex=risk.matches||{};selectedDependency=null;
  $("moduleTitle").textContent=summary.module||selector;
  $("moduleSubtitle").textContent=selector+" · "+summary.node_count+" nodes · "+summary.edge_count+" edge occurrences";
  $("selectedCount").textContent=summary.selected_edge_count;
  $("omittedCount").textContent=summary.omitted_edge_count;
  renderDependencySearch();
  $("dependencySearchMeta").textContent=summary.node_count+" nodes · "+summary.edge_count+" edge occurrences · search runs server-side";
  $("pathResult").textContent="Search for a dependency to inspect its exact occurrences and paths.";
  $("dependencyInspector").innerHTML='<div class="empty">Search for a dependency and select a result to inspect its complete dependency paths.</div>';
 }catch(e){
  if(requestId!==moduleRequestId||graphId!==activeGraph||selector!==activeModule)return;
  $("moduleTitle").textContent="Unable to load module";$("moduleSubtitle").textContent=selector;
  $("dependencySearchResults").innerHTML='<div class="empty">'+esc(e.message)+'</div>';
 }
}
let dependencySearchTimer,dependencySearchRequest=0;
const dependencySearchInput=$("dependencySearch");
if(dependencySearchInput)dependencySearchInput.addEventListener("input",()=>{
 clearTimeout(dependencySearchTimer);
 dependencySearchTimer=setTimeout(searchModuleDependencies,250);
});
async function renderDependencySearch(){
 const host=$("dependencySearchResults");
 if(!host)return;
 host.innerHTML='<div class="empty">Search by artifact, group, coordinate, version or PURL. Results include dependencies beyond the former 100-node display limit.</div>';
 $("dependencySearchMeta").textContent=activeModuleData?(activeModuleData.nodes||[]).length+" nodes · "+(activeModuleData.edges||[]).length+" edge occurrences loaded":"Select a module first";
 if(dependencySearchInput)dependencySearchInput.value="";
}
async function searchModuleDependencies(){
 if(!activeGraph||!activeModule||!dependencySearchInput)return;
 const q=dependencySearchInput.value.trim(),host=$("dependencySearchResults"),request=++dependencySearchRequest;
 if(q.length<2){host.innerHTML='<div class="empty">Enter at least two characters.</div>';return}
 host.innerHTML='<div class="empty">Searching complete module inventory…</div>';
 try{
  const params=new URLSearchParams({selector:activeModule,q,limit:"100"});
  const d=await api("/api/graphs/"+encodeURIComponent(activeGraph)+"/dependencies?"+params);
  if(request!==dependencySearchRequest||q!==dependencySearchInput.value.trim())return;
  $("dependencySearchMeta").textContent=d.total+" matching dependencies · showing "+d.dependencies.length;
  host.innerHTML=d.dependencies.map(item=>'<button type="button" class="dependency-result" data-coordinate="'+esc(item.coordinate)+'"><span><b>'+esc(item.package_name)+'</b><small>'+esc(item.coordinate)+'</small></span><span class="dependency-result-meta"><small>'+esc(item.version||"version unknown")+'</small><small>'+item.occurrence_count+' occurrence(s) · '+item.selected_occurrences+' selected · '+item.omitted_occurrences+' omitted</small></span></button>').join("")||'<div class="empty">No matching dependencies.</div>';
  host.querySelectorAll("[data-coordinate]").forEach(button=>button.onclick=()=>loadDependencyPaths(button.dataset.coordinate));
 }catch(e){if(request!==dependencySearchRequest)return;host.innerHTML='<div class="empty">'+esc(e.message)+'</div>'}
}
async function loadDependencyPaths(coordinate){
 const host=$("dependencyInspector");
 host.innerHTML='<div class="empty">Reconstructing dependency paths and occurrences…</div>';
 try{
  const params=new URLSearchParams({selector:activeModule,coordinate,limit:"50"});
  const d=await api("/api/graphs/"+encodeURIComponent(activeGraph)+"/dependency-paths?"+params);
  const occurrenceHtml=d.occurrences.map((occ,i)=>{
   const status=occ.resolution_status==="omitted"?"Omitted":"Selected";
   const paths=occ.paths.map(path=>'<div class="dependency-path">'+path.map((node,index)=>(index?'<span class="path-arrow">↓</span>':"")+'<code>'+esc(node)+'</code>').join("")+'</div>').join("");
   return '<article class="dependency-occurrence"><header><b>Occurrence '+(i+1)+'</b><span class="tag '+(status==="Omitted"?"warning":"")+'">'+status+'</span></header><div class="dependency-occurrence-meta"><span>Edge: '+esc(occ.edge_id||"Unavailable")+'</span><span>Index: '+esc(occ.occurrence_index??"Unavailable")+'</span><span>Scope: '+esc(occ.scope||"Unknown")+'</span></div>'+(occ.omission_reason?'<p>Omission reason: <b>'+esc(occ.omission_reason)+'</b></p>':"")+paths+'</article>';
  }).join("");
  host.innerHTML='<div class="dependency-inspector-head"><div><span class="eyebrow">DEPENDENCY PATH INSPECTOR</span><h3>'+esc(coordinate)+'</h3></div><span class="scope-tag">'+esc(d.occurrences.length)+' occurrence(s)</span></div><div class="dependency-path-summary">'+(d.complete?'All paths within configured search bounds were returned.':'Path enumeration was truncated; review requires additional evidence.')+'</div>'+(occurrenceHtml||'<div class="empty">No incoming dependency occurrences were found. This may be a module root.</div>');
 }catch(e){host.innerHTML='<div class="empty">'+esc(e.message)+'</div>'}
}

function dependencyRisk(selector,coordinate){const matches=graphRiskIndex[JSON.stringify([selector,coordinate])]||[];const statuses=matches.map(x=>String(x.impact?.applicability_status||"unknown").toLowerCase());if(statuses.includes("affected"))return "affected";if(statuses.length&&statuses.every(x=>x==="not_affected"))return "not-affected";if(statuses.length)return "unknown";return "no-finding";}
function drawGraph(nodes,edges,moduleName){
 const rootCoordinate=edges.find(e=>e.from)?.from||moduleName;
 const root={coordinate:rootCoordinate,scope:"selected module"};
 const shown=[root,...nodes.filter(n=>n.coordinate!==rootCoordinate).slice(0,99)];
 const ids=new Set(shown.map(n=>n.coordinate)),adj=new Map(),depth=new Map([[rootCoordinate,0]]);
 for(const edge of edges){if(edge.resolution_status==="omitted"||!ids.has(edge.from)||!ids.has(edge.to))continue;if(!adj.has(edge.from))adj.set(edge.from,[]);adj.get(edge.from).push(edge.to)}
 const queue=[rootCoordinate];while(queue.length){const cur=queue.shift();for(const nxt of adj.get(cur)||[]){if(!depth.has(nxt)){depth.set(nxt,(depth.get(cur)||0)+1);queue.push(nxt)}}}
 const layers=new Map();for(const n of shown){const d=depth.get(n.coordinate)||1;if(!layers.has(d))layers.set(d,[]);layers.get(d).push(n)}
 const maxDepth=Math.max(1,...layers.keys()),w=1120,h=Math.max(520,(maxDepth+1)*210),cx=w/2,cy=h/2,pos={};
 pos[rootCoordinate]={x:cx,y:cy};
 for(const [d,layer] of [...layers.entries()].sort((a,b)=>a[0]-b[0])){if(d===0)continue;const radius=Math.min(170+d*125,Math.min(w,h)*.43);layer.sort((a,b)=>a.coordinate.localeCompare(b.coordinate));layer.forEach((n,i)=>{const angle=(-Math.PI/2)+(2*Math.PI*i/layer.length);pos[n.coordinate]={x:cx+Math.cos(angle)*radius,y:cy+Math.sin(angle)*radius}})}
 const selector=activeModuleData?.module_selector||activeModule;
 const edgesSvg=edges.filter(e=>e.resolution_status!=="omitted"&&pos[e.from]&&pos[e.to]).map(e=>{const a=pos[e.from],b=pos[e.to];return '<path class="graph-edge" d="M '+a.x+' '+a.y+' L '+b.x+' '+b.y+'"/>'}).join("");
 const omittedSvg=edges.filter(e=>e.resolution_status==="omitted"&&pos[e.from]&&pos[e.to]).map(e=>{const a=pos[e.from],b=pos[e.to];return '<path class="graph-edge omitted" d="M '+a.x+' '+a.y+' L '+b.x+' '+b.y+'"/>'}).join("");
 const nodeSvg=shown.map((n,i)=>{const p=pos[n.coordinate]||{x:cx,y:cy},risk=i===0?"root":dependencyRisk(selector,n.coordinate),label=i===0?(moduleName||n.coordinate):n.coordinate.split(":").slice(0,2).join(":");return '<g class="graph-node risk-'+risk+(selectedDependency===n.coordinate?" selected":"")+'" data-coordinate="'+esc(n.coordinate)+'" tabindex="0" role="button" aria-label="Inspect '+esc(n.coordinate)+'"><circle class="node-halo" cx="'+p.x+'" cy="'+p.y+'" r="'+(i===0?22:17)+'"/><circle class="node-core" cx="'+p.x+'" cy="'+p.y+'" r="'+(i===0?13:9)+'"/><text x="'+(p.x+20)+'" y="'+(p.y+4)+'">'+esc(label.length>34?label.slice(0,31)+"…":label)+'</text><title>'+esc(n.coordinate)+' · '+esc(risk==="no-finding"?"No correlated finding":risk)+'</title></g>'}).join("");
 const canvas=$("graphCanvas");
 canvas.innerHTML='<div class="graph-controls"><button type="button" data-zoom="in" aria-label="Zoom in">+</button><button type="button" data-zoom="out" aria-label="Zoom out">−</button><button type="button" data-zoom="reset">Reset</button></div><div class="graph-risk-legend"><span class="risk-key affected">Affected</span><span class="risk-key unknown">Unknown</span><span class="risk-key not-affected">Not affected</span><span class="risk-key no-finding">No finding</span></div><svg class="network-svg" viewBox="0 0 '+w+' '+h+'" role="img" aria-label="Interactive dependency network"><g class="network-world">'+edgesSvg+omittedSvg+nodeSvg+'</g></svg>'+(nodes.length>99?'<div class="callout">Showing 99 dependencies plus the module root. Use module search and dependency inspector for the full module inventory.</div>':"");
 const svg=canvas.querySelector("svg"),world=svg.querySelector(".network-world");let scale=1,tx=0,ty=0,drag=null;
 const apply=()=>world.setAttribute("transform","translate("+tx+" "+ty+") scale("+scale+")");
 canvas.querySelectorAll("[data-zoom]").forEach(btn=>btn.onclick=()=>{const action=btn.dataset.zoom;if(action==="reset"){scale=1;tx=0;ty=0}else scale=Math.max(.45,Math.min(2.8,scale*(action==="in"?1.2:.83)));apply()});
 svg.addEventListener("wheel",ev=>{ev.preventDefault();const factor=ev.deltaY<0?1.12:.89;scale=Math.max(.45,Math.min(2.8,scale*factor));apply()},{passive:false});
 svg.addEventListener("pointerdown",ev=>{if(ev.target.closest(".graph-node"))return;drag={x:ev.clientX-tx,y:ev.clientY-ty};svg.setPointerCapture(ev.pointerId)});
 svg.addEventListener("pointermove",ev=>{if(!drag)return;tx=ev.clientX-drag.x;ty=ev.clientY-drag.y;apply()});
 svg.addEventListener("pointerup",()=>drag=null);svg.addEventListener("pointercancel",()=>drag=null);
 canvas.querySelectorAll(".graph-node").forEach(el=>{const pick=()=>{selectedDependency=el.dataset.coordinate;renderDependencyDetail(selectedDependency);canvas.querySelectorAll(".graph-node").forEach(x=>x.classList.toggle("selected",x===el))};el.addEventListener("click",pick);el.addEventListener("keydown",ev=>{if(ev.key==="Enter"||ev.key===" "){ev.preventDefault();pick()}})});
 renderDependencyDetail(selectedDependency||rootCoordinate);
}
function formatAffectedRanges(obs){const ranges=(obs.affected_ranges||[]).map(r=>(r.type?r.type+": ":"")+((r.events||[]).map(e=>Object.entries(e).map(([k,v])=>k+" "+v).join(" ")).join(" → ")));const exact=obs.affected_versions||[];return [...ranges,...(exact.length?["Exact versions: "+exact.join(", ")]:[])].join("; ")||"Not supplied by scanner evidence"}
function renderDependencyDetail(coordinate){
 const host=$("dependencyInspector");if(!host)return;
 if(!coordinate||!activeModuleData){host.innerHTML='<div class="empty">Select a dependency node to inspect its version and vulnerability evidence.</div>';return}
 const node=(activeModuleData.nodes||[]).find(n=>n.coordinate===coordinate)||{},parts=coordinate.split(":"),group=parts[0]||"",artifact=parts[1]||"",version=parts.length>=5?parts[parts.length-2]:"Unknown",scope=parts.length>=5?parts[parts.length-1]:(node.scope||"Unknown"),selector=activeModuleData.module_selector||activeModule;
 const findings=graphRiskIndex[JSON.stringify([selector,coordinate])]||[];
 const statuses=findings.map(x=>String(x.impact.applicability_status||"unknown").toLowerCase());
 const overall=statuses.includes("affected")?"affected":statuses.length&&statuses.every(x=>x==="not_affected")?"not-affected":statuses.length?"unknown":"no-finding";
 const overallText={"affected":"Affected version evidence found","not-affected":"Outside supplied affected ranges","unknown":"Applicability unknown","no-finding":"No correlated vulnerability evidence"}[overall];
 const cards=findings.map(({finding:f,impact,observation:obs})=>{
  const fixed=obs.fixed_versions||f.fixed_versions||[],sev=String(obs.severity||f.severity||"UNKNOWN").toUpperCase(),status=String(impact.applicability_status||"unknown").toLowerCase(),statusLabel=status==="not_affected"?"Not affected":status==="affected"?"Affected":"Unknown",range=obs.affected_ranges?.length||obs.affected_versions?.length?formatAffectedRanges({...obs,affected_ranges:obs.affected_ranges||impact.affected_ranges||[],affected_versions:obs.affected_versions||impact.affected_versions||[]}):formatAffectedRanges({affected_ranges:impact.affected_ranges||[],affected_versions:impact.affected_versions||[]});
  return '<article class="vuln-card"><div class="vuln-card-head"><b>'+esc(f.advisory_id||f.finding_id)+'</b><span class="severity '+esc(sev)+'">'+esc(sev)+'</span></div><div class="vuln-grid"><div><small>Scanner-observed version</small><b>'+esc(f.package_version||"Not supplied")+'</b></div><div><small>Resolved Maven version</small><b>'+esc(impact.maven_identity?.version||version)+'</b></div><div><small>Affected version range</small><b>'+esc(range)+'</b></div><div><small>Fixed version(s)</small><b>'+esc(fixed.join(", ")||"Not provided")+'</b></div><div><small>Applicability</small><b class="applicability-value '+(status==="not_affected"?"not-affected":status)+'">'+statusLabel+'</b></div></div><small class="muted">'+esc(impact.applicability_reason||"The assessment does not contain sufficient range evidence to determine applicability.")+' · Assessment: '+esc(activeGraph)+' · Disposition: '+esc(f.disposition)+' · '+esc(f.remediation_status)+' · '+esc((obs.scanner_sources||f.scanner_sources||[]).join(", ")||"Scanner unknown")+'</small></article>'
 }).join("");
 host.innerHTML='<div class="dependency-inspector-head"><div><span class="eyebrow">DEPENDENCY DETAILS</span><h3>'+esc(coordinate)+'</h3></div><span class="scope-tag">'+esc(scope)+'</span></div><div class="dependency-facts"><div><small>Group ID</small><b>'+esc(group)+'</b></div><div><small>Artifact ID</small><b>'+esc(artifact)+'</b></div><div><small>Resolved version</small><b>'+esc(version)+'</b></div><div><small>Maven scope</small><b>'+esc(scope)+'</b></div></div><div class="applicability-summary '+overall+'"><span>Overall applicability</span><strong>'+overallText+'</strong><small>'+findings.length+' correlated advisory record(s) · '+(overall==="affected"?"At least one record identifies this version as affected.":overall==="unknown"?"Evidence is incomplete; do not treat this as safe.":overall==="not-affected"?"All correlated records have comparable ranges excluding this version.":"No advisory was correlated to this exact dependency in this assessment.")+'</small></div><div class="vulnerability-section"><h4>Vulnerability intelligence · '+findings.length+' matched finding(s) in this assessment</h4>'+(cards||'<div class="empty compact-empty">No finding is correlated to this dependency in the selected assessment. This does not prove the dependency is vulnerability-free.</div>')+'</div><p class="inspector-note">A selected dependency path establishes dependency presence, not vulnerable-code reachability or exploitability. Unknown applicability requires evidence review.</p>'
}
$("findPath").onclick=async()=>{try{const d=await api("/api/graphs/"+encodeURIComponent(activeGraph)+"/paths?"+new URLSearchParams({selector:activeModule,source:$("pathSource").value.trim(),target:$("pathTarget").value.trim()}));$("pathResult").textContent=d.paths.length?d.paths.map(p=>p.join("\n ↓\n")).join("\n\n"):"No selected path found. "+d.semantics}catch(e){$("pathResult").textContent=e.message}};


let assessmentPackages=[],assessmentDetails=new Map(),assessmentExpanded=new Set(),assessmentOffset=0,assessmentTotal=0,assessmentSearchDebounce,assessmentRequestId=0,assessmentOutcomeFilter="all";

let assessmentHistoryCache=[];
let assessmentComparisonData=null,assessmentComparisonFilter="all",assessmentComparisonQuery="";
function assessmentSourceLabel(a){
 const repo=a.source_repository||"Repository not recorded";
 const ref=a.source_ref?(String(a.source_ref_type||"ref")+": "+a.source_ref):"Reference not recorded";
 const branch=a.source_branch?" · Branch: "+a.source_branch:"";
 return repo+" · "+ref+branch;
}
async function loadAssessmentHistory(){
 const host=$("assessmentHistoryRows"),baseline=$("assessmentBaseline"),candidate=$("assessmentCandidate");
 if(!host||!baseline||!candidate)return;
 $("assessmentHistoryMessage").textContent="Loading assessment history…";
 try{
  const d=await api("/api/assessments?limit=200");
  assessmentHistoryCache=d.assessments||[];
  $("assessmentHistoryCount").textContent=assessmentHistoryCache.length+" immutable snapshots · newest first";
  host.innerHTML=assessmentHistoryCache.length?'<div class="table-wrap"><table class="assessment-snapshot-table"><thead><tr><th>Assessment</th><th>Observed</th><th>Source / branch</th><th>Commit</th><th>Findings</th><th>Retained data</th></tr></thead><tbody>'+assessmentHistoryCache.map(a=>'<tr><td><b>'+esc(a.assessment_id)+'</b></td><td>'+esc(a.observed_at?new Date(a.observed_at).toLocaleString():"Time unavailable")+'</td><td>'+esc(assessmentSourceLabel(a))+'</td><td><code>'+esc((a.source_commit||"Not recorded").slice(0,12))+'</code></td><td>'+esc(a.findings_observed??0)+'</td><td>'+(a.has_inventory?'Inventory':'No inventory')+' · '+(a.has_evidence?'Evidence':'No evidence')+'</td></tr>').join("")+'</tbody></table></div>':'<div class="empty">No assessment snapshots have been ingested.</div>';
  const options=assessmentHistoryCache.map(a=>'<option value="'+esc(a.assessment_id)+'">'+esc(a.assessment_id)+' · '+esc(a.source_branch||a.source_ref||"source unknown")+' · '+esc(a.observed_at?new Date(a.observed_at).toLocaleString():"time unknown")+'</option>').join("");
  baseline.innerHTML='<option value="">Select baseline</option>'+options;
  candidate.innerHTML='<option value="">Select candidate</option>'+options;
  if(assessmentHistoryCache.length>=2){
   baseline.value=assessmentHistoryCache[1].assessment_id;
   candidate.value=assessmentHistoryCache[0].assessment_id;
   $("assessmentHistoryMessage").textContent="Loaded "+assessmentHistoryCache.length+" snapshots. Select any two source revisions to compare.";
   await compareAssessmentSnapshots();
  }else{
   $("assessmentHistoryMessage").textContent="One snapshot is available. Ingest another assessment to compare changes over time.";
  }
 }catch(e){$("assessmentHistoryMessage").textContent="Unable to load assessment history: "+e.message}
}
async function loadActivity(){
 const host=$("activityRows");if(!host)return;
 $("activityMessage").textContent="Loading assessment activity…";
 try{
  const d=await api("/api/assessments?limit=200"),items=d.assessments||[];
  $("activityCount").textContent=items.length+" assessment events";
  host.innerHTML=items.map(a=>'<div class="activity-item"><div><b>Assessment completed · '+esc(a.assessment_id)+'</b><small>'+esc(a.product||"Product unavailable")+' · '+esc(a.observed_at?new Date(a.observed_at).toLocaleString():"Timestamp unavailable")+'</small><small>'+esc(a.source_repository||"Source repository unavailable")+' · '+esc(a.source_ref_type||"reference not recorded")+' '+esc(a.source_ref||"")+'</small><small>Commit: '+esc(a.source_commit||"Not recorded")+' · '+(a.has_inventory?"Inventory retained":"Inventory unavailable")+' · '+(a.has_evidence?"Scanner evidence retained":"Scanner evidence unavailable")+'</small></div><span class="tag">'+esc(a.findings_observed??0)+' findings</span></div>').join("")||'<div class="empty">No assessment activity has been recorded.</div>';
  $("activityMessage").textContent="Activity is derived from persisted assessment history. It does not represent unread notifications or workflow execution alerts.";
 }catch(e){$("activityMessage").textContent="Unable to load activity: "+e.message}
}
$("activityButton")?.addEventListener("click",()=>showView("activity"));
$("refreshActivity")?.addEventListener("click",loadActivity);
document.querySelectorAll("[data-findings-tab]").forEach(tab=>tab.addEventListener("click",event=>{
 const mode=tab.dataset.findingsTab;
 if(mode==="changed"||mode==="comparison"){
  event.preventDefault();showView("assessment-history");
  const panel=$("assessmentComparisonRows");if(panel)panel.scrollIntoView({behavior:"smooth",block:"start"});
  if(assessmentHistoryCache.length>=2){$("assessmentBaseline").value=assessmentHistoryCache[1].assessment_id;$("assessmentCandidate").value=assessmentHistoryCache[0].assessment_id;compareAssessmentSnapshots()}
  return;
 }
 if(mode==="provenance"){
  event.preventDefault();$("findingsRegisterPanel").hidden=true;$("findingProvenancePanel").hidden=false;
  document.querySelectorAll("[data-findings-tab]").forEach(x=>x.classList.toggle("active",x===tab));
  loadFindingProvenance();return;
 }
 $("findingsRegisterPanel").hidden=false;$("findingProvenancePanel").hidden=true;
 document.querySelectorAll("[data-findings-tab]").forEach(x=>x.classList.toggle("active",x===tab));
}));
async function loadFindingProvenance(){
 const host=$("findingProvenanceRows");if(!host)return;
 host.innerHTML='<div class="empty">Loading finding provenance…</div>';
 try{
  const d=await api("/api/findings?limit=100");
  host.innerHTML=d.findings?.length?'<table><thead><tr><th>Advisory</th><th>Package</th><th>Last observed</th><th>Observations</th><th>Remediation state</th></tr></thead><tbody>'+d.findings.map(f=>{const obs=f.observation_history||[];const last=obs[obs.length-1]||{};return '<tr data-id="'+esc(f.finding_id)+'"><td><b>'+esc(f.advisory_id||f.finding_id)+'</b></td><td>'+esc(f.package_name||"Unknown")+' · '+esc(f.package_version||"")+'</td><td>'+esc(last.assessment_id||"Not recorded")+'<br><small>'+esc(last.source_commit||"Commit unavailable")+'</small></td><td>'+obs.length+'</td><td>'+esc(f.remediation_status||"—")+'</td></tr>'}).join("")+'</tbody></table>':'<div class="empty">No finding provenance records available.</div>';
  bindRows("findingProvenanceRows");
 }catch(e){host.innerHTML='<div class="empty">'+esc(e.message)+'</div>'}
}
function renderAssessmentComparison(){
 const d=assessmentComparisonData;if(!d)return;
 const c=d.counts||{},b=d.baseline||{},a=d.candidate||{};
 const source=(x)=>[x.source_repository,x.source_branch||x.source_ref||"Source reference unavailable",x.source_commit?String(x.source_commit).slice(0,12):"Commit unavailable"].filter(Boolean).join(" · ");
 $("assessmentComparisonSummary").innerHTML='<div class="comparison-endpoint"><span>BASELINE</span><b>'+esc(b.assessment_id||"—")+'</b><small>'+esc(source(b))+'</small><small>'+esc(b.observed_at?new Date(b.observed_at).toLocaleString():"Time unavailable")+' · '+esc(b.findings_observed??c.baseline??0)+' observed findings</small></div><div class="comparison-arrow">→</div><div class="comparison-endpoint"><span>CANDIDATE</span><b>'+esc(a.assessment_id||"—")+'</b><small>'+esc(source(a))+'</small><small>'+esc(a.observed_at?new Date(a.observed_at).toLocaleString():"Time unavailable")+' · '+esc(a.findings_observed??c.candidate??0)+' observed findings</small></div>';
 const metrics=[["New in candidate",c.new??0,"new"],["Continuing",c.continuing??0,"continuing"],["Omitted in candidate",c.omitted_in_candidate??0,"omitted"],["No longer observed",c.no_longer_observed??0,"absent"],["Version changes",c.version_changes??0,"versions"]];
 $("assessmentComparisonMetrics").innerHTML=metrics.map(([label,value,key])=>'<button type="button" class="comparison-metric '+(assessmentComparisonFilter===key?"active":"")+'" data-assessment-filter="'+key+'"><span>'+label+'</span><b>'+esc(value)+'</b></button>').join("");
 const groups={new:d.new_findings||[],continuing:d.continuing_findings||[],omitted:d.omitted_findings||[],absent:d.no_longer_observed||[],versions:d.version_changes||[]};
 let items=assessmentComparisonFilter==="all"?Object.entries(groups).flatMap(([kind,list])=>list.map(x=>({kind,item:x}))):groups[assessmentComparisonFilter].map(x=>({kind:assessmentComparisonFilter,item:x}));
 const q=assessmentComparisonQuery.trim().toLowerCase();
 if(q)items=items.filter(({kind,item})=>{const x=kind==="versions"?[item.previous,item.current]:[item];return x.some(v=>[v.advisory_id,v.package_name,v.package_version,v.ecosystem,v.finding_id].join(" ").toLowerCase().includes(q))});
 const rows=items.map(({kind,item})=>{
  const old=kind==="versions"?item.previous:null,cur=kind==="versions"?item.current:item;
  const version=old?esc(old.package_version||"—")+" → "+esc(cur.package_version||"—"):esc(cur.package_version||"—");
  const severity=String(cur.severity||old?.severity||"UNKNOWN").toUpperCase();
  const severityClass=["CRITICAL","HIGH","MODERATE","LOW"].includes(severity)?severity.toLowerCase():"unknown";
  const change={new:"New in candidate",continuing:"Continuing",omitted:"Omitted in candidate",absent:"No longer observed",versions:"Version changed"}[kind]||kind;
  const detail=kind==="omitted"?(cur.omission_reason||"Candidate inventory records only omitted Maven occurrences."):"";
  return '<tr><td><b>'+esc(cur.package_name||old?.package_name||"—")+'</b></td><td>'+version+'</td><td>'+esc(cur.ecosystem||old?.ecosystem||"—")+'</td><td><span class="severity-badge '+severityClass+'">'+esc(severity)+'</span></td><td><b>'+esc(cur.advisory_id||old?.advisory_id||"—")+'</b></td><td><span class="change-type '+kind+'"'+(detail?' title="'+esc(detail)+'"':'')+'>'+change+'</span>'+(kind==="omitted"&&cur.candidate_omitted_modules?.length?'<small class="comparison-detail">Modules: '+esc(cur.candidate_omitted_modules.join(", "))+'</small>':'')+'</td></tr>';
 }).join("");
 const titles={all:"All comparison outcomes",new:"New in candidate",continuing:"Continuing observations",omitted:"Omitted in candidate",absent:"No longer observed",versions:"Version changes"};
 $("assessmentComparisonRows").innerHTML='<div class="comparison-results-head"><h3>'+titles[assessmentComparisonFilter]+' <span>('+items.length+')</span></h3><input id="assessmentComparisonSearch" class="search" placeholder="Filter package, advisory or ecosystem…" value="'+esc(assessmentComparisonQuery)+'"></div>'+(items.length?'<div class="table-wrap"><table class="assessment-comparison-table"><thead><tr><th>Package</th><th>Version</th><th>Ecosystem</th><th>Severity</th><th>Advisory</th><th>Change</th></tr></thead><tbody>'+rows+'</tbody></table></div>':'<div class="empty">No matching observations in this category.</div>');
 const warning=d.verification_warning||"This is a scanner observation comparison, not proof of remediation or release verification.";
 $("assessmentComparisonMessage").textContent=warning;
 $("assessmentComparisonMessage").className="callout comparison-warning";
}
async function compareAssessmentSnapshots(){
 const baseline=$("assessmentBaseline").value,candidate=$("assessmentCandidate").value;
 const message=$("assessmentComparisonMessage");
 if(!baseline||!candidate||baseline===candidate){
  assessmentComparisonData=null;message.textContent="Select two different assessment snapshots.";message.className="callout";
  $("assessmentComparisonSummary").innerHTML="";$("assessmentComparisonMetrics").innerHTML="";$("assessmentComparisonRows").innerHTML="";return;
 }
 message.textContent="Comparing assessment observations…";
 try{
  assessmentComparisonData=await api("/api/assessments/compare?"+new URLSearchParams({baseline,candidate}));
  assessmentComparisonFilter="all";assessmentComparisonQuery="";
  renderAssessmentComparison();
 }catch(e){message.textContent="Comparison failed: "+e.message}
}
$("compareAssessments")?.addEventListener("click",compareAssessmentSnapshots);
$("assessmentBaseline")?.addEventListener("change",()=>{$("assessmentComparisonMessage").textContent="Choose Compare to refresh the comparison."});
$("assessmentCandidate")?.addEventListener("change",()=>{$("assessmentComparisonMessage").textContent="Choose Compare to refresh the comparison."});
async function loadAssessmentPage(){
 try{
  const d=await api("/api/dashboard"),select=$("assessmentSelect"),old=select.value;
  select.innerHTML='<option value="">Select assessment</option>'+d.assessment_history.slice().reverse().map(a=>'<option value="'+esc(a.assessment_id)+'">'+esc(a.assessment_id)+' · '+esc((a.source_commit||"").slice(0,10))+'</option>').join("");
  if(old&&[...select.options].some(o=>o.value===old))select.value=old;
  else if(select.options.length>1)select.selectedIndex=1;
  if(select.value)await loadAssessmentPackages(true);
 }catch(e){$("assessmentMessage").textContent=e.message}
}
$("assessmentSelect").onchange=()=>loadAssessmentPackages(true);
$("assessmentOutcomeFilters").onclick=e=>{
 const card=e.target.closest("[data-outcome]");
 if(!card)return;
 const next=card.dataset.outcome;
 assessmentOutcomeFilter=assessmentOutcomeFilter===next?"all":next;
 loadAssessmentPackages(true);
};
$("assessmentSearch").oninput=()=>{clearTimeout(assessmentSearchDebounce);assessmentSearchDebounce=setTimeout(()=>loadAssessmentPackages(true),250)};
async function loadAssessmentPackages(reset=true){
 const id=$("assessmentSelect").value,query=$("assessmentSearch").value.trim(),requestId=++assessmentRequestId;
 if(!id)return;
 if(reset){assessmentOffset=0;assessmentPackages=[];assessmentDetails.clear();assessmentExpanded.clear();$("assessmentPackages").innerHTML='<div class="empty">Loading package outcomes…</div>'}
 try{
  const params=new URLSearchParams({q:query,outcome_filter:assessmentOutcomeFilter,offset:String(assessmentOffset),limit:"100"});
  const d=await api("/api/assessments/"+encodeURIComponent(id)+"/advisories?"+params);
  // Search input and assessment selection can change while requests are in flight.
  // Ignore stale responses so an earlier page cannot append duplicate package rows.
  if(requestId!==assessmentRequestId||id!==$("assessmentSelect").value||query!==$("assessmentSearch").value.trim())return;
  if(reset)$("assessmentPackages").innerHTML="";
  assessmentPackages=reset?(d.packages||[]):assessmentPackages.concat(d.packages||[]);
  assessmentTotal=d.filtered_total;
  renderAssessmentOutcomeFilters(d.outcome_summary||{});
  $("assessmentMessage").textContent="Assessment "+d.assessment_id+" · source commit "+d.source_commit+" · Original OSV evidence";
  const filterLabel=assessmentOutcomeFilter==="all"?"all outcomes":assessmentOutcomeFilter.replaceAll("_"," ");
  $("assessmentCount").textContent=d.filtered_total+" packages · showing "+assessmentPackages.length+" of "+d.filtered_total+" in "+filterLabel+" ("+d.package_total+" total)";
  renderAssessmentPackages();
 }catch(e){
  if(requestId!==assessmentRequestId)return;
  $("assessmentMessage").textContent=e.message;
  if(reset)$("assessmentPackages").innerHTML='<div class="empty">'+esc(e.message)+'</div>';
 }
}
function renderAssessmentOutcomeFilters(summary){
 const definitions=[
  ["no_matching","No matching OSV advisories","Queried successfully; no matches","green"],
  ["advisory_matches","Advisory matches","Packages with one or more matched advisories","red"],
  ["identity_unresolved","Identity unresolved","Not assessed; package identity needs review","amber"],
  ["unsupported","Unsupported","Not assessed; ecosystem unsupported","slate"],
 ];
 if(Number(summary.query_failed||0)>0)definitions.push(["query_failed","Query failed / incomplete","Not assessed; OSV query did not complete","amber"]);
 $("assessmentOutcomeFilters").innerHTML=definitions.map(([key,label,description,tone])=>{
  const active=assessmentOutcomeFilter===key;
  return '<button type="button" class="assessment-outcome-card '+tone+(active?' active':'')+'" data-outcome="'+key+'" aria-pressed="'+active+'"><span>'+label+'</span><strong>'+Number(summary[key]||0).toLocaleString()+'</strong><small>'+description+'</small></button>';
 }).join("");
}
function renderAssessmentPackages(){
 const host=$("assessmentPackages");
 host.innerHTML=assessmentPackages.map((p,i)=>{
  const open=assessmentExpanded.has(p.package_id),state=p.query_status||"unknown",count=Number(p.advisory_count||0);
  const countLabel=count===1?"1 matched advisory":count+" matched advisories";
  return '<article class="assessment-package" data-package="'+esc(p.package_id)+'"><div class="assessment-package-row"><button class="assessment-toggle" type="button" data-expand="'+i+'" aria-expanded="'+open+'">'+(open?"−":"+")+'</button><div class="assessment-package-main"><b>'+esc((p.namespace?p.namespace+":":"")+p.name)+'</b><small>'+esc(p.version||"Unknown")+' · '+esc(p.ecosystem||"Unknown")+' · '+esc(p.purl||"No PURL")+'</small></div><span class="assessment-state '+esc(state)+'">'+esc(state.replaceAll("_"," "))+'</span><span class="assessment-advisory-count">'+esc(countLabel)+'</span></div><div class="assessment-package-detail" data-detail="'+i+'" '+(open?"":"hidden")+'>'+(open?renderAssessmentPackageDetail(p,assessmentDetails.get(p.package_id)):"")+'</div></article>';
 }).join("")||'<div class="empty">No packages match this search.</div>';
 const old=$("assessmentLoadMore");if(old)old.remove();
 if(assessmentPackages.length<assessmentTotal){const more=document.createElement("button");more.id="assessmentLoadMore";more.className="btn ghost";more.textContent="Load 100 more packages";more.onclick=()=>{assessmentOffset=assessmentPackages.length;loadAssessmentPackages(false)};host.appendChild(more)}
 host.querySelectorAll("[data-expand]").forEach(btn=>btn.onclick=()=>toggleAssessmentPackage(Number(btn.dataset.expand)));
 host.querySelectorAll("[data-advisory]").forEach(btn=>btn.onclick=()=>openOsvAdvisory(btn.dataset.package,Number(btn.dataset.advisory)));
}
function renderAssessmentPackageDetail(p,d){
 if(!d)return '<div class="empty">Loading original OSV advisory records…</div>';
 const guidance=d.upgrade_guidance||{};
 const guidanceHtml='<div class="upgrade-guidance '+esc(guidance.status||"unknown")+'"><b>Upgrade guidance: '+esc((guidance.status||"unknown").replaceAll("_"," "))+'</b><div>Installed: '+esc(guidance.installed_version||p.version||"Unknown")+(guidance.candidate_version?' · Candidate fixed version: '+esc(guidance.candidate_version):"")+'</div><small>'+esc(guidance.reason||"No upgrade guidance available.")+'</small></div>';
 const failures=(d.advisory_fetch_failures||[]).map(x=>'<div class="assessment-warning">'+esc(x.advisory_id)+': '+esc(x.reason)+'</div>').join("");
 const advisoryDocuments=d.advisories||[],documentsById=new Map(advisoryDocuments.filter(a=>a&&a.id).map(a=>[String(a.id),a]));
 const ids=[...new Set([...(d.advisory_ids||[]).map(String),...advisoryDocuments.map(a=>String(a.id||"")).filter(Boolean)])];
 const advisories=ids.map(id=>{
  const a=documentsById.get(id),finding=(d.version_assessments||[]).find(f=>f.advisory_id===id)||{};
  const fixed=a?[...new Set((a.affected||[]).flatMap(x=>(x.ranges||[]).flatMap(r=>(r.events||[]).filter(e=>e.fixed).map(e=>e.fixed))))]:[];
  if(!a)return '<div class="assessment-advisory-missing"><div><b>'+esc(id)+'</b><small>OSV match recorded; original advisory document was not retrieved.</small></div><span class="assessment-advisory-meta">'+esc(finding.version_status||"version not assessed")+'</span></div>';
  const index=advisoryDocuments.indexOf(a);
  return '<button type="button" class="assessment-advisory-link" data-advisory="'+index+'" data-package="'+esc(p.package_id)+'"><span><b>'+esc(id)+'</b><small>'+esc(a.summary||"Open original advisory details")+'</small></span><span class="assessment-advisory-meta">'+esc(finding.version_status||"not evaluated")+(fixed.length?" · fixed: "+esc(fixed.join(", ")):"")+'</span></button>';
 }).join("");
 const countText=ids.length+" matched · "+advisoryDocuments.length+" original documents retrieved";
 const emptyText=d.query_status==="queried"&&!(d.advisory_fetch_failures||[]).length?"No matching OSV advisories found.":"No advisory IDs were returned; check the query status and retained evidence.";
 return '<div class="assessment-detail-meta"><span>Query: <b>'+esc(d.query_status||"unknown")+'</b></span><span>Retrieval: <b>'+esc(d.advisory_retrieval_status||"unknown")+'</b></span><span>Installed: <b>'+esc(p.version||"Unknown")+'</b></span><span>Advisories: <b>'+esc(countText)+'</b></span></div>'+(d.query_reason?'<p class="assessment-reason">'+esc(d.query_reason)+'</p>':"")+guidanceHtml+(failures||"")+(advisories||'<p class="assessment-no-advisories">'+esc(emptyText)+'</p>');
}
async function toggleAssessmentPackage(index,forceOpen=null){
 const p=assessmentPackages[index];if(!p)return;
 const current=assessmentExpanded.has(p.package_id),open=forceOpen===null?!current:forceOpen;
 const detail=document.querySelector('[data-detail="'+index+'"]'),button=document.querySelector('[data-expand="'+index+'"]');
 if(!open){assessmentExpanded.delete(p.package_id);assessmentDetails.delete(p.package_id);if(detail){detail.hidden=true;detail.innerHTML=""}if(button){button.textContent="+";button.setAttribute("aria-expanded","false")}return}
 if(button){button.textContent="−";button.setAttribute("aria-expanded","true")}
 assessmentExpanded.add(p.package_id);
 if(assessmentDetails.has(p.package_id)){if(detail){detail.hidden=false;detail.innerHTML=renderAssessmentPackageDetail(p,assessmentDetails.get(p.package_id));bindAssessmentAdvisoryButtons(detail)}return}
 if(detail){detail.hidden=false;detail.innerHTML=renderAssessmentPackageDetail(p,null)}
 try{
  const d=await api("/api/assessments/"+encodeURIComponent($("assessmentSelect").value)+"/advisories/detail?"+new URLSearchParams({package_id:p.package_id}));
  // Do not paint a response into a row after the assessment/search has changed.
  if(!assessmentExpanded.has(p.package_id)||$("assessmentSelect").value!==d.assessment_id)return;
  assessmentDetails.set(p.package_id,d);
  if(detail){detail.innerHTML=renderAssessmentPackageDetail(p,d);bindAssessmentAdvisoryButtons(detail)}
 }catch(e){if(detail&&assessmentExpanded.has(p.package_id))detail.innerHTML='<div class="assessment-warning">'+esc(e.message)+'</div>'}
}
function bindAssessmentAdvisoryButtons(root){root.querySelectorAll("[data-advisory]").forEach(btn=>btn.onclick=()=>openOsvAdvisory(btn.dataset.package,Number(btn.dataset.advisory)))}
async function expandAllAssessmentPackages(open){
 const indexes=assessmentPackages.map((_,i)=>i);
 if(!open){for(const i of indexes)await toggleAssessmentPackage(i,false);return}
 for(let i=0;i<indexes.length;i+=5)await Promise.all(indexes.slice(i,i+5).map(index=>toggleAssessmentPackage(index,true)));
}
$("assessmentExpandAll").onclick=()=>expandAllAssessmentPackages(true);
$("assessmentCollapseAll").onclick=()=>expandAllAssessmentPackages(false);
function openOsvAdvisory(packageId,index){
 const d=assessmentDetails.get(packageId),a=d?.advisories?.[index];if(!a)return;
 const finding=(d.version_assessments||[]).find(f=>f.advisory_id===a.id)||{};
 const aliases=(a.aliases||[]).map(x=>'<span class="tag">'+esc(x)+'</span>').join(" ");
 const refs=(a.references||[]).map(x=>x.url).filter(x=>typeof x==="string"&&/^https?:\/\//i.test(x)).map(url=>'<li><a href="'+esc(url)+'" target="_blank" rel="noopener noreferrer">'+esc(url)+'</a></li>').join("");
 const fixed=[...new Set((a.affected||[]).flatMap(x=>(x.ranges||[]).flatMap(r=>(r.events||[]).filter(e=>e.fixed).map(e=>e.fixed))))];
 const affected=(a.affected||[]).map(x=>'<div class="osv-affected"><b>'+esc(x.package?.ecosystem||"Unknown ecosystem")+' · '+esc(x.package?.name||"Unknown package")+'</b><div>Versions: '+esc((x.versions||[]).join(", ")||"Not enumerated")+'</div>'+(x.ranges||[]).map(r=>'<div class="osv-range"><b>'+esc(r.type||"Range")+'</b><pre>'+esc(JSON.stringify(r.events||[],null,2))+'</pre></div>').join("")+'</div>').join("");
 const source="https://osv.dev/vulnerability/"+encodeURIComponent(a.id||"");
 $("advisoryModalTitle").textContent=a.id||"OSV advisory";
 $("advisoryModalBody").innerHTML='<div class="advisory-facts"><div><small>Published</small><b>'+esc(a.published||"Not supplied")+'</b></div><div><small>Modified</small><b>'+esc(a.modified||"Not supplied")+'</b></div><div><small>Withdrawn</small><b>'+esc(a.withdrawn||"Not withdrawn")+'</b></div><div><small>Severity</small><b>'+esc((a.severity||[]).map(x=>x.type+": "+x.score).join("; ")||a.database_specific?.severity||"Not supplied")+'</b></div><div><small>Installed version</small><b>'+esc(d.package?.version||"Unknown")+'</b></div><div><small>Version assessment</small><b>'+esc(finding.version_status||"Not evaluated")+'</b></div><div><small>Fixed event(s)</small><b>'+esc(fixed.join(", ")||"OSV did not supply a fixed event")+'</b></div></div><h3>Summary</h3><p>'+esc(a.summary||"No summary supplied")+'</p><h3>Full description</h3><div class="osv-description">'+esc(a.details||"No detailed description supplied")+'</div><h3>Aliases</h3><div class="osv-aliases">'+(aliases||"None supplied")+'</div><h3>Affected packages and ranges</h3>'+(affected||'<p>No affected package records supplied.</p>')+'<h3>References</h3><ul>'+(refs||"<li>No references supplied.</li>")+'</ul><h3>Original OSV JSON</h3><pre class="osv-json">'+esc(JSON.stringify(a,null,2))+'</pre><p><a href="'+esc(source)+'" target="_blank" rel="noopener noreferrer">Open this advisory on OSV.dev ↗</a></p>';
 $("advisoryModal").hidden=false;
}
$("closeAdvisoryModal").onclick=()=>$("advisoryModal").hidden=true;
$("advisoryModal").onclick=e=>{if(e.target.id==="advisoryModal")$("advisoryModal").hidden=true};

let inventoryAssessment=null,inventoryOffset=0,inventoryTotal=0,inventoryDebounce;
async function loadInventory(){
 try{
  const d=await api("/api/dashboard"),select=$("inventorySelect"),old=select.value;
  select.innerHTML='<option value="">Select assessment</option>'+d.assessment_history.slice().reverse().map(a=>'<option value="'+esc(a.assessment_id)+'">'+esc(a.assessment_id)+' · '+esc((a.source_commit||"").slice(0,10))+'</option>').join("");
  if(old&&[...select.options].some(o=>o.value===old))select.value=old;else if(select.options.length>1)select.selectedIndex=1;
  if(select.value)await loadInventorySnapshot(true);
 }catch(e){$("inventoryMessage").textContent=e.message}
}
$("inventorySelect").onchange=()=>loadInventorySnapshot(true);
$("inventorySearch").oninput=()=>{clearTimeout(inventoryDebounce);inventoryDebounce=setTimeout(()=>loadInventorySnapshot(true),250)};
async function loadInventorySnapshot(reset=true){
 const id=$("inventorySelect").value;if(!id)return;
 if(reset){inventoryOffset=0;$("inventoryRows").innerHTML="";$("inventoryCount").textContent="Loading canonical packages…"}
 try{
  const params=new URLSearchParams({q:$("inventorySearch").value.trim(),outcome:$("inventoryOutcome").value,offset:String(inventoryOffset),limit:"100"});
  const [d,provenanceResult]=await Promise.all([
   api("/api/assessments/"+encodeURIComponent(id)+"/inventory?"+params),
   api("/api/releases/provenance?limit=500").catch(error=>({assignments:[],_error:error.message}))
  ]);
  // Release integration belongs to the validated candidate occurrence, not the
  // original vulnerable PURL. Keep the package identity stable while comparing
  // the candidate version independently.
  const purlIdentity=value=>String(value||"").replace(/@[^/?#]+(?=[?#]|$)/,"");
  const integratedByCandidate=new Map();
  for(const assignment of (provenanceResult.assignments||[])){
   if(!assignment.package_purl||!assignment.candidate_version||!assignment.integrated_commit_sha)continue;
   const key=purlIdentity(assignment.package_purl)+"|"+String(assignment.candidate_version).trim();
   if(!integratedByCandidate.has(key))integratedByCandidate.set(key,[]);
   integratedByCandidate.get(key).push(assignment);
  }
  inventoryAssessment=d;inventoryTotal=d.filtered_total;
  const searchTerm=$("inventorySearch").value.trim().toLowerCase();
  const visiblePackages=searchTerm?d.packages.filter(p=>[p.name,p.namespace,p.purl].some(value=>String(value||"").toLowerCase().includes(searchTerm))):d.packages;
  $("inventoryMessage").textContent="Assessment "+d.assessment_id+" · source commit "+d.source_commit+" · generated "+(d.generation?.engine||"canonical inventory");
  $("invPackages").textContent=d.summary?.canonical_packages??d.package_total;
  $("invMatches").textContent=d.vulnerability_summary?.matched_package_advisory_pairs??"—";
  $("invModules").textContent=d.summary?.module_associations??"—";
  const unmatchedObservations=Array.isArray(d.unmatched_observations)?d.unmatched_observations:[];
  $("invUnmatched").textContent=d.vulnerability_summary?.unmatched_osv_observations??unmatchedObservations.length;
  $("inventoryCount").textContent=searchTerm?visiblePackages.length+" matching packages":""+d.filtered_total+" matching packages · showing "+Math.min(inventoryOffset+d.packages.length,d.filtered_total)+" of "+d.package_total+" total";
  const renderEvidence=(observations)=>{
   const items=Array.isArray(observations)?observations.filter(x=>x&&typeof x==="object"):[];
   if(!items.length)return '<span class="muted">No scanner observations</span>';
   const keys=[...new Set(items.flatMap(x=>Object.keys(x)))].sort();
   return '<details class="inventory-evidence"><summary>'+items.length+' scanner observation'+(items.length===1?"":"s")+' · '+esc([...new Set(items.map(x=>x.source).filter(Boolean))].join(", ")||"source not specified")+'</summary><div class="table-wrap"><table><thead><tr>'+keys.map(k=>'<th>'+esc(k.replaceAll("_"," "))+'</th>').join("")+'</tr></thead><tbody>'+items.map(item=>'<tr>'+keys.map(k=>{const value=item[k];const shown=value===null||value===undefined?"—":typeof value==="object"?JSON.stringify(value):String(value);return '<td><small>'+esc(shown)+'</small></td>'}).join("")+'</tr>').join("")+'</tbody></table></div></details>';
  };
  const releaseReviewContent=new Map();
  const advisoryReviewContent=new Map();
  const rows=visiblePackages.map(p=>{
   const modules=[...new Set([...(p.module_associations||[]).map(x=>x.module_selector),...(p.normalized_module_associations||[]).map(x=>x.module_path)].filter(Boolean))];
   const advisories=(p.vulnerabilities||[]).map(v=>v.advisory_id+" ("+(v.severity||"severity unknown")+")").join("; ");
   const status=(p.assessment_status||"assessment_unavailable").replaceAll("_"," ");
   const reason=p.query_reason||p.advisory_retrieval_status||"—";
   const candidateKey=purlIdentity(p.purl)+"|"+String(p.version||"").trim();
   const integrations=integratedByCandidate.get(candidateKey)||[];
   const integrated=integrations.length>0;
   const releaseDetails=integrations.map(a=>{
    const release=a.release_name||"Release",branch=a.target_branch||"release branch",commit=a.integrated_commit_sha,url=a.integration_url||"";
    const commitLink=url?'<a href="'+esc(url)+'" target="_blank" rel="noopener noreferrer">'+esc(commit.slice(0,12))+'</a>':esc(commit.slice(0,12));
    return '<div class="inventory-release-status"><b>Integrated into '+esc(release)+'</b><br><small>Upgrade '+esc(a.installed_version||"Unknown")+' → '+esc(a.candidate_version||p.version||"Unknown")+'</small><br><small>Branch: '+esc(branch)+'</small><br><small>Commit: '+commitLink+'</small></div>';
   }).join("");
   const occurrenceDetails=integrations.map(a=>{
    const selected=new Set((a.remediated_module_selectors||[]).map(x=>String(x).trim().toLowerCase()));
    const selectedOccurrenceIds=new Set((a.remediated_occurrence_ids||[]).map(String));
    const occurrences=Array.isArray(a.source_occurrences)?a.source_occurrences:[];
    if(!occurrences.length)return '<small>Original occurrence evidence unavailable.</small>';
    return occurrences.map(o=>{
     const module=String(o.module_selector||"Unknown module"),resolution=String(o.resolution_status||"unknown").toLowerCase();
     const mapped=(o.occurrence_id&&selectedOccurrenceIds.has(String(o.occurrence_id)))||selected.has(module.trim().toLowerCase());
     const label=mapped?"Remediated · integrated":resolution==="omitted"?"Omitted · not remediated":"Not selected · not remediated";
     return '<div class="inventory-occurrence"><b>'+esc(module)+'</b><br><small>'+esc(resolution)+' · '+esc(o.scope||"scope unspecified")+' · '+esc(label)+'</small></div>';
    }).join("");
   }).join("");
   const advisoryItems=Array.isArray(p.vulnerabilities)?p.vulnerabilities:[];
   const advisoryHtml='<div class="ri-review-heading"><div><div class="eyebrow">OSV ADVISORY EVIDENCE</div><h3>Package review · advisories</h3><p>'+esc(p.name||"Package")+' · '+esc(p.version||"Version unavailable")+'</p></div><span class="ri-pill '+(advisoryItems.length?"review":"ready")+'">'+advisoryItems.length+' matched advisories</span></div>'+
    (advisoryItems.length?advisoryItems.map((v,index)=>{
     const entries=Object.entries(v||{}).map(([key,value])=>{
      const rendered=value&&typeof value==="object"?'<pre>'+esc(JSON.stringify(value,null,2))+'</pre>':esc(String(value??"—"));
      return '<div class="ri-review-field"><label>'+esc(key.replaceAll("_"," "))+'</label><div>'+rendered+'</div></div>';
     }).join("");
     return '<article class="ri-review-card"><header><b>Advisory '+(index+1)+'</b><span class="ri-pill review">'+esc(v.severity||"Severity unavailable")+'</span></header><div class="ri-review-fields">'+(entries||'<div class="ri-empty">No advisory fields were supplied.</div>')+'</div></article>';
    }).join(""):'<div class="ri-empty">No OSV advisory matches are recorded for this package in this assessment.</div>');
   advisoryReviewContent.set(String(p.package_id),advisoryHtml);
   releaseReviewContent.set(String(p.package_id),'<div class="ri-review-heading"><div><div class="eyebrow">RELEASE PROVENANCE</div><h3>Package review · release details</h3><p>'+esc(p.name||"Package")+' · '+esc(p.version||"Version unavailable")+'</p></div><span class="ri-pill '+(integrated?"ready":"manual")+'">'+(integrated?"Integrated":"No integration recorded")+'</span></div><section class="ri-review-section"><h4>Release integration</h4>'+(releaseDetails||'<div class="ri-empty">No release integration has been recorded for this package version.</div>')+'</section><section class="ri-review-section"><h4>Original dependency occurrences</h4>'+(occurrenceDetails||'<div class="ri-empty">No original dependency occurrence evidence is available.</div>')+'</section>');
   const exposure=integrated?"active-integrated":"active";
   const noMatchingAdvisories=Number(p.vulnerability_count??0)===0;
   return '<tr class="'+(noMatchingAdvisories?'inventory-no-advisories-row':'')+'" data-inventory-package="'+esc(p.package_id)+'"><td><b>'+esc(p.name||"Unknown")+'</b><br><small>'+esc(p.namespace||"")+'</small></td><td>'+esc(p.version||"Unknown")+'</td><td>'+esc(p.ecosystem||"—")+'</td><td><b>'+exposure+'</b></td><td><b>'+esc(status)+'</b><br><small>'+esc(reason)+'</small></td><td><div class="inventory-action-stack"><span class="inventory-action-count">'+esc(String((p.observations||[]).length))+' scanner observations</span><button type="button" class="ri-action inventory-review-button" data-inventory-review="scanner" aria-label="Review scanner evidence">Review</button></div></td><td><div class="inventory-action-stack"><span class="inventory-action-count">'+esc(String(modules.length))+' modules</span><button type="button" class="ri-action inventory-review-button" data-inventory-review="modules" aria-label="Review module associations">Review</button></div></td><td><div class="inventory-action-stack"><span class="inventory-action-count">'+esc(String(p.module_count??0))+' modules</span><button type="button" class="ri-action inventory-review-button" data-inventory-review="paths" aria-label="Review dependency paths">Review</button></div></td><td><div class="inventory-action-stack"><span class="inventory-action-count">'+(integrated?"Integration recorded":"No integration recorded")+'</span><button type="button" class="ri-action inventory-review-button" data-inventory-review="release" aria-label="Review release details">Review</button></div></td><td><div class="inventory-action-stack"><span class="inventory-action-count">'+esc(String(p.vulnerability_count??0))+' advisories</span><button type="button" class="ri-action inventory-review-button" data-inventory-review="advisories" aria-label="Review matched OSV advisories">Review</button></div></td><td><small>'+esc(p.purl||"No validated PURL")+'</small></td></tr>';
  }).join("");
  $("inventoryRows").innerHTML=rows?'<table class="inventory-table"><thead><tr><th>Package<span class="ri-help" tabindex="0" role="img" aria-label="Canonical package name and namespace as identified in the selected assessment." title="Canonical package name and namespace as identified in the selected assessment.">?</span></th><th>Version<span class="ri-help" tabindex="0" role="img" aria-label="Version observed in the selected assessment snapshot; this is not necessarily the latest registry version." title="Version observed in the selected assessment snapshot; this is not necessarily the latest registry version.">?</span></th><th>Ecosystem<span class="ri-help" tabindex="0" role="img" aria-label="Package ecosystem used to interpret the package identity and version." title="Package ecosystem used to interpret the package identity and version.">?</span></th><th>Exposure<span class="ri-help" tabindex="0" role="img" aria-label="Dependency presence and release integration state. Active means present; active-integrated means present with recorded release integration." title="Dependency presence and release integration state. Active means present; active-integrated means present with recorded release integration.">?</span></th><th>OSV assessment<span class="ri-help" tabindex="0" role="img" aria-label="Package-level advisory assessment outcome. No matching advisories means no OSV advisory was matched in this assessment." title="Package-level advisory assessment outcome. No matching advisories means no OSV advisory was matched in this assessment.">?</span></th><th>Scanner evidence<span class="ri-help" tabindex="0" role="img" aria-label="Number and details of scanner observations associated with this package, including scanner source and recorded evidence." title="Number and details of scanner observations associated with this package, including scanner source and recorded evidence.">?</span></th><th>Module associations<span class="ri-help" tabindex="0" role="img" aria-label="Distinct application modules associated with this package. Select Review to inspect the module list." title="Distinct application modules associated with this package. Select Review to inspect the module list.">?</span></th><th>Dependency paths<span class="ri-help" tabindex="0" role="img" aria-label="Dependency routes and occurrence evidence linking application modules to this package. Select Review to inspect paths." title="Dependency routes and occurrence evidence linking application modules to this package. Select Review to inspect paths.">?</span></th><th>Release details<span class="ri-help" tabindex="0" role="img" aria-label="Recorded release, version upgrade, target branch, integrated commit and original dependency occurrences, including selected and omitted mappings." title="Recorded release, version upgrade, target branch, integrated commit and original dependency occurrences, including selected and omitted mappings.">?</span></th><th>Advisories<span class="ri-help" tabindex="0" role="img" aria-label="Count and identifiers of OSV advisories matched to this package in the selected assessment." title="Count and identifiers of OSV advisories matched to this package in the selected assessment.">?</span></th><th>PURL<span class="ri-help" tabindex="0" role="img" aria-label="Canonical Package URL identifying package type, namespace, name and version." title="Canonical Package URL identifying package type, namespace, name and version.">?</span></th></tr></thead><tbody>'+rows+'</tbody></table>':'<div class="empty">No packages match this search.</div>';
  const reviewHost=$("inventoryRows");
  let inventoryTooltipPortal=$("inventoryTooltipPortal");
  if(!inventoryTooltipPortal){
   inventoryTooltipPortal=document.createElement("div");
   inventoryTooltipPortal.id="inventoryTooltipPortal";
   inventoryTooltipPortal.className="inventory-tooltip-portal";
   inventoryTooltipPortal.setAttribute("role","tooltip");
   inventoryTooltipPortal.style.display="none";
   document.body.appendChild(inventoryTooltipPortal);
  }
  const hideInventoryTooltip=()=>{inventoryTooltipPortal.style.display="none";};
  const showInventoryTooltip=el=>{
   const message=el.getAttribute("aria-label")||el.getAttribute("title")||"";
   if(!message)return;
   el.removeAttribute("title");
   inventoryTooltipPortal.textContent=message;
   inventoryTooltipPortal.style.display="block";
   const rect=el.getBoundingClientRect(),tip=inventoryTooltipPortal.getBoundingClientRect(),gap=8,margin=10;
   const left=Math.max(margin,Math.min(rect.left+(rect.width-tip.width)/2,window.innerWidth-tip.width-margin));
   const below=rect.bottom+gap;
   const top=below+tip.height<=window.innerHeight-margin?below:Math.max(margin,rect.top-tip.height-gap);
   inventoryTooltipPortal.style.left=left+"px";
   inventoryTooltipPortal.style.top=top+"px";
  };
  reviewHost.querySelectorAll(".ri-help").forEach(el=>{
   el.addEventListener("pointerenter",()=>showInventoryTooltip(el));
   el.addEventListener("pointerleave",hideInventoryTooltip);
   el.addEventListener("focus",()=>showInventoryTooltip(el));
   el.addEventListener("blur",hideInventoryTooltip);
  });
  window.addEventListener("scroll",hideInventoryTooltip,{capture:true,once:true});
  window.addEventListener("resize",hideInventoryTooltip,{once:true});
  reviewHost.querySelectorAll("[data-inventory-review]").forEach(button=>{
   button.onclick=async()=>{
    const row=button.closest("tr[data-inventory-package]"),packageId=row?.dataset.inventoryPackage,kind=button.dataset.inventoryReview;
    if(!row||!packageId)return;
    const existing=row.nextElementSibling;
    if(existing?.classList.contains("inventory-review-row")&&existing.dataset.reviewKind===kind){existing.remove();button.textContent="Review";return;}
    reviewHost.querySelectorAll(".inventory-review-row").forEach(x=>x.remove());
    reviewHost.querySelectorAll("[data-inventory-review]").forEach(x=>x.textContent="Review");
    button.disabled=true;button.textContent="Loading…";
    let panel='<div class="ri-inline-detail"><div class="ri-empty">Loading package review…</div></div>';
    const detailRow=document.createElement("tr");detailRow.className="inventory-review-row";detailRow.dataset.reviewKind=kind;detailRow.innerHTML='<td colspan="11">'+panel+'</td>';row.after(detailRow);
    try{
     const packageRecord=visiblePackages.find(x=>String(x.package_id)===String(packageId));
     let body="";
     if(kind==="advisories"){
      body=advisoryReviewContent.get(String(packageId))||'<div class="ri-empty">No advisory evidence is available for this package.</div>';
     }else if(kind==="release"){
      body=releaseReviewContent.get(String(packageId))||'<div class="ri-empty">Release details are unavailable for this package.</div>';
     }else if(kind==="scanner"){
      const items=Array.isArray(packageRecord?.observations)?packageRecord.observations:[];
      body='<div class="ri-review-heading"><div><div class="eyebrow">SCANNER PROVENANCE</div><h3>Package review · scanner evidence</h3><p>'+esc(packageRecord?.name||"Package")+' · '+esc(packageRecord?.version||"Version unavailable")+'</p></div><span class="ri-pill '+(items.length?"ready":"manual")+'">'+items.length+' observations</span></div>'+
       (items.length?items.map((item,index)=>{
        const entries=Object.entries(item||{}).map(([key,value])=>'<div class="ri-review-field"><label>'+esc(key.replaceAll("_"," "))+'</label><div>'+((value&&typeof value==="object")?'<pre>'+esc(JSON.stringify(value,null,2))+'</pre>':esc(value??"—"))+'</div></div>').join("");
        return '<article class="ri-review-card"><header><b>Observation '+(index+1)+'</b><span class="ri-pill manual">'+esc(item.source||item.scanner||"Scanner not specified")+'</span></header><div class="ri-review-fields">'+entries+'</div></article>';
       }).join(""):'<div class="ri-empty">No scanner observations were recorded for this package.</div>');
     }else{
      const context=await api("/api/assessments/"+encodeURIComponent(id)+"/packages/"+encodeURIComponent(packageId)+"/dependency-paths");
      const moduleItems=Array.isArray(context.modules)?context.modules:[];
      if(kind==="modules"){
       body='<div class="ri-review-heading"><div><div class="eyebrow">APPLICATION SCOPE</div><h3>Package review · module associations</h3><p>'+esc(packageRecord?.name||"Package")+' · '+esc(packageRecord?.version||"Version unavailable")+'</p></div><span class="ri-pill ready">'+moduleItems.length+' modules</span></div>'+
        (moduleItems.length?'<div class="ri-review-module-grid">'+moduleItems.map(m=>'<article class="ri-review-card"><b>'+esc(m.module||m.module_selector||"Unknown module")+'</b><small>'+esc(String((m.paths||[]).length))+' dependency occurrences</small></article>').join("")+'</div>':'<div class="ri-empty">No module associations were returned by the dependency-path read model.</div>');
      }else{
       const occurrences=moduleItems.flatMap(module=>(module.paths||[]).map(path=>({module:module.module||module.module_selector||"Unknown module",nodes:Array.isArray(path.nodes)?path.nodes:[],type:path.occurrence_type||"unknown",status:path.resolution_status||"unknown",scope:path.scope||"unspecified",index:path.occurrence_index,complete:path.path_complete!==false,omission:path.omission_reason||""})));
       const details=occurrences.map(item=>'<article class="ri-review-card"><header><b>'+esc(item.module)+'</b><span class="ri-pill '+(item.status==="omitted"?"undetermined":"ready")+'">'+esc(item.status)+'</span></header><p class="ri-dependency-route">'+esc(item.nodes.join(" → ")||"Dependency path unavailable")+'</p><small>'+esc([item.type,"scope: "+item.scope,item.index!==null&&item.index!==undefined?"occurrence #"+item.index:""].filter(Boolean).join(" · "))+'</small>'+(item.complete?"":'<p class="assessment-warning">Incomplete path: root-to-parent route unavailable.</p>')+(item.omission?'<p class="assessment-warning">Omission: '+esc(item.omission)+'</p>':"")+'</article>');
       const reconciliation=context.occurrence_reconciliation||{};
       body='<div class="ri-review-heading"><div><div class="eyebrow">DEPENDENCY GRAPH EVIDENCE</div><h3>Package review · dependency paths</h3><p>'+esc(packageRecord?.name||"Package")+' · '+esc(packageRecord?.version||"Version unavailable")+'</p></div><span class="ri-pill '+(reconciliation.complete===false?"review":"ready")+'">'+occurrences.length+' occurrences</span></div>'+
        (details.join("")||'<div class="ri-empty">No matching dependency occurrences were found in the normalized graph.</div>')+
        (reconciliation.complete===false?'<div class="ri-note">Occurrence coverage is incomplete · '+esc(reconciliation.unmatched_associations??"unknown")+' unmatched inventory associations'+(reconciliation.truncated?"; enumeration limit reached":"")+'.</div>':"");
      }
     }
     detailRow.querySelector("td").innerHTML='<div class="ri-inline-detail">'+body+'</div>';
     button.textContent="Close";
    }catch(error){
     detailRow.querySelector("td").innerHTML='<div class="ri-inline-detail"><div class="ri-note">Unable to load package review: '+esc(error.message)+'</div></div>';
     button.textContent="Retry";
    }finally{button.disabled=false;}
   };
  });
  inventoryOffset+=d.packages.length;
  const old=$("loadMoreInventory");if(old)old.remove();
  if(!searchTerm&&inventoryOffset<inventoryTotal){const more=document.createElement("button");more.id="loadMoreInventory";more.className="btn ghost";more.textContent="Load 100 more";more.onclick=()=>loadInventorySnapshot(false);$("inventoryRows").appendChild(more)}
  const unmatched=unmatchedObservations.slice(0,100);
  $("unmatchedRows").innerHTML=unmatched.length?'<table><thead><tr><th>Scanner</th><th>Identity</th><th>Version</th><th>Advisories</th><th>Reason</th></tr></thead><tbody>'+unmatched.map(x=>'<tr><td>'+esc(x.source)+'</td><td>'+esc(x.raw_purl||x.raw_identity||"Unknown")+'</td><td>'+esc(x.raw_version||"Unknown")+'</td><td>'+esc((x.advisory_ids||[]).join(", "))+'</td><td>'+esc(x.identity_reason||x.reconciliation_status||x.reason||"Unmatched")+'</td></tr>').join("")+'</tbody></table>':'<div class="empty">No unmatched OSV observations.</div>';
 }catch(e){$("inventoryMessage").textContent=e.message;if(reset)$("inventoryRows").innerHTML='<div class="empty">'+esc(e.message)+'</div>'}
}
document.querySelectorAll("[data-outcome]").forEach(btn=>btn.addEventListener("click",async()=>{showView("inventory");await loadInventory();$("inventoryOutcome").value=btn.dataset.outcome;await loadInventorySnapshot(true)}));
$("inventoryOutcome").onchange=()=>loadInventorySnapshot(true);
let evidenceData=null,evidenceOffset=0,evidenceDebounce;
async function loadEvidence(){
 try{
  const d=await api("/api/dashboard");
  const select=$("evidenceSelect"),old=select.value;
  select.innerHTML='<option value="">Select assessment</option>'+d.assessment_history.slice().reverse().map(a=>'<option value="'+esc(a.assessment_id)+'">'+esc(a.assessment_id)+' · '+esc((a.source_commit||"").slice(0,10))+'</option>').join("");
  if(old&&[...select.options].some(o=>o.value===old))select.value=old;
  else if(select.options.length>1)select.selectedIndex=1;
  if(select.value)await loadEvidenceSnapshot(select.value);
 }catch(e){$("evidenceMessage").textContent=e.message}
}
$("evidenceSelect").onchange=()=>loadEvidenceSnapshot($("evidenceSelect").value);
async function loadEvidenceSnapshot(id,q=""){
 if(!id)return;
 $("evidenceMessage").textContent="Loading assessment evidence…";
 try{
  const d=await api("/api/assessments/"+encodeURIComponent(id)+"/evidence?"+new URLSearchParams({q,offset:"0",limit:"100"}));
  evidenceData=d;
  $("evidenceMessage").textContent="Assessment "+d.assessment_id+" · source "+d.source_commit+" · Evidence is tied to this exact commit.";
  $("evComponents").textContent=d.component_total;
  $("evFindings").textContent=d.normalisation?.summary?.normalised_findings??"—";
  $("evBoth").textContent=d.normalisation?.summary?.reported_by_both_scans??"—";
  const rec=d.reconciliation?.summary||{};
  $("evOverlap").textContent=(rec.syft_and_osv_sbom??0)+" / "+(rec.syft_unique_purls??0);
  $("sbomMeta").textContent=(d.sbom_metadata?.bomFormat||"CycloneDX")+" "+(d.sbom_metadata?.specVersion||"")+" · "+(d.sbom_metadata?.serialNumber||"");
  $("componentCount").textContent="Showing "+d.components.length+" of "+d.component_total+" components";
  $("componentRows").innerHTML=d.components.length?'<table><thead><tr><th>Component</th><th>Version</th><th>Type</th><th>Package URL</th></tr></thead><tbody>'+d.components.map(c=>'<tr><td><b>'+esc(c.name||c.group||"Unknown")+'</b></td><td>'+esc(c.version||"Unknown")+'</td><td>'+esc(c.type||"—")+'</td><td><small>'+esc(c.purl||"No PURL")+'</small></td></tr>').join("")+'</tbody></table>':'<div class="empty">No components matched this search.</div>';
  const scan=d.scanner_summary||{};
  $("scannerRows").innerHTML=[["OSV source scan",scan.osv_source_status],["OSV SBOM scan",scan.osv_sbom_status],["Source package records",scan.osv_source_package_records],["SBOM package records",scan.osv_sbom_package_records],["Tool versions",(scan.tool_versions||[]).join(" · ")]].map(([k,v])=>'<div class="stat-row"><span>'+esc(k)+'</span><b>'+esc(v??"—")+'</b></div>').join("");
  $("reconciliationRows").innerHTML=Object.entries(rec).map(([k,v])=>'<div class="stat-row"><span>'+esc(k.replaceAll("_"," "))+'</span><b>'+esc(v)+'</b></div>').join("")||'<div class="empty">No reconciliation summary.</div>';
  const n=d.normalisation||{},items=n.findings||[];
  $("normalisationMeta").textContent=(n.normalisation_method||"Normalised observations")+" · "+items.length+" records";
  $("normalisedRows").innerHTML=items.length?'<table><thead><tr><th>Advisory</th><th>Package</th><th>Version</th><th>Severity</th><th>Scanner provenance</th><th>Fixed versions</th></tr></thead><tbody>'+items.slice(0,200).map(f=>'<tr><td><b>'+esc(f.primary_advisory_id||"Unknown")+'</b></td><td>'+esc(f.package_name||"Unknown")+'</td><td>'+esc(f.package_version||"Unknown")+'</td><td>'+esc(f.severity||"Unknown")+'</td><td>'+esc((f.scanner_sources||[]).join(", "))+'</td><td>'+esc((f.fixed_versions||[]).join(", ")||"Not provided")+'</td></tr>').join("")+'</tbody></table>'+(items.length>200?'<div class="callout">Showing first 200 normalised records.</div>':''):'<div class="empty">No normalised findings.</div>';
 }catch(e){$("evidenceMessage").textContent=e.message;$("componentRows").innerHTML='<div class="empty">'+esc(e.message)+'</div>'}
}
$("componentSearch").oninput=()=>{clearTimeout(evidenceDebounce);evidenceDebounce=setTimeout(()=>loadEvidenceSnapshot($("evidenceSelect").value,$("componentSearch").value.trim()),300)};
$("importBtn").onclick=()=>$("fileInput").click();$("fileInput").onchange=async e=>{const file=e.target.files[0];if(!file)return;try{const id=prompt("Assessment ID (GitHub Actions run ID):"),commit=prompt("Source commit SHA:");if(!id||!commit)return;const form=new FormData();form.append("assessment_id",id);form.append("source_commit",commit);form.append("findings_file",file);const r=await fetch("/api/assessments/ingest",{method:"POST",body:form});if(!r.ok)throw new Error((await r.json()).detail||r.statusText);await load()}catch(x){alert(x.message)}finally{e.target.value=""}};$("refresh").onclick=async()=>{await load();if($("graph").classList.contains("active"))loadGraphs();if($("remediation").classList.contains("active"))loadRemediation()};load();
document.addEventListener("click",event=>{
 const button=event.target.closest("[data-assessment-filter]");
 if(button){assessmentComparisonFilter=button.dataset.assessmentFilter;renderAssessmentComparison();}
});
document.addEventListener("input",event=>{
 if(event.target.id==="assessmentComparisonSearch"){assessmentComparisonQuery=event.target.value;const pos=event.target.selectionStart;renderAssessmentComparison();const next=$("assessmentComparisonSearch");if(next){next.focus();next.setSelectionRange(pos,pos)}}
});
