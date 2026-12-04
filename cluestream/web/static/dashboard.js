(function () {
  "use strict";
  var $ = function (id) { return document.getElementById(id); };
  var csrf = "", user = "", role = "Analyst", data = {}, workspace = {};
  var currentPage = "overview", entityTab = "users", operationTab = "reports";
  var selectedIncident = "", activeScan = "", searchTimer = null, loginMfaUser = "";
  var exportsData = [], usersData = [], auditData = [], liveTimer = null, lastLiveAlertTime = "";
  var logData = {logs: [], total: 0, facets: {}}, tuneData = {available: false, advisory: null};
  var ui = {};  // filter state; never use window.<id> (elements are globals)
  var LEGACY_NAV_COMPAT = '["sessions", "◷", "Sessions"]';
  var pageNames = {
    overview:"Command Overview", investigations:"Investigations", logs:"Log Explorer",
    evidence:"Evidence & Integrity", threat:"Threat Graph & ATT&CK",
    entities:"Entities & IOCs", tuning:"Tuning Advisor", live:"Live Monitor",
    operations:"Reports, Access & Audit"
  };

  function esc(value) {
    return String(value == null ? "" : value).replace(/[&<>"']/g, function (c) {
      return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c];
    });
  }
  function text(value, fallback) { var s = value == null ? "" : String(value); return s.trim() ? s : (fallback || "—"); }
  function arr(value) { return Array.isArray(value) ? value : []; }
  function iocsByTypes(types) {
    return arr(data.IOC_DATA).filter(function(x){
      return types.indexOf(String(x.type||"").toLowerCase())>=0;
    });
  }
  function fmtNumber(value) { return (Number(value) || 0).toLocaleString(); }
  function pct(value) { var n = Number(value); return Number.isFinite(n) ? Math.max(0,Math.min(100,Math.round(n))) + "%" : "—"; }
  function badge(value) {
    var v = text(value,"Unknown"), low = v.toLowerCase(), cls = "info";
    if (low.includes("critical")) cls="critical"; else if (low.includes("high") || low.includes("p1")) cls="high";
    else if (low.includes("medium") || low.includes("p2")) cls="medium"; else if (low.includes("low") || low.includes("p3") || low.includes("p4") || low.includes("verified") || low.includes("observed")) cls="low";
    else if (low.includes("inferred") || low.includes("hypothesis")) cls="purple";
    return '<span class="badge '+cls+'">'+esc(v)+'</span>';
  }
  function card(title, body, extra) { return '<section class="card '+(extra||'')+'"><div class="card-title">'+title+'</div>'+body+'</section>'; }
  function heading(title, subtitle, actions) {
    return '<div class="page-heading"><div><div class="eyebrow">CLUESTREAM WORKSPACE</div><h1>'+esc(title)+'</h1><p>'+esc(subtitle)+'</p></div><div class="actions">'+(actions||'')+'</div></div>';
  }
  function stat(label, value, foot, icon) { return '<section class="card stat"><span class="stat-icon">'+icon+'</span><div class="stat-label">'+esc(label)+'</div><div class="stat-value">'+esc(value)+'</div><div class="stat-foot">'+esc(foot||'')+'</div></section>'; }
  function table(headers, rows, emptyText) {
    if (!rows.length) return '<div class="empty-state">'+esc(emptyText||"No records are available in this scan.")+'</div>';
    return '<div class="table-wrap"><table><thead><tr>'+headers.map(function(h){return '<th>'+esc(h)+'</th>';}).join('')+'</tr></thead><tbody>'+rows.join('')+'</tbody></table></div>';
  }
  function row(cells, cls) { return '<tr'+(cls?' class="'+cls+'"':'')+'>'+cells.map(function(c){return '<td>'+c+'</td>';}).join('')+'</tr>'; }
  function empty(label) { return '<div class="empty-state">'+esc(label||"No data available for the selected scan.")+'</div>'; }
  function notify(message) { var el=$("toast"); if(!el)return; el.textContent=message; el.style.display="block"; clearTimeout(notify.timer); notify.timer=setTimeout(function(){el.style.display="none";},3600); }
  function showError(target, message) { var el=$(target); if(el)el.textContent=message; }

  async function api(path, options) {
    var opts=options||{}; opts.headers=Object.assign({},opts.headers||{});
    if(opts.method && opts.method.toUpperCase()!=="GET" && path!=="/api/login" && path!=="/api/mfa/verify") opts.headers["X-CSRF-Token"]=csrf;
    var response=await fetch(path,opts), body=await response.json().catch(function(){return {};});
    if(!response.ok) throw new Error(body.error||("HTTP "+response.status));
    return body;
  }
  function jsonOptions(method, body) { return {method:method,headers:{"Content-Type":"application/json"},body:JSON.stringify(body)}; }

  function showLogin() { $("loginScreen").classList.remove("hidden"); $("app").classList.add("hidden"); }
  function showApp() { $("loginScreen").classList.add("hidden"); $("app").classList.remove("hidden"); $("profileName").textContent=user||"Security Analyst"; $("profileRole").textContent=role+" · local session"; $("profileAvatar").textContent=(user||"SA").slice(0,2).toUpperCase(); }
  async function startSession() {
    var session=await api("/api/session");
    if(!session.authenticated){showLogin();return;}
    user=session.user||"analyst"; role=session.role||"Analyst"; csrf=session.csrfToken||"";
    showApp(); await loadDashboard(""); await loadWorkspace(); await loadMode(); render();
  }
  async function login(event) {
    event.preventDefault(); showError("loginError","");
    var username=$("loginUser").value.trim(), password=$("loginPassword").value;
    try {
      var result;
      if(loginMfaUser){
        result=await api("/api/mfa/verify",jsonOptions("POST",{username:loginMfaUser,code:$("loginMfaCode").value.trim()}));
        loginMfaUser=""; $("loginMfa").classList.add("hidden"); $("loginPassword").value="";
      } else {
        result=await api("/api/login",jsonOptions("POST",{username:username,password:password}));
        if(result.mfa_required){loginMfaUser=result.user||username; $("loginMfa").classList.remove("hidden"); $("loginMfaCode").focus(); $("loginSubmit").textContent="VERIFY MFA"; return;}
      }
      csrf=result.csrfToken||""; user=result.user||username; role=user==="admin"?"Admin":"Analyst";
      var session=await api("/api/session"); role=session.role||role;
      showApp(); await loadDashboard(""); await loadWorkspace(); await loadMode(); render(); notify("Authenticated local session established.");
    } catch(error) { showError("loginError",error.message); }
  }
  async function logout() {
    try { await api("/api/logout",{method:"POST"}); } catch(e) {}
    csrf="";user="";role="Analyst";data={};workspace={};stopLivePolling();showLogin();
    $("loginPassword").value=""; $("loginMfa").classList.add("hidden"); $("loginSubmit").textContent="SIGN IN"; loginMfaUser="";
  }
  async function loadDashboard(scanId) {
    var path="/api/dashboard"+(scanId?"?scan="+encodeURIComponent(scanId):"");
    data=await api(path); activeScan=scanId||""; data.activeScanId=activeScan;
    if(!selectedIncident || !arr(data.INCIDENTS).some(function(x){return x[0]===selectedIncident;})) selectedIncident=arr(data.INCIDENTS)[0]?data.INCIDENTS[0][0]:"";
    var select=$("scanSwitcher"), scans=arr(data.scanIds);
    select.innerHTML='<option value="">All scans ('+scans.length+')</option>'+scans.map(function(s){var id=typeof s==="string"?s:(s.id||s.scanId||"");var label=typeof s==="string"?s:(s.label||s.filename||id);return '<option value="'+esc(id)+'">'+esc(label)+'</option>';}).join('');
    select.value=activeScan;
    updateModeBadge();
  }
  async function loadWorkspace() { try { workspace=await api("/api/workspace"); } catch(e) { workspace={}; } }
  async function loadMode() {
    try { var info=await api("/api/live/mode"); data.mode=info.mode||"offline"; updateModeBadge(); if(info.isLive)startLivePolling(); else stopLivePolling(); }
    catch(e){data.mode="offline";updateModeBadge();}
  }
  function updateModeBadge() { var el=$("modeBadge");var mode=String(data.mode||"offline").toUpperCase();el.textContent=mode;el.classList.toggle("live",mode==="LIVE"||mode==="HYBRID"); }
  function updateNav() {
    document.querySelectorAll(".nav-item").forEach(function(b){b.classList.toggle("active",b.dataset.page===currentPage);});
    var section = ["overview"].includes(currentPage)?"OVERVIEW":["investigations","logs","evidence"].includes(currentPage)?"INVESTIGATE":["threat","entities","tuning"].includes(currentPage)?"ANALYZE":"OPERATE";
    $("breadcrumb").textContent=section+" / "+(pageNames[currentPage]||"WORKSPACE").toUpperCase();
  }
  function navigate(page) {
    currentPage=pageNames[page]?page:(page==="sessions"?"operations":"overview");
    updateNav(); render();
    if(currentPage==="operations")window.__csWireAccessAndReports();
    if(currentPage==="logs")loadLogs();
    if(currentPage==="tuning")loadTuning();
    if(currentPage==="live")loadLiveStatus();
  }
  function render() {
    updateNav(); var html="";
    if(currentPage==="overview")html=renderOverview();
    else if(currentPage==="investigations")html=renderInvestigations();
    else if(currentPage==="logs")html=renderLogs();
    else if(currentPage==="evidence")html=renderEvidence();
    else if(currentPage==="threat")html=renderThreat();
    else if(currentPage==="entities")html=renderEntities();
    else if(currentPage==="tuning")html=renderTuning();
    else if(currentPage==="live")html=renderLive();
    else html=renderOperations();
    $("pageContent").innerHTML=html; drawCharts();
  }
  function getIncidentRow(id) { return arr(data.INCIDENTS).find(function(x){return x[0]===id;})||null; }
  function getIncident(id) { return arr(data.incidentsFull).find(function(x){return (x.incident_id||"")===id;})||{}; }
  function linkedEvidence(id) {
    var inc=getIncident(id), hosts=arr(inc.affected_hosts).map(String), users=arr(inc.affected_users).map(String);
    return arr(data.EVIDENCE).filter(function(e){return e.incident===id || (hosts.indexOf(String(e.host))>=0 && e.host!=="Unknown") || (users.indexOf(String(e.user))>=0 && e.user!=="Unknown");});
  }
  function triageFor(id) { var item=(workspace.triage||{})[id]||{}; return item; }
  function noteFor(id) { var item=(workspace.analyst_notes||{})[id]; if(!item)return ""; return typeof item==="string"?item:(item.text||""); }

  function renderOverview() {
    var s=data.summary||{}, incs=arr(data.INCIDENTS), charts=data.charts||{}, techniques=arr(data.TECHNIQUES);
    var sorted=incs.slice().sort(function(a,b){return Number(b[3]||0)-Number(a[3]||0);}).slice(0,7);
    var queue=sorted.map(function(x){return '<div class="queue-item" data-action="open-incident" data-id="'+esc(x[0])+'"><div style="display:flex;align-items:center;gap:7px;flex-wrap:wrap">'+badge(x[2])+'<span class="mono clickable">'+esc(x[0])+'</span></div><div class="queue-item-title">'+esc(x[1])+'</div><div class="queue-item-meta"><span>'+esc(x[6])+' · '+esc(x[5])+'</span><span>'+pct(x[3])+' confidence</span></div></div>';}).join('');
    var techniqueRows=techniques.slice(0,7).map(function(t){return row(['<span class="mono">'+esc(t[0])+'</span>',esc(t[1]),esc(t[2]),esc(t[3])]);});
    var actions='<button class="btn" data-action="go-investigations">Open investigations →</button><button class="btn btn-primary" data-action="choose-upload">＋ Ingest evidence</button>';
    var entityCount=arr(data.USERS_DATA).length+arr(data.HOSTS_DATA).length+arr(data.IP_DATA).length+arr(data.PROCESSES_DATA).length;
    return heading("Command Overview","Evidence-led operational context for the selected scan scope.",actions)+
      '<div class="grid stats-grid">'+stat("Critical Alerts",fmtNumber(s.critical),"Critical-severity findings in scope","◈")+stat("High Alerts",fmtNumber(s.high),"High-severity findings in scope","⚑")+stat("Open Investigations",fmtNumber(s.open),"Open or actively investigated cases","⌕")+stat("Evidence Records",fmtNumber(s.evidence),"Linked evidence workspace records","▧")+stat("Tracked Entities",fmtNumber(entityCount),"Users, hosts, IPs and processes","♙")+stat("Detection Findings",fmtNumber(arr(data.DETECTIONS).length),"Findings requiring analyst review","⚑")+stat("Correlated Relationships",fmtNumber(arr(data.RELATIONSHIPS).length),"Relationships in the current scope","⌘")+stat("Parsed Events",fmtNumber(s.parsedEvents),fmtNumber(s.scanCount)+" scan(s) loaded","⌁")+'</div>'+
      '<div class="grid two-col">'+card("Incident Activity · Source report trend",'<div class="chart"><canvas id="incidentTrend"></canvas></div>')+card("ATT&CK Tactic Distribution",'<div class="chart"><canvas id="mitreDistribution"></canvas></div>')+'</div>'+
      '<div class="grid two-col" style="margin-top:15px">'+card("Detection Severity Distribution",'<div class="chart"><canvas id="detectionDistribution"></canvas></div>')+card("Investigation Health",'<div class="info-row"><span>Report ingestion</span><strong>'+esc(fmtNumber(s.parsedEvents))+' parsed events</strong></div><div class="info-row"><span>Scan scope</span><strong>'+esc(activeScan||"All scans")+'</strong></div><div class="info-row"><span>Evidence integrity records</span><strong>'+esc(fmtNumber(arr(data.EVIDENCE).filter(function(e){return e.verified;}).length))+' verified</strong></div><div class="info-row"><span>Data generated</span><strong>'+esc(text(data.generatedAt,"Not available"))+'</strong></div><div class="info-row"><span>Load errors</span><strong>'+esc(fmtNumber(arr(data.loadErrors).length))+'</strong></div>')+'</div>'+
      '<div class="section-title">Priority Investigation Queue <span class="small muted">Sorted by confidence · click to investigate</span></div>'+
      '<div class="grid two-col"><section class="card" style="padding:0"><div class="card-title" style="padding:15px 16px 0">Investigations in current scope</div><div class="queue-list">'+(queue||empty("No incidents are available. Upload a supported log or archive to begin."))+'</div></section>'+card("MITRE ATT&amp;CK Techniques",table(["Technique","Name","Tactic","Coverage"],techniqueRows,"No ATT&CK technique mappings are present."))+'</div>'+
      '<div class="callout" style="margin-top:15px">CLUESTREAM findings are investigative leads. Validate detections and inferred relationships against the original evidence before making incident conclusions.</div>';
  }

  function renderInvestigations() {
    var incs=arr(data.INCIDENTS), active=getIncidentRow(selectedIncident)||incs[0], id=active?active[0]:"", full=id?getIncident(id):{}, ev=id?linkedEvidence(id):[], saved=triageFor(id), note=noteFor(id);
    var queue=incs.map(function(x){var t=triageFor(x[0]);return '<div class="queue-item '+(x[0]===id?'active':'')+'" data-action="select-incident" data-id="'+esc(x[0])+'"><div style="display:flex;justify-content:space-between;gap:8px">'+badge(x[2])+'<span class="small muted">'+pct(x[3])+'</span></div><div class="queue-item-title">'+esc(x[1])+'</div><div class="queue-item-meta"><span>'+esc(t.status||x[6])+' · '+esc(t.owner||x[5])+'</span><span>'+esc(x[0])+'</span></div></div>';}).join('');
    if(!active)return heading("Investigations","Incident queue and split-pane case workbench.")+empty("No incidents exist in this scan. Upload a log or archive to create an investigation.");
    var techniques=arr(full.mitre_techniques).map(function(t){return '<span class="badge info">'+esc(typeof t==="string"?t:(t.id||t.name||"Technique"))+'</span>';}).join(' ');
    var hosts=arr(full.affected_hosts), users=arr(full.affected_users), ips=arr(full.source_ips);
    var evidenceRows=ev.slice(0,30).map(function(e){return row(['<span class="mono">'+esc(e.id)+'</span>',esc(e.source),esc(e.event),badge(e.category),esc(e.host),'<span class="mono">'+esc(e.hash)+'</span>']);});
    var triageStatus=text(saved.status,full.status||"Open"), owner=text(saved.owner,"");
    return heading("Investigations","Select an incident to review its story, linked evidence and analyst triage.",'<button class="btn" data-action="refresh">↻ Refresh data</button>')+
      '<div class="split-pane"><section class="card" style="padding:0"><div class="card-title" style="padding:15px 15px 0">Incident Queue <span class="small muted">'+incs.length+' cases</span></div><div class="queue-list">'+(queue||empty("No incidents in this scan."))+'</div></section>'+
      '<div style="display:grid;gap:15px;min-width:0"><section class="card"><div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">'+badge(active[2])+' '+badge(saved.status||active[6])+' <span class="mono muted">'+esc(id)+'</span></div><div class="detail-title">'+esc(active[1])+'</div><p class="muted-note">'+esc(text(full.summary,full.description||"No incident summary was recorded in the source report."))+'</p><div class="kv" style="margin-top:13px"><div class="kv-box"><label>Confidence</label><strong>'+pct(active[3])+'</strong></div><div class="kv-box"><label>Business impact / severity</label><strong>'+esc(active[4])+'</strong></div><div class="kv-box"><label>Affected hosts</label><strong>'+esc(hosts.join(", ")||"Not recorded")+'</strong></div><div class="kv-box"><label>Affected users</label><strong>'+esc(users.join(", ")||"Not recorded")+'</strong></div><div class="kv-box"><label>Source IPs</label><strong>'+esc(ips.join(", ")||"Not recorded")+'</strong></div><div class="kv-box"><label>Last observed</label><strong>'+esc(active[8])+'</strong></div></div><div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:12px">'+(techniques||'<span class="muted-note">No ATT&amp;CK techniques mapped.</span>')+'</div></section>'+
      '<section class="card"><div class="card-title">Analyst Triage &amp; Notes <span class="muted small">Saved to local workspace metadata</span></div><div class="form-grid"><div class="field"><label for="triageStatus">Status</label><select id="triageStatus" class="control"><option '+(triageStatus==="Open"?'selected':'')+'>Open</option><option '+(triageStatus==="Investigating"?'selected':'')+'>Investigating</option><option '+(triageStatus==="Contained"?'selected':'')+'>Contained</option><option '+(triageStatus==="Resolved"?'selected':'')+'>Resolved</option><option '+(triageStatus==="Closed"?'selected':'')+'>Closed</option></select></div><div class="field"><label for="triageOwner">Assigned owner</label><input id="triageOwner" class="control" value="'+esc(owner)+'" placeholder="Analyst username"></div></div><div class="field"><label for="analystNote">Analyst note</label><textarea id="analystNote" rows="3" class="control" placeholder="Record an evidence-based observation, gap or next step…">'+esc(note)+'</textarea></div><button class="btn btn-primary" data-action="save-triage" data-id="'+esc(id)+'">Save triage &amp; note</button></section>'+
      '<section class="card"><div class="card-title">Linked Evidence Records <span class="muted small">'+ev.length+' matched record(s)</span></div>'+table(["Evidence ID","Source","Event","Classification","Host","SHA-256"],evidenceRows,"No evidence records were linked to this incident by incident reference, host or user." )+'</section></div></div>';
  }

  /* ── Log Explorer (Phase 7 UI) ─────────────────────────────────────── */
  async function loadLogs() {
    var params=[];
    if(activeScan)params.push("scan="+encodeURIComponent(activeScan));
    if(ui.logQuery)params.push("q="+encodeURIComponent(ui.logQuery));
    if(ui.logSeverity && ui.logSeverity!=="All")params.push("severity="+encodeURIComponent(ui.logSeverity));
    params.push("limit="+Number(ui.logLimit||100));
    try { logData=await api("/api/logs?"+params.join("&")); }
    catch(e){ logData={logs:[],total:0,facets:{}}; notify("Unable to load logs: "+e.message); }
    if(currentPage==="logs")render();
  }
  function renderLogs() {
    var logs=arr(logData.logs), facets=logData.facets||{}, q=ui.logQuery||"", sev=ui.logSeverity||"All", ev=ui.logEvent||"All";
    var indexed=logs.map(function(x,i){return {x:x,i:i};});
    var visible=ev==="All"?indexed:indexed.filter(function(entry){return entry.x.event===ev;});
    var rows=visible.map(function(entry){var x=entry.x;return '<tr class="clickable-row log-row" data-action="log-open" data-index="'+entry.i+'"><td class="mono">'+esc(x.timestamp||"—")+'</td><td>'+badge(x.severity)+'</td><td>'+esc(x.event)+'</td><td class="mono">'+esc(x.source_ip||"—")+'</td><td>'+esc(x.username||"—")+'</td><td>'+esc(x.hostname||"—")+'</td><td class="mono"><span class="log-message" title="'+esc(x.raw)+'">'+esc(x.raw||"(no raw line recorded)")+'</span></td><td class="mono">'+esc(x.scan)+'</td></tr>';});
    var sevFacets=(facets.severity||[]).map(function(f){return '<button class="facet" data-action="log-facet" data-field="severity" data-value="'+esc(f[0])+'">'+esc(f[0])+' · '+fmtNumber(f[1])+'</button>';}).join('');
    var eventFacets=(facets.events||[]).slice(0,8).map(function(f){return '<button class="facet" data-action="log-facet" data-field="event" data-value="'+esc(f[0])+'">'+esc(f[0])+' · '+fmtNumber(f[1])+'</button>';}).join('');
    var severityOptions=["All","CRITICAL","HIGH","MEDIUM","LOW","UNKNOWN"].map(function(v){return '<option '+(sev===v?'selected':'')+'>'+v+'</option>';}).join('');
    var eventOptions=['<option>All</option>'].concat((facets.events||[]).map(function(f){return '<option '+(ev===f[0]?'selected':'')+'>'+esc(f[0])+'</option>';})).join('');
    var shown=visible.length, total=Number(logData.total||0);
    var more=shown<total?'<button class="btn" data-action="log-more">Show more records</button>':'';
    return heading("Log Explorer","Raw evidence lines behind detections, with fast filters and a scan-aware view.",'<button class="btn" data-action="refresh">↻ Refresh</button>')+
      '<div class="grid stats-grid">'+stat("Log Records",fmtNumber(total),"Evidence lines in scope","≡")+stat("In View",fmtNumber(shown),"Records currently displayed","◫")+stat("Event Types",fmtNumber((facets.events||[]).length),"Distinct detector/record types","⌘")+stat("Scans",fmtNumber(arr(data.scanIds).length),"Report sets loaded","▤")+'</div>'+
      '<div class="filters"><input id="logQuery" class="grow" placeholder="Search raw line, IP, user, host…" value="'+esc(q)+'"><select id="logSeverity">'+severityOptions+'</select><select id="logEvent">'+eventOptions+'</select><button class="btn" data-action="log-clear">Clear filters</button><span class="result-meta">'+fmtNumber(shown)+' of '+fmtNumber(total)+' records</span></div>'+
      '<div class="facet-row">'+sevFacets+eventFacets+'</div>'+
      '<div style="margin-top:14px">'+card("Evidence Log Stream",table(["Timestamp","Severity","Event","Source IP","User","Host","Raw line","Scan"],rows,"No log records match the selected filters. Upload a log or switch the scan scope.")+
      (more?'<div style="margin-top:12px">'+more+'</div>':''))+'</div>'+
      '<div class="callout" style="margin-top:14px">Log lines shown here are the evidence records linked to detections in the selected reports. They are a review aid — open a record to inspect the full raw text.</div>';
  }
  function openLog(index) {
    var x=arr(logData.logs)[Number(index)]; if(!x)return;
    openModal("Log record · "+text(x.event,"event"),
      '<div class="kv" style="margin-bottom:14px"><div class="kv-box"><label>Timestamp</label><strong>'+esc(x.timestamp||"—")+'</strong></div><div class="kv-box"><label>Severity</label><strong>'+esc(x.severity)+'</strong></div><div class="kv-box"><label>Source IP</label><strong>'+esc(x.source_ip||"—")+'</strong></div><div class="kv-box"><label>User / Host</label><strong>'+esc(x.username||"—")+' / '+esc(x.hostname||"—")+'</strong></div><div class="kv-box"><label>Scan</label><strong>'+esc(x.scan)+'</strong></div><div class="kv-box"><label>Alert ID</label><strong class="mono">'+esc(x.alert_id||"—")+'</strong></div></div>'+
      '<div class="card-title">Raw evidence</div><div class="raw-box">'+esc(x.raw||"(no raw line recorded)")+'</div>');
  }

  function renderEvidence() {
    var records=arr(data.EVIDENCE), verified=records.filter(function(e){return !!e.verified;}).length, files=arr(data.sources);
    var q=ui.evidenceQuery||"", filter=ui.evidenceFilter||"All";
    var visible=records.filter(function(e){var hay=[e.id,e.source,e.event,e.category,e.description,e.user,e.host,e.hash].join(" ").toLowerCase();return (!q||hay.includes(q.toLowerCase()))&&(filter==="All"||String(e.category).toUpperCase()===filter.toUpperCase());});
    var rows=visible.map(function(e){return row(['<span class="mono">'+esc(e.id)+'</span>',esc(e.source),esc(e.event),badge(e.category),esc(e.user),esc(e.host),esc(e.time),'<span class="mono">'+esc(e.hash)+'</span>',e.verified?badge("Verified"):badge("Not verified")]);});
    return heading("Evidence & Integrity","Inspect evidence records, source provenance and integrity status.",'<button class="btn" data-action="export-json">Export JSON</button>')+
      '<div class="grid stats-grid">'+stat("Evidence Records",fmtNumber(records.length),"Records in selected scope","▧")+stat("Verified Records",fmtNumber(verified),"Source report verification flag","✓")+stat("Unverified / Missing",fmtNumber(records.length-verified),"Requires analyst review","◇")+stat("Source Files",fmtNumber(files.filter(function(x){return x[0]!=="No files ingested";}).length),"Files represented in reports","▤")+'</div>'+
      '<div class="filters"><input id="evidenceQuery" class="grow" placeholder="Search evidence, event, host, hash…" value="'+esc(q)+'"><select id="evidenceFilter"><option>All</option><option '+(filter==="OBSERVED"?'selected':'')+'>OBSERVED</option><option '+(filter==="INFERRED"?'selected':'')+'>INFERRED</option><option '+(filter==="HYPOTHESIS"?'selected':'')+'>HYPOTHESIS</option><option '+(filter==="UNKNOWN"?'selected':'')+'>UNKNOWN</option></select><span class="result-meta">'+fmtNumber(visible.length)+' records</span></div>'+
      card("Evidence Register",table(["Evidence ID","Source file","Event type","Epistemic status","User","Host","Timestamp","SHA-256","Integrity"],rows,"No evidence records match the selected filter."))+
      '<div class="section-title">Ingested Source Files</div>'+card("Source Manifest",table(["File","Ingestion method","Status"],files.map(function(f){return row(f.map(function(v){return esc(v);}));}),"No source files were reported."))+
      '<div class="callout">SHA-256 hashes support integrity re-checking of source files. A hash alone does not prove who created the file or establish an unbroken chain of custody.</div>';
  }

  function renderThreat() {
    var graph=data.entityGraph||{}, nodes=arr(graph.nodes), edges=arr(graph.edges), chains=arr(data.attackChains), techniques=arr(data.TECHNIQUES), stories=arr(data.stories);
    var relRows=edges.slice(0,150).map(function(e){return row([esc(e.from||"?"),esc(e.label||"related to"),esc(e.to||"?"),badge(e.type||"Observed")]);});
    var techniqueRows=techniques.map(function(t){return row(['<span class="mono">'+esc(t[0])+'</span>',esc(t[1]),esc(t[2]),esc(t[3])]);});
    var chainRows=chains.map(function(c){var rel=arr(c.relationships);return row([esc(c.chain_id||c.id||"Attack chain"),esc(c.title||c.summary||"Modelled sequence"),esc(c.status||"Modelled"),fmtNumber(rel.length)]);});
    var narrative=[];
    stories.forEach(function(story){arr(story.narrative_steps).forEach(function(step){narrative.push(step);});});
    var detectionRows=arr(data.DETECTIONS).filter(function(d){return !ui.detectionQuery || JSON.stringify(d).toLowerCase().includes(String(ui.detectionQuery).toLowerCase());}).map(function(d){return row([esc(d.name),badge(d.severity),esc(d.host),esc(d.user),pct(d.confidence),esc(d.technique),badge(d.status)]);});
    narrative.sort(function(a,b){return String(a.timestamp||"").localeCompare(String(b.timestamp||""));});
    var timeline=narrative.slice(0,40).map(function(s){return '<div class="timeline-item"><div class="timeline-time">'+esc(s.timestamp||"undated")+'</div><div class="timeline-title">'+esc(s.phase||"Investigation step")+' · '+badge(String(s.epistemic_status||"UNKNOWN").toUpperCase())+'</div><div class="timeline-desc">'+esc(s.statement||"No narrative statement")+'</div></div>';}).join('');
    return heading("Threat Graph & ATT&CK","Review evidence-backed entity relationships, modelled attack chains and technique mappings.")+
      '<div class="grid stats-grid">'+stat("Graph Nodes",fmtNumber(nodes.length),"Entities represented in report graph","◉")+stat("Graph Edges",fmtNumber(edges.length),"Source graph relationships","⌘")+stat("Attack Chains",fmtNumber(chains.length),"Modelled chain records","⇢")+stat("ATT&amp;CK Techniques",fmtNumber(techniques.length),"Technique heatmap entries","▦")+'</div>'+
      '<div class="grid two-col"><section class="card"><div class="card-title">Entity Relationship Map <span class="muted small">Source graph</span></div><div id="graphVisual" class="matrix">'+(nodes.slice(0,20).map(function(n){return '<div class="matrix-cell"><strong>'+esc(n.type||"Entity")+'</strong>'+esc(n.name||n.id||"Unknown")+'</div>';}).join('')||empty("No graph nodes were generated by the report."))+'</div></section>'+card("Relationship Register",table(["From","Relationship","To","Type"],relRows,"No graph edges are present."))+'</div>'+
      '<div class="section-title">ATT&amp;CK Technique Coverage</div>'+card("Technique Heatmap",table(["Technique ID","Technique","Tactic","Observed Coverage"],techniqueRows,"No ATT&CK techniques are mapped in this report."))+
      '<div class="section-title">Detection Findings</div>'+card("Detection Register",table(["Finding","Severity","Host","User","Confidence","Technique","Review Status"],detectionRows,"No detection findings match the selected search."))+
      '<div class="section-title">Modelled Attack Chains</div>'+card("Attack Chain Register",table(["Chain","Description","Status","Relationships"],chainRows,"No attack chains are present in this report."))+
      '<div class="section-title">Epistemic Investigation Timeline</div>'+card("Narrative Steps",timeline?'<div class="timeline">'+timeline+'</div>':empty("No narrative timeline is available."));
  }

  function renderEntities() {
    var tabs=["users","hosts","ips","processes","domains","hashes","files","iocs"];
    var label={users:"Users",hosts:"Hosts",ips:"IP Addresses",processes:"Processes",
               domains:"Domains & URLs",hashes:"Hashes",files:"Files & Paths",iocs:"All IOCs"};
    var sources={
      users:arr(data.USERS_DATA), hosts:arr(data.HOSTS_DATA), ips:arr(data.IP_DATA),
      processes:arr(data.PROCESSES_DATA),
      domains:iocsByTypes(["domain","url"]),
      hashes:iocsByTypes(["hash","md5","sha1","sha256"]),
      files:iocsByTypes(["filename","path","registry","cloud_resource","aws_arn"]),
      iocs:arr(data.IOC_DATA)
    };
    var dataRows=sources[entityTab]||[];
    var isIndicator=["domains","hashes","files","iocs"].indexOf(entityTab)>=0;
    var typeFilter=ui.entityType||"All";
    if(isIndicator && typeFilter!=="All")dataRows=dataRows.filter(function(x){return String(x.type||"")===typeFilter;});
    var q=ui.entityQuery||"";
    var filtered=dataRows.filter(function(x){return JSON.stringify(x).toLowerCase().includes(q.toLowerCase());});
    var headers, rows;
    if(entityTab==="users") {headers=["User","Role","Associated Host","Incidents","Risk"];rows=filtered.map(function(x){return row([esc(x.name),esc(x.role),esc(x.host),fmtNumber(x.incidents),badge(x.risk>=70?"High":x.risk>=40?"Medium":"Low")]);});}
    else if(entityTab==="hosts"){headers=["Hostname","IP","OS","Owner","Incidents","Risk"];rows=filtered.map(function(x){return row(['<span class="mono">'+esc(x.name)+'</span>',esc(x.ip),esc(x.os),esc(x.owner),fmtNumber(x.incidents),badge(x.risk>=70?"High":x.risk>=40?"Medium":"Low")]);});}
    else if(entityTab==="ips"){headers=["IP Address","Classification","Incidents","Risk","First Seen","Last Seen"];rows=filtered.map(function(x){return row(['<span class="mono">'+esc(x.name)+'</span>',badge(x.type),fmtNumber(x.incidents),badge(x.risk>=70?"High":x.risk>=40?"Medium":"Low"),esc(x.first),esc(x.last)]);});}
    else if(entityTab==="processes"){headers=["Process","Host","Owner / Type","Incidents","Risk"];rows=filtered.map(function(x){return row(['<span class="mono">'+esc(x.name)+'</span>',esc(x.host),esc(x.owner),fmtNumber(x.incidents),badge(x.risk>=70?"High":x.risk>=40?"Medium":"Low")]);});}
    else {headers=["Type","Indicator","Description","Risk","Host","Incident"];rows=filtered.map(function(x){return row([badge(x.type),'<span class="mono">'+esc(x.value)+'</span>',esc(x.description),badge(x.risk),esc(x.host),esc(x.incident)]);});}
    var buttons=tabs.map(function(t){return '<button class="tab '+(entityTab===t?'active':'')+'" data-action="entity-tab" data-tab="'+t+'">'+label[t]+' ('+fmtNumber((sources[t]||[]).length)+')</button>';}).join('');
    var typeSelect="";
    if(isIndicator){
      var types=[];
      (sources[entityTab]||[]).forEach(function(x){var t=String(x.type||"");if(t && types.indexOf(t)<0)types.push(t);});
      types.sort();
      typeSelect='<select id="entityType"><option>All</option>'+types.map(function(t){return '<option '+(typeFilter===t?'selected':'')+'>'+esc(t)+'</option>';}).join('')+'</select>';
    }
    return heading("Entities & IOCs","Explore identities, hosts, network indicators, files, hashes and every extracted IOC.",'<button class="btn" data-action="export-csv">Export current table</button>')+
      '<div class="tabs">'+buttons+'</div><div class="filters"><input id="entityQuery" class="grow" placeholder="Search '+label[entityTab].toLowerCase()+'…" value="'+esc(q)+'">'+typeSelect+'<span class="result-meta">'+fmtNumber(filtered.length)+' records</span></div>'+card(label[entityTab]+" Register",table(headers,rows,"No "+label[entityTab].toLowerCase()+" were found in this scan."))+
      '<p class="muted-note" style="margin-top:10px">Entity risk is a deterministic association score derived from linked incident counts. It is a prioritization aid, not a verdict that an entity is malicious.</p>';
  }

  /* ── Tuning Advisor (Phase 7 UI) ──────────────────────────────────── */
  async function loadTuning() {
    try { tuneData=await api("/api/tune"+(activeScan?"?scan="+encodeURIComponent(activeScan):"")); }
    catch(e){ tuneData={available:false,advisory:null,error:e.message}; }
    if(currentPage==="tuning")render();
  }
  function renderTuning() {
    var actions='<button class="btn" data-action="tune-refresh">↻ Recompute advisory</button>';
    if(!tuneData.available)return heading("Tuning Advisor","Evidence-derived pilot guidance from the selected report.")+card("No report selected",empty("Upload or select a scan to derive tuning guidance."));
    var a=tuneData.advisory||{}, o=a.observed||{}, fp=a.false_positive_risk||{};
    var thresholds=arr(a.threshold_guidance).map(function(x){return '<div class="advisory-item hyp">'+esc(x.suggestion)+'<span class="prov-tag">Hypothesis</span></div>';}).join('')||'<p class="muted-note">No configurable detector thresholds were observed.</p>';
    var suppression=arr(a.suppression_candidates).map(function(x){return '<div class="advisory-item inf">'+esc(x.suggestion)+'<span class="prov-tag">Inferred</span></div>';}).join('')||'<p class="muted-note">No repeated low-confidence entity was found.</p>';
    var gaps=arr(a.coverage_gaps).map(function(x){return '<div class="advisory-item gap"><strong>'+esc(x.type)+'</strong> — '+esc(x.detail)+'<span class="prov-tag">Observed</span></div>';}).join('')||'<p class="muted-note">No coverage or data-quality gaps reported.</p>';
    var steps=arr(a.next_steps).map(function(x,i){return '<div class="advisory-item">'+(i+1)+'. '+esc(x)+'</div>';}).join('');
    var detectorRows=arr(a.detector_breakdown).map(function(x){return row([esc(x.detector),fmtNumber(x.count),pct(x.median_confidence),JSON.stringify(x.severity_counts)]);});
    return heading("Tuning Advisor","Evidence-derived thresholds, suppression candidates and pilot next steps.",actions)+
      '<div class="grid stats-grid">'+stat("Parsed Events",fmtNumber(o.parsed_events),"From the selected report","⌁")+stat("Alerts",fmtNumber(o.alerts),"Findings in scope","⚑")+stat("Low-confidence",fmtNumber(fp.low_confidence_alerts),pct(fp.low_confidence_ratio_pct)+" of alerts","◇")+stat("Ingestion Quality",pct(o.ingestion_quality_pct),"Source parse quality","✓")+'</div>'+
      '<div class="callout">'+esc(text(a.provenance_note,"Advisory figures are derived from the report."))+'</div>'+
      '<div class="section-title">Detector Breakdown <span class="small muted">Observed</span></div>'+card("Detectors",table(["Detector","Alerts","Median confidence","Severity mix"],detectorRows,"No detector findings were recorded."))+
      '<div class="grid two-col" style="margin-top:15px"><section class="card"><div class="card-title">Threshold Review <span class="prov-tag">Hypothesis</span></div>'+thresholds+'</section><section class="card"><div class="card-title">Suppression Candidates <span class="prov-tag">Inferred</span></div>'+suppression+'</section></div>'+
      '<div class="section-title">Coverage &amp; Data-Quality Gaps</div>'+card("Gaps",gaps)+
      '<div class="section-title">Recommended Next Steps</div>'+card("Pilot Checklist",steps||'<p class="muted-note">No steps recorded.</p>');
  }

  /* ── Live Monitor (Phase 7 UI) ────────────────────────────────────── */
  async function loadLiveStatus() {
    try { data.liveStatus=await api("/api/live/status"); } catch(e){ data.liveStatus={mode:text(data.mode,"offline"),connected:false}; }
    try { var r=await api("/api/live/alerts?since="+encodeURIComponent(lastLiveAlertTime));data.liveAlerts=arr(r.alerts);if(data.liveAlerts.length)lastLiveAlertTime=data.liveAlerts[0].timestamp||lastLiveAlertTime; } catch(e){data.liveAlerts=[];}
    if(currentPage==="live")render();
  }
  function renderLive() {
    var mode=String((data.liveStatus&&data.liveStatus.mode)||data.mode||"offline").toUpperCase();
    var alerts=arr(data.liveAlerts);
    var rows=alerts.slice(0,60).map(function(a){return row(['<span class="mono">'+esc(a.timestamp||"—")+'</span>',badge(a.severity),esc(a.name||a.alert_type||"Alert"),esc(a.source_ip||"—"),esc(a.username||"—"),'<span class="mono">'+esc(a._report_scan_id||"")+'</span>']);});
    return heading("Live Monitor","Collector mode, live alert stream and ingestion endpoints.",'<button class="btn" data-action="live-refresh">↻ Refresh status</button>')+
      '<div class="grid stats-grid">'+stat("Mode",mode,"Configured server operating mode","◉")+stat("Live Alerts",fmtNumber(alerts.length),"Recent alerts returned by the dashboard","⚑")+stat("Report Sets",fmtNumber(arr(data.scanIds).length),"Scans available in this workspace","▤")+stat("Session",esc(role),"Local authenticated role","♙")+'</div>'+
      '<div class="grid two-col"><section class="card"><div class="card-title">Collector Endpoints</div><div class="info-row"><span>HTTP forwarders</span><strong class="mono">POST /api/v1/logs</strong></div><div class="info-row"><span>Syslog</span><strong class="mono">udp://127.0.0.1:5140</strong></div><div class="info-row"><span>Drop folder</span><strong>collectors.file_watcher.directory</strong></div><div class="info-row"><span>Token rotation</span><strong class="mono">cluestream collect-token rotate</strong></div></section>'+card("Transport Guidance",'<div class="callout warning">The collector uses a Bearer token over plain HTTP. Bind to loopback and terminate TLS at a trusted reverse proxy before allowing remote forwarders. See <span class="mono">packaging/nginx-cluestream.conf</span>.</div><p class="muted-note">Normal events are analysed and discarded. Only alerts, alert-linked IOCs and optional sealed evidence are stored.</p>')+'</div>'+
      '<div class="section-title">Recent Live Alerts</div>'+card("Alert Stream",table(["Timestamp","Severity","Finding","Source IP","User","Scan"],rows,"No live alerts returned yet. Start a scan in live mode to populate this view."));
  }

  function renderOperations() {
    var tabs=["reports","access","audit"], labels={reports:"Reports & Exports",access:"Access & MFA",audit:"Audit Log"};
    var nav=tabs.map(function(t){return '<button class="tab '+(operationTab===t?'active':'')+'" data-action="operation-tab" data-tab="'+t+'">'+labels[t]+'</button>';}).join('');
    var content="";
    if(operationTab==="reports") {
      var list=exportsData.map(function(x){var href="/api/download/"+x.name.split("/").map(encodeURIComponent).join("/");return row(['<a href="'+href+'" download>'+esc(x.name)+'</a>',fmtNumber(x.size)+" bytes",esc(x.modified||"—")]);});
      content='<div class="grid two-col"><section class="card"><div class="card-title">Current Scan Exports</div><p class="muted-note">Generate a machine-readable export from the current dashboard scope. Saved analysis reports remain available below.</p><div class="actions" style="margin-top:12px"><button class="btn btn-primary" data-action="export-json">Download JSON</button><button class="btn" data-action="export-csv">Download IOC CSV</button><button class="btn" data-action="refresh">Refresh report index</button></div></section>'+card("Data Scope",'<div class="info-row"><span>Selected scan</span><strong>'+esc(activeScan||"All scans")+'</strong></div><div class="info-row"><span>Incidents</span><strong>'+fmtNumber(arr(data.INCIDENTS).length)+'</strong></div><div class="info-row"><span>Evidence records</span><strong>'+fmtNumber(arr(data.EVIDENCE).length)+'</strong></div><div class="info-row"><span>IOC records</span><strong>'+fmtNumber(arr(data.IOC_DATA).length)+'</strong></div>')+'</div><div class="section-title">Saved Reports &amp; Artifacts</div>'+card("Report Repository",table(["Artifact","Size","Modified"],list,"No saved report artifacts were found."));
      if(role==="Admin")content+='<div class="section-title">Administrative Data Controls</div><section class="card"><div class="callout warning">Clear Data permanently removes report sets from the configured reports directory. This is separate from uploading a new scan.</div><button class="btn btn-danger" data-action="clear-data">Clear all report data</button></section>';
    } else if(operationTab==="access") {
      var visibleUsers=usersData.slice();if(user && !visibleUsers.some(function(x){return x.username===user;}))visibleUsers.unshift({username:user,role:role,created:"Startup credential"});
      var userRows=visibleUsers.map(function(x){return row([esc(x.username),badge(x.role),esc(x.created||"—")]);});
      content='<div class="grid two-col"><section class="card"><div class="card-title">Local User Accounts</div>'+table(["Username","Role","Created"],userRows,"No local users are listed.")+'</section><section class="card"><div class="card-title">Create User <span class="muted small">Admin only</span></div>'+(role==="Admin"?'<form id="createUserForm"><div class="field"><label>Username</label><input class="control" name="username" minlength="3" maxlength="64" required></div><div class="field"><label>Temporary password</label><input class="control" type="password" name="password" minlength="12" required></div><div class="field"><label>Role</label><select class="control" name="role"><option>Analyst</option><option>Analyst Manager</option><option>Auditor</option><option>Admin</option></select></div><button class="btn btn-primary">Create local account</button><div id="userFormError" class="error-text"></div></form>':'<p class="muted-note">Only an Admin can create local accounts.</p>')+'</section></div>'+
        '<div class="section-title">Multi-Factor Authentication</div><section class="card"><div class="card-title">Authenticator App (TOTP)</div><p class="muted-note">Set up a time-based one-time password for the current account. Store the secret securely and verify a code from your authenticator before relying on MFA.</p><div class="actions"><button class="btn btn-primary" data-action="mfa-setup">Generate / show MFA setup</button></div><div id="mfaPanel" style="margin-top:12px"></div></section>';
    } else {
      var rows=auditData.map(function(x){return row([esc(x.at||"—"),esc(x.actor||"—"),esc(x.action||"—"),esc(x.detail||"")]);});
      content=card("Append-only Audit Records",table(["Timestamp","Actor","Action","Detail"],rows,"No audit records have been written yet."));
    }
    return heading("Reports, Access & Audit","Manage report artifacts, local accounts, authentication and review records.")+'<div class="tabs">'+nav+'</div>'+content;
  }

  async function loadOperationsData() {
    var results=await Promise.allSettled([api("/api/exports"),api("/api/users"),api("/api/audit")]);
    if(results[0].status==="fulfilled")exportsData=arr(results[0].value.exports);
    if(results[1].status==="fulfilled")usersData=arr(results[1].value.users);
    if(results[2].status==="fulfilled")auditData=arr(results[2].value.records);
    if(currentPage==="operations")render();
  }
  window.__csWireAccessAndReports = loadOperationsData;

  async function saveTriage(id) {
    var status=$("triageStatus"), ownerInput=$("triageOwner"), noteInput=$("analystNote");
    if(!id||!status||!ownerInput||!noteInput)return;
    var triage=Object.assign({},workspace.triage||{}), notes=Object.assign({},workspace.analyst_notes||{});
    triage[id]={status:status.value,owner:ownerInput.value.trim(),updated_at:new Date().toISOString()};
    var note=noteInput.value.trim();
    if(note)notes[id]={text:note,author:user,updated_at:new Date().toISOString()}; else delete notes[id];
    try { await api("/api/workspace",jsonOptions("POST",{triage:triage,analyst_notes:notes})); workspace.triage=triage;workspace.analyst_notes=notes;notify("Triage and analyst note saved."); }
    catch(error){notify("Unable to save workspace data: "+error.message);}
  }

  function _chartCanvas(id) {
    var canvas=$(id);if(!canvas)return null;
    var rect=canvas.getBoundingClientRect();if(rect.width<10)return null;
    var dpr=window.devicePixelRatio||1,h=210,w=rect.width;
    canvas.width=Math.round(w*dpr);canvas.height=Math.round(h*dpr);
    var ctx=canvas.getContext("2d");ctx.setTransform(dpr,0,0,dpr,0,0);ctx.clearRect(0,0,w,h);
    return {ctx:ctx,w:w,h:h};
  }
  function _trim(ctx, text, width) {
    var s=String(text||"");
    if(ctx.measureText(s).width<=width)return s;
    while(s.length>1 && ctx.measureText(s+"…").width>width)s=s.slice(0,-1);
    return s+"…";
  }
  function _noData(ctx, w, h) {
    ctx.textAlign="center";ctx.fillStyle="#8AA0B2";ctx.font="11px Segoe UI,Arial";
    ctx.fillText("No activity in selected scope",w/2,h/2);
  }

  /* Trend: bounded to 14 buckets, no rotated labels, sparse x-axis marks. */
  function drawTrendChart(id, chart) {
    var c=_chartCanvas(id);if(!c)return;
    var ctx=c.ctx,w=c.w,h=c.h;
    var labels=arr(chart&&chart.labels), values=arr(chart&&chart.values).map(function(v){return Number(v)||0;});
    if(!values.length){_noData(ctx,w,h);return;}
    var maxPoints=14;
    if(values.length>maxPoints){
      var size=Math.ceil(values.length/maxPoints), nv=[], nl=[];
      for(var i=0;i<values.length;i+=size){
        var part=values.slice(i,i+size);
        nv.push(part.reduce(function(a,b){return a+b;},0));
        nl.push(String(labels[i]||"").split("T")[0]);
      }
      values=nv;labels=nl;
    }
    var left=32,right=14,top=14,bottom=28,plotW=Math.max(1,w-left-right),plotH=h-top-bottom;
    var max=Math.max(1,...values), step=Math.max(1,Math.ceil(max/4));max=step*4;
    ctx.font="10px Segoe UI,Arial";ctx.lineWidth=1;
    for(var g=0;g<=4;g++){
      var y=top+plotH*g/4;
      ctx.strokeStyle="#EAF0F5";ctx.beginPath();ctx.moveTo(left,y);ctx.lineTo(w-right,y);ctx.stroke();
      ctx.fillStyle="#8AA0B2";ctx.textAlign="right";ctx.fillText(String(step*(4-g)),left-6,y+3);
    }
    var pts=values.map(function(v,j){return {x:left+(values.length===1?plotW/2:j/(values.length-1)*plotW),y:top+plotH*(1-v/max)};});
    if(pts.length>1){
      var grad=ctx.createLinearGradient(0,top,0,top+plotH);
      grad.addColorStop(0,"rgba(18,169,190,.24)");grad.addColorStop(1,"rgba(18,169,190,0)");
      ctx.beginPath();ctx.moveTo(pts[0].x,top+plotH);
      pts.forEach(function(p){ctx.lineTo(p.x,p.y);});
      ctx.lineTo(pts[pts.length-1].x,top+plotH);ctx.closePath();ctx.fillStyle=grad;ctx.fill();
      ctx.beginPath();pts.forEach(function(p,j){j?ctx.lineTo(p.x,p.y):ctx.moveTo(p.x,p.y);});
      ctx.strokeStyle="#12A9BE";ctx.lineWidth=2;ctx.stroke();
    }
    if(pts.length<=12)pts.forEach(function(p){ctx.beginPath();ctx.arc(p.x,p.y,3,0,Math.PI*2);ctx.fillStyle="#12A9BE";ctx.fill();});
    var topPoint=pts.reduce(function(a,b){return b.y<a.y?b:a;},pts[0]);
    ctx.fillStyle="#0D2B45";ctx.font="bold 10px Segoe UI,Arial";ctx.textAlign="center";
    ctx.fillText(String(values[pts.indexOf(topPoint)]),topPoint.x,Math.max(11,topPoint.y-7));
    ctx.fillStyle="#8AA0B2";ctx.font="9px Segoe UI,Arial";ctx.textAlign="center";
    var marks=pts.length<=3?pts.map(function(p,j){return j;}):[0,Math.floor((pts.length-1)/2),pts.length-1];
    marks.forEach(function(j){ctx.fillText(_trim(ctx,String(labels[j]||"").slice(0,10),plotW/3),pts[j].x,h-8);});
  }

  /* Category charts: horizontal bars, top N + Other, full-length labels. */
  function drawCategoryChart(id, chart, maxRows) {
    var c=_chartCanvas(id);if(!c)return;
    var ctx=c.ctx,w=c.w,h=c.h;
    var pairs=arr(chart&&chart.labels).map(function(label,i){return {label:String(label||"Unknown"),value:Number((chart.values||[])[i])||0};})
      .filter(function(x){return x.value>0;})
      .sort(function(a,b){return b.value-a.value;});
    if(!pairs.length){_noData(ctx,w,h);return;}
    var limit=Math.max(1,maxRows||6);
    var shown=pairs.slice(0,limit), rest=pairs.slice(limit);
    if(rest.length)shown.push({label:"Other ("+rest.length+")",value:rest.reduce(function(s,x){return s+x.value;},0)});
    var labelW=Math.min(156,Math.max(96,w*0.36)), valueW=32;
    var barW=Math.max(20,w-labelW-valueW-16);
    var rowH=Math.min(26,(h-12)/shown.length);
    var max=Math.max(1,...shown.map(function(x){return x.value;}));
    shown.forEach(function(item,i){
      var y=8+i*rowH+rowH/2, isOther=String(item.label).indexOf("Other (")===0;
      ctx.font=(isOther?"italic ":"")+"10px Segoe UI,Arial";
      ctx.fillStyle=isOther?"#8AA0B2":"#35546B";ctx.textAlign="left";
      ctx.fillText(_trim(ctx,item.label,labelW-8),0,y+3);
      var len=Math.max(2,barW*item.value/max);
      ctx.fillStyle=isOther?"#CBDCE7":"#12A9BE";
      ctx.fillRect(labelW,y-6,len,12);
      ctx.fillStyle="#35546B";ctx.textAlign="right";
      ctx.fillText(String(item.value),w,y+3);
    });
  }
  function drawCharts() {
    var c=data.charts||{};
    drawTrendChart("incidentTrend",c.incidentTrend);
    drawCategoryChart("mitreDistribution",c.mitreDistribution,6);
    drawCategoryChart("detectionDistribution",c.detectionDistribution,5);
  }

  function openModal(title, html) { $("modalTitle").textContent=title;$("modalBody").innerHTML=html;$("modalOverlay").style.display="flex"; }
  function closeModal() { $("modalOverlay").style.display="none"; }
  function exportJSON() { var blob=new Blob([JSON.stringify(data,null,2)],{type:"application/json"});downloadBlob(blob,"cluestream_"+(activeScan||"all_scans")+"_dashboard.json"); }
  function exportCSV() {
    var indicatorHeaders=["type","value","description","risk","host","incident","evidence"];
    var configs={users:["name","role","host","incidents","risk"],hosts:["name","ip","os","owner","incidents","risk"],ips:["name","type","incidents","risk","first","last"],processes:["name","host","owner","incidents","risk"],domains:indicatorHeaders,hashes:indicatorHeaders,files:indicatorHeaders,iocs:indicatorHeaders};
    var source={users:arr(data.USERS_DATA),hosts:arr(data.HOSTS_DATA),ips:arr(data.IP_DATA),processes:arr(data.PROCESSES_DATA),
      domains:iocsByTypes(["domain","url"]),hashes:iocsByTypes(["hash","md5","sha1","sha256"]),
      files:iocsByTypes(["filename","path","registry","cloud_resource","aws_arn"]),iocs:arr(data.IOC_DATA)};
    var key=currentPage==="entities"?entityTab:"iocs", headers=configs[key]||configs.iocs, rows=source[key]||arr(data.IOC_DATA);
    var csv=[headers.join(",")].concat(rows.map(function(item){return headers.map(function(h){return '"'+String(item[h]??"").replace(/"/g,'""')+'"';}).join(",");})).join("\r\n");
    downloadBlob(new Blob(["\ufeff"+csv],{type:"text/csv;charset=utf-8"}),"cluestream_"+key+"_"+(activeScan||"all_scans")+".csv");
  }
  function downloadBlob(blob,name) { var url=URL.createObjectURL(blob),a=document.createElement("a");a.href=url;a.download=name;document.body.appendChild(a);a.click();a.remove();setTimeout(function(){URL.revokeObjectURL(url);},1000); }
  async function refreshData() { try { await api("/api/refresh",{method:"POST"});await loadDashboard(activeScan);await loadWorkspace();render();if(currentPage==="logs")loadLogs();if(currentPage==="tuning")loadTuning();if(currentPage==="live")loadLiveStatus();notify("Dashboard refreshed from saved reports."); } catch(e){notify("Refresh failed: "+e.message);} }
  async function clearData() { if(role!=="Admin")return notify("Admin role required.");if(!confirm("Permanently clear all report sets from the configured reports directory? This cannot be undone."))return;try{var r=await api("/api/clear",{method:"POST"});selectedIncident="";await loadDashboard("");await loadWorkspace();render();await loadOperationsData();notify("Cleared "+r.cleared+" report set(s).");}catch(e){notify("Clear failed: "+e.message);} }
  async function uploadFile(file) { if(!file)return;var form=new FormData();form.append("file",file);notify("Processing "+file.name+"…");try{var result=await api("/api/upload",{method:"POST",body:form});activeScan=result.scanId||"";await loadDashboard(activeScan);await loadWorkspace();selectedIncident=arr(data.INCIDENTS)[0]?data.INCIDENTS[0][0]:"";render();notify("Scan processed: "+result.filename+" · "+result.reportCount+" report(s) retained.");}catch(e){notify("Upload failed: "+e.message);}finally{$("uploadInput").value="";} }
  async function search(query) { if(!query.trim()){ $("searchResults").style.display="none";return;}try{var result=await api("/api/search?q="+encodeURIComponent(query)+(activeScan?"&scan="+encodeURIComponent(activeScan):""));var items=arr(result.results);$("searchResults").innerHTML=items.map(function(x,i){return '<div class="search-result" data-action="search-open" data-index="'+i+'"><strong>'+esc(x.type)+': '+esc(x.name)+'</strong><small>'+esc(x.detail)+'</small></div>';}).join('')||'<div class="search-result muted">No matching records.</div>';$("searchResults")._items=items;$("searchResults").style.display="block";}catch(e){notify("Search failed: "+e.message);} }
  async function setupMFA() { try{var result=await api("/api/mfa/setup");var panel=$("mfaPanel");panel.innerHTML='<div class="callout warning">Add this account to your authenticator app. Treat the secret and provisioning URI as credentials.</div><div class="field"><label>Manual secret</label><input class="control mono" readonly value="'+esc(result.mfa_secret)+'"></div><div class="field"><label>Provisioning URI</label><textarea class="control mono" rows="2" readonly>'+esc(result.provisioning_uri)+'</textarea></div><form id="mfaVerifyForm"><div class="field"><label>6-digit authenticator code</label><input class="control" name="code" inputmode="numeric" maxlength="6" pattern="[0-9]{6}" required></div><button class="btn btn-primary">Verify MFA</button></form><div id="mfaError" class="error-text"></div>'; }catch(e){notify("MFA setup failed: "+e.message);} }
  async function verifyMFA(form) { var code=new FormData(form).get("code");try{var result=await api("/api/mfa/verify",jsonOptions("POST",{username:user,code:String(code||"")}));csrf=result.csrfToken||csrf;var session=await api("/api/session");role=session.role||role;notify("MFA code accepted. Authenticator setup verified.");$("mfaPanel").innerHTML='<div class="callout success">MFA verification completed for this account.</div>';}catch(e){showError("mfaError",e.message);} }
  async function createUser(form) { var fd=new FormData(form),payload={username:fd.get("username"),password:fd.get("password"),role:fd.get("role")};try{await api("/api/users",jsonOptions("POST",payload));form.reset();await loadOperationsData();notify("Local account created.");}catch(e){showError("userFormError",e.message);} }

  function startLivePolling() { if(liveTimer)return;$("liveTicker").classList.remove("hidden");var poll=async function(){try{var result=await api("/api/live/alerts?since="+encodeURIComponent(lastLiveAlertTime));var items=arr(result.alerts);if(items.length){lastLiveAlertTime=items[0].timestamp||lastLiveAlertTime;data.liveAlerts=items;$("liveTickerBody").innerHTML=items.slice(0,12).map(function(a){return '<div class="info-row"><span>'+esc(a.timestamp||"undated")+' · '+esc(a.severity||"Alert")+'</span><strong>'+esc(a.name||a.alert_type||"New alert")+'</strong></div>';}).join('');if(currentPage==="live")render();}}catch(e){$("liveConnStatus").textContent="RECONNECTING";}liveTimer=setTimeout(poll,5000);};poll(); }
  function stopLivePolling() { if(liveTimer){clearTimeout(liveTimer);liveTimer=null;}$("liveTicker").classList.add("hidden"); }

  document.addEventListener("click",function(event){
    var nav=event.target.closest(".nav-item[data-page]");if(nav){navigate(nav.dataset.page);return;}
    var action=event.target.closest("[data-action]");if(!action)return;
    var act=action.dataset.action;
    if(act==="go-investigations")navigate("investigations");
    else if(act==="choose-upload")$("uploadInput").click();
    else if(act==="refresh")refreshData();
    else if(act==="open-incident"||act==="select-incident"){selectedIncident=action.dataset.id;navigate("investigations");}
    else if(act==="save-triage")saveTriage(action.dataset.id);
    else if(act==="entity-tab"){entityTab=action.dataset.tab;ui.entityQuery="";ui.entityType="All";render();}
    else if(act==="operation-tab"){operationTab=action.dataset.tab;render();loadOperationsData();}
    else if(act==="export-json")exportJSON();
    else if(act==="export-csv")exportCSV();
    else if(act==="clear-data")clearData();
    else if(act==="mfa-setup")setupMFA();
    else if(act==="log-open")openLog(action.dataset.index);
    else if(act==="log-more"){ui.logLimit=Number(ui.logLimit||100)+100;loadLogs();}
    else if(act==="log-clear"){ui.logQuery="";ui.logSeverity="All";ui.logEvent="All";ui.logLimit=100;loadLogs();}
    else if(act==="log-facet"){if(action.dataset.field==="severity"){ui.logSeverity=action.dataset.value;ui.logEvent="All";}else{ui.logEvent=action.dataset.value;}ui.logLimit=100;loadLogs();}
    else if(act==="tune-refresh")loadTuning();
    else if(act==="live-refresh")loadLiveStatus();
    else if(act==="search-open") {var items=$("searchResults")._items||[],item=items[Number(action.dataset.index)];if(item){var page=item.page; if(["users","hosts","ips","processes","domains","hashes","files","iocs","iocexplorer"].includes(page)){entityTab=page==="iocexplorer"?"iocs":page;ui.entityQuery=item.name;}else if(page==="explorer"){ui.evidenceQuery=item.target;}else if(page==="details"){selectedIncident=item.target;}else if(page==="detections"){ui.detectionQuery=item.name;}$("searchResults").style.display="none";navigate(page==="details"?"investigations":["users","hosts","ips","processes","domains","hashes","files","iocs","iocexplorer"].includes(page)?"entities":page==="explorer"?"evidence":page==="detections"?"threat":page);}}
  });
  document.addEventListener("submit",function(event){if(event.target.id==="createUserForm"){event.preventDefault();createUser(event.target);}else if(event.target.id==="mfaVerifyForm"){event.preventDefault();verifyMFA(event.target);}});
  document.addEventListener("input",function(event){
    if(event.target.id==="evidenceQuery"){ui.evidenceQuery=event.target.value;var pos=event.target.selectionStart;render();var el=$("evidenceQuery");el.focus();el.setSelectionRange(pos,pos);}
    else if(event.target.id==="entityQuery"){ui.entityQuery=event.target.value;var pos2=event.target.selectionStart;render();var el2=$("entityQuery");el2.focus();el2.setSelectionRange(pos2,pos2);}
    else if(event.target.id==="logQuery"){ui.logQuery=event.target.value;var pos3=event.target.selectionStart;clearTimeout(ui.logSearchTimer);ui.logSearchTimer=setTimeout(function(){loadLogs().then(function(){var el3=$("logQuery");if(el3){el3.focus();el3.setSelectionRange(pos3,pos3);}});},260);}
  });
  document.addEventListener("change",function(event){
    if(event.target.id==="evidenceFilter"){ui.evidenceFilter=event.target.value;render();}
    else if(event.target.id==="entityType"){ui.entityType=event.target.value;render();}
    else if(event.target.id==="logSeverity"){ui.logSeverity=event.target.value;ui.logLimit=100;loadLogs();}
    else if(event.target.id==="logEvent"){ui.logEvent=event.target.value;ui.logLimit=100;loadLogs();}
    else if(event.target.id==="scanSwitcher"){var id=event.target.value;loadDashboard(id).then(function(){loadWorkspace().then(function(){render();if(currentPage==="logs")loadLogs();if(currentPage==="tuning")loadTuning();if(currentPage==="live")loadLiveStatus();notify(id?"Showing selected scan.":"Showing all scans.");});}).catch(function(e){notify("Unable to switch scan: "+e.message);});}
  });

  $("loginForm").addEventListener("submit",login);$("logoutButton").addEventListener("click",logout);
  $("uploadButton").addEventListener("click",function(){$("uploadInput").click();});$("uploadInput").addEventListener("change",function(){uploadFile(this.files&&this.files[0]);});
  $("refreshButton").addEventListener("click",refreshData);$("sidebarToggle").addEventListener("click",function(){if(window.innerWidth<=880)document.body.classList.toggle("sidebar-open");else document.body.classList.toggle("sidebar-collapsed");});
  $("globalSearch").addEventListener("input",function(){var q=this.value;clearTimeout(searchTimer);searchTimer=setTimeout(function(){search(q);},220);});
  $("modalClose").addEventListener("click",closeModal);$("modalOverlay").addEventListener("click",function(e){if(e.target===$("modalOverlay"))closeModal();});
  document.addEventListener("click",function(e){if(!e.target.closest(".top-search"))$("searchResults").style.display="none";});
  window.addEventListener("resize",function(){if(currentPage==="overview")drawCharts();});
  startSession().catch(function(error){showLogin();showError("loginError",error.message);});
})();
