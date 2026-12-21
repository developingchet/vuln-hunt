'use strict';
// Tests for what an attestation records about a change and about files a
// search cannot see, and for what the workflow does with that evidence.
// Run by tests/run.js; also runnable on its own.
const fs=require('fs'),os=require('os'),path=require('path');
const {spawnSync}=require('child_process');
const root=path.resolve(__dirname,'..'),helper=path.join(root,'vuln-hunt-attest.js'),workflow=path.join(root,'vuln-hunt.js');

function check(name,cond,detail){if(!cond)throw new Error(`${name}: ${typeof detail==='function'?detail():detail??''}`);console.log(`${name}: PASS`)}
function sh(cmd,args,{cwd,input,allow=[0]}={}){const r=spawnSync(cmd,args,{cwd,input,encoding:'utf8',maxBuffer:256*1024*1024});if(!allow.includes(r.status))throw new Error(`${cmd} ${args.join(' ')} failed (${r.status}): ${(r.stderr||'').slice(0,1000)}`);return r}
const git=(cwd,...args)=>sh('git',args,{cwd}).stdout.trim();
const rm=d=>fs.rmSync(d,{recursive:true,force:true});
const temp=()=>fs.mkdtempSync(path.join(os.tmpdir(),'vh-ev-'));
function repo(){const d=temp();git(d,'init','-q');git(d,'config','user.email','vuln-hunt@test.invalid');git(d,'config','user.name','vuln-hunt-test');git(d,'config','core.autocrlf','false');return d}
function put(d,files){for(const [f,s] of Object.entries(files)){fs.mkdirSync(path.dirname(path.join(d,f)),{recursive:true});fs.writeFileSync(path.join(d,f),s)}}
function commit(d,msg){git(d,'add','-A','-f');git(d,'commit','-qm',msg)}
const attest=(d,...args)=>JSON.parse(sh(process.execPath,[helper,...args],{cwd:d}).stdout);
const changed=(x,p)=>x.rangeFiles.find(f=>f.path===p);
function withRepo(fn){const d=repo();try{return fn(d)}finally{rm(d)}}

// The change under review can carry attributes and submodule settings that
// would drop its own lines or paths from an ordinary diff.
function rangeEvidenceTests(){
  withRepo(d=>{
    put(d,{'a.js':'one\nrequireAuth(req)\nthree\n','mixed.js':'checkOrigin(req)\n// \0\nkeep\n'});commit(d,'base');
    put(d,{'a.js':'one\nthree\n','mixed.js':'keep\n','.gitattributes':'*.js -diff\n'});commit(d,'head');
    const x=attest(d,'--range','HEAD'),a=changed(x,'a.js'),m=changed(x,'mixed.js');
    check('range-evidence-ignores-repository-attributes',!a.binary&&!a.removedTruncated&&a.hunks[0]?.removed==='requireAuth(req)\n',()=>JSON.stringify(a));
    check('removed-line-with-nul-marks-evidence-incomplete',m.binary&&m.removedTruncated&&m.hunks[0]?.removed==='checkOrigin(req)\n'&&x.rangeEvidenceTruncated,()=>JSON.stringify(m));
  });
  withRepo(d=>{
    const name=i=>`f${String(i).padStart(3,'0')}.js`,all=text=>Object.fromEntries(Array.from({length:260},(_,i)=>[name(i),text]));
    put(d,{...all('old\n'),'z/guard.js':'guard()\n'});commit(d,'base');put(d,all('new\n'));rm(path.join(d,'z'));commit(d,'head');
    const x=attest(d,'--range','HEAD');
    check('range-file-cap-keeps-removed-files',x.rangeFilesTruncated&&x.rangeFiles.length===256&&changed(x,'z/guard.js')?.hunks[0]?.removed==='guard()\n');
  });
}

// Git reports a commit at a shallow boundary as parentless.
function missingParentTests(){
  const d=repo(),parent=temp();try{
    for(const n of ['one','two','three']){put(d,{[`${n}.js`]:n});commit(d,n)}
    const clone=path.join(parent,'c');sh('git',['clone','-q','--depth','1',`file://${d.replace(/\\/g,'/').replace(/^(?!\/)/,'/')}`,clone]);
    const single=sh(process.execPath,[helper,'--range','HEAD'],{cwd:clone,allow:[1]}).stderr;
    check('range-parent-missing-from-shallow-clone-refused',/the parent of HEAD, [0-9a-f]+, is missing[\s\S]*git fetch --unshallow/.test(single),single);
    git(clone,'fetch','-q','--unshallow');
    check('range-in-unshallowed-clone-compares-with-parent',attest(clone,'--range','HEAD').changedFiles.join()==='three.js');
    git(d,'checkout','-q',git(d,'rev-list','--max-parents=0','HEAD'));const x=attest(d,'--range','HEAD');
    check('range-root-commit-compares-with-empty-tree',x.changedFiles.join()==='one.js'&&changed(x,'one.js')?.status==='A',()=>JSON.stringify(x.rangeFiles));
    // A crafted commit can hold parent lines where Git does not read them.
    const tree=git(d,'rev-parse','HEAD^{tree}'),one=git(d,'rev-parse','HEAD'),two=git(d,'rev-parse',`${git(clone,'rev-parse','HEAD')}~1`),who='t <t@test.invalid> 1700000000 +0000';
    const craft=(before,after)=>{const oid=sh('git',['hash-object','-t','commit','-w','--stdin'],{cwd:d,input:[`tree ${tree}`,...before,`author ${who}`,`committer ${who}`,...after,'','crafted',''].join('\n')}).stdout.trim();git(d,'checkout','-q',oid);return oid};
    craft([],[`parent ${two}`]);const stray=attest(d,'--range','HEAD');
    check('range-stray-parent-line-is-not-a-parent',stray.changedFiles.join()==='one.js'&&changed(stray,'one.js')?.status==='A',()=>JSON.stringify([stray.rangeBase,stray.rangeFiles]));
    craft([`parent ${two}`],[`parent ${one}`]);const both=attest(d,'--range','HEAD');
    check('range-base-is-the-parent-git-reads',both.rangeBase===two&&both.rangeBase===git(d,'rev-parse','HEAD^1'),()=>both.rangeBase);
  }finally{rm(d);rm(parent)}
}

function submoduleTests(){
  const s=repo(),d=repo();try{
    put(s,{a:'1'});commit(s,'one');const c1=git(s,'rev-parse','HEAD');put(s,{a:'2'});commit(s,'two');const c2=git(s,'rev-parse','HEAD'),m=path.join(d,'m');
    const pin=c=>{git(m,'checkout','-q',c);git(d,'update-index','--cacheinfo',`160000,${c},m`)};
    git(d,'-c','protocol.file.allow=always','submodule','--quiet','add',s.replace(/\\/g,'/'),'m');git(d,'config','-f','.gitmodules','submodule.m.ignore','all');git(d,'add','.gitmodules');pin(c1);git(d,'commit','-qm','base');
    pin(c2);const staged=attest(d).worktreeState;git(d,'commit','-qm','bump');
    const x=attest(d,'--range','HEAD');git(m,'checkout','-q',c1);const elsewhere=attest(d).worktreeState;git(m,'checkout','-q',c2);
    check('submodule-changes-seen-whatever-gitmodules-ignores',staged==='DIRTY'&&elsewhere==='DIRTY'&&x.worktreeState==='CLEAN'&&x.changedFiles.join()==='m'&&changed(x,'m')?.submodule===true&&x.rangeEvidenceTruncated,()=>JSON.stringify({staged,elsewhere,state:x.worktreeState,files:x.rangeFiles}));
    // A filter that the submodule's own configuration defines runs whenever Git
    // compares that submodule's files.
    git(d,'config','-f','.gitmodules','--unset','submodule.m.ignore');git(d,'commit','-qam','unignored');
    const marker=path.join(d,'.git','FILTER_RAN'),later=new Date(Date.now()+5000);
    fs.mkdirSync(path.join(d,'.git','modules','m','info'),{recursive:true});fs.writeFileSync(path.join(d,'.git','modules','m','info','attributes'),'* filter=x\n');
    git(m,'config','filter.x.clean',`sh -c 'echo ran >> "${marker.replace(/\\/g,'/')}"; cat'`);fs.utimesSync(path.join(m,'a'),later,later);
    attest(d);attest(d,'--range','HEAD');const ran=fs.existsSync(marker);
    sh('git',['diff','--quiet','--ignore-submodules=none','HEAD','--'],{cwd:d,allow:[0,1]});
    check('submodule-configured-filter-not-executed',!ran&&fs.existsSync(marker),ran?'the filter ran':'the fixture filter never runs');
  }finally{rm(d);rm(s)}
}

// Runs the workflow over a real repository: the helper answers the mechanical
// stages, and replies holds the research agents' answers by label.
const AsyncFunction=Object.getPrototypeOf(async function(){}).constructor;
const settle=f=>Promise.resolve().then(f).catch(()=>null),parallel=ts=>Promise.all(ts.map(settle)),pipeline=(xs,f)=>Promise.all(xs.map(x=>settle(()=>f(x))));
async function scan(d,helperArgs,options,replies){
  const body=new AsyncFunction('args','agent','parallel','pipeline','phase','log',fs.readFileSync(workflow,'utf8').replace(/^export const meta=.*?\};\s*/s,''));
  const run=(args,input)=>{const r=spawnSync(process.execPath,[helper,...args],{cwd:d,input,encoding:'utf8'});return{exitCode:r.status,stdout:r.stdout}};
  const att=attest(d,...helperArgs),prompts={},logs=[],inputs=temp();
  const agent=async(p,o)=>{
    prompts[o.label]=p;
    if(replies[o.label])return replies[o.label](att,p);
    if(/^(final-)?freshness$/.test(o.label))return run(['--fingerprint',att.runId,...helperArgs]);
    if(o.label==='prior-findings')return run(['--prior-findings']);
    if(o.label.startsWith('validate:citations')){
      const file=path.join(inputs,'in.b64'),m=/<<'VULN_HUNT_INPUT'\n(.*)\nVULN_HUNT_INPUT\n.*--validate-citations "\$f"(?: --range '([^']+)')?;/.exec(p);
      fs.writeFileSync(file,m[1]);return run(['--input-base64','--validate-citations',file,...(m[2]?['--range',m[2]]:[])]);
    }
    if(o.label==='recon')return{threat:'t',portfolios:[{name:'P',unitIds:att.units.map(u=>u.id),risk:'high',lens:'l'}],skipped:[]};
    if(o.label==='report')return{written:false,reason:'no reporter in this test'};
    return null;
  };
  try{const r=await body({strictProvenance:true,attestation:att,sweep:false,salvage:false,...options},agent,parallel,pipeline,()=>{},m=>logs.push(m));if(r.error)throw new Error(`workflow: ${r.error}`);return{att,r,prompts,logs}}finally{rm(inputs)}
}
const candidate=(file,line,rootKey='k')=>({rootKey,title:'t',file,line,symbol:'s',mechanism:'m',attacker:'a',impact:'i',evidence:'e'});
const reached=(att,findings,cites)=>({findings,reached:att.units.map(u=>u.id),notReached:[],receipts:att.units.map(u=>({unitId:u.id,evidence:cites}))});
const confirm=(...citations)=>()=>({verdict:'TRUE_POSITIVE',reason:'r',source:'s',sink:'s',path:'p',defenses:'d',gain:'g',severity:'high',citations});
const panel=reply=>Object.fromEntries(['REACHABILITY','IMPACT','DEFENSES'].map(s=>[`panel:C0001:${s}`,reply]));

async function removedFileTests(){
  const d=repo();try{
    put(d,{'guard.js':'// guard\nmodule.exports=q=>{ allowOnly(q) }\n','app.js':'a\nb\n','lib/x.js':'x\n'});commit(d,'base');
    fs.rmSync(path.join(d,'guard.js'));put(d,{'app.js':'a\nc\n'});commit(d,'head');
    const cites=[{file:'app.js',line:1}];
    const {r,prompts}=await scan(d,['--range','HEAD'],{range:'HEAD'},{'hunt:1':att=>reached(att,[candidate('guard.js',2),candidate('elsewhere.js',1,'other')],cites),...panel(confirm({file:'guard.js',line:2},{file:'app.js',line:2}))});
    check('removed-file-reaches-a-hunter',prompts['hunt:1'].includes('allowOnly(q)')&&/"removedPaths":\["guard\.js"\]/.test(prompts['hunt:1'])&&/"removedPaths":\["guard\.js"\]/.test(prompts.recon));
    check('finding-on-a-removed-file-is-verified',r.findings.verified===1&&r.ledger[0].file==='guard.js'&&r.citationsValidation.invalidCount===0,()=>JSON.stringify([r.findings,r.ledger,r.citationsValidation]));
    check('candidate-without-a-location-is-listed',r.discardedCandidates.length===1&&r.discardedCandidates[0].file==='elsewhere.js'&&/neither the attested file list/.test(r.discardedCandidates[0].reason),()=>JSON.stringify(r.discardedCandidates));
    const beyond=await scan(d,['--range','HEAD'],{range:'HEAD'},{'hunt:1':att=>reached(att,[candidate('guard.js',2)],cites),...panel(confirm({file:'guard.js',line:3},{file:'app.js',line:2}))});
    check('citation-past-the-end-of-a-removed-file-rejected',beyond.r.findings.verified===0&&beyond.r.citationsValidation.invalidCount===1,()=>JSON.stringify(beyond.r.citationsValidation));
    const own=await scan(d,['--range','HEAD'],{range:'HEAD'},{'hunt:1':att=>reached(att,[],[{file:'guard.js',line:1}])});
    check('removed-file-is-no-receipt-for-its-unit',own.r.coverageLedger[0].status==='receipt-missing',()=>JSON.stringify(own.r.coverageLedger));
  }finally{rm(d)}
  const s=repo();try{
    const many=dir=>Object.fromEntries(Array.from({length:30},(_,i)=>[`${dir}/f${i}.js`,'x\n']));
    put(s,{...many('a'),...many('b'),'b/z.js':'y\n'});commit(s,'base');put(s,{'b/f1.js':'changed\n'});commit(s,'head');
    const skipAll={recon:att=>({threat:'t',portfolios:[{name:'P',unitIds:[att.units[0].id],risk:'low',lens:'l'}],skipped:att.units.slice(1).map(u=>({unitId:u.id,reason:'generated'}))})};
    const {att,prompts,r}=await scan(s,['--range','HEAD'],{range:'HEAD'},{...skipAll,'hunt:1':()=>({findings:[],reached:[],notReached:[],receipts:[]}),'hunt:2':()=>({findings:[],reached:[],notReached:[],receipts:[]})});
    const holder=att.units.find(u=>u.paths.some(p=>p==='b'||p==='b/f1.js')).id;
    check('skipped-unit-with-a-changed-file-gets-a-hunter',att.units.length>1&&prompts['hunt:2']?.includes('"path":"b/f1.js"')&&r.coverageLedger.find(u=>u.unitId===holder).status!=='skipped',()=>JSON.stringify([att.units,Object.keys(prompts),r.coverageLedger]));
  }finally{rm(s)}
}

// Windows PowerShell 5.1 redirects to UTF-16.
function baselineEncodingTests(){
  const out=temp();try{withRepo(d=>{
    put(d,{'caf\u00e9.c':'x'});commit(d,'one');const file=path.join(out,'before.json');
    fs.writeFileSync(file,Buffer.from(`\uFEFF${JSON.stringify(attest(d))}\r\n`,'utf16le'));const x=attest(d,'--compare',file);
    check('postflight-accepts-utf16-bom',x.ok,()=>x.mismatches.join());
    if(process.platform!=='win32'||spawnSync('powershell.exe',['-NoProfile','-Command','exit 0']).status!==0){console.log('postflight-wrapper-reads-redirected-baseline: SKIP');return}
    const quote=s=>`'${s.replace(/'/g,"''")}'`,script=n=>`& ${quote(path.join(root,n))}`;
    const r=sh('powershell.exe',['-NoProfile','-ExecutionPolicy','Bypass','-Command',`${script('Get-VulnHuntAttestation.ps1')} > ${quote(file)}; ${script('Compare-VulnHuntPostflight.ps1')} -BeforeFile ${quote(file)}`],{cwd:d,allow:[0,1]});
    check('postflight-wrapper-reads-redirected-baseline',fs.readFileSync(file).subarray(0,2).toString('hex')==='fffe'&&r.status===0&&/matches the pre-run attestation/.test(r.stdout),()=>r.stdout+r.stderr);
  })}finally{rm(out)}
}

async function evidenceTests(){rangeEvidenceTests();missingParentTests();submoduleTests();baselineEncodingTests();await removedFileTests()}
module.exports={evidenceTests};
if(require.main===module)evidenceTests().then(()=>console.log('EVIDENCE TESTS PASSED')).catch(e=>{console.error(e.stack||e);process.exit(1)});
