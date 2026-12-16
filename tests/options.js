'use strict';
// Tests for vuln-hunt-options.js: argument resolution for /vuln-hunt:scan,
// agreement with the workflow's own validator, and the tables README.md shows.
// Run by tests/run.js; also runnable on its own.
const fs=require('fs'),path=require('path');
const {spawnSync}=require('child_process');
const root=path.resolve(__dirname,'..'),modulePath=path.join(root,'vuln-hunt-options.js'),workflow=path.join(root,'vuln-hunt.js');
const O=require(modulePath);

function check(name,cond,detail){if(!cond)throw new Error(`${name}: ${typeof detail==='function'?detail():detail??''}`);console.log(`${name}: PASS`)}
const args=raw=>O.resolve(raw);
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const sorted=xs=>[...xs].sort();

function workflowSource(){return fs.readFileSync(workflow,'utf8')}
function literal(src,re,what){const m=re.exec(src);if(!m)throw new Error(`${what} not found in vuln-hunt.js`);return m[1]}

function schemaTests(){
  const src=workflowSource();
  const list=name=>JSON.parse(literal(src,new RegExp(`const ${name}=(\\[[^\\]]*\\])`),name));
  check('options-schema-names-the-workflow-options',same(sorted(list('ARG_KEYS')),sorted(O.OPTIONS.map(o=>o.name))),()=>`${list('ARG_KEYS')} vs ${O.OPTIONS.map(o=>o.name)}`);
  check('options-schema-booleans-match-the-workflow',same(sorted(list('BOOL_ARGS')),sorted(O.OPTIONS.filter(o=>o.kind==='boolean').map(o=>o.name))));
  check('options-schema-stages-match-the-workflow',same(list('STAGE_KEYS'),O.STAGES));
  const containments=JSON.parse(literal(src,/const containments=new Set\((\[[^\]]*\])\)/,'containments'));
  check('options-schema-containments-match-the-workflow',same(containments,O.CONTAINMENTS));
  check('options-run-id-pattern-matches-the-workflow',literal(src,/const RUN_ID_RE=(\/.*\/i?);/,'RUN_ID_RE')===String(O.RUN_ID_RE));
  check('options-range-pattern-matches-the-workflow',literal(src,/const RANGE_RE=(\/.*\/);/,'RANGE_RE')===String(O.RANGE_RE));
  // Every enum the workflow checks inline, and every default it applies
  // inline, must be the schema's.
  const enums=[...src.matchAll(/(\[[^\]]*\])\.includes\(a\.([A-Za-z]+)\)/g)].map(m=>[m[2],JSON.parse(m[1])]);
  const enumOpts=O.OPTIONS.filter(o=>o.kind==='enum'&&o.name!=='containment');
  check('options-schema-enums-match-the-workflow',enums.length===enumOpts.length&&enums.every(([k,v])=>same(O.OPTIONS.find(o=>o.name===k)?.choices,v)),()=>JSON.stringify(enums));
  const defaults=[...src.matchAll(/a\.([A-Za-z]+)\?\?([^,;)]+)/g)].map(m=>[m[1],JSON.parse(m[2])]);
  const shown=o=>o.def.replace(/`/g,'').replace(/^"(.*)"$/,'$1');
  const flags=[...src.matchAll(/a\.([A-Za-z]+)(!==false|===true)/g)].map(m=>[m[1],m[2]==='!==false']);
  check('options-schema-boolean-defaults-match-the-workflow',flags.length>=5&&flags.every(([k,on])=>O.OPTIONS.find(o=>o.name===k)?.def===(on?'`true`':'`false`')),()=>JSON.stringify(flags));
  check('options-schema-defaults-match-the-workflow',defaults.length>=3&&defaults.every(([k,v])=>shown(O.OPTIONS.find(o=>o.name===k))===String(v)),()=>JSON.stringify(defaults));
  for(const [name,p] of Object.entries(O.PRESETS)){
    const bad=Object.entries(p.options).map(([k,v])=>{const opt=O.OPTIONS.find(o=>o.name===k);return !opt?`${k} unknown`:opt.scan===false?`${k} not settable`:O.checkValue(opt,v)}).filter(Boolean);
    check(`preset-${name}-holds-valid-scan-options`,!bad.length,()=>bad.join('; '));
  }
}

// Values each option kind is probed with; the workflow and the schema must
// accept and refuse exactly the same ones.
function probes(opt){
  const common=[null,'x',1.5,-1,0,true,{},[]];
  switch(opt.kind){
    case 'boolean':return[...common,false,'true',1];
    case 'integer':return[...common,opt.min,opt.max,opt.min-1,opt.max+1,...(opt.also||[]),'auto','4'];
    case 'enum':return[...common,...opt.choices,opt.choices[0].toUpperCase(),'nope'];
    case 'string':return[...common,'a','',' spaced '];
    case 'runId':return[...common,'run-1','con','com1.txt','a.','..','-a_b.c',''];
    case 'paths':return[...common,['SECURITY.md'],['docs/a.md','docs/b.md'],['a.md','A.md'],['../x'],['/x'],['C:/x'],['a\\b'],Array.from({length:9},(_,i)=>`d${i}.md`),[''],[1]];
    case 'stageMap':return[...common,{hunt:'opus'},{default:'sonnet',verifyImpact:'high'},{nope:'x'},{hunt:''},{hunt:1}];
    case 'object':return[...common,{version:5}];
    case 'repro':{
      const vm={backend:'vm'},box={backend:'container',image:'img@sha256:abc'};
      return[...common,vm,box,{backend:'docker'},{backend:'container'},{backend:'container',image:'has space'},{backend:'container',image:123},
        {...vm,sourceLocation:'/src'},{...vm,sourceLocation:''},{...vm,workingDirectory:'a\nb'},{...vm,artifactsDir:null},
        {...vm,runtimeCapabilities:['node']},{...vm,runtimeCapabilities:Array(9).fill('x')},{...vm,runtimeCapabilities:['x'.repeat(65)]},
        {...vm,testEntrypoints:['npm test']},{...vm,testEntrypoints:['a\rb']},{...vm,instructions:'run it'},{...vm,instructions:''},
        {...vm,verifiedReady:true},{...vm,verifiedReady:'yes'},{...vm,timeoutMs:1000},{...vm,timeoutMs:999},{...vm,timeoutMs:3600001},{...vm,timeoutMs:1500.5},
        {...vm,resourceLimits:{cpu:'2',memory:'4g',pids:'100'}},{...vm,resourceLimits:[]},{...vm,resourceLimits:{cpu:''}},{...vm,unknownField:1}];
    }
    case 'range':return[null,'main','main...HEAD','a..b','HEAD@{1}..HEAD','a..b..c','-x','a b','',1,{}];
    default:throw new Error(`no probes for ${opt.kind}`);
  }
}
async function agreementTests(){
  const AsyncFunction=Object.getPrototypeOf(async function(){}).constructor;
  const runRaw=new AsyncFunction('args','agent','parallel','pipeline','phase','log',workflowSource().replace(/^export const meta=.*?\};\s*/s,''));
  const settle=f=>Promise.resolve().then(f).catch(()=>null),parallel=t=>Promise.all(t.map(settle)),pipeline=(xs,f)=>Promise.all(xs.map((x,i)=>settle(()=>f(x,i)))),phase=()=>{},log=()=>{};
  // Option errors are the ones argError reports, and the range pattern check
  // that follows it; any later refusal is about the run, not the value.
  const refused=r=>/^(invalid workflow args|range must be)/.test(String(r&&r.error||''));
  const disagreements=[];
  for(const opt of O.OPTIONS)for(const value of probes(opt)){
    const schemaOk=O.checkValue(opt,value)===null;
    const r=await runRaw({[opt.name]:value},async()=>null,parallel,pipeline,phase,log);
    if(schemaOk===refused(r))disagreements.push(`${opt.name}=${JSON.stringify(value)}: schema ${schemaOk?'accepts':'refuses'}, workflow ${refused(r)?'refuses':'accepts'} (${r&&r.error})`);
  }
  check('options-schema-and-workflow-accept-the-same-values',!disagreements.length,()=>disagreements.join('\n'));
}

function resolveTests(){
  let r=args('');
  check('resolve-no-arguments-is-a-default-strict-scan',r.ok&&same(r.args,{strictProvenance:true})&&r.emitRunArgs==='--emit-run'&&r.range===null);
  r=args('main...HEAD deep hunters=3 variants=false');
  check('resolve-given-options-override-the-preset',r.ok&&r.preset==='deep'&&r.args.hunters===3&&r.args.variants===false&&r.args.candidateCap===5&&r.args.salvageRisk==='all'&&r.args.range==='main...HEAD'&&r.emitRunArgs==='--emit-run --range \'main...HEAD\''&&/\| hunters \| 3 \| given \|/.test(r.table)&&/\| candidateCap \| 5 \| preset deep \|/.test(r.table),()=>JSON.stringify(r));
  r=args('{"hunters":5, "variants":true} no-sweep tag="nightly run" salvageRisk=MEDIUM maxConcurrentAgents=8');
  check('resolve-mixes-json-flags-and-key-values',r.ok&&same(r.args,{strictProvenance:true,hunters:5,variants:true,sweep:false,tag:'nightly run',salvageRisk:'medium',maxConcurrentAgents:8}),()=>JSON.stringify(r));
  r=args('models.hunt=opus models.verify=sonnet efforts.verify=xhigh hunters=auto adjudicate=no');
  check('resolve-builds-stage-maps-field-by-field',r.ok&&same(r.args.models,{hunt:'opus',verify:'sonnet'})&&same(r.args.efforts,{verify:'xhigh'})&&r.args.hunters==='auto'&&r.args.adjudicate===false,()=>JSON.stringify(r));
  r=args('policyDocs=SECURITY.md,docs/it\'s.md');
  check('resolve-quotes-policy-documents-for-the-shell',r.ok&&same(r.args.policyDocs,['SECURITY.md','docs/it\'s.md'])&&r.emitRunArgs==='--emit-run --policy-doc \'SECURITY.md\' --policy-doc \'docs/it\'\\\'\'s.md\'',()=>JSON.stringify(r));
  r=args('reproEnvironment.backend=container reproEnvironment.image=img@sha256:abc reproEnvironment.timeoutMs=60000 mode=dynamic containment=vm network=false credentials=false');
  check('resolve-builds-object-fields-and-accepts-contained-dynamic-mode',r.ok&&same(r.args.reproEnvironment,{backend:'container',image:'img@sha256:abc',timeoutMs:60000})&&r.args.mode==='dynamic',()=>JSON.stringify(r));
  r=args('mode=dynamic containment=vm');
  check('resolve-refuses-uncontained-dynamic-mode',!r.ok&&r.args===null&&r.errors.some(e=>/dynamic mode requires/.test(e)));
  for(const [name,raw,pattern] of [
    ['resolve-refuses-two-presets','deep quick',/only one preset/],
    ['resolve-refuses-an-unknown-preset','preset=fast',/unknown preset "fast"/],
    ['resolve-refuses-an-unknown-option','huntres=4',/unknown option "huntres"/],
    ['resolve-refuses-a-repeated-option','hunters=3 {"hunters":4}',/hunters is given more than once/],
    ['resolve-refuses-a-repeated-stage','models.hunt=a models.hunt=b',/models.hunt is given more than once/],
    ['resolve-refuses-out-of-range-values','hunters=9',/hunters must be an integer from 2 to 6/],
    ['resolve-refuses-the-attestation','{"attestation":{}}',/attestation cannot be set here/],
    ['resolve-refuses-strict-provenance','strictProvenance=false',/strictProvenance cannot be set here/],
    ['resolve-refuses-run-id','runId=r1',/runId cannot be set here/],
    ['resolve-refuses-non-strict-overrides','allowSparse',/allowSparse cannot be set here/],
    ['resolve-refuses-a-map-without-json','models=opus',/models takes a JSON object/],
    ['resolve-refuses-a-field-of-a-scalar','hunters.max=3',/hunters has no fields/],
    ['resolve-refuses-invalid-json','{"hunters":}',/not valid JSON/],
    ['resolve-refuses-an-unclosed-quote','tag="open',/unclosed quote/],
    ['resolve-refuses-a-malformed-range','a..b..c',/unrecognized argument "a..b..c"/],
    ['resolve-refuses-a-null-boolean','{"variants":null}',/variants cannot be null/],
  ]){const x=args(raw);check(name,!x.ok&&x.args===null&&x.errors.some(e=>pattern.test(e)),()=>JSON.stringify(x.errors))}
  r=args('please run a deep scan with variants');
  check('resolve-reports-the-words-of-a-sentence',!r.ok&&same(r.unrecognized,['run','a','scan','with']),()=>JSON.stringify(r));
  r=args('tag="a\\\\|b|c"');
  const row=r.ok&&r.table.split('\n').find(l=>l.startsWith('| tag |'));
  check('resolve-table-escapes-backslashes-and-pipes',r.ok&&r.args.tag==='a\\|b|c'&&row==='| tag | "a\\\\\\\\\\|b\\|c" | given |',()=>`${JSON.stringify(r.args)} ${row}`);
  r=args('reproEnvironment.backend=container reproEnvironment.image=123 reproEnvironment.verifiedReady=yes reproEnvironment.runtimeCapabilities=node,python reproEnvironment.testEntrypoints="npm test, then lint" reproEnvironment.resourceLimits={"cpu":"2"} mode=dynamic containment=vm network=false credentials=false');
  check('resolve-parses-repro-fields-by-type',r.ok&&same(r.args.reproEnvironment,{backend:'container',image:'123',verifiedReady:true,runtimeCapabilities:['node','python'],testEntrypoints:['npm test, then lint'],resourceLimits:{cpu:'2'}}),()=>JSON.stringify(r));
  for(const [name,raw,pattern] of [
    ['resolve-refuses-an-unknown-repro-backend','reproEnvironment.backend=docker',/backend must be "container" or "vm"/],
    ['resolve-refuses-a-short-repro-timeout','reproEnvironment.backend=vm reproEnvironment.timeoutMs=5',/timeoutMs must be an integer between 1000/],
    ['resolve-refuses-an-unknown-repro-field','reproEnvironment.imag=x',/has no field "imag"; fields are/],
    ['resolve-refuses-an-empty-repro-object','{"reproEnvironment":{}}',/backend must be/],
    ['resolve-suggests-a-near-option','huntres=4',/did you mean hunters\?/],
    ['resolve-does-not-take-a-misspelt-preset-as-a-ref','deeep',/unrecognized argument "deeep": did you mean deep\? To review the ref deeep, write range=deeep/],
    ['resolve-offers-range-for-a-ref-one-letter-from-an-option','sweeps',/did you mean sweep\? To review the ref sweeps, write range=sweeps/],
    ['resolve-asks-for-the-value-of-a-bare-option','hunters quick',/hunters needs a value: write hunters=<value>, or range=hunters to review the ref hunters/],
    ['resolve-refuses-no-before-a-valued-option','no-hunters',/only a true\/false option takes no-/],
    ['resolve-refuses-an-unknown-repro-field-given-as-json','reproEnvironment.imag={"a":1}',/has no field "imag"/],
    ['resolve-refuses-an-inherited-name-as-a-repro-field','reproEnvironment.constructor=x',/has no field "constructor"/],
    ['resolve-reports-bad-json-once','reproEnvironment.resourceLimits={bad}',/^reproEnvironment\.resourceLimits: the value is not valid JSON; quote text/],
    ['resolve-explains-quoting-text-that-starts-with-a-bracket','tag=[nightly]',/quote text that starts with \[ or \{, as tag="\[text\]"/],
    ['resolve-explains-no-before-an-option','no variants',/write no-variants to turn variants off/],
    ['resolve-explains-a-ref-after-the-first-argument','deep main',/a single ref is read as a range only as the first argument; write range=main/],
    ['resolve-refuses-a-second-range','a..b c..d',/a range is already given/],
  ]){const x=args(raw);check(name,!x.ok&&x.errors.some(e=>pattern.test(e)),()=>JSON.stringify(x.errors))}
  for(const ref of ['stage','code','task','demo','release'])check(`resolve-takes-${ref}-as-a-first-argument-ref`,args(`${ref} quick`).range===ref,()=>JSON.stringify(args(`${ref} quick`).errors));
  r=args('"main...HEAD" tag=a=\'b');
  check('resolve-unquotes-a-bare-range-and-keeps-quotes-inside-values',r.ok&&r.range==='main...HEAD'&&r.args.tag==='a=\'b',()=>JSON.stringify(r));
  r=args('deep range=main NO-sweep');
  check('resolve-takes-range-anywhere-and-no-in-any-case',r.ok&&r.args.range==='main'&&r.args.sweep===false,()=>JSON.stringify(r));
  r=args('models.hunt=opus {"models":{"verify":"sonnet"}}');
  check('resolve-merges-a-map-given-in-both-forms',r.ok&&same(r.args.models,{hunt:'opus',verify:'sonnet'}),()=>JSON.stringify(r));
  r=args('{"Hunters":3,"PRESET":"quick"}');
  check('resolve-reads-json-keys-in-any-case',r.ok&&r.args.hunters===3&&r.preset==='quick',()=>JSON.stringify(r));
  r=args('HEAD@{1}..HEAD tag=a{b');
  check('resolve-keeps-braces-inside-words',r.ok&&r.args.range==='HEAD@{1}..HEAD'&&r.args.tag==='a{b',()=>JSON.stringify(r));
  r=args('{"tag":"a } ] b"}\r\nquick\r\n');
  check('resolve-handles-brackets-in-json-strings-and-crlf',r.ok&&r.args.tag==='a } ] b'&&r.preset==='quick',()=>JSON.stringify(r));
  r=args('help');
  check('resolve-recognizes-help',r.help===true);
  r=args('{"tag":null,"policyDocs":null}');
  check('resolve-treats-null-as-not-set',r.ok&&same(r.args,{strictProvenance:true}),()=>JSON.stringify(r));
  r=args('x'.repeat(70000));
  check('resolve-bounds-the-argument-text',!r.ok&&/at most 65536/.test(r.errors[0]));
}

function cliTests(){
  const run=(argv,input)=>spawnSync(process.execPath,[modulePath,...argv],{input,encoding:'utf8'});
  let r=run(['--resolve'],'main...HEAD quick\n');
  const j=r.status===0?JSON.parse(r.stdout):null;
  check('cli-resolve-reads-stdin',j&&j.ok&&j.preset==='quick'&&j.range==='main...HEAD',()=>`${r.status} ${r.stdout}${r.stderr}`);
  r=run(['--resolve'],'hunters=1');
  check('cli-resolve-exits-2-on-refused-arguments',r.status===2&&JSON.parse(r.stdout).ok===false,()=>`${r.status} ${r.stdout}`);
  r=run(['--resolve','hunters=4'],'');
  check('cli-resolve-takes-no-arguments',r.status===1&&/reads the arguments from stdin/.test(r.stderr));
  r=run(['--list']);
  check('cli-list-names-every-option-and-preset',r.status===0&&O.OPTIONS.every(o=>r.stdout.includes(`\`${o.name}\``))&&Object.keys(O.PRESETS).every(p=>r.stdout.includes(`\`${p}\``)));
  r=run(['--schema']);
  check('cli-schema-is-json',r.status===0&&JSON.parse(r.stdout).options.length===O.OPTIONS.length);
  r=run(['--bogus']);
  check('cli-refuses-unknown-modes',r.status===1&&/usage/.test(r.stderr));
}

function docTests(){
  const readme=fs.readFileSync(path.join(root,'README.md'),'utf8');
  const block=name=>{const m=new RegExp(`<!-- ${name}:start -->\\n([\\s\\S]*?)\\n<!-- ${name}:end -->`).exec(readme);return m?m[1]:null};
  check('readme-options-table-is-generated',block('vuln-hunt-options')===O.optionsTable(),'regenerate it with node vuln-hunt-options.js --table');
  check('readme-presets-table-is-generated',block('vuln-hunt-presets')===O.presetsTable(),'regenerate it with node vuln-hunt-options.js --presets-table');
  const scan=fs.readFileSync(path.join(root,'skills','scan','SKILL.md'),'utf8'),opts=fs.readFileSync(path.join(root,'skills','options','SKILL.md'),'utf8');
  check('scan-skill-resolves-arguments-with-the-module',scan.includes('"${CLAUDE_PLUGIN_ROOT}/vuln-hunt-options.js" --resolve')&&scan.includes('  - Bash(node "${CLAUDE_PLUGIN_ROOT}/vuln-hunt-options.js" --resolve:*)')&&scan.includes('  - Bash(node "${CLAUDE_PLUGIN_ROOT}/vuln-hunt-options.js" --list)')&&/^name: scan$/m.test(scan));
  check('scan-skill-offers-every-preset',Object.keys(O.PRESETS).every(p=>scan.includes(`\`${p}\``)));
  check('options-skill-prints-the-list',opts.includes('"${CLAUDE_PLUGIN_ROOT}/vuln-hunt-options.js" --list')&&opts.includes('  - Bash(node "${CLAUDE_PLUGIN_ROOT}/vuln-hunt-options.js" --list)')&&/^name: options$/m.test(opts));
  check('scan-skill-runs-its-commands-with-bash',/Bash tool/.test(scan)&&/claude -p/.test(scan));
  const installer=fs.readFileSync(path.join(root,'Install-VulnHunt.ps1'),'utf8');
  check('installer-ships-the-options-module',/Join-Path \$PSScriptRoot 'vuln-hunt-options\.js'/.test(installer)&&/foreach \(\$file in @\([^)]*\$optionsSrc\)\)/.test(installer)&&installer.includes('$payload["vuln-hunt/$([IO.Path]::GetFileName($file))"] = [IO.File]::ReadAllBytes($file)'));
}

async function optionsTests(){schemaTests();await agreementTests();resolveTests();cliTests();docTests()}
module.exports={optionsTests};
if(require.main===module)optionsTests().then(()=>console.log('OPTIONS TESTS PASSED')).catch(e=>{console.error(e.stack||e);process.exit(1)});
