// Bounded JS/TS interprocedural reference analysis. Never executes target code.
"use strict";
const fs=require("node:fs"),path=require("node:path");
const ts=require(process.argv[2]);
const root=fs.realpathSync(process.argv[3]);
const files=new Map();
let total=0;
function walk(dir,depth=0){
  if(depth>8)throw Error("directory depth");
  for(const entry of fs.readdirSync(dir,{withFileTypes:true})){
    if(entry.name.startsWith(".")||["node_modules","dist","build"].includes(entry.name))continue;
    const p=path.join(dir,entry.name);
    if(entry.isSymbolicLink())throw Error("symlink rejected");
    if(entry.isDirectory())walk(p,depth+1);
    else if(entry.isFile()&&/\.(?:js|ts)$/.test(entry.name)&&!entry.name.endsWith(".d.ts")){
      const stat=fs.statSync(p);
      if(stat.size>131072||files.size>=100||(total+=stat.size)>1048576)throw Error("file budget");
      files.set(p,fs.readFileSync(p,"utf8"));
    }
  }
}
walk(root);
if(!files.size)throw Error("empty target");
const opts={allowJs:true,checkJs:false,noLib:true,noEmit:true,target:ts.ScriptTarget.ES2022,
            module:ts.ModuleKind.CommonJS,moduleResolution:ts.ModuleResolutionKind.Node10};
const host=ts.createCompilerHost(opts);
host.getCurrentDirectory=()=>root;
host.fileExists=p=>files.has(path.resolve(p));
host.readFile=p=>files.get(path.resolve(p));
host.directoryExists=p=>[...files.keys()].some(f=>f.startsWith(path.resolve(p)+path.sep));
host.getDirectories=()=>[];
host.realpath=p=>path.resolve(p);
host.getSourceFile=(p,language)=>files.has(path.resolve(p))?ts.createSourceFile(path.resolve(p),files.get(path.resolve(p)),language,true):undefined;
const program=ts.createProgram([...files.keys()],opts,host);
if(program.getSyntacticDiagnostics().length)throw Error("syntax errors");
const checker=program.getTypeChecker();
const findings=new Map();
const gaps=new Set();
let budget=0;
const MAX=50000;
function tick(){if(++budget>MAX)throw Error("analysis budget");}
function sym(n){
  let s=checker.getSymbolAtLocation(n);
  if(s&&(s.flags&ts.SymbolFlags.Alias))s=checker.getAliasedSymbol(s);
  return s;
}
function location(n){
  const s=n.getSourceFile(),p=s.getLineAndCharacterOfPosition(n.getStart(s));
  return {file:path.relative(root,s.fileName),line:p.line+1,column:p.character+1};
}
function merge(...values){return [...new Set(values.flat())].slice(0,16);}
function mark(rule,node,taint){
  if(!taint.length)return;
  const loc=location(node),key=rule+":"+loc.file+":"+loc.line+":"+loc.column;
  const old=findings.get(key);
  findings.set(key,{rule,...loc,sources:merge(old?.sources||[],taint)});
}
function named(n){return ts.isIdentifier(n)?n.text:ts.isPropertyAccessExpression(n)?n.name.text:"";}
function source(n){const l=location(n);return [l.file+":"+l.line+":"+l.column];}
function functionDecl(n){
  const s=sym(n),d=s?.valueDeclaration||s?.declarations?.[0];
  if(d&&ts.isFunctionDeclaration(d)&&d.body)return d;
  if(d&&ts.isVariableDeclaration(d)&&d.initializer&&(ts.isArrowFunction(d.initializer)||ts.isFunctionExpression(d.initializer)))return d.initializer;
  return null;
}
function evalExpr(n,env,stack){
  tick();
  if(!n)return [];
  if(ts.isIdentifier(n))return env.get(sym(n))||[];
  if(ts.isStringLiteralLike(n)||ts.isNumericLiteral(n)||n.kind===ts.SyntaxKind.TrueKeyword||n.kind===ts.SyntaxKind.FalseKeyword||n.kind===ts.SyntaxKind.NullKeyword)return [];
  if(ts.isParenthesizedExpression(n)||ts.isAwaitExpression(n)||ts.isAsExpression(n)||ts.isNonNullExpression(n)||ts.isTypeAssertionExpression(n))return evalExpr(n.expression,env,stack);
  if(ts.isPropertyAccessExpression(n)){
    if(ts.isPropertyAccessExpression(n.expression)&&["body","query"].includes(n.expression.name.text))return source(n);
    return evalExpr(n.expression,env,stack);
  }
  if(ts.isElementAccessExpression(n))return merge(evalExpr(n.expression,env,stack),evalExpr(n.argumentExpression,env,stack));
  if(ts.isBinaryExpression(n)){
    const value=evalExpr(n.right,env,stack);
    if(n.operatorToken.kind===ts.SyntaxKind.EqualsToken&&ts.isIdentifier(n.left)){
      env.set(sym(n.left),value);return value;
    }
    return merge(evalExpr(n.left,env,stack),value);
  }
  if(ts.isObjectLiteralExpression(n)){
    return merge(...n.properties.map(p=>ts.isPropertyAssignment(p)?evalExpr(p.initializer,env,stack):
      ts.isShorthandPropertyAssignment(p)?env.get(checker.getShorthandAssignmentValueSymbol(p))||[]:
      ts.isSpreadAssignment(p)?evalExpr(p.expression,env,stack):[]));
  }
  if(ts.isArrayLiteralExpression(n))return merge(...n.elements.map(x=>evalExpr(x,env,stack)));
  if(ts.isConditionalExpression(n))return merge(evalExpr(n.whenTrue,new Map(env),stack),evalExpr(n.whenFalse,new Map(env),stack));
  if(ts.isTemplateExpression(n))return merge(...n.templateSpans.map(x=>evalExpr(x.expression,env,stack)));
  if(ts.isCallExpression(n)||ts.isNewExpression(n)){
    const args=[...(n.arguments||[])],values=args.map(a=>evalExpr(a,env,stack)),name=named(n.expression);
    if(name==="SystemMessage")mark("AI-JS-SYSTEM",n,values[0]||[]);
    if(name==="eval"||name==="Function")mark("AI-JS-DYNAMIC-EXEC",n,merge(...values));
    if(name==="callTool"){
      const a=args[0];
      if(a&&ts.isObjectLiteralExpression(a)){
        const p=a.properties.find(x=>ts.isPropertyAssignment(x)&&named(x.name)==="name");
        if(p)mark("AI-JS-TOOL-NAME",n,evalExpr(p.initializer,env,stack));
        else if(a.properties.some(ts.isSpreadAssignment))gaps.add("dynamic tool object");
      }else mark("AI-JS-TOOL-NAME",n,values[0]||[]);
    }
    if(name==="invoke")return merge(source(n),...values);
    const decl=functionDecl(n.expression);
    if(decl){
      if(stack.includes(decl)||stack.length>=12)throw Error("recursive/deep call graph");
      return evalFn(decl,values,[...stack,decl]);
    }
    // Unknown external calls conservatively preserve argument taint, not authorization.
    return merge(...values);
  }
  gaps.add("unsupported expression: "+ts.SyntaxKind[n.kind]);
  let out=[];ts.forEachChild(n,x=>{if(ts.isExpressionNode(x))out=merge(out,evalExpr(x,env,stack));});
  return out;
}
function statements(nodes,env,stack){
  let ret=[];
  for(const n of nodes){
    tick();
    if(ts.isVariableStatement(n)){
      for(const d of n.declarationList.declarations){
        if(!ts.isIdentifier(d.name)){gaps.add("destructuring");continue;}
        if(d.initializer&&(ts.isArrowFunction(d.initializer)||ts.isFunctionExpression(d.initializer)))continue;
        env.set(sym(d.name),evalExpr(d.initializer,env,stack));
      }
    }else if(ts.isReturnStatement(n))ret=merge(ret,evalExpr(n.expression,env,stack));
    else if(ts.isExpressionStatement(n))evalExpr(n.expression,env,stack);
    else if(ts.isBlock(n))ret=merge(ret,statements(n.statements,env,stack));
    else if(ts.isIfStatement(n)){
      evalExpr(n.expression,env,stack);
      const a=new Map(env),b=new Map(env);
      ret=merge(ret,statements([n.thenStatement],a,stack),n.elseStatement?statements([n.elseStatement],b,stack):[]);
      for(const k of new Set([...a.keys(),...b.keys()]))env.set(k,merge(a.get(k)||[],b.get(k)||[]));
    }else if(!ts.isFunctionDeclaration(n)&&!ts.isImportDeclaration(n)&&!ts.isExportDeclaration(n)&&!ts.isInterfaceDeclaration(n)&&!ts.isTypeAliasDeclaration(n))gaps.add("unsupported statement: "+ts.SyntaxKind[n.kind]);
  }
  return ret;
}
function evalFn(n,values,stack){
  const env=new Map();
  n.parameters.forEach((p,i)=>{
    if(ts.isIdentifier(p.name))env.set(sym(p.name),values[i]||[]);
    else gaps.add("destructured parameter");
  });
  return ts.isBlock(n.body)?statements(n.body.statements,env,stack):evalExpr(n.body,env,stack);
}
for(const sf of program.getSourceFiles()){
  if(!files.has(sf.fileName))continue;
  statements(sf.statements,new Map(),[]);
  for(const n of sf.statements){
    if(ts.isFunctionDeclaration(n)&&n.body)evalFn(n,[],[n]);
    if(ts.isVariableStatement(n))for(const d of n.declarationList.declarations){
      const f=d.initializer;
      if(f&&(ts.isArrowFunction(f)||ts.isFunctionExpression(f)))evalFn(f,[],[f]);
    }
  }
}
console.log(JSON.stringify({status:"COMPLETE_FOR_SUPPORTED_SUBSET",files:files.size,
  findings:[...findings.values()].sort((a,b)=>(a.file+":"+a.line+":"+a.rule).localeCompare(b.file+":"+b.line+":"+b.rule)),
  limitations:[...gaps].sort(),scope:"bounded local functions, imports, returns, assignments and branch joins"},null,2));
