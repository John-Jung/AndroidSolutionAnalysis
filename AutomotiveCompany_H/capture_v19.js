/*
 * v19 = v18 + NSC 핀셋 중화 + 예외 진단. 자바 레벨, libdxbase .text 무접촉. 무한 실행.
 * v18에서 확인된 사실:
 *  - 앱 다이얼로그 "네트워크 인증서 정보를 신뢰할 수 없습니다 (오류코드 [ERROR_CODE])" = 앱 자신의 TLS 신뢰 실패.
 *  - okhttp3.l.a 는 localhost 에서만 발화 → CCS 핀너는 메인 API 게이트 아님.
 *  - Cronet verify→OK 는 config.mapbox.com 에서만 → [HOST_WEB] 트래픽은 Cronet 자바 콜백에 도달조차 안 함.
 *  - Firebase/GTM/Airbridge 평문 OK → 일반 Conscrypt 는 프록시 통과. 핀 걸린 대상 호스트만 실패.
 * 가설: base.apk 의 network_security_config 핀셋([HOST_WEB] 등)이 핸드셰이크 중
 *  android.security.net.config.NetworkSecurityTrustManager.checkPins 에서 터진다. v18 은 내부 위임자
 *  com.android.org.conscrypt.TrustManagerImpl 만 건드렸고 바깥 NSC TM 은 건드리지 않았다.
 * v19: NetworkSecurityTrustManager / RootTrustManager / TrustManagerImpl 의 checkServerTrusted·checkPins·
 *  checkTrustedRecursive 전부 수락으로 중화. + 진단: 인증서 예외가 실제로 어느 클래스에서 터지는지 스택 로깅.
 * 실행: frida -H [PHONE_IP]:21534 -f [PACKAGE_NAME] -l capture_v19.js
 * 로그: su -c "cat /data/data/[PACKAGE_NAME]/files/cap19.txt"
 */
var PKG="[PACKAGE_NAME]";
var LOG="/data/data/"+PKG+"/files/cap19.txt";
var T0=Date.now(), F=null;
try{ F=new File(LOG,"w"); }catch(e){ try{console.log("[open-FAIL] "+e);}catch(_){} }
function L(s){ var l="["+(Date.now()-T0)+"ms] "+s; try{if(F){F.write(l+"\n");F.flush();}}catch(e){} try{console.log(l);}catch(e){} }
if(F) L("[open-OK] "+LOG);
function short(v,n){ try{ if(v===null||v===undefined) return ""+v; var s=""+v; n=n||200; if(s.length>n) s=s.slice(0,n)+"…"; return s; }catch(e){ return "<?>"; } }
function printablePct(b,o,len){ var p=0,n=Math.min(len,64); for(var i=0;i<n;i++){ var c=b[o+i]&0xff; if((c>=32&&c<127)||c==9||c==10||c==13) p++; } return n?p/n:0; }
function snip(b,o,len,max){ max=max||400; var n=Math.min(len,max); var s=""; for(var i=0;i<n;i++){ var c=b[o+i]&0xff; s+=((c>=32&&c<127)||c==10||c==13||c==9)?String.fromCharCode(c):"."; } return s; }
function tryHook(label,fn){ try{ fn(); L("[HOOK OK] "+label); }catch(e){ L("[HOOK 실패] "+label+" : "+e); } }

Java.perform(function(){
  L("capture_v19 설치 시작.");

  // ===== Scanrisk 억제 =====
  try{ var B=Java.use("[APP_NS].security.b"); if(B.Scanrisk) B.Scanrisk.overloads.forEach(function(ov){ ov.implementation=function(){ var a=[]; for(var k=0;k<arguments.length;k++) a.push(short(arguments[k],100)); L("[Scanrisk 억제] ("+a.join(" ¦ ")+")"); return; }; }); L("[HOOK OK] Scanrisk 억제"); }catch(e){ L("Scanrisk 실패 "+e); }

  // ===== ★ 핵심: 플랫폼 TrustManager + NSC 핀셋 전부 중화 =====
  function chainToList(chain){ var AL=Java.use("java.util.ArrayList").$new(); try{ if(chain){ for(var i=0;i<chain.length;i++) AL.add(chain[i]); } }catch(e){} return AL; }
  function neutralizeTM(cn){
    var C; try{ C=Java.use(cn); }catch(e){ L("[TM 없음] "+cn); return false; }
    var n=0;
    ["checkServerTrusted","checkTrustedRecursive","checkTrusted"].forEach(function(mn){
      if(!C[mn]) return;
      try{ C[mn].overloads.forEach(function(ov){ try{ var rt=ov.returnType.className;
        ov.implementation=function(){ var first=arguments.length?arguments[0]:null; L("[TM 수락] "+cn+"."+mn+" (host="+(arguments.length>2?short(arguments[2],80):"?")+")"); if(rt==="java.util.List") return chainToList(first); return; };
        n++;
      }catch(e){} }); L("[TM 중화] "+cn+"."+mn+" ("+C[mn].overloads.length+"개)"); }catch(e){}
    });
    if(C.checkPins){ try{ C.checkPins.overloads.forEach(function(ov){ ov.implementation=function(){ L("[Pin 무시] "+cn+".checkPins"); return; }; }); L("[TM 중화] "+cn+".checkPins no-op"); }catch(e){} }
    return n>0;
  }
  tryHook("NetworkSecurityTrustManager 중화", function(){ neutralizeTM("android.security.net.config.NetworkSecurityTrustManager"); });
  tryHook("RootTrustManager 중화", function(){ neutralizeTM("android.security.net.config.RootTrustManager"); });
  tryHook("Conscrypt.TrustManagerImpl 중화", function(){ var T=Java.use("com.android.org.conscrypt.TrustManagerImpl"); neutralizeTM("com.android.org.conscrypt.TrustManagerImpl"); try{ T.verifyChain.implementation=function(c){ return c; }; }catch(e){} });

  // ===== 진단: 인증서/핸드셰이크 예외가 실제로 어디서 터지나 (스택) =====
  var excLogged=0;
  ["java.security.cert.CertificateException","java.security.cert.CertPathValidatorException","javax.net.ssl.SSLPeerUnverifiedException","javax.net.ssl.SSLHandshakeException"].forEach(function(cn){
    try{ var E=Java.use(cn); E.$init.overloads.forEach(function(ov){ ov.implementation=function(){
      try{ if(excLogged<15){ excLogged++;
        var msg=""; try{ for(var i=0;i<arguments.length;i++){ var s=""+arguments[i]; if(s.length<160) msg+=" | "+s; } }catch(e){}
        var fr=Java.use("java.lang.Thread").currentThread().getStackTrace(); var lines=[];
        for(var j=0;j<Math.min(fr.length,20);j++){ var fs=fr[j].toString(); if(fs.indexOf("dalvik.system")<0 && fs.indexOf("java.lang.reflect")<0) lines.push(fs); }
        L("[★EXC "+cn+"]"+msg+"\n  "+lines.join("\n  "));
      } }catch(e){}
      try{ return this.$init.apply(this,arguments); }catch(e){ try{ return ov.apply(this,arguments); }catch(e2){ return; } }
    }; }); }catch(e){}
  });

  // ===== 앱 okhttp 핀너 okhttp3.l (난독) 무력화 (유지) =====
  tryHook("okhttp3.l 핀너", function(){ var C=Java.use("okhttp3.l"); var ms=C.class.getDeclaredMethods(); var hooked=0;
    ms.forEach(function(m){ var mn=m.getName(); var ps=m.getParameterTypes(); var pn=[]; for(var i=0;i<ps.length;i++) pn.push(ps[i].getName());
      if(mn==="a") L("[okhttp3.l 메서드] a("+pn.join(",")+") -> "+m.getReturnType().getName());
      if(mn==="a" && ps.length>=2 && ps[0].getName()==="java.lang.String"){
        try{ C.a.overload.apply(C.a, pn).implementation=function(){ L("[Pin 통과] okhttp3.l.a("+short(arguments[0],100)+")"); return; }; hooked++; }catch(e){}
      }
    });
    L("okhttp3.l.a(String,*) 무력화 "+hooked+"건");
  });

  // ===== Conscrypt 평문 (req+resp) =====
  ["com.android.org.conscrypt.ConscryptEngineSocket$SSLOutputStream","com.android.org.conscrypt.ConscryptFileDescriptorSocket$SSLOutputStream"].forEach(function(cn){
    tryHook(cn+".write", function(){ var C=Java.use(cn); C.write.overload("[B","int","int").implementation=function(b,o,len){ try{ if(printablePct(b,o,len)>0.6) L("[TLS-OUT ▶]\n"+snip(b,o,len,600)); }catch(e){} return this.write(b,o,len); }; }); });
  ["com.android.org.conscrypt.ConscryptEngineSocket$SSLInputStream","com.android.org.conscrypt.ConscryptFileDescriptorSocket$SSLInputStream"].forEach(function(cn){
    tryHook(cn+".read", function(){ var C=Java.use(cn); C.read.overload("[B","int","int").implementation=function(b,o,len){ var r=this.read(b,o,len); try{ if(r>0 && printablePct(b,o,r)>0.6) L("[TLS-IN ◀]\n"+snip(b,o,r,600)); }catch(e){} return r; }; }); });

  // ===== Cronet 검증 OK 강제 (GMS classloader) (유지) =====
  var cronetDone=false;
  function hookCronet(factory, via){
    var R=null, mkOK=null;
    try{ R=factory.use("org.chromium.net.AndroidCertVerifyResult"); var AL=factory.use("java.util.ArrayList");
      mkOK=function(){ try{ return R.$new(0); }catch(e){} try{ return R.$new(false,AL.$new()); }catch(e){} try{ return R.$new(0,false,AL.$new()); }catch(e){} return null; };
    }catch(e){}
    var any=false;
    ["org.chromium.net.AndroidNetworkLibrary","org.chromium.net.X509Util"].forEach(function(cn){
      try{ var C=factory.use(cn); if(C.verifyServerCertificates){ C.verifyServerCertificates.overloads.forEach(function(ov){ try{ ov.implementation=function(){
        var host="?"; try{ for(var i=0;i<arguments.length;i++){ var s=""+arguments[i]; if(s.indexOf(".")>0 && s.length<80 && s.indexOf("[")<0) host=s; } }catch(e){}
        var r=mkOK?mkOK():null; if(r===null) return ov.apply(this,arguments);
        L("[Cronet verify→OK] host="+short(host,120)); return r;
      }; }catch(e){} }); L("[HOOK OK] "+cn+".verifyServerCertificates (via "+via+")"); any=true; } }catch(e){}
    });
    return any;
  }
  function findCronet(){ if(cronetDone) return; try{ if(hookCronet(Java,"default")){ cronetDone=true; return; } }catch(e){}
    try{ Java.enumerateClassLoaders({onMatch:function(loader){ if(cronetDone) return; var ok=false; try{ loader.loadClass("org.chromium.net.AndroidNetworkLibrary"); ok=true; }catch(e){ try{ loader.loadClass("org.chromium.net.X509Util"); ok=true; }catch(e2){} } if(!ok) return; try{ var f=Java.ClassFactory.get(loader); if(hookCronet(f,"GMS loader")){ cronetDone=true; } }catch(e){} }, onComplete:function(){ if(!cronetDone) L("[cronet] 로더 못찾음"); }}); }catch(e){} }

  // native connect
  (function(){ var p=null; try{ p=Module.findGlobalExportByName?Module.findGlobalExportByName("connect"):Module.getGlobalExportByName("connect"); }catch(e){}
    if(p){ try{ Interceptor.attach(p,{onEnter:function(a){ try{ var ad=a[1]; if(ad.isNull())return; if(ad.readU16()===2){ var port=(ad.add(2).readU8()<<8)|ad.add(3).readU8(); var ip=ad.add(4).readU8()+"."+ad.add(5).readU8()+"."+ad.add(6).readU8()+"."+ad.add(7).readU8(); if(port===443||port===80||ip==="[OLD_PROXY_IP]") L("[connect] "+ip+":"+port); } }catch(e){} }}); L("[native hook OK] connect"); }catch(e){} } })();

  var Runnable=Java.registerClass({name:"com.recon3.T9", implements:[Java.use("java.lang.Runnable")], methods:{ run:function(){
    var T=Java.use("java.lang.Thread"); var s=Date.now(); while(Date.now()-s<10000 && !cronetDone){ findCronet(); try{ T.sleep(500); }catch(e){} }
    var b=0; while(true){ try{ T.sleep(20000); }catch(e){} b++; if(!cronetDone) findCronet(); L("[heartbeat "+b+"] 검색을 눌러보세요."); }
  }}});
  try{ Java.use("java.lang.Thread").$new(Runnable.$new()).start(); L("워커 시작"); }catch(e){ L("워커 실패 "+e); }
});
