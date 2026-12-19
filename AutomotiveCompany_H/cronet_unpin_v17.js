/*
 * v17 = Cronet 자바측 언피닝 (classloader 인지). libdxbase .text 무접촉. 무한 실행.
 * v16 실패 원인: org.chromium.net.* 가 "다른 classloader"에 있어 기본 Java.use가 못 찾음(앱 자체 클래스와 동일 상황).
 *   → Java.enumerateClassLoaders 로 X509Util/AndroidNetworkLibrary 가진 로더를 찾고, 그 로더의 ClassFactory로 후킹.
 * 핵심 진단: 검색 시 [Cronet verify→OK] 가 "실제로 찍히면" = Cronet이 자바 콜백으로 검증(이 후킹이 먹힘).
 *   후킹은 됐는데 요청 때 한 번도 안 찍히면 = Cronet이 네이티브 BoringSSL로만 검증(자바 무관) → 시스템CA/네이티브 경로 필요.
 * 유지: Scanrisk 억제 + Conscrypt TMI 우회.
 * 실행: frida -H [PHONE_IP]:21534 -f [PACKAGE_NAME] -l cronet_unpin_v17.js
 * 로그: su -c "cat /data/data/[PACKAGE_NAME]/files/cronet17.txt"
 */
var PKG="[PACKAGE_NAME]";
var LOG="/data/data/"+PKG+"/files/cronet17.txt";
var T0=Date.now(), F=null;
try{ F=new File(LOG,"w"); }catch(e){ try{console.log("[open-FAIL] "+e);}catch(_){} }
function L(s){ var l="["+(Date.now()-T0)+"ms] "+s; try{if(F){F.write(l+"\n");F.flush();}}catch(e){} try{console.log(l);}catch(e){} }
if(F) L("[open-OK] "+LOG);
function short(v,n){ try{ if(v===null||v===undefined) return ""+v; var s=""+v; n=n||200; if(s.length>n) s=s.slice(0,n)+"…"; return s; }catch(e){ return "<?>"; } }

Java.perform(function(){
  L("cronet_unpin_v17 설치 시작 (classloader 탐색).");

  // Scanrisk 억제
  try{ var B=Java.use("[APP_NS].security.b"); if(B.Scanrisk) B.Scanrisk.overloads.forEach(function(ov){ ov.implementation=function(){ var a=[]; for(var k=0;k<arguments.length;k++) a.push(short(arguments[k],100)); L("[Scanrisk 억제] ("+a.join(" ¦ ")+")"); return; }; }); L("[HOOK OK] Scanrisk 억제"); }catch(e){ L("Scanrisk 실패 "+e); }
  try{ var T=Java.use("com.android.org.conscrypt.TrustManagerImpl"); try{ T.checkTrustedRecursive.implementation=function(){ return Java.use("java.util.ArrayList").$new(); }; }catch(e){} try{ T.verifyChain.implementation=function(c){ return c; }; }catch(e){} L("[HOOK OK] Conscrypt.TrustManagerImpl"); }catch(e){}

  var cronetDone=false;
  function hookCronet(factory, via){
    // AndroidCertVerifyResult OK 생성기
    var R=null, mkOK=null;
    try{ R=factory.use("org.chromium.net.AndroidCertVerifyResult");
      var cs=R.class.getDeclaredConstructors(); cs.forEach(function(c){ var ps=c.getParameterTypes(); var pn=[]; for(var i=0;i<ps.length;i++) pn.push(ps[i].getName()); L("[CertVerifyResult ctor] ("+pn.join(",")+")"); });
      var AL=factory.use("java.util.ArrayList");
      mkOK=function(){ try{ return R.$new(0); }catch(e){} try{ return R.$new(0,false,AL.$new()); }catch(e){} try{ return R.$new(0,AL.$new()); }catch(e){} try{ return R.$new(0,true,AL.$new()); }catch(e){} return null; };
    }catch(e){ L("[CertVerifyResult] 못만듦: "+e); }

    var hookedAny=false;
    ["org.chromium.net.X509Util","org.chromium.net.AndroidNetworkLibrary"].forEach(function(cn){
      try{ var C=factory.use(cn);
        var ms=C.class.getDeclaredMethods(); var has=false;
        ms.forEach(function(m){ if(m.getName()==="verifyServerCertificates"){ has=true; var ps=m.getParameterTypes(); var pn=[]; for(var i=0;i<ps.length;i++) pn.push(ps[i].getName()); L("[found] "+cn+".verifyServerCertificates("+pn.join(",")+") -> "+m.getReturnType().getName()+"  (via "+via+")"); } });
        if(has && C.verifyServerCertificates){ C.verifyServerCertificates.overloads.forEach(function(ov){ try{ ov.implementation=function(){
          var host="?"; try{ for(var i=0;i<arguments.length;i++){ var s=""+arguments[i]; if(s.indexOf(".")>0 && s.length<80 && s.indexOf("[")<0){ host=s; } } }catch(e){}
          var r=mkOK?mkOK():null;
          if(r===null){ L("[Cronet verify] OK생성 실패 → 원본"); return ov.apply(this,arguments); }
          L("[Cronet verify→OK] host="+short(host,120));
          return r;
        }; }catch(e){ L("hook "+cn+" 오류 "+e); } }); L("[HOOK OK] "+cn+".verifyServerCertificates (via "+via+")"); hookedAny=true; }
      }catch(e){ /* 이 팩토리엔 없음 */ }
    });
    return hookedAny;
  }

  function findAndHook(){
    if(cronetDone) return;
    // 1) 기본 로더 시도
    try{ if(hookCronet(Java, "default")){ cronetDone=true; return; } }catch(e){}
    // 2) 전 로더 탐색
    try{ Java.enumerateClassLoaders({onMatch:function(loader){ if(cronetDone) return;
      var ok=false; try{ loader.loadClass("org.chromium.net.X509Util"); ok=true; }catch(e){ try{ loader.loadClass("org.chromium.net.AndroidNetworkLibrary"); ok=true; }catch(e2){} }
      if(!ok) return;
      try{ var factory=Java.ClassFactory.get(loader); L("[cronet loader] "+short(""+loader,160)); if(hookCronet(factory, "loader")){ cronetDone=true; } }catch(e){ L("factory 오류 "+e); }
    }, onComplete:function(){ if(!cronetDone) L("[cronet] 어느 로더에도 X509Util/AndroidNetworkLibrary 없음 — 이 빌드는 네이티브 BoringSSL 검증일 수 있음(시스템CA 필요)"); }}); }catch(e){ L("enumerateClassLoaders 오류 "+e); }
  }

  // native connect 로깅
  (function(){ var p=null; try{ p=Module.findGlobalExportByName?Module.findGlobalExportByName("connect"):Module.getGlobalExportByName("connect"); }catch(e){}
    if(p){ try{ Interceptor.attach(p,{onEnter:function(a){ try{ var ad=a[1]; if(ad.isNull())return; if(ad.readU16()===2){ var port=(ad.add(2).readU8()<<8)|ad.add(3).readU8(); var ip=ad.add(4).readU8()+"."+ad.add(5).readU8()+"."+ad.add(6).readU8()+"."+ad.add(7).readU8(); if(port===443||port===80||ip==="[OLD_PROXY_IP]") L("[connect] "+ip+":"+port); } }catch(e){} }}); L("[native hook OK] connect"); }catch(e){} } })();

  var Runnable=Java.registerClass({name:"com.recon3.T7", implements:[Java.use("java.lang.Runnable")], methods:{ run:function(){
    var T=Java.use("java.lang.Thread");
    var s=Date.now(); while(Date.now()-s<10000 && !cronetDone){ findAndHook(); try{ T.sleep(500); }catch(e){} }
    if(!cronetDone) L("※ Cronet 자바 검증 클래스 못찾음 — base.apk 정적분석 필요");
    var b=0; while(true){ try{ T.sleep(20000); }catch(e){} b++; if(!cronetDone) findAndHook(); L("[heartbeat "+b+"] 검색을 눌러보세요. ([Cronet verify→OK] 가 떠야 자바콜백 사용)"); }
  }}});
  try{ Java.use("java.lang.Thread").$new(Runnable.$new()).start(); L("워커 시작"); }catch(e){ L("워커 실패 "+e); }
});
