/*
 * 루팅 verdict 억제 v11 — 자바 레벨, 앱 자체 콜백 1개만 (libdxbase .text 무접촉).
 * v10 확정: XShield가 탐지결과를 앱 콜백 [APP_NS].security.b.Scanrisk 로 올림.
 *   시그니처: void Scanrisk(int cnt, String catHex, String catName, String detail, String ver)
 *   실제 탐지: ("1","00004000","ROOTED","com.topjohnwu.magisk","6.11.4.6") = Magisk '앱 패키지'가 PackageManager로 보임
 *   (→ DenyList/Shamiko는 파일/마운트만 숨기고 설치된 Magisk 매니저 앱은 못 숨김. 그래서 루팅이 계속 '보고'됐던 것.)
 * 전략: Scanrisk 호출을 "로깅 후 억제"(원본 미실행) → 앱이 verdict를 받지 못함 → Compose 상태 안 뒤집힘 → 알림창 안 뜸.
 *   모든 호출을 로깅하므로, 이 카테고리 처리 후 다른 탐지가 또 오면 로그로 바로 보임.
 * 이 실행의 기대 결과 = 앱이 살아서 메인화면까지 정상 진입(알림창 없음).
 * 사용법: frida -H [PHONE_IP]:21534 -f [PACKAGE_NAME] -l bypass_scanrisk_v11.js
 *   끝/관찰: su -c "cat /data/data/[PACKAGE_NAME]/files/scan11.txt"
 */
var PKG="[PACKAGE_NAME]";
var LOG="/data/data/"+PKG+"/files/scan11.txt";
var T0=Date.now(), F=null;
try{ F=new File(LOG,"w"); }catch(e){ try{console.log("[open-FAIL] "+e);}catch(_){} }
function L(s){ var l="["+(Date.now()-T0)+"ms] "+s; try{if(F){F.write(l+"\n");F.flush();}}catch(e){} try{console.log(l);}catch(e){} }
if(F) L("[open-OK] "+LOG);
function short(v){ try{ if(v===null||v===undefined) return ""+v; var s=""+v; if(s.length>300) s=s.slice(0,300)+"…"; return s; }catch(e){ return "<?>"; } }

Java.perform(function(){
  L("bypass_scanrisk_v11 설치 시작. 성공 시 알림창 없이 앱 정상 진입.");

  var done=false;
  function hook(){
    if(done) return true;
    var B; try{ B=Java.use("[APP_NS].security.b"); }catch(e){ return false; }
    try{
      if(!B.Scanrisk) { L("Scanrisk 메서드 없음"); done=true; return true; }
      B.Scanrisk.overloads.forEach(function(ov){ try{ ov.implementation=function(){
        var a=[]; for(var k=0;k<arguments.length;k++) a.push(short(arguments[k]));
        L("[Scanrisk 억제] ("+a.join(" ¦ ")+")  ← 원본 미실행");
        return; // void — 억제: 앱에 verdict 전달 안 함
      }; }catch(e){} });
      done=true; L("[hooked+억제] [APP_NS].security.b.Scanrisk");
      return true;
    }catch(e){ L("hook 오류 "+e); return false; }
  }

  function windowSummary(tag){
    Java.scheduleOnMainThread(function(){ try{
      var WMG=Java.use("android.view.WindowManagerGlobal").getInstance();
      var roots=Java.cast(WMG.mRoots.value, Java.use("java.util.ArrayList"));
      var View=Java.use("android.view.View"); var TV=Java.use("android.widget.TextView"); var VG=Java.use("android.view.ViewGroup");
      var dialogish=false, mainish=false;
      for(var i=0;i<roots.size();i++){ try{ var vri=roots.get(i); var f=vri.getClass().getDeclaredField("mView"); f.setAccessible(true); var v=Java.cast(f.get(vri),View);
        (function c(x){ try{ if(TV.class.isInstance(x)){ var t=Java.cast(x,TV).getText(); if(t){ var s=t.toString(); if(/ROOTED|루팅|보안 위협|종료됩니다/i.test(s)) dialogish=true; if(/로그인|홈|마이카|샵|제어/.test(s)) mainish=true; } } if(VG.class.isInstance(x)){ var g=Java.cast(x,VG); for(var j=0;j<g.getChildCount();j++){ var ch=g.getChildAt(j); if(ch) c(ch);} } }catch(e){} })(v);
      }catch(e){} }
      L("[WIN "+tag+"] 윈도우="+roots.size()+"  알림창문구="+(dialogish?"있음(실패)":"없음")+"  메인UI문구="+(mainish?"있음":"?"));
    }catch(e){ L("[WIN] 오류 "+e); } });
  }

  var Runnable=Java.registerClass({name:"com.recon3.S", implements:[Java.use("java.lang.Runnable")], methods:{ run:function(){
    var T=Java.use("java.lang.Thread"); var start=Date.now();
    while(Date.now()-start < 8000){ if(hook()) break; try{ T.sleep(20); }catch(e){} }
    if(!done) L("※ Scanrisk 후킹 실패 — 앱 진입 전 억제 못함");
    try{ T.sleep(6000); }catch(e){} windowSummary("+6s");
    try{ T.sleep(8000); }catch(e){} windowSummary("+14s");
    L("관찰 끝. 화면에서 앱이 정상 진입했는지 확인해 주세요. scan11.txt 주세요.");
  }}});
  try{ Java.use("java.lang.Thread").$new(Runnable.$new()).start(); L("워커 시작"); }
  catch(e){ L("워커 실패 "+e); hook(); }
});
