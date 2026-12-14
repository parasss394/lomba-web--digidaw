/* =========================================================
   1. DAFTAR POLA CURIGA (bisa ditambah sendiri)
   ========================================================= */
const RULES = [
  { id:"sebar", label:"Mengajak orang untuk menyebarkan pesan", weight:20,
    words:["sebarkan","viralkan","bagikan","share","sebar","kirim ke","teruskan","jangan berhenti di kamu","jangan berhenti di anda","jangan berhenti di sini","sebelum dihapus","sebelum di hapus","forward","broadcast","sebarluaskan","kirim ke 10","kirim ke semua","bantu share","tolong sebar"] },
  { id:"emosi", label:"Memakai kata-kata yang memancing emosi atau kepanikan", weight:15,
    words:["awas","gawat","bahaya","berbahaya","mengerikan","heboh","geger","terbongkar","dibongkar","rahasia","dirahasiakan","konspirasi","wajib tahu","harus tahu","darurat","mengejutkan","merinding","viral","breaking","astaga","ngeri","menggemparkan","tidak disangka","fakta mengejutkan","bikin kaget","waspada","panik"] },
  { id:"anonim", label:"Sumbernya tidak jelas atau tidak bisa dicek", weight:15,
    words:["katanya","kabarnya","menurut sumber","sumber terpercaya","grup sebelah","copas","copy paste","info dari teman","info dari grup","orang dalam","teman saya yang kerja","saudara saya yang kerja","dari grup","beredar kabar","info valid","info a1","dengar-dengar","konon","pesan dari"] },
  { id:"ajaib", label:"Klaim yang terlalu ajaib atau berlebihan", weight:15,
    words:["dijamin","100%","sembuh total","obat ampuh","semua penyakit","segala penyakit","tanpa efek samping","dokter tidak mau","dokter tidak ingin","ajaib","pasti berhasil","terbukti ampuh","dalam 1 hari","dalam semalam","langsung sembuh","resep rahasia","tidak masuk akal"] },
  { id:"hadiah", label:"Iming-iming hadiah atau meminta klik link (ciri penipuan)", weight:20,
    words:["gratis","hadiah","klik link","klik tautan","kuota gratis","bonus","transfer","daftar sekarang","klaim sekarang","khusus hari ini","hanya hari ini","menang undian","pemenang","saldo","cair","pencairan","bansos","isi data","masukkan data","kode otp","verifikasi akun","buruan","terbatas","anda terpilih","kamu terpilih","selamat anda"] },
];

// Nama sumber terpercaya yang disebut di teks (bukan link)
const TRUSTED = ["kompas","detik","tempo","antaranews","cnn indonesia","cnnindonesia","tvri","rri","kemenkes","kemendikbud","kemdikbud","bmkg","bnpb","polri","who","turnbackhoax","cekfakta","liputan6","republika","tribunnews","kumparan","cnbc indonesia","bbc","komdigi"];

/* ---------- Data untuk deteksi link ---------- */
const OFFICIAL_SUFFIX = [".go.id",".ac.id",".sch.id",".mil.id"];
const TRUSTED_DOMAINS = ["kompas.com","detik.com","tempo.co","antaranews.com","cnnindonesia.com","liputan6.com","republika.co.id","tribunnews.com","kumparan.com","cnbcindonesia.com","bbc.com","tvrinews.com","rri.co.id","turnbackhoax.id","cekfakta.com","who.int"];
const SHORTENERS = ["bit.ly","s.id","tinyurl.com","cutt.ly","shorturl.at","rb.gy","t.ly","ow.ly","is.gd","linktr.ee","tiny.cc"];
const SUSPICIOUS_TLD = [".xyz",".top",".click",".site",".online",".icu",".buzz",".tk",".ml",".ga",".cf",".gq",".info",".live",".shop",".cyou",".rest",".monster",".sbs",".cfd",".vip",".win",".link"];
const SCAM_KEYWORDS = ["bansos","bantuan","subsidi","hadiah","gratis","promo","klaim","undian","kuota","kemensos","pemerintah","resmi","official","prakerja","verifikasi","login","cair","pencairan","blt","dana-","-dana"];

const QUESTIONS = [
  { id:"q1", text:"Apakah berita ini menyebutkan sumber resmi yang dapat Anda periksa (media/lembaga)?", yes:-10, no:15 },
  { id:"q2", text:"Apakah informasi yang sama juga dimuat di media lain yang terpercaya?", yes:-15, no:15 },
  { id:"q3", text:"Apakah ada tanggal atau waktu kejadian yang jelas?", yes:-5, no:10 },
  { id:"q4", text:"Apakah Anda menerimanya dari pesan berantai (grup WA, broadcast)?", yes:10, no:0 },
  { id:"q5", text:"Setelah membaca, apakah Anda merasa sangat marah, takut, atau panik?", yes:10, no:0 },
];

/* =========================================================
   2. FUNGSI ANALISIS
   ========================================================= */
function escapeHTML(s){return s.replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
function escapeReg(s){return s.replace(/[.*+?^${}()|[\]\\]/g,"\\$&");}

// Cocokkan kata utuh, supaya "awas" tidak ikut cocok di "pengawasan"
function hasWord(lower, w){
  const re = new RegExp("(^|[^a-z0-9])" + escapeReg(w) + "($|[^a-z0-9])", "i");
  return re.test(lower);
}

/* ---------- Deteksi link ---------- */
function findLinks(text){
  const re = /\b(?:https?:\/\/)?(?:[a-z0-9-]+\.)+[a-z]{2,}(?:\/[^\s]*)?/gi;
  return (text.match(re)||[]).filter(u=>!/^\d/.test(u));
}
function getHost(url){
  return url.replace(/^https?:\/\//i,"").split(/[\/?#]/)[0].toLowerCase().replace(/^www\./,"");
}
function checkLink(url){
  const host = getHost(url);
  const isOfficial = OFFICIAL_SUFFIX.some(s=>host.endsWith(s));
  const isTrusted  = TRUSTED_DOMAINS.some(d=>host===d || host.endsWith("."+d));
  if(isOfficial || isTrusted) return { host, safe:true, reasons:[] };

  const reasons = [];
  if(SHORTENERS.includes(host)) reasons.push("link disingkat, tujuan aslinya tersembunyi");
  if(/go[.\-_]?id/.test(host)) reasons.push("berpura-pura seperti situs pemerintah (.go.id), padahal bukan");
  const tld = SUSPICIOUS_TLD.find(t=>host.endsWith(t));
  if(tld) reasons.push(`memakai akhiran domain murah yang sering dipakai penipu (${tld})`);
  const kw = SCAM_KEYWORDS.filter(k=>host.includes(k));
  if(kw.length) reasons.push(`nama domainnya memakai kata pancingan (${kw.join(", ")})`);
  if((host.match(/-/g)||[]).length>=2) reasons.push("nama domain panjang dengan banyak tanda hubung");
  if(/^http:\/\//i.test(url)) reasons.push("tidak memakai https (tidak aman)");
  return { host, safe:false, reasons };
}

function analyze(text){
  const lower = text.toLowerCase();
  const findings = [];   // {type:'bad'|'good', text}
  let score = 0;
  const hitWords = new Set();

  // 1. Link
  const links = findLinks(text);
  let linkScore = 0;
  links.forEach(url=>{
    const r = checkLink(url);
    if(r.safe){
      linkScore -= 15;
      findings.push({type:"good", text:`Tautan mengarah ke situs resmi/terpercaya: <i>${escapeHTML(r.host)}</i>`});
    }else if(r.reasons.length){
      linkScore += 25 + Math.min(r.reasons.length-1,2)*5;
      hitWords.add(r.host);
      findings.push({type:"bad", text:`Tautan mencurigakan <i>${escapeHTML(r.host)}</i>: ${r.reasons.map(escapeHTML).join("; ")}`});
    }else{
      linkScore += 5;
      findings.push({type:"bad", text:`Tautan <i>${escapeHTML(r.host)}</i> bukan situs resmi yang dikenal. Hindari mengisi data pribadi di situs tersebut.`});
    }
  });
  score += Math.max(-15, Math.min(linkScore, 40));

  // teks tanpa link, supaya nama domain tidak ikut dihitung sebagai kata
  let plain = lower;
  links.forEach(u=>{ plain = plain.split(u.toLowerCase()).join(" "); });

  // 2. Kata kunci
  RULES.forEach(r=>{
    const found = r.words.filter(w=>hasWord(plain, w));
    if(found.length){
      score += r.weight + Math.min(found.length-1,2)*3;
      found.forEach(w=>hitWords.add(w));
      findings.push({type:"bad", text:`${r.label} — <i>${found.map(escapeHTML).join(", ")}</i>`});
    }
  });

  // 3. Huruf kapital berlebihan
  const letters = text.replace(/[^a-zA-Z]/g,"");
  const caps = text.replace(/[^A-Z]/g,"");
  const capsWords = (text.match(/\b[A-Z]{4,}\b/g)||[]);
  if(letters.length>20 && (caps.length/letters.length>0.35 || capsWords.length>=3)){
    score += 10;
    findings.push({type:"bad", text:"Banyak memakai HURUF KAPITAL, gaya yang jarang dipakai media resmi"});
  }

  // 4. Tanda seru berlebihan
  const excl = (text.match(/!/g)||[]).length;
  if(excl>=3 || /!!/.test(text)){
    score += 10;
    findings.push({type:"bad", text:`Terlalu banyak tanda seru (${excl}x)`});
  }

  // 5. Tanggal
  const hasDate = /\b(20\d{2}|19\d{2})\b|\b\d{1,2}[\/\-]\d{1,2}\b|\b(senin|selasa|rabu|kamis|jumat|sabtu|minggu|januari|februari|maret|april|mei|juni|juli|agustus|september|oktober|november|desember)\b/i.test(text);
  if(!hasDate && text.length>40){
    score += 5;
    findings.push({type:"bad", text:"Tidak ada tanggal atau waktu kejadian yang jelas"});
  }

  // 6. Sumber terpercaya yang disebut di teks
  const trusted = TRUSTED.filter(t=>hasWord(plain, t));
  const goodLink = findings.some(f=>f.type==="good");
  if(trusted.length){
    score -= 15;
    findings.push({type:"good", text:`Menyebut sumber yang bisa dicek: <i>${trusted.map(escapeHTML).join(", ")}</i>`});
  }else if(!goodLink && text.length>40){
    score += 5;
    findings.push({type:"bad", text:"Tidak menyebutkan sumber resmi atau media terpercaya"});
  }

  if(!findings.some(f=>f.type==="bad")){
    findings.push({type:"good", text:"Tidak ditemukan ciri-ciri hoaks yang umum pada tulisan ini"});
  }

  return { score, findings, hitWords:[...hitWords] };
}

function highlight(text, words){
  let safe = escapeHTML(text);
  if(!words.length) return safe;
  const sorted = words.map(w=>escapeReg(escapeHTML(w))).sort((a,b)=>b.length-a.length);
  const re = new RegExp("("+sorted.join("|")+")","gi");
  return safe.replace(re,"<mark>$1</mark>");
}

function level(score){
  if(score>=60) return {key:"high", name:"Risiko Tinggi", icon:"octagon", color:"var(--red)", soft:"var(--red-soft)", line:"var(--red-line)",
    desc:"Ditemukan banyak ciri hoaks. Jangan dibagikan sebelum dipastikan melalui sumber resmi."};
  if(score>=30) return {key:"mid", name:"Perlu Diverifikasi", icon:"triangle", color:"var(--amber)", soft:"var(--amber-soft)", line:"var(--amber-line)",
    desc:"Ada beberapa tanda yang mencurigakan. Periksa informasi yang sama di media terpercaya."};
  return {key:"low", name:"Risiko Rendah", icon:"check", color:"var(--green)", soft:"var(--green-soft)", line:"var(--green-line)",
    desc:"Tidak banyak ciri hoaks yang ditemukan. Tetap biasakan memeriksa sumbernya."};
}

/* =========================================================
   3. IKON (SVG garis, tanpa emoji)
   ========================================================= */
const ICONS = {
  shield:'<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/>',
  search:'<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
  book:'<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/>',
  quiz:'<circle cx="12" cy="12" r="10"/><path d="M9.1 9a3 3 0 0 1 5.8 1c0 2-3 3-3 3"/><path d="M12 17h.01"/>',
  clock:'<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>',
  clipboard:'<rect x="8" y="2" width="8" height="4" rx="1"/><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/>',
  trash:'<path d="M3 6h18"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/>',
  triangle:'<path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4"/><path d="M12 17h.01"/>',
  octagon:'<polygon points="7.9 2 16.1 2 22 7.9 22 16.1 16.1 22 7.9 22 2 16.1 2 7.9"/><path d="M12 8v4"/><path d="M12 16h.01"/>',
  check:'<circle cx="12" cy="12" r="10"/><path d="m8 12 3 3 5-6"/>',
  xcircle:'<circle cx="12" cy="12" r="10"/><path d="m15 9-6 6M9 9l6 6"/>',
  flag:'<path d="M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z"/><path d="M4 22v-7"/>',
  link:'<path d="M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7"/><path d="M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7"/>',
  external:'<path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><path d="M15 3h6v6"/><path d="M10 14 21 3"/>',
  copy:'<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
  refresh:'<path d="M3 12a9 9 0 0 1 15-6.7L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-15 6.7L3 16"/><path d="M3 21v-5h5"/>',
  megaphone:'<path d="m3 11 18-5v12L3 14v-3z"/><path d="M11.6 16.8a3 3 0 1 1-5.8-1.6"/>',
  zap:'<path d="M13 2 3 14h9l-1 8 10-12h-9l1-8z"/>',
  type:'<path d="M4 7V4h16v3"/><path d="M9 20h6"/><path d="M12 4v16"/>',
  user:'<circle cx="12" cy="8" r="4"/><path d="M5.5 21a6.5 6.5 0 0 1 13 0"/>',
  sparkle:'<path d="M12 3l1.9 5.8L20 10.7l-6.1 1.9L12 18.5l-1.9-5.9L4 10.7l6.1-1.9z"/>',
  gift:'<rect x="3" y="8" width="18" height="4" rx="1"/><path d="M12 8v13"/><path d="M19 12v7a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2v-7"/><path d="M7.5 8a2.5 2.5 0 0 1 0-5C11 3 12 8 12 8s1-5 4.5-5a2.5 2.5 0 0 1 0 5"/>',
  calendar:'<rect x="3" y="4" width="18" height="18" rx="2"/><path d="M16 2v4M8 2v4M3 10h18"/>',
  image:'<rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.1-3.1a2 2 0 0 0-2.8 0L6 21"/>',
  arrow:'<path d="M5 12h14"/><path d="m12 5 7 7-7 7"/>',
  info:'<circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/>',
  chevron:'<path d="m6 9 6 6 6-6"/>',
};
function icon(name){ return `<svg class="ic" viewBox="0 0 24 24" aria-hidden="true">${ICONS[name]||""}</svg>`; }
function renderIcons(root=document){ root.querySelectorAll("i[data-icon]").forEach(el=>{ el.outerHTML = icon(el.dataset.icon); }); }

/* =========================================================
   4. ALUR HALAMAN PERIKSA
   ========================================================= */
const $ = id=>document.getElementById(id);
let current = null;      // hasil analisis teks terakhir
let currentHistId = null;

const SAMPLE_HOAX = "GAWAT!!! Beredar kabar dari grup sebelah, minum air rebusan daun ini setiap pagi DIJAMIN sembuh total dari semua penyakit. Dokter tidak mau Anda tahu rahasia ini! SEBARKAN sebelum dihapus, jangan berhenti di Anda!!";
const SAMPLE_LINK = "Selamat! Anda terpilih menerima bantuan subsidi Rp2.500.000 dari pemerintah. Segera klaim sebelum kuota habis di http://bansos-kemensos-go-id.xyz/klaim dan isi data diri Anda. Buruan, khusus hari ini!";

// Pertanyaan lanjutan (segmented control)
$("questions").innerHTML = QUESTIONS.map(q=>`
  <div class="q"><p>${q.text}</p>
    <div class="seg" role="radiogroup" aria-label="${q.text}">
      <label><input type="radio" name="${q.id}" value="yes"><span>Ya</span></label>
      <label><input type="radio" name="${q.id}" value="no"><span>Tidak</span></label>
      <label><input type="radio" name="${q.id}" value="skip" checked><span>Tidak tahu</span></label>
    </div></div>`).join("");
$("questions").addEventListener("change", ()=>showResult());

function updateCount(){ const n = $("input").value.length; $("charCount").textContent = `${n} karakter`; }
$("input").addEventListener("input", updateCount);
$("input").addEventListener("keydown", e=>{ if((e.ctrlKey||e.metaKey) && e.key==="Enter"){ e.preventDefault(); runScan(); } });

function fill(text){ $("input").value = text; updateCount(); $("input").focus(); }
$("btnContoh").onclick = ()=>fill(SAMPLE_HOAX);
$("btnContohLink").onclick = ()=>fill(SAMPLE_LINK);
$("btnPaste").onclick = async ()=>{
  try{ const t = await navigator.clipboard.readText(); if(t){ fill(t); toast("Teks berhasil ditempel"); } else toast("Papan klip kosong"); }
  catch(e){ toast("Izin papan klip ditolak. Gunakan Ctrl+V pada kolom teks."); $("input").focus(); }
};
$("btnReset").onclick = resetAll;
$("btnAgain").onclick = ()=>{ resetAll(); window.scrollTo({top:0,behavior:"smooth"}); };

function resetAll(){
  $("input").value=""; updateCount(); current=null; currentHistId=null;
  $("result").classList.add("hidden"); setStep(1); $("input").focus();
}

function setStep(n){
  [1,2,3].forEach(i=>{
    const el=$("st"+i); el.classList.toggle("active", i===n); el.classList.toggle("done", i<n);
    el.querySelector("span").textContent = i<n ? "✓" : i;
  });
}

$("btnScan").onclick = runScan;
function runScan(){
  const text = $("input").value.trim();
  if(text.length<10){ toast("Masukkan teks minimal 10 karakter."); $("input").focus(); return; }
  const btn = $("btnScan");
  btn.disabled = true; btn.innerHTML = `<span class="spinner"></span><span>Memeriksa…</span>`;
  setTimeout(()=>{
    current = { text, ...analyze(text) };
    document.querySelectorAll('#questions input[value="skip"]').forEach(i=>i.checked=true);
    currentHistId = Date.now();
    showResult(true);
    setStep(3);
    btn.disabled = false; btn.innerHTML = `${icon("search")}<span>Periksa Sekarang</span>`;
    $("result").scrollIntoView({behavior:"smooth", block:"start"});
  }, 650);
}

function finalScore(){
  let score = current.score;
  QUESTIONS.forEach(q=>{
    const v = document.querySelector(`input[name="${q.id}"]:checked`).value;
    if(v==="yes") score += q.yes;
    if(v==="no") score += q.no;
  });
  return Math.max(0, Math.min(100, score));
}

function showResult(isNew){
  if(!current) return;
  const score = finalScore();
  const lv = level(score);

  const box = $("result");
  ["--s-color","--s-soft","--s-line"].forEach((v,i)=>box.style.setProperty(v,[lv.color,lv.soft,lv.line][i]));
  $("statusIcon").innerHTML = icon(lv.icon);
  $("verdict").textContent = lv.name;
  $("verdictDesc").textContent = lv.desc;
  $("gauge").style.setProperty("--v", score);
  $("gauge").setAttribute("aria-label", `Skor risiko ${score} dari 100`);
  animateNumber($("score"), score, isNew);

  $("flags").innerHTML = current.findings.map(f=>`<li class="${f.type}">${icon(f.type==="bad"?"flag":"check")}<span>${f.text}</span></li>`).join("");
  $("highlight").innerHTML = current.hitWords.length
    ? highlight(current.text, current.hitWords)
    : highlight(current.text, []) + `<br><br><span style="color:var(--muted)">Tidak ada kata yang ditandai.</span>`;

  const q = encodeURIComponent(current.text.slice(0,120));
  const L = (href,title,sub)=>`<a href="${href}" target="_blank" rel="noopener"><span><b>${title}</b><small>${sub}</small></span>${icon("external")}</a>`;
  $("links").innerHTML =
    L(`https://turnbackhoax.id/?s=${q}`,"TurnBackHoax","Basis data hoaks Mafindo") +
    L(`https://toolbox.google.com/factcheck/explorer/search/${q};hl=id`,"Google Fact Check","Hasil cek fakta dunia") +
    L(`https://www.google.com/search?q=${q}+hoaks`,"Pencarian Google","Bandingkan dengan media lain") +
    L(`https://lens.google.com/`,"Google Lens","Periksa keaslian foto");

  box.classList.remove("hidden");
  saveHistory(current.text, score, lv.name);
}

function animateNumber(el, to, animate){
  if(!animate){ el.textContent = to; return; }
  const start = performance.now(), dur = 700;
  const step = t=>{ const p = Math.min(1,(t-start)/dur); el.textContent = Math.round(to*(1-Math.pow(1-p,3))); if(p<1) requestAnimationFrame(step); };
  requestAnimationFrame(step);
}

$("btnCopy").onclick = async ()=>{
  if(!current) return;
  const score = finalScore(), lv = level(score);
  const bad = current.findings.filter(f=>f.type==="bad").map(f=>"- "+f.text.replace(/<[^>]+>/g,""));
  const txt = `Hasil CekDulu: ${lv.name} (skor ${score}/100)\n${lv.desc}\n` +
    (bad.length ? `\nTanda yang ditemukan:\n${bad.join("\n")}\n` : "") +
    `\nMohon periksa kembali sebelum membagikan informasi ini.`;
  try{ await navigator.clipboard.writeText(txt); toast("Ringkasan disalin. Siap ditempel di WhatsApp."); }
  catch(e){ toast("Gagal menyalin. Browser tidak mengizinkan."); }
};

/* =========================================================
   5. RIWAYAT (localStorage)
   ========================================================= */
function getHist(){ try{ return JSON.parse(localStorage.getItem("cekdulu_hist")||"[]"); }catch(e){ return []; } }
function saveHistory(text, score, name){
  let h = getHist();
  const entry = {id:currentHistId, text:text.slice(0,140), score, name, time:new Date().toLocaleString("id-ID",{dateStyle:"medium",timeStyle:"short"})};
  const i = h.findIndex(x=>x.id===currentHistId);
  if(i>=0) h[i] = entry; else h.unshift(entry);
  try{ localStorage.setItem("cekdulu_hist", JSON.stringify(h.slice(0,30))); }catch(e){}
}
function renderHist(){
  const h = getHist();
  $("btnClearHist").classList.toggle("hidden", !h.length);
  $("histList").innerHTML = h.length ? h.map(i=>{
    const lv = level(i.score);
    return `<div class="hist-item"><div class="t"><p>${escapeHTML(i.text)}</p><small>${escapeHTML(i.time)}</small></div>
      <span class="pill" style="background:${lv.soft};color:${lv.color};border-color:${lv.line}">${icon(lv.icon)} ${i.score} · ${lv.name}</span></div>`;
  }).join("") : `<div class="empty"><div class="empty-ic">${icon("clock")}</div><b>Belum ada riwayat</b><p style="margin:4px 0 0">Hasil pemeriksaan Anda akan muncul di sini.</p></div>`;
}
let clearArmed = false;
$("btnClearHist").onclick = ()=>{
  const b = $("btnClearHist");
  if(!clearArmed){ clearArmed = true; b.querySelector("span").textContent = "Klik lagi untuk konfirmasi"; setTimeout(()=>{ clearArmed=false; b.querySelector("span").textContent="Hapus Semua"; },3000); return; }
  try{ localStorage.removeItem("cekdulu_hist"); }catch(e){}
  clearArmed = false; b.querySelector("span").textContent="Hapus Semua"; renderHist(); toast("Riwayat dihapus");
};

/* =========================================================
   6. LATIHAN (KUIS)
   ========================================================= */
// Bank soal latihan. Setiap ronde mengambil ROUND_SIZE soal acak yang belum pernah muncul.
const QUIZ_BANK = [
  { t:"VIRAL!!! Minum air garam hangat 3x sehari DIJAMIN sembuhkan semua penyakit, dokter tidak mau Anda tahu ini! SEBARKAN!", a:"hoaks",
    why:"Terdapat klaim berlebihan (\"dijamin\", \"semua penyakit\"), huruf kapital, tanda seru, dan ajakan menyebarkan." },
  { t:"Sekolah mengumumkan jadwal ujian semester melalui situs resmi sekolah pada 1 Desember. Siswa diminta memeriksa pengumuman melalui wali kelas masing-masing.", a:"fakta",
    why:"Sumbernya resmi dan dapat diperiksa, terdapat tanggal, serta bahasanya tenang tanpa paksaan untuk disebarkan." },
  { t:"Klik tautan ini untuk klaim kuota gratis 100GB dari pemerintah! Khusus hari ini saja, buruan sebelum kehabisan!", a:"hoaks",
    why:"Ada iming-iming hadiah, permintaan mengeklik tautan, dan desakan waktu. Ini ciri khas penipuan (phishing)." },
  { t:"Katanya teman saya yang kerja di bandara, besok semua penerbangan dibatalkan. Jangan berhenti di Anda ya.", a:"hoaks",
    why:"Sumbernya tidak dapat diverifikasi (\"katanya teman saya\") dan ada ajakan meneruskan pesan." },
  { t:"Menurut prakiraan cuaca di situs resmi BMKG, beberapa wilayah berpotensi hujan lebat minggu ini. Warga diimbau memantau informasi terbaru.", a:"fakta",
    why:"Menyebut lembaga resmi yang dapat diperiksa langsung dan isinya tidak berlebihan." },
  { t:"Info pencairan bantuan siswa dapat dicek di bantuan-siswa-resmi.online, cukup masukkan NIK dan nomor rekening orang tua.", a:"hoaks",
    why:"Situs resmi pemerintah berakhiran .go.id, bukan .online. Jangan pernah memasukkan NIK atau nomor rekening di situs yang tidak jelas." },
  { t:"LIHAT FOTO INI! Bukti ada hiu berenang di jalan raya saat banjir kemarin!!!", a:"hoaks",
    why:"Foto seperti ini sering merupakan hasil suntingan atau foto lama. Tidak ada sumber dan penuh tanda seru." },
  { t:"Perpustakaan sekolah memperpanjang jam buka hingga pukul 16.00 mulai Senin depan, sesuai pengumuman di papan informasi dan grup resmi OSIS.", a:"fakta",
    why:"Informasinya spesifik, menyebut sumber yang jelas, dan tidak berisi ajakan menyebarkan atau kata-kata yang memancing emosi." },
  { t:"Akun WhatsApp Anda akan diblokir dalam 24 jam! Kirim kode OTP yang masuk ke nomor ini untuk verifikasi.", a:"hoaks",
    why:"Pihak resmi tidak pernah meminta kode OTP. Ancaman pemblokiran dan desakan waktu adalah trik penipuan." },
  { t:"Makan mi instan dan minum soda bersamaan bisa langsung membuat orang meninggal seketika. Sudah banyak korban! Bagikan ke keluarga Anda!", a:"hoaks",
    why:"Klaim kesehatan yang menakutkan tanpa sumber medis, ditambah ajakan membagikan. Periksa ke sumber kesehatan resmi." },
  { t:"Mulai hari ini, siapa pun yang meneruskan pesan ini ke 20 orang akan mendapat pulsa Rp100.000 otomatis.", a:"hoaks",
    why:"Tidak ada sistem yang bisa memberi pulsa otomatis karena pesan diteruskan. Ini pesan berantai palsu." },
  { t:"Dinas Kesehatan setempat mengadakan pemeriksaan kesehatan gratis di puskesmas pada 20 Desember. Informasi lengkap tersedia di akun resmi dinas.", a:"fakta",
    why:"Ada tanggal, lokasi, dan sumber resmi yang dapat diperiksa. Kata \"gratis\" tidak selalu berarti hoaks jika sumbernya jelas." },
  { t:"TERBONGKAR! Ternyata bulan sebenarnya terbuat dari logam rahasia yang disembunyikan para ilmuwan selama puluhan tahun!", a:"hoaks",
    why:"Memakai kata pemancing emosi (\"terbongkar\", \"rahasia\") dan klaim konspirasi tanpa bukti ilmiah." },
  { t:"Lomba classmeet akan dimulai pukul 07.30 di lapangan utama. Setiap kelas diharap mengirim perwakilan sesuai jadwal yang dibagikan wali kelas.", a:"fakta",
    why:"Isinya jelas, sumbernya bisa dikonfirmasi ke wali kelas, dan tidak ada desakan atau klaim berlebihan." },
  { t:"Selamat! Nomor Anda memenangkan undian mobil dari bank. Transfer biaya administrasi Rp500.000 untuk proses pengiriman hadiah.", a:"hoaks",
    why:"Hadiah asli tidak meminta pemenang mentransfer uang terlebih dahulu. Ini modus penipuan undian." },
  { t:"Info A1 dari orang dalam: besok sekolah diliburkan mendadak. Belum ada pengumuman resmi, tapi pasti benar. Sebarkan!", a:"hoaks",
    why:"Mengandalkan \"orang dalam\" dan mengakui belum ada pengumuman resmi. Tunggu informasi dari pihak sekolah." },
  { t:"Kementerian Kesehatan mengimbau masyarakat rajin mencuci tangan dengan sabun untuk mencegah penyakit menular. Panduan lengkap tersedia di situs kemkes.go.id.", a:"fakta",
    why:"Berasal dari lembaga resmi dengan domain .go.id, isinya wajar, dan sesuai anjuran kesehatan umum." },
  { t:"Cek saldo bansos Anda di bit.ly/cek-bansos-2026, masukkan nomor KTP dan PIN ATM.", a:"hoaks",
    why:"Tautan pendek menyembunyikan alamat asli, dan tidak ada layanan resmi yang meminta PIN ATM." },
  { t:"Rebusan daun sirsak bisa menyembuhkan kanker dalam seminggu tanpa perlu ke dokter. Sudah terbukti 100%!", a:"hoaks",
    why:"Klaim kesembuhan cepat dan \"100%\" tanpa penelitian yang jelas. Masalah kesehatan serius harus ditangani tenaga medis." },
  { t:"Jadwal penerimaan rapor semester ganjil diumumkan melalui surat resmi sekolah yang dibagikan kepada orang tua pada 16 Desember.", a:"fakta",
    why:"Sumbernya surat resmi, ada tanggal, dan informasinya dapat dikonfirmasi langsung ke sekolah." },
  { t:"Jangan isi bensin siang hari karena tangki bisa meledak akibat panas matahari! Banyak SPBU sudah terbakar. Viralkan!", a:"hoaks",
    why:"Menakut-nakuti tanpa data, tidak menyebut sumber, dan mengajak memviralkan. Klaim seperti ini sudah sering dibantah." },
  { t:"Pemerintah daerah menutup sementara jalan di depan alun-alun selama perbaikan drainase, sesuai pengumuman di situs resmi pemda dan pemberitaan media lokal.", a:"fakta",
    why:"Ada sumber resmi dan diberitakan media, isinya wajar, serta tidak memancing kepanikan." },
  { t:"Video ini direkam kemarin! Lihat bagaimana gedung sekolah di kota kita roboh. Pemerintah merahasiakannya!", a:"hoaks",
    why:"Video lama atau dari tempat lain sering diklaim sebagai kejadian baru. Kata \"dirahasiakan\" memancing emosi tanpa bukti." },
  { t:"Mohon bantu doa dan donasi, anak tetangga saya sakit. Transfer ke rekening pribadi ini, jangan tanya-tanya, waktunya mendesak!", a:"hoaks",
    why:"Desakan dan larangan bertanya adalah tanda penipuan. Donasi sebaiknya melalui lembaga resmi yang terverifikasi." },
  { t:"OSIS membuka pendaftaran ekstrakurikuler jurnalistik hingga Jumat ini. Formulir dapat diambil di ruang OSIS saat jam istirahat.", a:"fakta",
    why:"Informasinya jelas, dapat diperiksa langsung di sekolah, dan tidak meminta data pribadi melalui tautan." },
  { t:"Ada aplikasi yang bisa melihat siapa saja yang membuka profil media sosial Anda. Unduh di tautan ini dan masuk dengan akun Anda!", a:"hoaks",
    why:"Aplikasi seperti ini umumnya mencuri akun. Jangan pernah masuk dengan akun Anda di aplikasi dari tautan tidak jelas." },
  { t:"Menurut BMKG, gerhana bulan dapat diamati dari sebagian wilayah Indonesia pada malam hari tanggal yang diumumkan di situs resminya.", a:"fakta",
    why:"Merujuk lembaga resmi dan dapat diperiksa langsung di situs BMKG. Isinya informatif, tidak memancing panik." },
  { t:"Minum air es setelah makan menyebabkan lemak membeku di perut dan berubah jadi kanker. Dokter tidak pernah memberitahu ini!", a:"hoaks",
    why:"Klaim kesehatan tanpa dasar ilmiah dan memakai pola \"dokter tidak memberitahu\" untuk menimbulkan rasa curiga." },
];
const ROUND_SIZE = 7;
let QUIZ = [], qi = 0, qScore = 0, roundNo = 1;

function shuffle(arr){ const a=[...arr]; for(let i=a.length-1;i>0;i--){ const j=Math.floor(Math.random()*(i+1)); [a[i],a[j]]=[a[j],a[i]]; } return a; }
function getSeen(){ try{ return JSON.parse(localStorage.getItem("cekdulu_seen")||"[]"); }catch(e){ return []; } }
function setSeen(v){ try{ localStorage.setItem("cekdulu_seen", JSON.stringify(v)); }catch(e){} }

// Ambil soal yang belum pernah muncul. Jika semua soal sudah keluar, mulai siklus baru
// tetapi tetap tidak mengulang soal dari ronde terakhir.
function pickRound(){
  let seen = getSeen();
  const last = QUIZ.map(q=>QUIZ_BANK.indexOf(q));
  let pool = QUIZ_BANK.map((_,i)=>i).filter(i=>!seen.includes(i) && !last.includes(i));
  if(pool.length < ROUND_SIZE){
    seen = [...last];
    pool = QUIZ_BANK.map((_,i)=>i).filter(i=>!last.includes(i));
  }
  const ids = shuffle(pool).slice(0, ROUND_SIZE);
  setSeen([...seen, ...ids]);
  QUIZ = ids.map(i=>QUIZ_BANK[i]);
  qi = 0; qScore = 0;
}
function remainingNew(){ const seen = getSeen(); return QUIZ_BANK.filter((_,i)=>!seen.includes(i)).length; }

const quizTemplate = $("quizCard").innerHTML;

function bindQuiz(){
  $("qBtns").querySelectorAll("button").forEach(b=>{
    b.onclick = ()=>{
      const q = QUIZ[qi], ok = b.dataset.ans===q.a;
      if(ok) qScore++;
      $("qScoreLive").textContent = `Skor: ${qScore}`;
      b.classList.add(ok?"picked-ok":"picked-bad");
      const fb = $("qFeedback");
      fb.className = "feedback " + (ok?"ok":"bad");
      fb.innerHTML = `<b>${ok?"Jawaban tepat.":"Jawaban kurang tepat."}</b> Pesan ini <b>${q.a==="hoaks"?"termasuk hoaks":"bukan hoaks"}</b>. ${q.why}`;
      $("qBtns").querySelectorAll("button").forEach(x=>x.disabled=true);
      $("qNext").classList.remove("hidden");
      $("qNext").querySelector("span").textContent = qi===QUIZ.length-1 ? "Lihat Hasil" : "Soal Berikutnya";
      $("qNext").focus();
    };
  });
  $("qNext").onclick = ()=>{ qi++; renderQuiz(); };
}

function renderQuiz(){
  if(qi>=QUIZ.length){
    const pct = Math.round(qScore/QUIZ.length*100);
    const msg = pct===100 ? "Sangat baik. Anda mampu mengenali seluruh ciri hoaks." : pct>=60 ? "Baik. Terus latih kepekaan Anda." : "Silakan pelajari kembali menu Panduan, lalu coba lagi.";
    const sisa = remainingNew();
    const info = sisa >= ROUND_SIZE
      ? `Latihan berikutnya berisi ${ROUND_SIZE} soal baru yang belum pernah Anda kerjakan.`
      : `Anda hampir menyelesaikan seluruh bank soal. Latihan berikutnya memulai putaran baru dengan soal yang berbeda dari ronde ini.`;
    $("quizCard").innerHTML = `<div class="quiz-done"><p class="status-label">Latihan ronde ${roundNo} selesai</p>
      <p class="big">${qScore} / ${QUIZ.length}</p><p>${msg}</p>
      <p class="field-help">${info}</p>
      <div class="actions" style="justify-content:center"><button class="btn btn-primary" id="qRestart">${icon("refresh")}<span>Latihan dengan Soal Baru</span></button></div></div>`;
    $("qRestart").onclick = ()=>{
      roundNo++; pickRound();
      $("quizCard").innerHTML = quizTemplate; renderIcons($("quizCard")); bindQuiz(); renderQuiz();
    };
    return;
  }
  const q = QUIZ[qi];
  $("qNum").textContent = `Ronde ${roundNo} · Soal ${qi+1} dari ${QUIZ.length}`;
  $("qScoreLive").textContent = `Skor: ${qScore}`;
  $("qProg").style.width = (qi/QUIZ.length*100)+"%";
  $("qText").textContent = q.t;
  $("qFeedback").classList.add("hidden");
  $("qNext").classList.add("hidden");
  $("qBtns").querySelectorAll("button").forEach(b=>{ b.disabled=false; b.classList.remove("picked-ok","picked-bad"); });
}

/* =========================================================
   7. NAVIGASI & UTILITAS
   ========================================================= */
const HERO = {
  cek:{e:"Pemeriksaan Informasi", t:"Periksa informasi sebelum Anda membagikannya", d:"Tempelkan isi berita, pesan berantai, atau tautan. CekDulu akan menunjukkan tanda-tanda hoaks yang ditemukan."},
  belajar:{e:"Panduan", t:"Kenali ciri-ciri hoaks", d:"Pelajari tanda-tanda umum informasi palsu dan langkah sederhana untuk memeriksanya."},
  kuis:{e:"Latihan", t:"Uji kemampuan Anda mengenali hoaks", d:"Tentukan apakah setiap pesan termasuk hoaks atau bukan, lalu pelajari alasannya."},
  riwayat:{e:"Riwayat", t:"Riwayat pemeriksaan Anda", d:"Daftar teks yang pernah Anda periksa beserta hasilnya."},
};
function goTab(tab){
  document.querySelectorAll(".tabs button").forEach(b=>{ const on = b.dataset.tab===tab; b.classList.toggle("active",on); b.setAttribute("aria-current", on?"page":"false"); });
  Object.keys(HERO).forEach(t=>$("tab-"+t).classList.toggle("hidden", t!==tab));
  $("heroEyebrow").textContent = HERO[tab].e; $("heroTitle").textContent = HERO[tab].t; $("heroDesc").textContent = HERO[tab].d;
  if(tab==="riwayat") renderHist();
  window.scrollTo({top:0});
}
document.querySelectorAll(".tabs button").forEach(b=>b.onclick = ()=>goTab(b.dataset.tab));
document.querySelector(".brand").onclick = e=>{ e.preventDefault(); goTab("cek"); };

let toastTimer;
function toast(msg){
  const el = $("toast"); el.textContent = msg; el.classList.add("show");
  clearTimeout(toastTimer); toastTimer = setTimeout(()=>el.classList.remove("show"), 2600);
}

renderIcons();
pickRound();
bindQuiz();
renderQuiz();
updateCount();